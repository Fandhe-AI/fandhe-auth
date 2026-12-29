//! 認証セッションの経路（`insert_session` から失効まで）を流して値を登録する（TASK-213 7/8。SESS-2・SECR-1・SECR-34。試験専用）。
//!
//! 値は core の発行と同じ形（32 バイトの乱数の base64url、43 文字）を試験側で作る。本物の発行関数
//! （core で非公開）は通らない。期限切れは `now_ms` を期限より後にして起こす（AUDB-16）。
//! 参照実装・〔仮想〕の合格は確定に数えない（ACPT-7・CG-2）。失敗の文言に値・ハッシュ・本人を出さない（SECR-23）。

use std::collections::HashSet;

use super::storage_dump::{STAGE, id16};
use super::{base64url, sha256};
use fandhe_auth_adapter_pg::{PgRevocationStore, PgSessionStore};
use fandhe_auth_core::db_contract::{
    ChangeKind, PresentedSession, PrincipalId, PrincipalSessionsRevocation, Recorded, Rejection,
    RevocationStore, SessionLineageId, SessionReauthentication, SessionRecord, SessionRevocation,
    SessionScopeAssignment, SessionStore, SessionValueHash, StoreError,
};
use fandhe_auth_it_harness::scan_registry::{RegistryKind, StageLabel, ValueRegistry};
use fandhe_auth_secret::SecretString;
use ring::rand::{SecureRandom, SystemRandom};
use sqlx::PgPool;

/// 発行する件数と群の大きさ（試験の値で、要件の値ではない）。
pub const TOTAL: usize = 1_000;
pub const GROUP: usize = 200;
const CREATED: i64 = 1_000;
const EXPIRES: i64 = 100_000;
const AFTER: i64 = 200_000;

/// 群ごとの操作が通った件数（値は持たない）。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SessionCounts {
    pub issued: usize,
    pub distinct: usize,
    pub used: usize,
    pub revoked: usize,
    pub expired: usize,
    pub principal_revoked: usize,
    pub untouched: usize,
}

/// 流した結果。`probe`・`probe_raw_hex` は手つかずの 1 件の値で、陽性対照にだけ使う。`Debug` を実装しない。
pub struct SessionRun {
    pub registry: ValueRegistry,
    pub counts: SessionCounts,
    pub probe: SecretString,
    /// `probe` の復号前の 32 バイトの 16 進。
    pub probe_raw_hex: SecretString,
}

/// 値を 1 件作り、提示値の文字列と復号前の 32 バイトの 2 つを登録する。戻りは値と 32 バイトの 16 進。
pub fn new_registered_value(
    registry: &mut ValueRegistry,
    stage: &StageLabel,
) -> (SecretString, SecretString) {
    let mut raw = [0u8; 32];
    SystemRandom::new().fill(&mut raw).expect("rng");
    let value = SecretString::new(base64url(&raw));
    registry
        .record_value(RegistryKind::SessionValue, stage, &value)
        .expect("record");
    registry
        .record_bytes(RegistryKind::SessionValue, stage, &raw)
        .expect("record bytes");
    let raw_hex = raw.iter().map(|b| format!("{b:02x}")).collect::<String>();
    (value, SecretString::new(raw_hex))
}

/// 1,000 件を発行し、全件を提示値で引いてから群ごとに操作する。表は呼び出し側が先に入れる。
pub async fn run_sessions(pool: &PgPool) -> SessionRun {
    let store = PgSessionStore::new(pool.clone());
    let revocations = PgRevocationStore::new(pool.clone());
    let stage = StageLabel::new(STAGE).expect("stage");
    let mut registry = ValueRegistry::new();
    let mut counts = SessionCounts::default();
    let mut seen = HashSet::new();
    let mut probe = None;

    for i in 0..TOTAL {
        let (value, raw_hex) = new_registered_value(&mut registry, &stage);
        // SECR-16: expose はハッシュ化と提示値の組み立ての直前だけ。
        let digest: [u8; 32] = sha256(value.expose()).try_into().expect("32 bytes");
        seen.insert(digest);
        let principal = PrincipalId::new(id16(0xE2, i)).expect("principal");
        let row = SessionRecord::at_login(
            SessionLineageId::new(id16(0xE1, i)).expect("lineage"),
            principal.clone(),
            SessionValueHash::new(digest),
            CREATED,
            EXPIRES,
            fandhe_auth_core::auth_config::AuthConfig::new().session_idle_timeout(),
            CREATED,
        )
        .expect("row");
        let inserted = store
            .insert_session(Recorded::new(row, ChangeKind::Issuance))
            .await;
        assert_eq!(inserted, Ok(()));
        counts.issued += 1;

        let presented =
            PresentedSession::new(SecretString::new(value.expose())).expect("presented");
        let auth = store
            .authenticate_session(&presented, CREATED + 1)
            .await
            .expect("authenticate")
            .expect("issued value resolves to its row");
        assert!(
            auth.principal().as_bytes() == principal.as_bytes(),
            "principal differs"
        );
        let id = auth.session().clone();

        match i / GROUP {
            0 => {
                let touched = store
                    .touch_session(&id, CREATED + 2, touch_interval())
                    .await;
                assert_eq!(
                    touched,
                    Ok(fandhe_auth_core::db_contract::SessionTouchOutcome::Recorded)
                );
                // LIFE-29: 再認証は通常のスコープの行だけを書く。
                let scope = SessionScopeAssignment::standard(id.clone(), CREATED + 2);
                let r = store
                    .assign_session_scope(Recorded::new(scope, ChangeKind::Issuance))
                    .await;
                assert_eq!(r, Ok(()));
                let change = SessionReauthentication::new(id, CREATED + 3);
                let r = store
                    .record_session_reauthentication(Recorded::new(change, ChangeKind::Issuance))
                    .await;
                assert_eq!(r, Ok(()));
                counts.used += 1;
            }
            1 => {
                let r = Recorded::new(
                    SessionRevocation::new(id, CREATED + 4),
                    ChangeKind::Revocation,
                );
                assert_eq!(store.revoke_session(r).await, Ok(()));
                let after = store.authenticate_session(&presented, CREATED + 5).await;
                assert!(matches!(after, Ok(None)), "revoked value authenticates");
                counts.revoked += 1;
            }
            2 => {
                let after = store.authenticate_session(&presented, AFTER).await;
                assert!(matches!(after, Ok(None)), "expired value authenticates");
                assert_eq!(
                    store.touch_session(&id, AFTER, touch_interval()).await,
                    Err(StoreError::Rejected(Rejection::Expired))
                );
                counts.expired += 1;
            }
            3 => {
                let r = Recorded::new(
                    PrincipalSessionsRevocation::new(principal, None, CREATED + 6),
                    ChangeKind::Revocation,
                );
                assert_eq!(
                    revocations.revoke_principal_sessions_with_notice(r).await,
                    Ok(())
                );
                let after = store.authenticate_session(&presented, CREATED + 7).await;
                assert!(matches!(after, Ok(None)), "revoked value authenticates");
                counts.principal_revoked += 1;
            }
            _ => {
                counts.untouched += 1;
                probe = Some((value, raw_hex));
            }
        }
    }
    counts.distinct = seen.len();
    let (probe, probe_raw_hex) = probe.expect("untouched value");
    SessionRun {
        registry,
        counts,
        probe,
        probe_raw_hex,
    }
}

/// 時刻の差が小さいので、最小の間引きを渡す。
fn touch_interval() -> fandhe_auth_core::db_contract::SessionTouchInterval {
    let config = fandhe_auth_core::auth_config::AuthConfig::new()
        .with_session_touch_interval(std::time::Duration::from_millis(1));
    fandhe_auth_core::db_contract::SessionTouchInterval::from_config(&config).expect("interval")
}
