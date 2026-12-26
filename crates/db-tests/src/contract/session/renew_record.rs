//! 引き継ぐ再認証の値の入れ替え（`renew_session_value`）の完了の記録の契約テストの本体（TASK-219 5/8。SESS-12・AAUD-36）。
//!
//! 成功 1 回につき再認証の記録が 1 件で失効・発行の記録が 0 件、拒否では再認証の記録が 0 件であることを読み返しで見る。
//! 状態と記録が同じ単位で書かれること・途中の失敗は、この表では判定しない（参照実装の試験が持つ）。
//! 失敗の理由は段の名前と件数だけで、提示値・ハッシュ・ID を出さない（SECR-23〜27）。
//! 名前・ケース id は仮称で人の確認待ち。合格は確定にも組込み先の合格にも数えない（ACPT-7）。

use super::assign_standard_scope;
use super::authenticate::presented;
use super::{SessionIssuanceReadBack, SessionRevocationReadBack, SessionValueHashSource};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ChangeKind, PresentedSession, PrincipalId, Recorded, SessionLineageId, SessionRecord,
    SessionRenewal, SessionRevocation, SessionStore, StoreError,
};
use std::future::Future;

// 回数・時刻は試験の値で、要件の値ではない。時計は読まない（AUDB-16）。
// 記録は時刻で数えるので、ほかの表と重ならない帯を使い、操作ごとに違う値にする。
/// 1 つのセッションで値の入れ替えを続ける回数。
const RENEWALS: u8 = 20;
const TAG: u8 = 0x6A;
const SUCCESS_BASE: i64 = 2_000_000_000;
const REJECTED_BASE: i64 = 2_100_000_000;
const STEP: i64 = 1_000;
/// 行の寿命。24 時間の上限より短い（SESS-18）。
const LIFETIME: i64 = 3_600_000;

/// 再認証の完了の記録の試験専用の読み返し（仮称・人の確認待ち・観測専用）。既定の実装は置かない（HOST-23）。
pub trait SessionReauthRecordReadBack: Send + Sync {
    /// `at_ms` の再認証の完了の記録の数。状態は変えない。
    fn reauthentication_records(
        &self,
        at_ms: i64,
    ) -> impl Future<Output = Result<usize, StoreError>> + Send;
}

/// 再認証の完了の記録の契約のケース表（SESS-12・AAUD-36）。
/// [0] 成功 1 回につき記録が 1 件、[1] 拒否される入れ替えは記録を残さない。
pub fn session_renewal_record_cases<S>() -> Vec<Case<S>>
where
    S: SessionStore
        + SessionValueHashSource
        + SessionReauthRecordReadBack
        + SessionRevocationReadBack
        + SessionIssuanceReadBack,
{
    vec![
        Case {
            id: "AAUD-36/renew-leaves-one-record",
            run: one_record::<S>,
        },
        Case {
            id: "AAUD-36/rejected-renew-leaves-no-record",
            run: rejected_no_record::<S>,
        },
    ]
}

fn value(case: u8, n: u8) -> Result<PresentedSession, String> {
    presented(TAG, usize::from(n), case).ok_or_else(|| "presented".to_owned())
}

async fn login<S: SessionStore + SessionValueHashSource>(
    store: &S,
    case: u8,
    n: u8,
    created_at_ms: i64,
) -> Result<PresentedSession, String> {
    let p = value(case, n)?;
    let mark = vec![TAG, case, n];
    let record = SessionRecord::at_login(
        SessionLineageId::new(mark.clone()).ok_or("lineage")?,
        PrincipalId::new(mark).ok_or("principal")?,
        store.session_value_hash(&p),
        created_at_ms,
        created_at_ms + LIFETIME,
        crate::contract::SEED_IDLE_TIMEOUT,
        created_at_ms,
    )
    .map_err(|_| "record".to_owned())?;
    store
        .insert_session(Recorded::new(record, ChangeKind::Issuance))
        .await
        .map_err(|_| "setup insert not ok".to_owned())?;
    assign_standard_scope(store, &p, created_at_ms).await?;
    Ok(p)
}

async fn renew<S: SessionStore + SessionValueHashSource>(
    store: &S,
    old: &PresentedSession,
    new: &PresentedSession,
    at_ms: i64,
) -> Result<(), StoreError> {
    let renewal = SessionRenewal::new(store.session_value_hash(new), at_ms);
    store
        .renew_session_value(old, Recorded::new(renewal, ChangeKind::Reauthentication))
        .await
}

async fn reauth_records<S: SessionReauthRecordReadBack>(
    store: &S,
    stage: &str,
    at_ms: i64,
) -> Result<usize, String> {
    store
        .reauthentication_records(at_ms)
        .await
        .map_err(|_| format!("{stage}: reauthentication read back indeterminate"))
}

async fn expect_reauth<S: SessionReauthRecordReadBack>(
    store: &S,
    stage: &str,
    at_ms: i64,
    want: usize,
) -> Result<(), String> {
    let got = reauth_records(store, stage, at_ms).await?;
    if got != want {
        return Err(format!("{stage}: reauthentication={got} want={want}"));
    }
    Ok(())
}

/// `at_ms` の失効と発行の記録が無いこと。
async fn expect_no_other_records<S>(store: &S, stage: &str, at_ms: i64) -> Result<(), String>
where
    S: SessionRevocationReadBack + SessionIssuanceReadBack,
{
    let revocation = store
        .revocation_effects(&[], at_ms)
        .await
        .map_err(|_| format!("{stage}: revocation read back indeterminate"))?
        .records;
    let issuance = store
        .issuance_records(at_ms)
        .await
        .map_err(|_| format!("{stage}: issuance read back indeterminate"))?;
    if (revocation, issuance) != (0, 0) {
        return Err(format!(
            "{stage}: revocation={revocation} issuance={issuance} want=0"
        ));
    }
    Ok(())
}

fn one_record<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore
        + SessionValueHashSource
        + SessionReauthRecordReadBack
        + SessionRevocationReadBack
        + SessionIssuanceReadBack,
{
    Box::pin(async move {
        const CASE: u8 = 0;
        let mut current = login(store, CASE, 0, SUCCESS_BASE).await?;
        let times: Vec<i64> = (1..=i64::from(RENEWALS))
            .map(|i| SUCCESS_BASE + i * STEP)
            .collect();
        for (n, &at_ms) in (1u8..).zip(&times) {
            let next = value(CASE, n)?;
            if renew(store, &current, &next, at_ms).await.is_err() {
                return Err(format!("renew {n}: not ok"));
            }
            let stage = format!("renew {n}");
            expect_reauth(store, &stage, at_ms, 1).await?;
            expect_no_other_records(store, &stage, at_ms).await?;
            current = next;
        }
        // 後の入れ替えが前の記録を消したり足したりしないこと。
        let mut total = 0;
        for &at_ms in &times {
            total += reauth_records(store, "total", at_ms).await?;
        }
        if total != times.len() {
            return Err(format!("total: {total} want={}", times.len()));
        }
        Ok(())
    })
}

fn rejected_no_record<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore
        + SessionValueHashSource
        + SessionReauthRecordReadBack
        + SessionRevocationReadBack
        + SessionIssuanceReadBack,
{
    Box::pin(async move {
        const CASE: u8 = 1;
        let used = login(store, CASE, 0, REJECTED_BASE).await?;
        let taken = login(store, CASE, 1, REJECTED_BASE).await?;
        let revoked = login(store, CASE, 2, REJECTED_BASE).await?;
        let revoked_id = match store.authenticate_session(&revoked, REJECTED_BASE).await {
            Ok(Some(a)) => a.session().clone(),
            _ => return Err("setup: value not accepted".to_owned()),
        };
        let revocation = SessionRevocation::new(revoked_id, REJECTED_BASE + STEP);
        store
            .revoke_session(Recorded::new(revocation, ChangeKind::Revocation))
            .await
            .map_err(|_| "setup revoke not ok".to_owned())?;

        // 陽性対照: 同じ数え方で、成功 1 回は 1 件になる。
        let current = value(CASE, 10)?;
        let control = REJECTED_BASE + 2 * STEP;
        if renew(store, &used, &current, control).await.is_err() {
            return Err("control: renew not ok".to_owned());
        }
        expect_reauth(store, "control", control, 1).await?;

        let unknown = value(CASE, 11)?;
        let fresh = value(CASE, 12)?;
        let attempts = [
            ("used value", &used, &fresh, REJECTED_BASE + 3 * STEP),
            ("unknown value", &unknown, &fresh, REJECTED_BASE + 4 * STEP),
            ("at expiry", &current, &fresh, REJECTED_BASE + LIFETIME),
            ("duplicate hash", &current, &taken, REJECTED_BASE + 5 * STEP),
            ("revoked", &revoked, &fresh, REJECTED_BASE + 6 * STEP),
        ];
        for (stage, old, new, at_ms) in attempts {
            if !matches!(
                renew(store, old, new, at_ms).await,
                Err(StoreError::Rejected(_))
            ) {
                return Err(format!("{stage}: not rejected"));
            }
            expect_reauth(store, stage, at_ms, 0).await?;
        }
        Ok(())
    })
}
