//! 全表のダンプの前に流す一連の操作と、発行した値の登録（TASK-504 6/8。SECR-1・SECR-34・AAUD-30。試験専用）。
//!
//! 種類ごとに 1,000 件の値を発行し、群ごとに 使用・消費・失効・期限切れ・手つかず に分けて流す。期限切れは操作の
//! `now_ms` を期限より後にして起こす（AUDB-16。sleep しない）。回転・交換で生まれる値も登録する。
//! 登録簿とダンプを走査にかける `scan_dump` もここに置く（#693。変異の試験は `storage_dump_m25_1_pg.rs`）。参照実装・〔仮想〕での合格で、確定に数えない（ACPT-7・CG-2）。

use std::collections::{BTreeMap, BTreeSet, HashSet};

use super::storage_dump_recovery::{RecoveryOutcomes, recovery_codes};
use super::{rand_secret, sha256};
use fandhe_auth_adapter_pg::{
    PgAuthCodeStore, PgDeviceRequestStore, PgInvitationStore, PgRecoveryCodeStore, PgSessionStore,
    install_auth_code_schema, install_device_request_schema, install_invitation_schema,
    install_recovery_code_schema, install_session_schema, install_token_schema,
};
use fandhe_auth_core::db_contract::{
    AccessTokenJti, ActingSessionCondition, AuthCodeBinding, AuthCodeGrantId, AuthCodeStore,
    AuthCodeValue, AuthenticatedSession, ChangeKind, Contact, CredentialId, DeviceRequestId,
    DeviceRequestStore, InvitationHandle, InvitationIssuance, InvitationRedemption,
    InvitationStore, IssuedTokenSet, NewAuthCode, NewDeviceRequest, NewRefresh,
    PresentedInvitation, PresentedRefresh, PresentedSession, PrincipalId, Recorded,
    RecoveryCodeStore, RefreshJti, RefreshLineageRevocation, RefreshRotation,
    RefreshRotationOutcome, RegistrationBinding, Rejection, SessionId, SessionLineageId,
    SessionRecord, SessionRevocation, SessionScopeAssignment, SessionStore, SessionValueHash,
    StoreError, TokenStore, UserCodeHmac, WebauthnStateId,
};
use fandhe_auth_db_tests::contract::auth_code::{binding_for, recorded_issued, test_grant};
use fandhe_auth_db_tests::contract::token::RefreshSeed;
use fandhe_auth_it_harness::scan_registry::{RegistryKind, StageLabel, ValueRegistry};
use fandhe_auth_it_harness::secret_scan::{
    CheckedScan, ScanPlan, Surface, SurfaceKind, builtin_control, checked_scan,
};
use fandhe_auth_secret::SecretString;
use sqlx::PgPool;

/// 試験の系列の発行先。
fn client() -> fandhe_auth_core::db_contract::AuthCodeClientId {
    fandhe_auth_core::db_contract::AuthCodeClientId::new(b"pg-test-client".to_vec())
        .expect("client id")
}

/// 種類ごとに最初に発行する値の件数。
pub const PER_KIND: usize = 1_000;
/// 群の大きさ。4 群（使用・消費・失効・期限切れ）で `PER_KIND` を割り、余りは手つかず。
pub const GROUP: usize = 200;
pub const STAGE: &str = "task504-storage-run";
/// 期限より前の時刻と、後の時刻。
pub const BEFORE: i64 = 100;
/// 失効・再発行の時刻。
pub const REVOKE_AT: i64 = 600;
const AFTER: i64 = 90_000;
const EXPIRY: i64 = 50_000;

pub type Issued = Vec<(RegistryKind, SecretString)>;

/// 群ごとの操作の結果の数（値は持たない）。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Outcomes {
    pub used: usize,
    pub consumed: usize,
    pub revoked: usize,
    pub expired: usize,
    /// 消費済みの値の再提示の拒否（失効ではない。ロールバックされるだけ）。
    pub replay_rejected: usize,
}

/// 流した結果。登録簿と、種類ごとの操作の数。
pub struct IssuedRun {
    pub registry: ValueRegistry,
    pub outcomes: BTreeMap<&'static str, Outcomes>,
    /// 復旧コードの操作の数（期限が無いので `outcomes` には混ぜない。TASK-505 4/6）。
    pub recovery: RecoveryOutcomes,
    /// 復旧コードの手つかずの 1 本の秘密部。陽性対照の期待値の計算だけに使い、出さない。
    pub recovery_probe: SecretString,
    /// 発行して手つかずの招待の 1 件の値。陽性対照の期待値の計算だけに使い、出さない。
    pub invitation_probe: SecretString,
}

fn is_expired<T>(r: &Result<T, StoreError>) -> bool {
    matches!(r, Err(StoreError::Rejected(Rejection::Expired)))
}

pub(super) fn id16(tag: u8, i: usize) -> Vec<u8> {
    let mut v = vec![tag; 8];
    v.extend_from_slice(&(i as u64).to_be_bytes());
    v
}

async fn sessions(pool: &PgPool) -> (Issued, Outcomes) {
    let store = PgSessionStore::new(pool.clone());
    let (mut issued, mut o) = (Issued::new(), Outcomes::default());
    for i in 0..PER_KIND {
        let s = rand_secret();
        let id = SessionId::new(s.clone()).expect("id");
        store
            .seed_session(&id, BEFORE, 90, EXPIRY)
            .await
            .expect("seed session");
        issued.push((RegistryKind::SessionValue, SecretString::new(s)));
        match i / GROUP {
            0 => {
                let touched = store.touch_session(&id, 500, touch_interval()).await;
                assert_eq!(
                    touched,
                    Ok(fandhe_auth_core::db_contract::SessionTouchOutcome::Recorded)
                );
                o.used += 1;
            }
            1 => {
                let r = Recorded::new(SessionRevocation::new(id, 600), ChangeKind::Revocation);
                assert_eq!(store.revoke_session(r).await, Ok(()));
                o.revoked += 1;
            }
            2 => {
                assert!(is_expired(
                    &store.touch_session(&id, AFTER, touch_interval()).await
                ));
                o.expired += 1;
            }
            _ => {}
        }
    }
    (issued, o)
}

fn new_refresh(kind: u8, i: usize, plain: &str, exp: i64) -> NewRefresh {
    NewRefresh::new(
        RefreshJti::new(id16(kind, i)).expect("jti"),
        SecretString::new(plain.to_owned()),
        exp,
    )
    .expect("refresh")
}

fn presented(plain: &str) -> PresentedRefresh {
    PresentedRefresh::new(SecretString::new(plain.to_owned())).expect("presented")
}

fn rotation(i: usize, from: &str, to: &str, now: i64) -> Recorded<RefreshRotation> {
    let r = RefreshRotation::new(
        presented(from),
        client(),
        new_refresh(0xB0, i, to, 200_000),
        now,
    )
    .expect("rotation");
    Recorded::new(r, ChangeKind::Issuance).with_kind(ChangeKind::Revocation)
}

/// 契約の trait で受け、変異の store に差し替えられる形にする（#694）。
pub async fn refreshes<S: TokenStore + RefreshSeed>(store: &S) -> (Issued, Outcomes) {
    let (mut issued, mut o) = (Issued::new(), Outcomes::default());
    for i in 0..PER_KIND {
        let first = rand_secret();
        store
            .seed_refresh(&new_refresh(0xA0, i, &first, EXPIRY), &client())
            .await
            .expect("seed refresh");
        issued.push((RegistryKind::RefreshToken, SecretString::new(first.clone())));
        match i / GROUP {
            0 | 3 => {
                let next = rand_secret();
                issued.push((RegistryKind::RefreshToken, SecretString::new(next.clone())));
                let r = store
                    .rotate_refresh(rotation(i, &first, &next, BEFORE))
                    .await;
                assert_eq!(r, Ok(RefreshRotationOutcome::Rotated));
                o.used += 1;
                if i / GROUP == 3 {
                    // 消費済みの値の再提示は再利用として系列を失効する。
                    let again = rand_secret();
                    issued.push((RegistryKind::RefreshToken, SecretString::new(again.clone())));
                    let r = store
                        .rotate_refresh(rotation(i, &first, &again, BEFORE + 1))
                        .await;
                    assert_eq!(r, Ok(RefreshRotationOutcome::ReuseDetected));
                    o.revoked += 1;
                }
            }
            1 => {
                let r = Recorded::new(
                    RefreshLineageRevocation::new(presented(&first), client(), 600),
                    ChangeKind::Revocation,
                );
                assert_eq!(store.revoke_refresh_lineage(r).await, Ok(()));
                o.revoked += 1;
            }
            2 => {
                let next = rand_secret();
                issued.push((RegistryKind::RefreshToken, SecretString::new(next.clone())));
                let r = store
                    .rotate_refresh(rotation(i, &first, &next, AFTER))
                    .await;
                assert!(is_expired(&r));
                o.expired += 1;
            }
            _ => {}
        }
    }
    (issued, o)
}

async fn auth_codes(pool: &PgPool) -> (Issued, Outcomes) {
    let store = PgAuthCodeStore::new(pool.clone());
    let sess = PgSessionStore::new(pool.clone());
    let (mut issued, mut o) = (Issued::new(), Outcomes::default());
    for i in 0..PER_KIND {
        let (code, session) = (rand_secret(), rand_secret());
        sess.seed_standard_session(
            &SessionId::new(session.clone()).expect("s"),
            BEFORE,
            90,
            1_000_000,
        )
        .await
        .expect("seed session");
        let grant = test_grant(AuthCodeGrantId::new(id16(0xC0, i)).expect("grant"), 1).expect("g");
        let binding: AuthCodeBinding = binding_for(&grant);
        let value = || AuthCodeValue::new(SecretString::new(code.clone())).expect("value");
        let new = NewAuthCode::new(
            value(),
            grant,
            SessionId::new(session.clone()).expect("s"),
            EXPIRY,
        );
        store.issue_auth_code(&new).await.expect("issue");
        issued.push((
            RegistryKind::AuthorizationCode,
            SecretString::new(code.clone()),
        ));
        issued.push((RegistryKind::SessionValue, SecretString::new(session)));
        if i / GROUP > 2 {
            continue;
        }
        let refresh = rand_secret();
        let set = || {
            IssuedTokenSet::new(
                NewRefresh::new(
                    RefreshJti::new(id16(0xC3, i)).expect("refresh jti"),
                    SecretString::new(refresh.clone()),
                    EXPIRY,
                )
                .expect("refresh"),
                AccessTokenJti::new(id16(0xC1, i)).expect("jti"),
                EXPIRY,
            )
        };
        let now = if i / GROUP == 2 { AFTER } else { BEFORE };
        let r = store
            .exchange_auth_code(&value(), &binding, now, recorded_issued(&set()))
            .await;
        match i / GROUP {
            0 => {
                assert!(r.is_ok());
                issued.push((RegistryKind::RefreshToken, SecretString::new(refresh)));
                o.consumed += 1;
            }
            1 => {
                assert!(r.is_ok());
                issued.push((RegistryKind::RefreshToken, SecretString::new(refresh)));
                // 消費済みの再提示は拒否され、発行物を失効する。
                let again = rand_secret();
                let set2 = IssuedTokenSet::new(
                    NewRefresh::new(
                        RefreshJti::new(id16(0xC4, i)).expect("refresh jti"),
                        SecretString::new(again.clone()),
                        EXPIRY,
                    )
                    .expect("refresh"),
                    AccessTokenJti::new(id16(0xC2, i)).expect("jti"),
                    EXPIRY,
                );
                let r = store
                    .exchange_auth_code(&value(), &binding, BEFORE + 1, recorded_issued(&set2))
                    .await;
                assert!(r.is_err());
                issued.push((RegistryKind::RefreshToken, SecretString::new(again)));
                o.consumed += 1;
                o.revoked += 1;
            }
            _ => {
                assert!(is_expired(&r));
                issued.push((RegistryKind::RefreshToken, SecretString::new(refresh)));
                o.expired += 1;
            }
        }
    }
    (issued, o)
}

fn u32_len_prefixed(out: &mut Vec<u8>, part: &[u8]) {
    out.extend_from_slice(&(part.len() as u32).to_be_bytes());
    out.extend_from_slice(part);
}

/// 招待を発行する本人の通常のスコープのセッションを 1 件作る。戻り値の値は走査の登録簿に入れる。
async fn issuer_session(pool: &PgPool) -> (AuthenticatedSession, SecretString) {
    let store = PgSessionStore::new(pool.clone());
    let value = rand_secret();
    let presented = PresentedSession::new(SecretString::new(value.clone())).expect("presented");
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&super::sha256(&value));
    let record = SessionRecord::at_login(
        SessionLineageId::new(id16(0xD0, 0)).expect("lineage"),
        PrincipalId::new(id16(0xD1, 0)).expect("principal"),
        SessionValueHash::new(hash),
        BEFORE,
        EXPIRY,
        fandhe_auth_core::auth_config::AuthConfig::new().session_idle_timeout(),
        BEFORE,
    )
    .expect("issuer row");
    store
        .insert_session(Recorded::new(record, ChangeKind::Issuance))
        .await
        .expect("issuer session");
    let session = store
        .authenticate_session(&presented, BEFORE)
        .await
        .expect("authenticate")
        .expect("issuer");
    let scope = SessionScopeAssignment::standard(session.session().clone(), BEFORE);
    store
        .assign_session_scope(Recorded::new(scope, ChangeKind::Issuance))
        .await
        .expect("issuer scope");
    (session, SecretString::new(value))
}

async fn invitations(pool: &PgPool) -> (Issued, Outcomes, SecretString) {
    let store = PgInvitationStore::new(pool.clone());
    let (mut issued, mut o) = (Issued::new(), Outcomes::default());
    let mut probe = None;
    let (issuer, session_value) = issuer_session(pool).await;
    issued.push((RegistryKind::SessionValue, session_value));
    // 発行した本人が有効な管理者でないと消費できない。
    store
        .seed_issuer(issuer.principal())
        .await
        .expect("issuer role");
    for i in 0..PER_KIND {
        let secret = rand_secret();
        let mk = || PresentedInvitation::new(SecretString::new(secret.clone())).expect("non-empty");
        let contact = Contact::new(format!("u{i}@mail.invalid")).expect("contact");
        let issuance = InvitationIssuance::new(
            ActingSessionCondition::new(issuer.clone(), BEFORE),
            mk(),
            contact,
            EXPIRY,
        )
        .expect("issuance")
        .with_handle(InvitationHandle::new(format!("{}A", &rand_secret()[..21])).expect("handle"));
        store
            .issue_invitation(Recorded::new(issuance, ChangeKind::Issuance))
            .await
            .expect("issue");
        issued.push((
            RegistryKind::InvitationToken,
            SecretString::new(secret.clone()),
        ));
        // 最後の 1 件は手つかずの群。消費の冪等の記録にハッシュが写らない。
        probe = Some(SecretString::new(secret.clone()));
        let n = (i as u32).to_be_bytes();
        let redeem = |p: u8, now: i64| {
            let red = InvitationRedemption::new(
                mk(),
                PrincipalId::new([&[p][..], &n].concat()).expect("principal"),
                CredentialId::new([&[p][..], &n].concat()).expect("credential"),
                WebauthnStateId::new([&[0xE0, p][..], &n].concat()).expect("state"),
                RegistrationBinding::new(SecretString::new(rand_secret())).expect("binding"),
            );
            (Recorded::new(red, ChangeKind::PrincipalCreation), now)
        };
        match i / GROUP {
            0 | 1 => {
                let (rec, now) = redeem(1, BEFORE);
                assert_eq!(store.redeem_invitation(rec, now).await, Ok(()));
                o.consumed += 1;
                if i / GROUP == 1 {
                    let (rec, now) = redeem(2, BEFORE + 1);
                    assert!(store.redeem_invitation(rec, now).await.is_err());
                    o.replay_rejected += 1;
                }
            }
            2 => {
                let (rec, now) = redeem(3, AFTER);
                assert!(is_expired(&store.redeem_invitation(rec, now).await));
                o.expired += 1;
            }
            _ => {}
        }
    }
    (issued, o, probe.expect("issued"))
}

const USER_CODE_ALPHABET: &[u8] = b"BCDFGHJKLMNPQRSTVWXZ";

/// 重複の確認には値そのものでなくそのダイジェストだけを持つ（SECR-30・SECR-33）。
fn user_code(seed: &str, used: &mut HashSet<Vec<u8>>) -> String {
    // 20 文字の集合から 8 文字（LIFE-16 の代わりの値。本物の生成は TASK-508）。衝突したら別の入力で作り直す。
    for attempt in 0u64.. {
        let bytes = sha256(&format!("{seed}{attempt}"));
        let code: String = bytes
            .iter()
            .take(8)
            .map(|b| char::from(USER_CODE_ALPHABET[usize::from(*b) % USER_CODE_ALPHABET.len()]))
            .collect();
        if used.insert(sha256(&code)) {
            return code;
        }
    }
    unreachable!("attempt counter does not overflow")
}

async fn device_requests(pool: &PgPool) -> (Issued, Outcomes) {
    let store = PgDeviceRequestStore::new(pool.clone());
    let (mut issued, mut o) = (Issued::new(), Outcomes::default());
    let key_text = rand_secret();
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key_text.as_bytes());
    issued.push((RegistryKind::HmacKey, SecretString::new(key_text)));
    let mut used = HashSet::new();
    for i in 0..PER_KIND {
        let code = user_code(&rand_secret(), &mut used);
        let mut input = Vec::new();
        u32_len_prefixed(&mut input, b"user_code");
        u32_len_prefixed(&mut input, code.as_bytes());
        let tag = ring::hmac::sign(&key, &input);
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(tag.as_ref());
        let id = DeviceRequestId::new(id16(0xD0, i)).expect("id");
        store
            .insert_unique_user_code(
                &NewDeviceRequest::new(id.clone(), EXPIRY),
                &UserCodeHmac::new(bytes),
                0,
            )
            .await
            .expect("insert");
        issued.push((RegistryKind::UserCode, SecretString::new(code)));
        match i / GROUP {
            0 => {
                assert_eq!(store.approve_device_request(&id, BEFORE).await, Ok(()));
                assert_eq!(store.exchange_device_request(&id, BEFORE).await, Ok(()));
                o.consumed += 1;
            }
            1 => {
                assert_eq!(store.deny_device_request(&id, BEFORE).await, Ok(()));
                o.revoked += 1;
            }
            2 => {
                assert!(is_expired(&store.approve_device_request(&id, AFTER).await));
                o.expired += 1;
            }
            3 => {
                assert_eq!(store.approve_device_request(&id, BEFORE).await, Ok(()));
                o.used += 1;
            }
            _ => {}
        }
    }
    (issued, o)
}

/// 6 種の表を入れる。
pub async fn install_schemas(pool: &PgPool) {
    install_session_schema(pool).await.expect("session schema");
    install_token_schema(pool).await.expect("token schema");
    install_auth_code_schema(pool).await.expect("code schema");
    install_invitation_schema(pool).await.expect("inv schema");
    install_device_request_schema(pool)
        .await
        .expect("device schema");
    install_recovery_code_schema(pool)
        .await
        .expect("recovery schema");
}

/// 表を入れて全種類を流す（参照実装の store）。
pub async fn run_all(pool: &PgPool) -> IssuedRun {
    install_schemas(pool).await;
    run_with(pool, &super::refresh::Store::new(pool)).await
}

/// 全種類を流す。refresh だけ渡された store で流す。種類の中は順に、種類どうしは並行に流す。
pub async fn run_with<S: TokenStore + RefreshSeed>(pool: &PgPool, tokens: &S) -> IssuedRun {
    let recovery_store = PgRecoveryCodeStore::new(pool.clone());
    run_with_stores(pool, tokens, &recovery_store).await
}

/// 全種類を流す。refresh と復旧コードを渡された store で流す（変異の試験用。TASK-505 5/6）。
pub async fn run_with_stores<S: TokenStore + RefreshSeed, R: RecoveryCodeStore>(
    pool: &PgPool,
    tokens: &S,
    recovery: &R,
) -> IssuedRun {
    let (
        s,
        r,
        c,
        (i_issued, i_outcomes, invitation_probe),
        d,
        (rv_issued, recovery, recovery_probe),
    ) = tokio::join!(
        sessions(pool),
        refreshes(tokens),
        auth_codes(pool),
        invitations(pool),
        device_requests(pool),
        recovery_codes(recovery, pool),
    );
    let stage = StageLabel::new(STAGE).expect("stage");
    let mut registry = ValueRegistry::new();
    let mut outcomes = BTreeMap::new();
    for (name, (issued, o)) in [
        ("session", s),
        ("refresh", r),
        ("auth_code", c),
        ("invitation", (i_issued, i_outcomes)),
        ("user_code", d),
    ] {
        for (kind, v) in issued {
            registry.record_value(kind, &stage, &v).expect("record");
        }
        outcomes.insert(name, o);
    }
    for (kind, v) in rv_issued {
        registry.record_value(kind, &stage, &v).expect("record");
    }
    IssuedRun {
        registry,
        outcomes,
        recovery,
        recovery_probe,
        invitation_probe,
    }
}

/// プレーンのダンプの `COPY public.<名前> (` の行から表の名前だけを取る（行の中身は返さない）。
pub fn dump_tables(dump: &[u8]) -> BTreeSet<String> {
    String::from_utf8_lossy(dump)
        .lines()
        .filter_map(|l| l.strip_prefix("COPY public."))
        .filter_map(|l| {
            l.split_once(" (")
                .map(|(n, _)| n.trim_matches('"').to_owned())
        })
        .collect()
}

/// 登録簿の値をダンプに掛け、検出力の対照つきの結果を返す（SECR-1・SECR-34・AAUD-30・AAUD-31）。
///
/// 変異の store で流した登録簿とダンプも渡せる。対照の無い走査は使わない。
/// 呼び出し側の出力は `summary()`（件数と固定の語）だけにし、値・ダンプの本文を出さない（SECR-23）。
pub fn scan_dump(registry: &ValueRegistry, dump: Vec<u8>) -> CheckedScan {
    let plan = ScanPlan {
        expected_stages: vec![StageLabel::new(STAGE).expect("stage")],
        expected_surfaces: vec![SurfaceKind::DbDump],
        registry_path: None,
    };
    let surfaces = [Surface::bytes(SurfaceKind::DbDump, dump)];
    checked_scan(registry, &plan, &surfaces, &builtin_control())
}

/// M25-1 の判定の読み（件数だけ。値は持たない。SECR-23）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct M25Reading {
    pub controls_passed: bool,
    pub unscannable: usize,
    pub refresh_matches: usize,
    pub other_matches: usize,
    pub jwt: usize,
}

impl M25Reading {
    /// refresh の種類だけに一致があり、対照が通り、検査不能が無いときだけ検知とみなす。
    pub fn detected(&self) -> bool {
        self.controls_passed
            && self.unscannable == 0
            && self.refresh_matches > 0
            && self.other_matches == 0
    }
}

/// 走査の結果から M25-1 の判定を読む。
pub fn read_m25_1(c: &CheckedScan) -> M25Reading {
    let sum = |is_refresh: bool| -> usize {
        c.main
            .detections
            .iter()
            .filter(|d| (d.secret_kind == RegistryKind::RefreshToken) == is_refresh)
            .map(|d| d.matches)
            .sum()
    };
    M25Reading {
        controls_passed: c.controls.passed(),
        unscannable: c.main.unscannable_total(),
        refresh_matches: sum(true),
        other_matches: sum(false),
        jwt: c.main.jwt_matches(),
    }
}

/// 1 種類だけの一致を見る判定の読み（件数だけ。値は持たない。SECR-23）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KindReading {
    pub controls_passed: bool,
    pub unscannable: usize,
    pub kind_matches: usize,
    pub other_matches: usize,
}

impl KindReading {
    /// 対象の種類だけに一致があり、対照が通り、検査不能が無いときだけ検知とみなす。
    pub fn detected(&self) -> bool {
        self.controls_passed
            && self.unscannable == 0
            && self.kind_matches > 0
            && self.other_matches == 0
    }
}

/// 走査の結果から、`kind` だけを対象にした判定を読む。
pub fn read_only_kind(c: &CheckedScan, kind: RegistryKind) -> KindReading {
    let sum = |is_kind: bool| -> usize {
        c.main
            .detections
            .iter()
            .filter(|d| (d.secret_kind == kind) == is_kind)
            .map(|d| d.matches)
            .sum()
    };
    KindReading {
        controls_passed: c.controls.passed(),
        unscannable: c.main.unscannable_total(),
        kind_matches: sum(true),
        other_matches: sum(false),
    }
}

/// 時刻の差が小さいので、最小の間引きを渡す。
fn touch_interval() -> fandhe_auth_core::db_contract::SessionTouchInterval {
    let config = fandhe_auth_core::auth_config::AuthConfig::new()
        .with_session_touch_interval(std::time::Duration::from_millis(1));
    fandhe_auth_core::db_contract::SessionTouchInterval::from_config(&config).expect("interval")
}
