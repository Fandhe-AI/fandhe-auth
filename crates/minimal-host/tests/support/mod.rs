//! 消費と原子性の試験が共有する値の組み立て。秘密値は実行時に作る（`SECR-23`・`SECR-26`）。

use std::collections::hash_map::RandomState;
use std::future::Future;
use std::hash::{BuildHasher, Hasher};
use std::pin::pin;
use std::sync::OnceLock;
use std::task::{Context, Poll, Waker};

use fandhe_auth_core::db_contract::*;
use fandhe_auth_minimal_host::MemoryStore;
use fandhe_auth_secret::SecretString;

/// 固定の時刻（`AUDB-16`。時計は読まない）。
pub const NOW: i64 = 1_000_000;
/// 一度だけ使う値の期限。
pub const EXP: i64 = NOW + 60_000;
/// 発行物とセッションの期限（十分先）。
pub const FAR: i64 = NOW + 86_400_000;

pub fn run<T>(f: impl Future<Output = T>) -> T {
    let mut f = pin!(f);
    match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("not ready"),
    }
}

pub fn rejected<T>(kind: Rejection) -> Result<T, StoreError> {
    Err(StoreError::Rejected(kind))
}

/// 呼ぶたびに違う値の文字列。
pub fn plain() -> String {
    let part = || RandomState::new().build_hasher().finish();
    format!("{:016x}{:016x}", part(), part())
}

/// 招待の値の形（43 文字）の値を実行時に作る。末尾の `A` は余りのビットが 0 の正準な形。
pub fn invitation_value() -> String {
    format!("{}{}A", plain(), &plain()[..10])
}

pub fn secret(plain: &str) -> SecretString {
    SecretString::new(plain)
}

pub fn principal(n: u8) -> PrincipalId {
    PrincipalId::new(vec![n]).unwrap()
}

pub fn state_id(n: u8) -> WebauthnStateId {
    WebauthnStateId::new(vec![n]).unwrap()
}

pub fn webauthn_state(n: u8) -> WebauthnState {
    let payload = WebauthnStatePayload::new(vec![n, 1]).unwrap();
    WebauthnState::new(state_id(n), EXP, payload)
}

pub fn device(n: u8) -> NewDeviceRequest {
    NewDeviceRequest::new(DeviceRequestId::new(vec![n]).unwrap(), EXP)
}

pub fn pending(key: &str) -> NewPendingAuthz {
    let request = PendingAuthzRequest::new(
        AuthCodeClientId::new(vec![1]).unwrap(),
        redirect(),
        pkce(),
        scope(),
        None,
        None,
        None,
        None,
    );
    NewPendingAuthz::new(pending_key(key), request, NOW, EXP).unwrap()
}

pub fn pending_key(key: &str) -> PendingAuthzKey {
    PendingAuthzKey::new(secret(key)).unwrap()
}

pub fn recovery_id(n: u8) -> RecoveryCodeId {
    RecoveryCodeId::new(vec![n]).unwrap()
}

/// 提示値の保存用のハッシュ（メモリ実装の鍵と同じ SHA-256。`SECR-34`）。
pub fn value_hash(presented: &PresentedSession) -> SessionValueHash {
    let plain = presented.secret().expose().as_bytes();
    let digest = ring::digest::digest(&ring::digest::SHA256, plain);
    SessionValueHash::new(digest.as_ref().try_into().unwrap())
}

/// 本人ごとの操作中の提示値。実行時に決まり、同じ実行の中では同じ値（`SECR-26`・`SECR-27`）。
fn acting_value(owner: u8) -> PresentedSession {
    static KEYS: OnceLock<(RandomState, RandomState)> = OnceLock::new();
    let (k1, k2) = KEYS.get_or_init(|| (RandomState::new(), RandomState::new()));
    let value = format!("{:016x}{:016x}", k1.hash_one(owner), k2.hash_one(owner));
    PresentedSession::new(SecretString::new(value)).unwrap()
}

/// 本人の通常のスコープのセッションを保存先に置き（本人ごとに 1 回）、操作中の条件を返す。
pub fn acting(store: &MemoryStore, owner: u8) -> ActingSessionCondition {
    let value = acting_value(owner);
    let found = || run(store.authenticate_session(&value, NOW)).unwrap();
    let current = found().unwrap_or_else(|| {
        let record = SessionRecord::at_login(
            SessionLineageId::new(vec![0xAC, owner]).unwrap(),
            principal(owner),
            value_hash(&value),
            NOW,
            FAR,
            fandhe_auth_core::auth_config::AuthConfig::new().session_idle_timeout(),
            NOW,
        )
        .unwrap();
        run(store.insert_session(Recorded::new(record, ChangeKind::Issuance))).unwrap();
        let id = found().unwrap().session().clone();
        let scope = SessionScopeAssignment::standard(id, NOW);
        run(store.assign_session_scope(Recorded::new(scope, ChangeKind::Issuance))).unwrap();
        found().unwrap()
    });
    ActingSessionCondition::new(current, NOW)
}

/// 識別部と秘密部の組で復旧コードを再発行する入力。
pub fn reissue(
    store: &MemoryStore,
    owner: u8,
    codes: &[(u8, &str)],
) -> Recorded<RecoveryCodeReissue> {
    let codes = codes
        .iter()
        .map(|(id, p)| NewRecoveryCode::new(recovery_id(*id), secret(p)).unwrap())
        .collect();
    let change = RecoveryCodeReissue::new(acting(store, owner), codes).unwrap();
    Recorded::new(change, ChangeKind::Revocation).with_kind(ChangeKind::Issuance)
}

pub fn presented_recovery(owner: u8, id: u8, plain: &str) -> PresentedRecoveryCode {
    PresentedRecoveryCode::new(principal(owner), recovery_id(id), secret(plain)).unwrap()
}

fn redirect() -> AuthCodeRedirectUri {
    AuthCodeRedirectUri::new("https://rp.example/cb".to_string()).unwrap()
}

fn pkce() -> PkceS256Challenge {
    PkceS256Challenge::new(&[7; 32]).unwrap()
}

fn scope() -> AuthCodeScope {
    AuthCodeScope::new(["openid".to_string()]).unwrap()
}

pub fn code_value(plain: &str) -> AuthCodeValue {
    AuthCodeValue::new(secret(plain)).unwrap()
}

/// `client` が 1 なら保存した付与と一致する提示。
pub fn binding(client: u8) -> AuthCodeBinding {
    AuthCodeBinding::new(
        AuthCodeClientId::new(vec![client]).unwrap(),
        Some(redirect()),
        Some(pkce()),
    )
}

pub fn auth_code_grant() -> AuthCodeGrant {
    AuthCodeGrant::new(
        AuthCodeGrantId::new(vec![1]).unwrap(),
        AuthCodeClientId::new(vec![1]).unwrap(),
        redirect(),
        pkce(),
        scope(),
        NOW,
    )
}

/// セッションを置いてコードを発行する。
pub fn issue_code(store: &MemoryStore, plain: &str) {
    let session = SessionId::new(format!("s{plain}")).unwrap();
    run(store.seed_session_with_expiry(&session, 0, 0, FAR)).unwrap();
    let code = NewAuthCode::new(code_value(plain), auth_code_grant(), session, EXP);
    run(store.issue_auth_code(&code)).unwrap();
}

pub fn token_set() -> IssuedTokenSet {
    let jti = AccessTokenJti::new(plain().into_bytes()).unwrap();
    IssuedTokenSet::new(
        NewRefresh::new(
            RefreshJti::new(plain().into_bytes()).expect("refresh jti"),
            secret(&plain()),
            FAR,
        )
        .expect("refresh"),
        jti,
        FAR,
    )
}

pub fn exchange(
    store: &MemoryStore,
    code: &str,
    client: u8,
    now_ms: i64,
) -> Result<AuthCodeGrant, StoreError> {
    let set = token_set();
    let issued = Recorded::new(&set, ChangeKind::Issuance).with_kind(ChangeKind::Revocation);
    run(store.exchange_auth_code(&code_value(code), &binding(client), now_ms, issued))
}

pub fn invitation(plain: &str) -> PresentedInvitation {
    PresentedInvitation::new(secret(plain)).unwrap()
}

pub fn invite(store: &MemoryStore, plain: &str, contact: &str) {
    let contact = Contact::new(contact.to_string()).unwrap();
    run(store.seed_invitation_with_contact(&invitation(plain), &contact, EXP)).unwrap();
}

/// 本人・credential・state を別々に指定する招待の消費の入力。
pub fn redemption(
    invite: &str,
    who: u8,
    credential: u8,
    state: u8,
) -> Recorded<InvitationRedemption> {
    let change = InvitationRedemption::new(
        invitation(invite),
        principal(who),
        CredentialId::new(vec![credential]).unwrap(),
        state_id(state),
        RegistrationBinding::new(secret(&plain())).unwrap(),
    );
    Recorded::new(change, ChangeKind::PrincipalCreation)
}

pub fn reinvitation(plain: &str) -> PresentedReinvitation {
    PresentedReinvitation::new(secret(plain)).unwrap()
}

pub fn re_redemption(plain: &str, credential: u8) -> Recorded<ReinvitationRedemption> {
    let change = ReinvitationRedemption::new(
        reinvitation(plain),
        CredentialId::new(vec![credential]).unwrap(),
    );
    Recorded::new(change, ChangeKind::Issuance)
}

pub fn recovery_start(owner: u8, code: &str, session: &str) -> Recorded<RecoveryStart> {
    let session = SessionId::new(session.to_string()).unwrap();
    let change = RecoveryStart::new(presented_recovery(owner, owner, code), session, EXP, NOW);
    Recorded::new(change.unwrap(), ChangeKind::Issuance)
}

pub fn refresh_jti(plain: &str) -> RefreshJti {
    RefreshJti::new(format!("j{plain}").into_bytes()).unwrap()
}

pub fn new_refresh(plain: &str) -> NewRefresh {
    NewRefresh::new(refresh_jti(plain), secret(plain), FAR).unwrap()
}

/// 試験の系列の発行先。
pub fn client() -> AuthCodeClientId {
    AuthCodeClientId::new(b"host-client".to_vec()).unwrap()
}

pub fn rotation(presented: &str, next: &str, now_ms: i64) -> Recorded<RefreshRotation> {
    let presented = PresentedRefresh::new(secret(presented)).unwrap();
    let change = RefreshRotation::new(presented, client(), new_refresh(next), now_ms).unwrap();
    Recorded::new(change, ChangeKind::Issuance).with_kind(ChangeKind::Revocation)
}
