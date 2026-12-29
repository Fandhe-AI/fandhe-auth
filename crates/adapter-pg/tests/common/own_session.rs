//! 個別失効の試験の準備と読み返し（試験専用。TASK-231。`SESS-29`）。
//! `Login` は提示値と識別子を持つので `Debug` を実装しない（`SECR-11`・`SECR-23`）。

use super::{rand_secret, sha256};
use fandhe_auth_adapter_pg::{PgRevocationStore, PgSessionStore};
use fandhe_auth_core::db_contract::{
    ChangeKind, NewRefresh, OwnSessionRevocation, OwnSessionRevoked, PresentedSession, PrincipalId,
    Recorded, RefreshJti, Rejection, RevocationStore, SessionHandle, SessionId, SessionLineageId,
    SessionRecord, SessionScopeAssignment, SessionStore, SessionValueHash, StoreError,
};
use fandhe_auth_secret::SecretString;
use sqlx::PgPool;

/// 試験の系列の発行先。
fn client() -> fandhe_auth_core::db_contract::AuthCodeClientId {
    fandhe_auth_core::db_contract::AuthCodeClientId::new(b"pg-test-client".to_vec())
        .expect("client id")
}

pub const CREATED: i64 = 1_000;
pub const AT: i64 = 2_000;
pub const EXPIRES: i64 = 100_000;

pub const REFUSED: Result<OwnSessionRevoked, StoreError> =
    Err(StoreError::Rejected(Rejection::AlreadyConsumed));

/// 失効した行・失効した系列・通知・失効の記録の件数。
const EFFECTS: &str = "SELECT \
    (SELECT count(*) FROM auth_sessions WHERE revoked_at_ms IS NOT NULL), \
    (SELECT count(*) FROM refresh_lineages WHERE revoked_at_ms IS NOT NULL), \
    (SELECT count(*) FROM outbox_notices), \
    (SELECT count(*) FROM revocation_change_records)";

pub fn principal() -> PrincipalId {
    PrincipalId::new(vec![1]).expect("principal")
}

/// 準備した 1 行。
pub struct Login {
    /// 認証で得たセッション ID。
    pub id: SessionId,
    pub handle: SecretString,
    pub value: SecretString,
}

/// 本体が作る形の識別子の文字列。
pub fn handle_text() -> String {
    format!("{}A", &rand_secret()[..21])
}

pub fn handle(text: &str) -> SessionHandle {
    SessionHandle::new(text).expect("canonical")
}

pub fn presented(value: &str) -> PresentedSession {
    PresentedSession::new(SecretString::new(value.to_owned())).expect("presented")
}

pub fn value_hash(value: &str) -> SessionValueHash {
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&sha256(value));
    SessionValueHash::new(hash)
}

pub fn record(lineage: u8, value: &str, handle_text: &str) -> SessionRecord {
    record_of(principal(), lineage, value, handle_text)
}

fn record_of(owner: PrincipalId, lineage: u8, value: &str, handle_text: &str) -> SessionRecord {
    SessionRecord::at_login(
        SessionLineageId::new(vec![lineage]).expect("lineage"),
        owner,
        value_hash(value),
        CREATED,
        EXPIRES,
        fandhe_auth_core::auth_config::AuthConfig::new().session_idle_timeout(),
        CREATED,
    )
    .expect("row")
    .with_handle(handle(handle_text))
}

/// 通常のスコープの行を置き、通知の宛先と系列を 1 つずつ結び付ける。
pub async fn login(pool: &PgPool, lineage: u8) -> Login {
    login_as(pool, principal(), lineage).await
}

/// [`login`] の、本人を指定する形。
pub async fn login_as(pool: &PgPool, owner: PrincipalId, lineage: u8) -> Login {
    let sessions = PgSessionStore::new(pool.clone());
    let revocations = PgRevocationStore::new(pool.clone());
    let (value, handle) = (rand_secret(), handle_text());
    let row = record_of(owner, lineage, &value, &handle);
    let row = Recorded::new(row, ChangeKind::Issuance);
    sessions.insert_session(row).await.expect("insert");
    let id = sessions
        .authenticate_session(&presented(&value), CREATED)
        .await
        .expect("authenticate")
        .expect("found")
        .session()
        .clone();
    let scope = SessionScopeAssignment::standard(id.clone(), CREATED);
    sessions
        .assign_session_scope(Recorded::new(scope, ChangeKind::Issuance))
        .await
        .expect("scope");
    revocations
        .seed_session_client(&id, b"client-a")
        .await
        .expect("client");
    let jti = RefreshJti::new(rand_secret().into_bytes()).expect("jti");
    let first = NewRefresh::new(jti, SecretString::new(rand_secret()), EXPIRES).expect("refresh");
    revocations
        .seed_session_lineage(&id, &first, &client())
        .await
        .expect("lineage");
    Login {
        id,
        handle: SecretString::new(handle),
        value: SecretString::new(value),
    }
}

/// 本人の個別失効の引数。
pub fn revocation(target: &str, current: &SessionId) -> Recorded<OwnSessionRevocation> {
    let r = OwnSessionRevocation::new(principal(), handle(target), current.clone(), AT);
    Recorded::new(r, ChangeKind::Revocation)
}

pub async fn revoke(
    store: &PgRevocationStore,
    target: &str,
    current: &SessionId,
) -> Result<OwnSessionRevoked, StoreError> {
    store
        .revoke_own_session_with_notice(revocation(target, current))
        .await
}

pub async fn effects(pool: &PgPool) -> (i64, i64, i64, i64) {
    sqlx::query_as(EFFECTS)
        .fetch_one(pool)
        .await
        .expect("effects")
}

pub async fn live(pool: &PgPool, login: &Login) -> bool {
    PgSessionStore::new(pool.clone())
        .session_authentication(&login.id, AT)
        .await
        .expect("read")
        .is_some()
}
