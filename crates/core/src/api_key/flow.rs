//! 発行・失効を、有効な本人のセッションと最近の認証の門（`session_gate`）と組込み先の認可の後ろに置く流れ（`AMTH-24`。`TASK-768` 4/6・5/6）。
//!
//! 順序は 発行・他の本人のキーの失効: セッション → 組込み先の認可 → 窓 → 副作用（乱数・保存）。
//! 発行は副作用の前に、期限の検査と scope の検査（`scope`）を通す。
//! 自分のキーの失効だけは認可を呼ばず、セッション → 窓 → 保存（`AMTH-24` の例外。持ち主は常にセッションの本人で、保存の持ち主の束縛が他の本人のキーを拒否する）。
//! 認可の後の副作用は `HostAuthorized` の印を引数に要る関数だけが持つ（`HOST-14`）。認可の拒否・応答なし・打ち切り・誤りは全て拒否（`HOST-15`）。
//! 持ち主・actor はセッションの本人から取り、引数では受けない。失敗は 1 件だけ記録し、外向きは 1 種類（`THRT-25`）。
//! 成功の記録は契約の中の記録が持つ（`HOST-11`）。記録の失敗で外向きの結果を変えない（`HOST-12`）。
//! 名前・置き場・actor と resource の写像は仮称で人の確認待ち（`ACPT-7`）。

use core::fmt;
use std::time::Duration;

use super::audit::{IssueFailure, issue_failure_event, revoke_failure_event, revoke_gate_event};
use super::expiry::{ApiKeyLifetimePolicy, RequestedExpiry};
use super::scope::{ScopeRefusal, check_grant};
use super::session_gate::{GateRefusal, check_recent_auth, resolve_session};
use super::store::{ApiKeyId, ApiKeyName, ApiKeyRevocation, ApiKeyScope, ApiKeyStore, NewApiKey};
use super::{ApiKeyPrefix, IssuedApiKey, issue};
use crate::auth_event_sink::{AuthEvent, AuthEventSink, SinkError};
use crate::db_contract::{PresentedSession, PrincipalId, SessionStore, StoreError};
use crate::dpop::base64url;
use crate::dpop::thumbprint::Sha256Port;
use crate::host_authorizer::{
    ActorId, AdminAction, AdminDenyReason, HostAuthorized, HostAuthorizer, ResourceId,
    authorize_admin_action,
};
use crate::ports::{Rng, RngError};

/// 外向きの拒否。理由によらず同じ表示で、分類は [`Self::reason`] でだけ取り出す（crate 内）。
#[derive(Clone, Copy)]
pub(crate) struct ApiKeyOperationRejected {
    reason: OpFailure,
}

/// 拒否の内部の分類。監査にだけ使う。
#[derive(Debug, Clone, Copy)]
pub(crate) enum OpFailure {
    Gate(GateRefusal),
    InvalidExpiry,
    Scope(ScopeRefusal),
    Rng(RngError),
    Store(StoreError),
}

impl OpFailure {
    /// 外向きの値へ畳む唯一の道。wildcard を使わず、列挙子を足すとここがコンパイルで落ちる。
    fn fold(self) -> ApiKeyOperationRejected {
        match self {
            Self::Gate(_)
            | Self::InvalidExpiry
            | Self::Scope(_)
            | Self::Rng(_)
            | Self::Store(_) => ApiKeyOperationRejected { reason: self },
        }
    }
}

impl ApiKeyOperationRejected {
    /// 内部の分類。監査にだけ使い、外向きの応答には使わない。
    pub(crate) fn reason(&self) -> OpFailure {
        self.reason
    }
}

impl fmt::Display for ApiKeyOperationRejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("api key operation rejected")
    }
}

impl fmt::Debug for ApiKeyOperationRejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApiKeyOperationRejected")
    }
}

impl std::error::Error for ApiKeyOperationRejected {}

/// 流れが使う口。
pub(crate) struct FlowDeps<'a, A, S, K, H> {
    pub(crate) keys: &'a A,
    pub(crate) sessions: &'a S,
    pub(crate) sink: &'a K,
    pub(crate) host: &'a H,
    pub(crate) rng: &'a dyn Rng,
    pub(crate) sha: &'a dyn Sha256Port,
}

/// 発行の要求。持ち主・時刻の元はセッションと `now_ms`。
pub(crate) struct IssueRequest<'a> {
    pub(crate) presented: &'a PresentedSession,
    pub(crate) prefix: &'a ApiKeyPrefix,
    pub(crate) name: ApiKeyName,
    pub(crate) scope: ApiKeyScope,
    pub(crate) expiry: RequestedExpiry,
    pub(crate) lifetime: ApiKeyLifetimePolicy,
    pub(crate) now_ms: i64,
    pub(crate) window: Option<Duration>,
}

/// 失効の要求。持ち主はセッションの本人で、他の本人のキーは保存側が拒否する。
pub(crate) struct RevokeRequest<'a> {
    pub(crate) presented: &'a PresentedSession,
    pub(crate) key_id: ApiKeyId,
    pub(crate) now_ms: i64,
    pub(crate) window: Option<Duration>,
}

type Recorded2<T> = (Result<T, ApiKeyOperationRejected>, Result<(), SinkError>);

async fn record_failure<T, K: AuthEventSink>(
    sink: &K,
    failure: OpFailure,
    event: AuthEvent,
) -> Recorded2<T> {
    let recorded = sink.record(event).await;
    (Err(failure.fold()), recorded)
}

/// 他の本人のキーの失効の要求。操作者はセッションの本人で、`owner` は対象のキーの持ち主（認可の resource）。
pub(crate) struct AdminRevokeRequest<'a> {
    pub(crate) presented: &'a PresentedSession,
    pub(crate) owner: PrincipalId,
    pub(crate) key_id: ApiKeyId,
    pub(crate) now_ms: i64,
    pub(crate) window: Option<Duration>,
}

/// 本人の ID を認可へ渡す不透明な識別子（base64url。パディングなし）にする。内部 ID だけを渡す（`HOST-13`・`LIB-3`）。
pub(super) fn principal_ref(p: &PrincipalId) -> String {
    base64url::encode(p.as_bytes())
}

/// 空でない本人の ID から作るため失敗しないはずだが、失敗は拒否に倒す（`HOST-15`）。
pub(super) fn identifiers(
    actor: &PrincipalId,
    owner: &PrincipalId,
) -> Result<(ActorId, ResourceId), GateRefusal> {
    let refuse = |_| GateRefusal::HostDenied(AdminDenyReason::Failed);
    let actor = ActorId::new(principal_ref(actor)).map_err(refuse)?;
    let resource = ResourceId::new(principal_ref(owner)).map_err(refuse)?;
    Ok((actor, resource))
}

/// 組込み先に認可を問う。`Allow` 以外は全て拒否（理由は監査にだけ使う）。
pub(super) async fn authorize<'a, H: HostAuthorizer>(
    host: &H,
    actor: &'a ActorId,
    action: AdminAction,
    resource: &'a ResourceId,
) -> Result<HostAuthorized<'a>, GateRefusal> {
    authorize_admin_action(host, actor, action, resource)
        .await
        .map_err(|e| GateRefusal::HostDenied(e.reason()))
}

/// 印が期待の操作と保存先の持ち主のものでなければ拒否する（対象の取り違えを防ぐ。`HOST-14`）。
fn expect_action(
    mark: &HostAuthorized<'_>,
    want: AdminAction,
    owner: &PrincipalId,
) -> Result<(), GateRefusal> {
    if mark.action() == want && mark.resource().as_str() == principal_ref(owner) {
        Ok(())
    } else {
        Err(GateRefusal::HostDenied(AdminDenyReason::Failed))
    }
}

async fn issue_fail<T, K: AuthEventSink>(
    sink: &K,
    f: OpFailure,
    id: Option<&ApiKeyId>,
    now: i64,
) -> Recorded2<T> {
    let ev = issue_failure_event(to_issue_failure(f), id, now);
    record_failure(sink, f, ev).await
}

/// 門（セッション → 認可 → 窓）を通して発行する。成功は `(ID, 発行の値)`。記録は失敗のときだけ 1 件。
pub(crate) async fn issue_api_key_with_session<A, S, K, H>(
    deps: &FlowDeps<'_, A, S, K, H>,
    req: IssueRequest<'_>,
) -> Recorded2<(ApiKeyId, IssuedApiKey)>
where
    A: ApiKeyStore,
    S: SessionStore,
    K: AuthEventSink,
    H: HostAuthorizer,
{
    let now = req.now_ms;
    let holder = match resolve_session(deps.sessions, req.presented, now).await {
        Ok(h) => h,
        Err(e) => return issue_fail(deps.sink, OpFailure::Gate(e), None, now).await,
    };
    let (actor, resource) = match identifiers(holder.principal(), holder.principal()) {
        Ok(v) => v,
        Err(e) => return issue_fail(deps.sink, OpFailure::Gate(e), None, now).await,
    };
    let mark = match authorize(deps.host, &actor, AdminAction::IssueApiKey, &resource).await {
        Ok(m) => m,
        Err(e) => return issue_fail(deps.sink, OpFailure::Gate(e), None, now).await,
    };
    if let Err(e) = check_recent_auth(&holder, now, req.window) {
        return issue_fail(deps.sink, OpFailure::Gate(e), None, now).await;
    }
    issue_after_authorization(deps, req, holder.into_principal(), &mark).await
}

/// 認可の印を受けた後の検査と副作用（乱数・保存）。印が発行のものでなければ何も呼ばず拒否する。
pub(super) async fn issue_after_authorization<A, S, K, H>(
    deps: &FlowDeps<'_, A, S, K, H>,
    req: IssueRequest<'_>,
    owner: PrincipalId,
    mark: &HostAuthorized<'_>,
) -> Recorded2<(ApiKeyId, IssuedApiKey)>
where
    A: ApiKeyStore,
    S: SessionStore,
    K: AuthEventSink,
    H: HostAuthorizer,
{
    let now = req.now_ms;
    if let Err(e) = expect_action(mark, AdminAction::IssueApiKey, &owner) {
        return issue_fail(deps.sink, OpFailure::Gate(e), None, now).await;
    }
    // 不正な期限は乱数を引く前に拒否する（保存しない ID を記録に残さない）。
    let Ok(expiry) = req.lifetime.resolve(now, req.expiry) else {
        return issue_fail(deps.sink, OpFailure::InvalidExpiry, None, now).await;
    };
    let granted = match check_grant(deps.host, owner, req.scope).await {
        Ok(g) => g,
        Err(e) => return issue_fail(deps.sink, OpFailure::Scope(e), None, now).await,
    };
    let id = match ApiKeyId::generate(deps.rng) {
        Ok(id) => id,
        Err(e) => return issue_fail(deps.sink, OpFailure::Rng(e), None, now).await,
    };
    let issued = match issue(req.prefix, deps.rng, deps.sha) {
        Ok(k) => k,
        Err(e) => return issue_fail(deps.sink, OpFailure::Rng(e), Some(&id), now).await,
    };
    let new = NewApiKey::new(
        &issued,
        ApiKeyId::from_bytes(*id.as_bytes()),
        granted,
        req.name,
        expiry,
    );
    match deps.keys.issue_api_key(new.into_recorded()).await {
        Ok(()) => (Ok((id, issued)), Ok(())),
        Err(e) => issue_fail(deps.sink, OpFailure::Store(e), Some(&id), now).await,
    }
}

async fn revoke_fail<K: AuthEventSink>(
    sink: &K,
    e: GateRefusal,
    key_id: &ApiKeyId,
    now: i64,
) -> Recorded2<()> {
    let ev = revoke_gate_event(e, key_id, now);
    record_failure(sink, OpFailure::Gate(e), ev).await
}

async fn revoke_in_store<A: ApiKeyStore, K: AuthEventSink>(
    keys: &A,
    sink: &K,
    owner: PrincipalId,
    key_id: &ApiKeyId,
    now: i64,
) -> Recorded2<()> {
    let revocation = ApiKeyRevocation::new(owner, ApiKeyId::from_bytes(*key_id.as_bytes()), now);
    match keys.revoke_api_key(revocation.into_recorded()).await {
        Ok(()) => (Ok(()), Ok(())),
        Err(e) => {
            let ev = revoke_failure_event(e, key_id, now);
            record_failure(sink, OpFailure::Store(e), ev).await
        }
    }
}

/// 自分のキーの失効。門（セッション → 窓）を通す。持ち主はセッションの本人で、失敗は 1 件だけ記録する。
///
/// 組込み先の認可は呼ばない（`AMTH-24` の例外）。他の本人のキーは保存の持ち主の束縛が拒否する（`SESS-29`）。
/// 他の本人のキーの失効は [`revoke_others_api_key_with_session`]。
pub(crate) async fn revoke_api_key_with_session<A, S, K, H>(
    deps: &FlowDeps<'_, A, S, K, H>,
    req: RevokeRequest<'_>,
) -> Recorded2<()>
where
    A: ApiKeyStore,
    S: SessionStore,
    K: AuthEventSink,
{
    let now = req.now_ms;
    let gate = async {
        let holder = resolve_session(deps.sessions, req.presented, now).await?;
        check_recent_auth(&holder, now, req.window)?;
        Ok::<_, GateRefusal>(holder)
    }
    .await;
    match gate {
        Ok(h) => revoke_in_store(deps.keys, deps.sink, h.into_principal(), &req.key_id, now).await,
        Err(e) => revoke_fail(deps.sink, e, &req.key_id, now).await,
    }
}

/// 他の本人のキーの失効。門（セッション → 認可 → 窓）を通す。認可の resource は対象の持ち主。
pub(crate) async fn revoke_others_api_key_with_session<A, S, K, H>(
    deps: &FlowDeps<'_, A, S, K, H>,
    req: AdminRevokeRequest<'_>,
) -> Recorded2<()>
where
    A: ApiKeyStore,
    S: SessionStore,
    K: AuthEventSink,
    H: HostAuthorizer,
{
    let now = req.now_ms;
    let holder = match resolve_session(deps.sessions, req.presented, now).await {
        Ok(h) => h,
        Err(e) => return revoke_fail(deps.sink, e, &req.key_id, now).await,
    };
    let (actor, resource) = match identifiers(holder.principal(), &req.owner) {
        Ok(v) => v,
        Err(e) => return revoke_fail(deps.sink, e, &req.key_id, now).await,
    };
    let mark = match authorize(deps.host, &actor, AdminAction::RevokeApiKey, &resource).await {
        Ok(m) => m,
        Err(e) => return revoke_fail(deps.sink, e, &req.key_id, now).await,
    };
    if let Err(e) = check_recent_auth(&holder, now, req.window) {
        return revoke_fail(deps.sink, e, &req.key_id, now).await;
    }
    revoke_after_authorization(deps, req, &mark).await
}

/// 認可の印を受けた後の保存。印が失効のものでなければ何も呼ばず拒否する。
pub(super) async fn revoke_after_authorization<A, S, K, H>(
    deps: &FlowDeps<'_, A, S, K, H>,
    req: AdminRevokeRequest<'_>,
    mark: &HostAuthorized<'_>,
) -> Recorded2<()>
where
    A: ApiKeyStore,
    K: AuthEventSink,
{
    let now = req.now_ms;
    if let Err(e) = expect_action(mark, AdminAction::RevokeApiKey, &req.owner) {
        return revoke_fail(deps.sink, e, &req.key_id, now).await;
    }
    revoke_in_store(deps.keys, deps.sink, req.owner, &req.key_id, now).await
}

fn to_issue_failure(f: OpFailure) -> IssueFailure {
    match f {
        OpFailure::Gate(e) => IssueFailure::Gate(e),
        OpFailure::InvalidExpiry => IssueFailure::InvalidExpiry,
        OpFailure::Scope(e) => IssueFailure::Scope(e),
        OpFailure::Rng(e) => IssueFailure::Rng(e),
        OpFailure::Store(e) => IssueFailure::Store(e),
    }
}
