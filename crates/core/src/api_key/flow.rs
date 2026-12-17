//! 発行・失効を、有効な本人のセッションと最近の認証の門（`session_gate`）の後ろに置く流れ（`AMTH-24`。`TASK-768` 4/6）。
//!
//! 順序は 門（セッション → 窓）→ 副作用（乱数・保存）。門が通るまで `Rng`・`ApiKeyStore` を呼ばない。
//! 持ち主はセッションの本人から取り、引数では受けない。失敗は 1 件だけ記録し、外向きは 1 種類（`THRT-25`）。
//! 成功の記録は契約の中の記録が持つ（`HOST-11`）。記録の失敗で外向きの結果を変えない（`HOST-12`）。
//! 組込み先の認可（`HOST-14`・`HOST-15`）は 5/6 で門の間に挟む。名前・置き場は仮称で人の確認待ち（`ACPT-7`）。

use core::fmt;
use std::time::Duration;

use super::audit::{IssueFailure, issue_failure_event, revoke_failure_event, revoke_gate_event};
use super::session_gate::{GateRefusal, check_recent_auth, resolve_session};
use super::store::{ApiKeyId, ApiKeyName, ApiKeyRevocation, ApiKeyScope, ApiKeyStore, NewApiKey};
use super::{ApiKeyPrefix, IssuedApiKey, issue};
use crate::auth_event_sink::{AuthEvent, AuthEventSink, SinkError};
use crate::db_contract::{PresentedSession, SessionStore, StoreError};
use crate::dpop::thumbprint::Sha256Port;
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
    Rng(RngError),
    Store(StoreError),
}

impl OpFailure {
    /// 外向きの値へ畳む唯一の道。wildcard を使わず、列挙子を足すとここがコンパイルで落ちる。
    fn fold(self) -> ApiKeyOperationRejected {
        match self {
            Self::Gate(_) | Self::InvalidExpiry | Self::Rng(_) | Self::Store(_) => {
                ApiKeyOperationRejected { reason: self }
            }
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
pub(crate) struct FlowDeps<'a, A, S, K> {
    pub(crate) keys: &'a A,
    pub(crate) sessions: &'a S,
    pub(crate) sink: &'a K,
    pub(crate) rng: &'a dyn Rng,
    pub(crate) sha: &'a dyn Sha256Port,
}

/// 発行の要求。持ち主・時刻の元はセッションと `now_ms`。
pub(crate) struct IssueRequest<'a> {
    pub(crate) presented: &'a PresentedSession,
    pub(crate) prefix: &'a ApiKeyPrefix,
    pub(crate) name: ApiKeyName,
    pub(crate) scope: ApiKeyScope,
    pub(crate) expires_at_ms: i64,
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

/// 門を通して発行する。成功は `(ID, 発行の値)`。記録は失敗のときだけ 1 件。
pub(crate) async fn issue_api_key_with_session<A, S, K>(
    deps: &FlowDeps<'_, A, S, K>,
    req: IssueRequest<'_>,
) -> Recorded2<(ApiKeyId, IssuedApiKey)>
where
    A: ApiKeyStore,
    S: SessionStore,
    K: AuthEventSink,
{
    let now = req.now_ms;
    let fail = |f: OpFailure, id: Option<&ApiKeyId>| {
        let ev = issue_failure_event(to_issue_failure(f), id, now);
        (f, ev)
    };
    let holder = match resolve_session(deps.sessions, req.presented, now).await {
        Ok(h) => h,
        Err(e) => {
            let (f, ev) = fail(OpFailure::Gate(e), None);
            return record_failure(deps.sink, f, ev).await;
        }
    };
    if let Err(e) = check_recent_auth(&holder, now, req.window) {
        let (f, ev) = fail(OpFailure::Gate(e), None);
        return record_failure(deps.sink, f, ev).await;
    }
    // 不正な期限は乱数を引く前に拒否する（保存しない ID を記録に残さない）。
    if req.expires_at_ms <= now {
        let (f, ev) = fail(OpFailure::InvalidExpiry, None);
        return record_failure(deps.sink, f, ev).await;
    }
    let id = match ApiKeyId::generate(deps.rng) {
        Ok(id) => id,
        Err(e) => {
            let (f, ev) = fail(OpFailure::Rng(e), None);
            return record_failure(deps.sink, f, ev).await;
        }
    };
    let issued = match issue(req.prefix, deps.rng, deps.sha) {
        Ok(k) => k,
        Err(e) => {
            let (f, ev) = fail(OpFailure::Rng(e), Some(&id));
            return record_failure(deps.sink, f, ev).await;
        }
    };
    let owner = holder.into_principal();
    let Some(new) = NewApiKey::new(
        &issued,
        ApiKeyId::from_bytes(*id.as_bytes()),
        owner,
        req.name,
        req.scope,
        now,
        req.expires_at_ms,
    ) else {
        let (f, ev) = fail(OpFailure::InvalidExpiry, Some(&id));
        return record_failure(deps.sink, f, ev).await;
    };
    match deps.keys.issue_api_key(new.into_recorded()).await {
        Ok(()) => (Ok((id, issued)), Ok(())),
        Err(e) => {
            let (f, ev) = fail(OpFailure::Store(e), Some(&id));
            record_failure(deps.sink, f, ev).await
        }
    }
}

/// 門を通して失効する。持ち主はセッションの本人。失敗は 1 件だけ記録する。
pub(crate) async fn revoke_api_key_with_session<A, S, K>(
    deps: &FlowDeps<'_, A, S, K>,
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
    let holder = match gate {
        Ok(h) => h,
        Err(e) => {
            let ev = revoke_gate_event(e, &req.key_id, now);
            return record_failure(deps.sink, OpFailure::Gate(e), ev).await;
        }
    };
    let revocation = ApiKeyRevocation::new(
        holder.into_principal(),
        ApiKeyId::from_bytes(*req.key_id.as_bytes()),
        now,
    );
    match deps.keys.revoke_api_key(revocation.into_recorded()).await {
        Ok(()) => (Ok(()), Ok(())),
        Err(e) => {
            let ev = revoke_failure_event(e, &req.key_id, now);
            record_failure(deps.sink, OpFailure::Store(e), ev).await
        }
    }
}

fn to_issue_failure(f: OpFailure) -> IssueFailure {
    match f {
        OpFailure::Gate(e) => IssueFailure::Gate(e),
        OpFailure::InvalidExpiry => IssueFailure::InvalidExpiry,
        OpFailure::Rng(e) => IssueFailure::Rng(e),
        OpFailure::Store(e) => IssueFailure::Store(e),
    }
}
