//! 本人のセッションから未使用の招待を取り消す操作と、一覧を読む操作の入口（#8169）。
//!
//! 順序は発行（`invitation_issue`）と同じで、取り消しは再認証の鮮度と人の確認も求める（利用者の決定。`D-2026-12-28-4` の (3)(g)。#8169 の記録による）。
//! 一覧は状態を変えないので、セッションと組込み先の認可だけを確かめる。
//! HTTP は受けず、CSRF の検査は呼び出し側が先に行う（`CSRF-1`）。名前・置き場は仮称で人の確認待ち（`LIB-15`・`ACPT-7`）。

use std::time::Duration;

use crate::auth_event_sink::{AuthEventSink, SinkError};
use crate::db_contract::{
    ActingSessionCondition, ChangeKind, InvitationHandle, InvitationListLimit,
    InvitationListPosition, InvitationRevocation, InvitationStore, OpenInvitationList,
    PresentedSession, Recorded, SessionStore, StoreError,
};
use crate::host_authorizer::admin_operation::{
    AdminOperation, AdminOperationEffect, AdminOperationRefused, AdminRead,
};
use crate::host_authorizer::audit::{
    AdminAuditDeps, authorize_admin_read_recorded, run_admin_operation_recorded,
};
use crate::host_authorizer::human_approval::HumanApprovalInput;
use crate::host_authorizer::{ActorId, HostAuthorized, HostAuthorizer, ResourceId, principal_ref};
use crate::invitation_issue::InvitationIssueError;
use crate::reauth_gate::{ReauthGateRefusal, check_recent_auth, resolve_session};

#[cfg(test)]
mod tests;

/// 取り消しの要求。操作者は受けず、提示されたセッションからだけ取る。
pub(crate) struct InvitationRevokeRequest<'a> {
    pub(crate) presented: &'a PresentedSession,
    /// 取り消す招待。認可に問う対象もこの値から作る。
    pub(crate) handle: InvitationHandle,
    /// 人が確認を明示した。
    pub(crate) human_confirmed: bool,
    /// 判定に使う時刻（UTC ミリ秒。`AUDB-16`）。
    pub(crate) now_ms: i64,
    /// 組込み先が設定で渡す再認証の窓。未設定は拒否する。
    pub(crate) window: Option<Duration>,
}

/// 取り消しの失敗。外向きの応答にそのまま出さない（`THRT-25`）。
#[derive(Debug)]
pub(crate) enum InvitationRevokeError {
    /// 関門・認可・人の確認の拒否。
    Refused(InvitationIssueError),
    /// 保存の拒否・失敗。`Unknown` も成功と読まない（`AUDB-28`）。
    Store(StoreError),
}

struct RevokeInvitationEffect<'a, I> {
    store: &'a I,
    acting: ActingSessionCondition,
    handle: InvitationHandle,
}

impl<I: InvitationStore> AdminOperationEffect for RevokeInvitationEffect<'_, I> {
    type Output = Result<(), StoreError>;

    async fn apply(self, _: &HostAuthorized<'_>) -> Self::Output {
        let revocation = InvitationRevocation::new(self.acting, self.handle);
        self.store
            .revoke_invitation(Recorded::new(revocation, ChangeKind::Revocation))
            .await
    }
}

/// 再認証・認可・人の確認を通ったときだけ、招待を 1 回取り消す。
///
/// - 前提: CSRF の検査は呼び出し側。
/// - エラー: 拒否では保存先を呼ばない。再試行しない。
pub(crate) async fn revoke_invitation_with_session<S, H, K, I>(
    sessions: &S,
    deps: &AdminAuditDeps<'_, H, K>,
    request: InvitationRevokeRequest<'_>,
    store: &I,
) -> Result<(), InvitationRevokeError>
where
    S: SessionStore,
    H: HostAuthorizer,
    K: AuthEventSink,
    I: InvitationStore,
{
    let gate = |refusal| InvitationRevokeError::Refused(InvitationIssueError::Gate(refusal));
    let holder = resolve_session(sessions, request.presented, request.now_ms)
        .await
        .map_err(gate)?;
    // 列挙子を全部書く。足されたらここでコンパイルが止まる（fail-closed）。
    let recently_authenticated = match check_recent_auth(&holder, request.now_ms, request.window) {
        Ok(()) => true,
        Err(ReauthGateRefusal::ReauthRequired) => false,
        Err(
            refusal @ (ReauthGateRefusal::WindowInvalid
            | ReauthGateRefusal::SessionInvalid
            | ReauthGateRefusal::RecoverySession
            | ReauthGateRefusal::SessionStore(_)),
        ) => return Err(gate(refusal)),
    };
    let actor = ActorId::new(principal_ref(holder.principal()))
        .map_err(|_| gate(ReauthGateRefusal::SessionInvalid))?;
    // 認可した対象と取り消す対象が食い違わないよう、同じ識別子から作る。
    let resource = ResourceId::new(request.handle.as_str())
        .map_err(|_| gate(ReauthGateRefusal::SessionInvalid))?;
    let approval = HumanApprovalInput {
        // `resolve_session` が通すのはスコープが Standard の本人のセッションだけなので真とする。
        human_session: true,
        recently_authenticated,
        human_confirmed: request.human_confirmed,
        method: None,
    };
    let effect = RevokeInvitationEffect {
        store,
        acting: holder.into_acting_session(),
        handle: request.handle,
    };
    run_admin_operation_recorded(
        deps,
        AdminOperation::RevokeInvitation,
        &actor,
        &resource,
        approval,
        effect,
    )
    .await
    .map_err(|outcome| InvitationRevokeError::Refused(InvitationIssueError::from_outcome(outcome)))?
    .map_err(InvitationRevokeError::Store)
}

/// 一覧の要求。
pub(crate) struct InvitationListRequest<'a> {
    pub(crate) presented: &'a PresentedSession,
    /// 認可に問う対象。意味は未決で、そのまま渡す。
    pub(crate) resource: &'a ResourceId,
    /// 1 ページの件数。
    pub(crate) limit: InvitationListLimit,
    /// 読み始める位置。権限の証明にならない。
    pub(crate) position: &'a InvitationListPosition,
    /// 判定に使う時刻（UTC ミリ秒。`AUDB-16`）。
    pub(crate) now_ms: i64,
}

/// 一覧の失敗。空の一覧に倒さない。
#[derive(Debug)]
pub(crate) enum InvitationListError {
    /// 認可を問う前の拒否。
    Gate(ReauthGateRefusal),
    /// 認可の拒否。
    Refused {
        refused: AdminOperationRefused,
        /// 拒否の監査の記録の成否（`HOST-12`）。
        recorded: Result<(), SinkError>,
    },
    /// 保存の失敗。
    Store(StoreError),
}

/// セッションと認可を確かめてから、未使用の招待の一覧を 1 ページ読む。
///
/// - 前提: CSRF の検査は呼び出し側。
/// - エラー: 拒否では保存先を呼ばない。件数の超過・位置以前の行・件数に満たない続きありを返す保存先は `Unknown` にする。
pub(crate) async fn list_open_invitations_with_session<S, H, K, I>(
    sessions: &S,
    deps: &AdminAuditDeps<'_, H, K>,
    request: InvitationListRequest<'_>,
    store: &I,
) -> Result<OpenInvitationList, InvitationListError>
where
    S: SessionStore,
    H: HostAuthorizer,
    K: AuthEventSink,
    I: InvitationStore,
{
    let holder = resolve_session(sessions, request.presented, request.now_ms)
        .await
        .map_err(InvitationListError::Gate)?;
    let actor = ActorId::new(principal_ref(holder.principal()))
        .map_err(|_| InvitationListError::Gate(ReauthGateRefusal::SessionInvalid))?;
    authorize_admin_read_recorded(deps, AdminRead::ListInvitations, &actor, request.resource)
        .await
        .map_err(|outcome| {
            let (refused, recorded) = outcome.into_parts();
            InvitationListError::Refused { refused, recorded }
        })?;
    let page = store
        .list_open_invitations(request.limit, request.position, request.now_ms)
        .await
        .map_err(InvitationListError::Store)?;
    // ページは昇順なので、位置との比較は先頭の行だけでよい。
    let not_after = match (request.position.handle(), page.rows().first()) {
        (Some(position), Some(first)) => first.handle().as_str() <= position.as_str(),
        _ => false,
    };
    let short = page.next().is_some() && page.rows().len() < request.limit.get();
    if page.rows().len() > request.limit.get() || not_after || short {
        return Err(InvitationListError::Store(StoreError::Unknown));
    }
    Ok(page)
}
