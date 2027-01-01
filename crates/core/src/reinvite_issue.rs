//! 本人のセッションから、管理者の再招待を発行する操作の入口（`LIFE-40`・`SESS-38`・`HOST-15`。`TASK-263` 4/10 まで）。
//!
//! 順序は「本文の検査（`reinvite_entry`）→ セッション → 窓の設定の検査 → 組込み先の認可 → 自己対象の拒否 → 鮮度・人の確認 → 発行する側」。
//! HTTP は受けず、CSRF の検査は呼び出し側が先に行う（`CSRF-1`）。
//! member の再招待の拒否は組込み先の認可、自己再招待の拒否は関門（`admin_operation`）が決める。
//! 発行した人の停止・降格で使えなくなることを試験で確かめるまで、公開や本番の経路につながない
//! （招待の入口の条件〔`D-2026-12-31-3` の (3)(k)〕に揃えた Claude の案。再招待についての決定ではない）。
//! 名前・置き場は仮称で人の確認待ち（`LIB-15`・`ACPT-7`）。

use core::future::Future;
use std::time::Duration;

use crate::auth_event_sink::AuthEventSink;
use crate::db_contract::{ActingSessionCondition, PresentedSession, PrincipalId, SessionStore};
use crate::host_authorizer::admin_operation::{AdminOperation, AdminOperationEffect};
use crate::host_authorizer::audit::{AdminAuditDeps, run_admin_operation_recorded};
use crate::host_authorizer::reinvite_entry::{AdminReinviteBody, ReinviteConfirmation};
use crate::host_authorizer::reinvite_entry::{ReinviteEntryRejected, accept_admin_body};
use crate::host_authorizer::{ActorId, HostAuthorized, HostAuthorizer, ResourceId, principal_ref};
use crate::invitation_issue::InvitationIssueError;
use crate::reauth_gate::{ReauthGateRefusal, check_recent_auth, resolve_session};

#[cfg(test)]
mod tests;

/// 再招待の発行の要求。操作者は受けず、提示されたセッションからだけ取る。
pub(crate) struct ReinviteIssueRequest<'a> {
    pub(crate) presented: &'a PresentedSession,
    /// 再招待する既存の本人。認可に問う対象もこの値から作る。
    /// 本人の有無・状態・役割・手段を失ったかは、この入口では確かめない（記録の「残り」）。
    /// 組込み先の認可は、本人の有無で答えを変えない。変えると、窓切れの拒否との差で有無が分かる（Claude の案）。
    pub(crate) target: PrincipalId,
    /// 組込み先がデコードした本文。無い欄は `None` のまま渡し、既定値で補わない。
    pub(crate) body: AdminReinviteBody<'a>,
    /// 判定に使う時刻（UTC ミリ秒。`AUDB-16`）。
    pub(crate) now_ms: i64,
    /// 組込み先が設定で渡す再認証の窓。未設定は拒否する。
    pub(crate) window: Option<Duration>,
}

/// 再招待の発行の拒否。値を持たない（`SECR-23`）。
#[derive(Debug)]
pub(crate) enum ReinviteIssueError {
    /// 確認の明示か注記が欠けた・構造に合わない要求。組込み先は `400` に写す（`LIFE-40`・`HAPR-10`）。
    Entry(ReinviteEntryRejected),
    /// 関門・認可・人の確認の拒否。
    Refused(InvitationIssueError),
}

impl From<InvitationIssueError> for ReinviteIssueError {
    fn from(error: InvitationIssueError) -> Self {
        Self::Refused(error)
    }
}

/// 再招待を発行する側の口。関門・認可・人の確認を全部通ったときだけ 1 回呼ばれる。
///
/// 実装の義務: `acting` の条件を書き込みと同じ 1 つの操作の中で確かめ、不成立なら何も変えず、理由を区別しない
/// 失敗を `Output` で返す。記録も同じ操作で書く（`HOST-11`・`SESS-38`）。
/// 対象が無い・再招待できない状態のときも、同じ区別しない失敗にする（`THRT-25`。Claude の案）。
/// 印の扱いは [`AdminOperationEffect`] と同じ（`HOST-16`）。
pub(crate) trait ReinviteIssueEffect: Send {
    /// 発行の結果。
    type Output;

    /// `target` への再招待を発行する。`confirmation` の注記は監査の保存にだけ使う（`HAPR-9`）。
    fn apply(
        self,
        mark: &HostAuthorized<'_>,
        acting: ActingSessionCondition,
        target: PrincipalId,
        confirmation: ReinviteConfirmation,
    ) -> impl Future<Output = Self::Output> + Send;
}

/// 条件・対象・確認を持たせて管理操作の関門へ渡す。
struct ActingReinvite<E> {
    effect: E,
    acting: ActingSessionCondition,
    target: PrincipalId,
    confirmation: ReinviteConfirmation,
}

impl<E: ReinviteIssueEffect> AdminOperationEffect for ActingReinvite<E> {
    type Output = E::Output;

    fn apply(self, mark: &HostAuthorized<'_>) -> impl Future<Output = Self::Output> + Send {
        self.effect
            .apply(mark, self.acting, self.target, self.confirmation)
    }
}

/// 本文の検査・再認証・認可・人の確認を通ったときだけ、再招待の発行を `effect` に 1 回任せる。
///
/// - 前提: CSRF の検査は呼び出し側。
/// - 戻り値: `effect` の結果そのまま。再試行しない。
/// - エラー: どの拒否でも `effect` を呼ばず、セッションも失効させない（`SESS-45`）。
///   本文の拒否はセッション・認可・監査の口も呼ばず、誰の要求でも同じになる（`HAPR-9`）。
pub(crate) async fn issue_reinvite_with_session<S, H, K, E>(
    sessions: &S,
    deps: &AdminAuditDeps<'_, H, K>,
    request: ReinviteIssueRequest<'_>,
    effect: E,
) -> Result<E::Output, ReinviteIssueError>
where
    S: SessionStore,
    H: HostAuthorizer,
    K: AuthEventSink,
    E: ReinviteIssueEffect,
{
    let confirmation = accept_admin_body(request.body).map_err(ReinviteIssueError::Entry)?;
    let holder = resolve_session(sessions, request.presented, request.now_ms)
        .await
        .map_err(InvitationIssueError::Gate)?;
    // 列挙子を全部書く。足されたらここでコンパイルが止まる（fail-closed）。
    let recently_authenticated = match check_recent_auth(&holder, request.now_ms, request.window) {
        Ok(()) => true,
        Err(ReauthGateRefusal::ReauthRequired) => false,
        Err(
            refusal @ (ReauthGateRefusal::WindowInvalid
            | ReauthGateRefusal::SessionInvalid
            | ReauthGateRefusal::SessionStore(_)),
        ) => return Err(InvitationIssueError::Gate(refusal).into()),
    };
    let actor = ActorId::new(principal_ref(holder.principal()))
        .map_err(|_| InvitationIssueError::Gate(ReauthGateRefusal::SessionInvalid))?;
    // 認可した対象と発行する対象が食い違わないよう、同じ値から作る。
    let resource = ResourceId::new(principal_ref(&request.target))
        .map_err(|_| InvitationIssueError::Gate(ReauthGateRefusal::SessionInvalid))?;
    // `resolve_session` が通すのはスコープが Standard の本人のセッションだけなので、第 1 引数は真とする。
    // 資格情報の種別は型で判別できない（TODO(TASK-457)・TODO(TASK-781)）。
    let approval = confirmation.approval_input(true, recently_authenticated);
    let effect = ActingReinvite {
        effect,
        acting: holder.into_acting_session(),
        target: request.target,
        confirmation,
    };
    let output = run_admin_operation_recorded(
        deps,
        AdminOperation::Reinvite,
        &actor,
        &resource,
        approval,
        effect,
    )
    .await
    .map_err(InvitationIssueError::from_outcome)?;
    Ok(output)
}
