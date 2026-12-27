//! 本人のセッションから招待を発行する操作の入口（`SESS-38`・`SESS-45`・`HOST-15`。`TASK-236` 4/8）。
//!
//! 順序は「セッション → 窓の設定の検査 → 組込み先の認可 → 鮮度・人の確認 → 状態を変える側」。
//! 鮮度は呼び出し側の `bool` で受けず、ここで共通の関門から決める。
//! 認可を先に確定させ、権限の無い本人には再認証を促さない。
//! HTTP は受けず、CSRF の検査も持たない。呼び出し側は `csrf_gate` の `decide` が `Allow` を返した要求だけを通す（`CSRF-1`）。
//! 招待の保存は持たず、状態を変える側が持つ（保存の契約は `InvitationStore::issue_invitation`）。名前・置き場は仮称で人の確認待ち（`LIB-15`・`ACPT-7`）。

use core::future::Future;
use std::time::Duration;

use crate::auth_event_sink::{AuthEventSink, SinkError};
use crate::db_contract::{ActingSessionCondition, PresentedSession, SessionStore};
use crate::host_authorizer::admin_operation::{
    AdminOperation, AdminOperationEffect, AdminOperationRefusal, AdminOperationRefused,
};
use crate::host_authorizer::audit::{AdminAuditDeps, run_admin_operation_recorded};
use crate::host_authorizer::human_approval::{HumanApprovalInput, HumanApprovalRefusal};
use crate::host_authorizer::{ActorId, HostAuthorized, HostAuthorizer, ResourceId, principal_ref};
use crate::reauth_gate::{ReauthGateRefusal, check_recent_auth, resolve_session};

#[cfg(test)]
mod tests;

/// 発行の要求。操作者は受けず、提示されたセッションからだけ取る。
pub(crate) struct InvitationIssueRequest<'a> {
    pub(crate) presented: &'a PresentedSession,
    /// 認可に問う対象。意味は未決で、そのまま渡す。
    pub(crate) resource: &'a ResourceId,
    /// 人が確認を明示した。
    pub(crate) human_confirmed: bool,
    /// 判定に使う時刻（UTC ミリ秒。`AUDB-16`）。
    pub(crate) now_ms: i64,
    /// 組込み先が設定で渡す再認証の窓。未設定は拒否する。
    pub(crate) window: Option<Duration>,
}

/// 招待を発行する側の口。関門・認可・人の確認を全部通ったときだけ 1 回呼ばれる。
///
/// 実装の義務: `acting` の条件（定義は [`ActingSessionCondition`]）を招待の書き込みと同じ 1 つの操作の中で確かめ、
/// 不成立なら何も変えず、理由を区別しない失敗を `Output` で返す。条件を読まずに書く実装は契約違反。
/// 印の扱いは [`AdminOperationEffect`] と同じ（`HOST-16`）。
// TODO(TASK-245): `InvitationStore::issue_invitation` につなぐ（値の生成と表示）。
pub(crate) trait InvitationIssueEffect: Send {
    /// 発行の結果。
    type Output;

    /// 招待を発行する。
    fn apply(
        self,
        mark: &HostAuthorized<'_>,
        acting: ActingSessionCondition,
    ) -> impl Future<Output = Self::Output> + Send;
}

/// 条件を持たせて管理操作の関門へ渡す。
struct ActingIssue<E> {
    effect: E,
    acting: ActingSessionCondition,
}

impl<E: InvitationIssueEffect> AdminOperationEffect for ActingIssue<E> {
    type Output = E::Output;

    fn apply(self, mark: &HostAuthorized<'_>) -> impl Future<Output = Self::Output> + Send {
        self.effect.apply(mark, self.acting)
    }
}

/// 拒否。値を持たない（`SECR-23`）。
#[derive(Debug)]
pub(crate) enum InvitationIssueError {
    /// 認可を問う前の拒否。拒否の監査は無い。
    Gate(ReauthGateRefusal),
    /// 認可を問うた後の拒否。外向きの理由は区別しない（`HOST-15`）。
    Refused {
        /// 再認証で直る拒否のときだけ `ReauthRequired`。
        reauth: Option<ReauthGateRefusal>,
        /// 理由を区別しない拒否。
        refused: AdminOperationRefused,
        /// 拒否の監査の記録の成否（`HOST-12`）。
        recorded: Result<(), SinkError>,
    },
}

impl InvitationIssueError {
    /// 専用のエラーへ畳める理由。`None` は区別しない 1 種類の拒否。
    pub(crate) fn gate_refusal(&self) -> Option<ReauthGateRefusal> {
        match self {
            Self::Gate(refusal) => Some(*refusal),
            Self::Refused { reauth, .. } => *reauth,
        }
    }
}

/// 再認証と認可を確かめてから、招待の発行を `effect` に任せる。
///
/// - 前提: CSRF の検査は呼び出し側。
/// - 戻り値: `effect` の結果そのまま。再試行しない。
/// - エラー: どの拒否でも `effect` を呼ばず、セッションも失効させない（`SESS-45`）。
pub(crate) async fn issue_invitation_with_session<S, H, K, E>(
    sessions: &S,
    deps: &AdminAuditDeps<'_, H, K>,
    request: InvitationIssueRequest<'_>,
    effect: E,
) -> Result<E::Output, InvitationIssueError>
where
    S: SessionStore,
    H: HostAuthorizer,
    K: AuthEventSink,
    E: InvitationIssueEffect,
{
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
        ) => return Err(InvitationIssueError::Gate(refusal)),
    };
    // 空でない本人の ID から作るため失敗しないはずだが、失敗は拒否に倒す。
    let actor = ActorId::new(principal_ref(holder.principal()))
        .map_err(|_| InvitationIssueError::Gate(ReauthGateRefusal::SessionInvalid))?;
    let approval = HumanApprovalInput {
        // `resolve_session` が通すのはスコープが Standard の本人のセッションだけなので真とする。
        // 資格情報の種別は型で判別できない（TODO(TASK-457)・TODO(TASK-781)）。
        human_session: true,
        recently_authenticated,
        human_confirmed: request.human_confirmed,
        method: None,
    };
    let effect = ActingIssue {
        effect,
        acting: holder.into_acting_session(),
    };
    run_admin_operation_recorded(
        deps,
        AdminOperation::Invite,
        &actor,
        request.resource,
        approval,
        effect,
    )
    .await
    .map_err(|outcome| {
        let (refused, recorded) = outcome.into_parts();
        let reauth = match refused.reason() {
            AdminOperationRefusal::Approval(HumanApprovalRefusal::ReauthRequired) => {
                Some(ReauthGateRefusal::ReauthRequired)
            }
            AdminOperationRefusal::Approval(
                HumanApprovalRefusal::NotHumanSession
                | HumanApprovalRefusal::NotConfirmed
                | HumanApprovalRefusal::MethodMissing,
            )
            | AdminOperationRefusal::Host(_)
            | AdminOperationRefusal::MarkMismatch => None,
        };
        InvitationIssueError::Refused {
            reauth,
            refused,
            recorded,
        }
    })
}
