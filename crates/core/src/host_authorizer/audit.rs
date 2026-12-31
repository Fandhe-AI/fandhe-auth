//! 管理者の操作（状態を変える 7 操作と一覧の読み取り）の拒否を監査へ渡す道（`HOST-13`・`HOST-15`・`HOST-16`。`D-2026-12-22-7` の (3)(n)）。
//!
//! 種別は `AuthEvent::AdminActionRejected` の 1 つで、理由は固定の語で残す。載せるのは操作・理由の語・時刻だけで、
//! 理由の型は crate の外へ出さない。操作者と対象の識別子は置かない（`HOST-13`・`AAUD-42`。置き方は人の確認待ち）。
//! 成功は契約の中の記録（`HOST-11`）が持ち、ここでは作らない。
//! 種別の名前と操作・理由の語は未決で、Claude の案（仮称・人の確認待ち。`ACPT-7`）。
//! API Key の操作の拒否は `ApiKeyRejected` が持ち、この種別を使わない。本番の呼び出し箇所はまだ無い（`TASK-263`）。

use core::fmt;

use super::admin_operation::{
    AdminOperation, AdminOperationEffect, AdminOperationRefusal, AdminOperationRefused, AdminRead,
    authorize_admin_read, run_admin_operation,
};
use super::human_approval::{HumanApprovalInput, HumanApprovalRefusal};
use super::{ActorId, AdminDenyReason, HostAuthorizer, ResourceId};
use crate::auth_event_sink::{AttemptOutcome, AuthEvent, AuthEventSink, record_attempt};
use crate::ports::Clock;

/// 監査に残す操作。状態を変える操作か、読み取り。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuditedOperation {
    OfChange(AdminOperation),
    OfRead(AdminRead),
}

const fn operation_word(op: AuditedOperation) -> &'static str {
    match op {
        AuditedOperation::OfChange(op) => match op {
            AdminOperation::Invite => "invite",
            AdminOperation::Reinvite => "reinvite",
            AdminOperation::Suspend => "suspend",
            AdminOperation::Resume => "resume",
            AdminOperation::Delete => "delete",
            AdminOperation::InviteAdministrator => "invite_administrator",
            AdminOperation::RevokeInvitation => "revoke_invitation",
        },
        AuditedOperation::OfRead(AdminRead::ListInvitations) => "list_invitations",
    }
}

/// wildcard を使わず、理由を足したときに語の見直しを強いる。
const fn reason_word(reason: AdminOperationRefusal) -> &'static str {
    match reason {
        AdminOperationRefusal::Host(r) => match r {
            AdminDenyReason::Denied => "host_denied",
            AdminDenyReason::Unavailable => "host_unavailable",
            AdminDenyReason::Timeout => "host_timeout",
            AdminDenyReason::Failed => "host_failed",
        },
        AdminOperationRefusal::MarkMismatch => "mark_mismatch",
        AdminOperationRefusal::SelfTarget => "self_target",
        AdminOperationRefusal::Approval(r) => match r {
            HumanApprovalRefusal::NotHumanSession => "session_not_human",
            HumanApprovalRefusal::ReauthRequired => "reauth_required",
            HumanApprovalRefusal::NotConfirmed => "not_confirmed",
            HumanApprovalRefusal::MethodMissing => "method_missing",
        },
    }
}

/// 管理操作の拒否の監査イベントの欄。操作・理由の語・時刻だけを持ち、外の crate からは作れない。
///
/// `Debug` は値を出さない（`SECR-23`）。
///
/// ```compile_fail
/// use fandhe_auth_core::auth_event_sink::{AdminActionEventDetail, AuthEvent};
/// fn f(d: AdminActionEventDetail) -> AuthEvent {
///     AuthEvent::AdminActionRejected { detail: d }
/// }
/// ```
///
/// 陽性対照（読み取りはできる）。
///
/// ```
/// use fandhe_auth_core::auth_event_sink::AdminActionEventDetail;
/// fn f(d: &AdminActionEventDetail) -> (&'static str, &'static str, i64) {
///     (d.operation(), d.reason_code(), d.at_ms())
/// }
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct AdminActionEventDetail {
    operation: AuditedOperation,
    reason: AdminOperationRefusal,
    at_ms: i64,
}

impl AdminActionEventDetail {
    /// 操作の静的な語（`invite`・`invite_administrator`・`revoke_invitation`・`list_invitations` など）。
    #[must_use]
    pub const fn operation(&self) -> &'static str {
        operation_word(self.operation)
    }

    /// 拒否の理由の静的な語（`[a-z][a-z0-9_]*`）。監査にだけ使い、利用者への応答に出さない（`HOST-15`）。
    #[must_use]
    pub const fn reason_code(&self) -> &'static str {
        reason_word(self.reason)
    }

    /// 拒否が決まった時刻（ミリ秒）。
    #[must_use]
    pub const fn at_ms(&self) -> i64 {
        self.at_ms
    }

    /// 全欄のバイト列（試験専用）。欄を足すと分解がコンパイルで落ち、走査の漏れを防ぐ。
    #[cfg(test)]
    pub(crate) fn field_bytes(&self) -> Vec<Vec<u8>> {
        let Self {
            operation,
            reason,
            at_ms,
        } = self;
        vec![
            operation_word(*operation).as_bytes().to_vec(),
            reason_word(*reason).as_bytes().to_vec(),
            at_ms.to_le_bytes().to_vec(),
            at_ms.to_string().into_bytes(),
        ]
    }

    /// 試験用の値。
    #[cfg(test)]
    pub(crate) fn sample() -> Self {
        Self {
            operation: AuditedOperation::OfChange(AdminOperation::Suspend),
            reason: AdminOperationRefusal::Approval(HumanApprovalRefusal::NotConfirmed),
            at_ms: 1_000,
        }
    }
}

impl fmt::Debug for AdminActionEventDetail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AdminActionEventDetail(..)")
    }
}

/// 拒否の理由から監査イベントを作る。
#[cfg(test)]
pub(super) fn rejection_event(
    operation: AdminOperation,
    reason: AdminOperationRefusal,
    at_ms: i64,
) -> AuthEvent {
    audited_event(AuditedOperation::OfChange(operation), reason, at_ms)
}

fn audited_event(
    operation: AuditedOperation,
    reason: AdminOperationRefusal,
    at_ms: i64,
) -> AuthEvent {
    AuthEvent::AdminActionRejected {
        detail: AdminActionEventDetail {
            operation,
            reason,
            at_ms,
        },
    }
}

/// 監査つきの関門が使う口。
pub(crate) struct AdminAuditDeps<'a, H, K> {
    pub(crate) host: &'a H,
    pub(crate) sink: &'a K,
    pub(crate) clock: &'a dyn Clock,
}

/// [`run_admin_operation`] を呼び、拒否のときだけ時刻を 1 回読んで 1 回記録する。
///
/// - 前提は [`run_admin_operation`] と同じ。成功は記録しない（`HOST-11`）。
/// - 拒否は、外向きの結果と記録の成否を分けた [`AttemptOutcome`] で返す。記録の失敗は結果を変えない（`HOST-12`・`THRT-25`）。
/// - 認可の応答が無い間は `Pending` のままで、記録もしない。
/// - 監査の送り先が応答しない間は、拒否も返らず `Pending` のまま。許可には変わらない。
pub(crate) async fn run_admin_operation_recorded<H, K, E>(
    deps: &AdminAuditDeps<'_, H, K>,
    op: AdminOperation,
    actor: &ActorId,
    resource: &ResourceId,
    approval: HumanApprovalInput,
    effect: E,
) -> Result<E::Output, AttemptOutcome<AdminOperationRefused>>
where
    H: HostAuthorizer,
    K: AuthEventSink,
    E: AdminOperationEffect,
{
    match run_admin_operation(deps.host, op, actor, resource, approval, effect).await {
        Ok(output) => Ok(output),
        Err(refused) => {
            let operation = AuditedOperation::OfChange(op);
            let event = audited_event(operation, refused.reason(), deps.clock.now());
            Err(record_attempt(deps.sink, event, refused).await)
        }
    }
}

/// 読み取りの認可を問い、拒否のときだけ記録する。前提と拒否の扱いは [`run_admin_operation_recorded`] と同じ。
pub(crate) async fn authorize_admin_read_recorded<H, K>(
    deps: &AdminAuditDeps<'_, H, K>,
    read: AdminRead,
    actor: &ActorId,
    resource: &ResourceId,
) -> Result<(), AttemptOutcome<AdminOperationRefused>>
where
    H: HostAuthorizer,
    K: AuthEventSink,
{
    match authorize_admin_read(deps.host, read, actor, resource).await {
        Ok(()) => Ok(()),
        Err(refused) => {
            let operation = AuditedOperation::OfRead(read);
            let event = audited_event(operation, refused.reason(), deps.clock.now());
            Err(record_attempt(deps.sink, event, refused).await)
        }
    }
}
