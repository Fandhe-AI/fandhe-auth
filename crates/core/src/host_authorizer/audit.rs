//! 管理者の操作の認可の拒否を監査へ渡す道（`HOST-13`・`HOST-15`・`HOST-16`。`D-2026-12-22-7` の (3)(n)）。
//!
//! 種別は `AuthEvent::AdminActionRejected` の 1 つで、理由は固定の語で残す。載せるのは操作・理由の語・時刻だけで、
//! 理由の型は crate の外へ出さない。操作者と対象の識別子は置かない（`HOST-13`・`AAUD-42`。置き方は人の確認待ち）。
//! 成功は契約の中の記録（`HOST-11`）が持ち、ここでは作らない。
//! 種別の名前と操作・理由の語は未決で、Claude の案（仮称・人の確認待ち。`ACPT-7`）。
//! crate の中の API Key の経路の拒否は `ApiKeyRejected` が持つ。公開の口から API Key の操作を問うた拒否は、この種別になる。
//! 本番の結線の残りは `TASK-263`。

use core::fmt;

use super::admin_operation::{
    AdminOperation, AdminOperationEffect, AdminOperationRefusal, AdminOperationRefused, AdminRead,
    authorize_admin_read, run_admin_operation,
};
use super::human_approval::{HumanApprovalInput, HumanApprovalRefusal};
use super::{
    ActorId, AdminAction, AdminActionDenied, AdminDenyReason, HostAuthorized, HostAuthorizer,
    ResourceId, authorize_admin_action, is_forbidden_self_target,
};
use crate::auth_event_sink::{AttemptOutcome, AuthEvent, AuthEventSink, record_attempt};
use crate::ports::Clock;

/// wildcard を使わず、操作を足したときに語の見直しを強いる。
const fn operation_word(action: AdminAction) -> &'static str {
    match action {
        AdminAction::Invite => "invite",
        AdminAction::Reinvite => "reinvite",
        AdminAction::Suspend => "suspend",
        AdminAction::Resume => "resume",
        AdminAction::Delete => "delete",
        AdminAction::InviteAdministrator => "invite_administrator",
        AdminAction::RevokeInvitation => "revoke_invitation",
        AdminAction::ListInvitations => "list_invitations",
        AdminAction::DeleteOwnPrincipal => "delete_own",
        AdminAction::IssueApiKey => "api_key_issue",
        AdminAction::RevokeApiKey => "api_key_revoke",
        AdminAction::DelegateApiKeyScope => "api_key_scope_delegate",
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
    operation: AdminAction,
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
            operation: AdminAction::Suspend,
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
    audited_event(operation.action(), reason, at_ms)
}

fn audited_event(operation: AdminAction, reason: AdminOperationRefusal, at_ms: i64) -> AuthEvent {
    AuthEvent::AdminActionRejected {
        detail: AdminActionEventDetail {
            operation,
            reason,
            at_ms,
        },
    }
}

/// 組込み先に認可を 1 回問い、拒否は監査へ 1 件送ってから返す（`HOST-12`・`HOST-13`・`HOST-15`）。
///
/// 許可でも、再招待・停止・削除で `actor` と `resource` が同じ文字列なら拒否する（`LIFE-40`・`LIFE-49`）。この 3 つは両方を同じ形の本人の内部 ID で
/// 渡す（正規化しない。大文字小文字・前後の空白・UUID のハイフンの有無・符号化の違いは別の本人と扱い、検出できない）。本人の自己削除（`DeleteOwnPrincipal`）は、逆に 2 つが違えば拒否する。許可は記録せず時計も読まない（`HOST-11`）。印は人の承認ではない（`HOST-16`）。
/// 認可か送り先が応答しない間は `Pending` のままで、途中で捨てると記録の成否は分からないが、印は出ない。
/// `HostAuthorizer::authorize` の直接の呼び出しは型で止められない。
///
/// # Errors
///
/// 拒否は、理由を区別しない [`AdminActionDenied`] と記録の成否の組で返す。記録の失敗は結果を変えない。
/// 成否は利用者への応答に出さない（`THRT-25`）。
pub async fn authorize_admin_action_recorded<'a, H: HostAuthorizer, K: AuthEventSink>(
    host: &H,
    sink: &K,
    clock: &dyn Clock,
    actor: &'a ActorId,
    action: AdminAction,
    resource: &'a ResourceId,
) -> Result<HostAuthorized<'a>, AttemptOutcome<AdminActionDenied>> {
    let (reason, denied) = match authorize_admin_action(host, actor, action, resource).await {
        Ok(mark) if !is_forbidden_self_target(action, actor, resource) => return Ok(mark),
        Ok(_) => (
            AdminOperationRefusal::SelfTarget,
            AdminActionDenied::self_target(),
        ),
        Err(denied) => (AdminOperationRefusal::Host(denied.reason()), denied),
    };
    let event = audited_event(action, reason, clock.now());
    Err(record_attempt(sink, event, denied).await)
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
            let event = audited_event(op.action(), refused.reason(), deps.clock.now());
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
            let event = audited_event(read.action(), refused.reason(), deps.clock.now());
            Err(record_attempt(deps.sink, event, refused).await)
        }
    }
}
