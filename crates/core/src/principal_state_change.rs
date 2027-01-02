//! 本人の停止・再開・削除の入口（`LIFE-49`・`HOST-14`・`SESS-38`。名前・置き場は仮称で人の確認待ち（#1870）。`LIB-15`・`ACPT-7`）。
//!
//! - 管理者: セッションの解決 → 再認証の鮮度 → 組込み先の認可と人の確認 → 台帳先行の書き込み（`ledger_append`）。
//! - 本人の削除: 再認証の関門 → 組込み先の認可（`DeleteOwnPrincipal`）→ 台帳先行の書き込み。対象は受けず、セッションの本人だけ。
//!
//! HTTP は受けず、CSRF の検査は呼び出し側が先に行う（`CSRF-1`）。
//!
//! **外へつながない**。次がそろうまで本番から呼ばない。
//! - 停止・削除した本人のセッション等の失効とログインの拒否。TODO(#2328)
//! - 台帳を照らせない間に発行とログインを止める仕組み。TODO(#1573)
//! - 理由と監査の欄。TODO(#1875)
//! - 追記の後の競合で残る記録の扱い。TODO(#2122)・TODO(#8324)・TODO(#8325)
//! - 状態と遷移の表による拒否（`EntranceRefusal::Denied`）の監査（`LIFE-50`）。今は認可の拒否だけが残る。TODO(#1876)
//!
//! 管理者が 2 名を下回る停止・削除の拒否（`LIFE-39`）も無い。TODO(#1883)。運用コマンドによる経路は作っていない。

use std::time::Duration;

use crate::auth_event_sink::{AttemptOutcome, AuthEventSink, SinkError};
use crate::db_contract::{
    ActingSessionCondition, LedgerApplicationStore, LedgerWriterId, PresentedSession, PrincipalId,
    PrincipalStateStore, SessionStore, StoreError, TombstoneLedger,
};
use crate::host_authorizer::admin_operation::{
    AdminOperation, AdminOperationEffect, AdminOperationRefusal, AdminOperationRefused,
};
use crate::host_authorizer::audit::{
    AdminAuditDeps, authorize_admin_action_recorded, run_admin_operation_recorded,
};
use crate::host_authorizer::human_approval::{HumanApprovalInput, HumanApprovalRefusal};
use crate::host_authorizer::{
    ActorId, AdminAction, HostAuthorized, HostAuthorizer, ResourceId, principal_ref,
};
use crate::ledger_append::{
    EntranceRefusal, LedgerWrite, LedgerWriteError, delete_principal_ledger_first,
    resume_principal_ledger_first, suspend_principal_ledger_first,
};
use crate::reauth_gate::{ReauthGateRefusal, check_recent_auth, require_fresh, resolve_session};

#[cfg(test)]
mod tests;

/// 管理者の停止・再開・削除の要求。操作者は受けず、提示されたセッションからだけ取る。
pub(crate) struct PrincipalStateChangeRequest<'a> {
    pub(crate) presented: &'a PresentedSession,
    /// 対象の本人。認可に問う対象もこの値から作る。
    pub(crate) target: PrincipalId,
    /// 人が確認を明示した。
    pub(crate) human_confirmed: bool,
    /// 判定と記録に使う時刻（UTC ミリ秒。`AUDB-16`）。
    pub(crate) now_ms: i64,
    /// 組込み先が設定で渡す再認証の窓。未設定は拒否する。
    pub(crate) window: Option<Duration>,
}

/// 書き込みに使う口。
pub(crate) struct PrincipalStateDeps<'a, L, A, P> {
    pub(crate) ledger: &'a L,
    pub(crate) application: &'a A,
    pub(crate) states: &'a P,
    pub(crate) writer: LedgerWriterId,
}

/// 本人の削除の要求。対象は受けず、提示されたセッションの本人にする。
pub(crate) struct OwnPrincipalDeleteRequest<'a> {
    pub(crate) presented: &'a PresentedSession,
    /// 判定と記録に使う時刻（UTC ミリ秒。`AUDB-16`）。
    pub(crate) now_ms: i64,
    /// 組込み先が設定で渡す再認証の窓。未設定は拒否する。
    pub(crate) window: Option<Duration>,
}

/// 停止・再開・削除の失敗。外向きの応答にそのまま出さない（`THRT-25`）。
#[derive(Debug)]
pub(crate) enum PrincipalStateChangeError {
    /// 認可を問う前の関門の拒否と、操作中のセッションの失効。
    Gate(ReauthGateRefusal),
    /// 認可・鮮度・人の確認の拒否。
    Refused {
        /// 再認証で直る拒否だけ `Some`。専用の誤りを返してよい（`SESS-38`）。
        reauth: Option<ReauthGateRefusal>,
        refused: AdminOperationRefused,
        /// 拒否の監査の記録の成否（`HOST-12`）。
        recorded: Result<(), SinkError>,
    },
    /// 本人の自己削除を組込み先が許可しなかった。何も書いていない。
    OwnDeletionRefused {
        /// 拒否の監査の記録の成否（`HOST-12`）。
        recorded: Result<(), SinkError>,
    },
    /// 対象がいない・遷移が表に無い・操作者が有効でない。区別しない。何も書いていない。
    Denied,
    /// 追記の前の読み取りと、台帳の段の失敗。DB は変えていない。台帳に記録が残る場合がある。
    NotApplied(StoreError),
    /// 台帳に書けた後の DB の失敗。結果を確かめられず、記録は再適用で反映されうる。再試行しない。
    Unconfirmed(StoreError),
}

#[derive(Clone, Copy)]
enum Change {
    Suspend,
    Resume,
    Delete,
}

struct PrincipalStateEffect<'a, S, L, A, P> {
    sessions: &'a S,
    deps: PrincipalStateDeps<'a, L, A, P>,
    change: Change,
    acting: ActingSessionCondition,
    target: PrincipalId,
}

impl<S, L, A, P> AdminOperationEffect for PrincipalStateEffect<'_, S, L, A, P>
where
    S: SessionStore,
    L: TombstoneLedger,
    A: LedgerApplicationStore,
    P: PrincipalStateStore,
{
    type Output = Result<(), LedgerWriteError<EntranceRefusal>>;

    async fn apply(self, _: &HostAuthorized<'_>) -> Self::Output {
        let write = LedgerWrite {
            ledger: self.deps.ledger,
            application: self.deps.application,
            at_ms: self.acting.at_ms(),
            writer: self.deps.writer,
        };
        let (sessions, states) = (self.sessions, self.deps.states);
        match self.change {
            Change::Suspend => {
                suspend_principal_ledger_first(write, sessions, states, self.acting, self.target)
                    .await
            }
            Change::Resume => {
                resume_principal_ledger_first(write, sessions, states, self.acting, self.target)
                    .await
            }
            Change::Delete => {
                delete_principal_ledger_first(write, sessions, states, self.acting, self.target)
                    .await
            }
        }
    }
}

/// 再認証・認可・人の確認を通ったときだけ、有効な本人を 1 回停止する。
///
/// - 前提: CSRF の検査は呼び出し側。
/// - エラー: [`PrincipalStateChangeError`]。拒否では台帳にも DB にも書かない。再試行しない。
pub(crate) async fn suspend_principal_with_session<S, H, K, L, A, P>(
    sessions: &S,
    audit: &AdminAuditDeps<'_, H, K>,
    deps: PrincipalStateDeps<'_, L, A, P>,
    request: PrincipalStateChangeRequest<'_>,
) -> Result<(), PrincipalStateChangeError>
where
    S: SessionStore,
    H: HostAuthorizer,
    K: AuthEventSink,
    L: TombstoneLedger,
    A: LedgerApplicationStore,
    P: PrincipalStateStore,
{
    let holder = resolve_session(sessions, request.presented, request.now_ms)
        .await
        .map_err(PrincipalStateChangeError::Gate)?;
    let fresh = check_recent_auth(&holder, request.now_ms, request.window);
    let approval = approval(fresh, &request)?;
    let (actor, resource) = subjects(holder.principal(), &request.target)?;
    let effect = PrincipalStateEffect {
        sessions,
        deps,
        change: Change::Suspend,
        acting: holder.into_acting_session(),
        target: request.target,
    };
    let operation = AdminOperation::Suspend;
    let outcome =
        run_admin_operation_recorded(audit, operation, &actor, &resource, approval, effect).await;
    finish(outcome)
}

/// 再認証・認可・人の確認を通ったときだけ、停止中の本人を 1 回再開する。
///
/// - 前提と誤りは [`suspend_principal_with_session`] と同じ。再開できるのは管理者だけで、運用担当の口は無い。
pub(crate) async fn resume_principal_with_session<S, H, K, L, A, P>(
    sessions: &S,
    audit: &AdminAuditDeps<'_, H, K>,
    deps: PrincipalStateDeps<'_, L, A, P>,
    request: PrincipalStateChangeRequest<'_>,
) -> Result<(), PrincipalStateChangeError>
where
    S: SessionStore,
    H: HostAuthorizer,
    K: AuthEventSink,
    L: TombstoneLedger,
    A: LedgerApplicationStore,
    P: PrincipalStateStore,
{
    let holder = resolve_session(sessions, request.presented, request.now_ms)
        .await
        .map_err(PrincipalStateChangeError::Gate)?;
    let fresh = check_recent_auth(&holder, request.now_ms, request.window);
    let approval = approval(fresh, &request)?;
    let (actor, resource) = subjects(holder.principal(), &request.target)?;
    let effect = PrincipalStateEffect {
        sessions,
        deps,
        change: Change::Resume,
        acting: holder.into_acting_session(),
        target: request.target,
    };
    let operation = AdminOperation::Resume;
    let outcome =
        run_admin_operation_recorded(audit, operation, &actor, &resource, approval, effect).await;
    finish(outcome)
}

/// 再認証・認可・人の確認を通ったときだけ、有効か停止中の本人を 1 回削除する。削除は戻せない。
///
/// - 前提と誤りは [`suspend_principal_with_session`] と同じ。自分を対象にする停止・削除は拒否する（`LIFE-49`）。
pub(crate) async fn delete_principal_with_session<S, H, K, L, A, P>(
    sessions: &S,
    audit: &AdminAuditDeps<'_, H, K>,
    deps: PrincipalStateDeps<'_, L, A, P>,
    request: PrincipalStateChangeRequest<'_>,
) -> Result<(), PrincipalStateChangeError>
where
    S: SessionStore,
    H: HostAuthorizer,
    K: AuthEventSink,
    L: TombstoneLedger,
    A: LedgerApplicationStore,
    P: PrincipalStateStore,
{
    let holder = resolve_session(sessions, request.presented, request.now_ms)
        .await
        .map_err(PrincipalStateChangeError::Gate)?;
    let fresh = check_recent_auth(&holder, request.now_ms, request.window);
    let approval = approval(fresh, &request)?;
    let (actor, resource) = subjects(holder.principal(), &request.target)?;
    let effect = PrincipalStateEffect {
        sessions,
        deps,
        change: Change::Delete,
        acting: holder.into_acting_session(),
        target: request.target,
    };
    let operation = AdminOperation::Delete;
    let outcome =
        run_admin_operation_recorded(audit, operation, &actor, &resource, approval, effect).await;
    finish(outcome)
}

/// 再認証と組込み先の認可を通った本人が、自分を 1 回削除する。削除は戻せない。
///
/// - 前提: CSRF の検査は呼び出し側。有効な本人だけが通る（停止中からの削除は管理者だけ。`LIFE-49`）。
///   管理者の自己削除は、組込み先が [`AdminAction::DeleteOwnPrincipal`] を拒否して止める（`LIFE-39`）。
/// - エラー: 窓の外は状態を読む前に [`ReauthGateRefusal::ReauthRequired`]。拒否では何も書かない。再試行しない。
/// - 成功と再認証の拒否の監査は残さない。TODO(#1875)
pub(crate) async fn delete_own_principal_with_session<S, H, K, L, A, P>(
    sessions: &S,
    audit: &AdminAuditDeps<'_, H, K>,
    deps: PrincipalStateDeps<'_, L, A, P>,
    request: OwnPrincipalDeleteRequest<'_>,
) -> Result<(), PrincipalStateChangeError>
where
    S: SessionStore,
    H: HostAuthorizer,
    K: AuthEventSink,
    L: TombstoneLedger,
    A: LedgerApplicationStore,
    P: PrincipalStateStore,
{
    let OwnPrincipalDeleteRequest {
        presented,
        now_ms,
        window,
    } = request;
    let holder = require_fresh(sessions, presented, now_ms, window)
        .await
        .map_err(PrincipalStateChangeError::Gate)?;
    let target = holder.principal().clone();
    let (actor, resource) = subjects(&target, &target)?;
    // 台帳は戻せないので、認可は追記の前に終える。
    let _allowed = authorize_admin_action_recorded(
        audit.host,
        audit.sink,
        audit.clock,
        &actor,
        AdminAction::DeleteOwnPrincipal,
        &resource,
    )
    .await
    .map_err(|outcome| PrincipalStateChangeError::OwnDeletionRefused {
        recorded: outcome.into_parts().1,
    })?;
    let write = LedgerWrite {
        ledger: deps.ledger,
        application: deps.application,
        at_ms: now_ms,
        writer: deps.writer,
    };
    let acting = holder.into_acting_session();
    delete_principal_ledger_first(write, sessions, deps.states, acting, target)
        .await
        .map_err(write_failure)
}

/// 鮮度の結果を認可の後の判定の入力にする。古い認証はここで拒否せず、認可の後に拒否させる。
fn approval(
    fresh: Result<(), ReauthGateRefusal>,
    request: &PrincipalStateChangeRequest<'_>,
) -> Result<HumanApprovalInput, PrincipalStateChangeError> {
    // 列挙子を全部書く。足されたらここでコンパイルが止まる（fail-closed）。
    let recently_authenticated = match fresh {
        Ok(()) => true,
        Err(ReauthGateRefusal::ReauthRequired) => false,
        Err(
            refusal @ (ReauthGateRefusal::WindowInvalid
            | ReauthGateRefusal::SessionInvalid
            | ReauthGateRefusal::RecoverySession
            | ReauthGateRefusal::SessionStore(_)),
        ) => return Err(PrincipalStateChangeError::Gate(refusal)),
    };
    Ok(HumanApprovalInput {
        // `resolve_session` が通すのはスコープが Standard の本人のセッションだけなので真とする。
        human_session: true,
        recently_authenticated,
        human_confirmed: request.human_confirmed,
        method: None,
    })
}

/// 認可に渡す操作者と対象。対象は変更する本人の ID から作り、食い違わせない。
fn subjects(
    actor: &PrincipalId,
    target: &PrincipalId,
) -> Result<(ActorId, ResourceId), PrincipalStateChangeError> {
    let invalid = PrincipalStateChangeError::Gate(ReauthGateRefusal::SessionInvalid);
    match (
        ActorId::new(principal_ref(actor)),
        ResourceId::new(principal_ref(target)),
    ) {
        (Ok(actor), Ok(resource)) => Ok((actor, resource)),
        _ => Err(invalid),
    }
}

fn finish(
    outcome: Result<
        Result<(), LedgerWriteError<EntranceRefusal>>,
        AttemptOutcome<AdminOperationRefused>,
    >,
) -> Result<(), PrincipalStateChangeError> {
    use PrincipalStateChangeError as E;
    let written = outcome.map_err(|outcome| {
        let (refused, recorded) = outcome.into_parts();
        let stale = AdminOperationRefusal::Approval(HumanApprovalRefusal::ReauthRequired);
        let reauth = (refused.reason() == stale).then_some(ReauthGateRefusal::ReauthRequired);
        E::Refused {
            reauth,
            refused,
            recorded,
        }
    })?;
    written.map_err(write_failure)
}

fn write_failure(error: LedgerWriteError<EntranceRefusal>) -> PrincipalStateChangeError {
    use PrincipalStateChangeError as E;
    match error {
        LedgerWriteError::Refused(EntranceRefusal::Denied) => E::Denied,
        LedgerWriteError::Refused(EntranceRefusal::SessionInvalid) => {
            E::Gate(ReauthGateRefusal::SessionInvalid)
        }
        LedgerWriteError::Refused(EntranceRefusal::Read(e)) | LedgerWriteError::Ledger(e) => {
            E::NotApplied(e)
        }
        LedgerWriteError::Update(e) => E::Unconfirmed(e),
    }
}
