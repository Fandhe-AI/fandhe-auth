//! 本人のセッションから招待を発行する操作の入口（`SESS-38`・`SESS-45`・`HOST-15`。`TASK-236` 4/8）。
//!
//! 順序は「セッション → 窓の設定の検査 → 組込み先の認可 → 鮮度・人の確認 → 状態を変える側」。
//! 鮮度は呼び出し側の `bool` で受けず、ここで共通の関門から決める。
//! 認可を先に確定させ、権限の無い本人には再認証を促さない。
//! HTTP は受けず、CSRF の検査も持たない。呼び出し側は `csrf_gate` の `decide` が `Allow` を返した要求だけを通す（`CSRF-1`）。
//! 保存は `InvitationStore::issue_invitation` に任せ、値の生成と 1 回だけの平文の受け渡しをここで持つ
//! （`LIFE-7`・`SECR-34`）。名前・置き場は仮称で人の確認待ち（`LIB-15`・`ACPT-7`）。

use core::fmt;
use core::future::Future;
use std::time::Duration;

use fandhe_auth_secret::SecretString;

use crate::auth_event_sink::{AttemptOutcome, AuthEventSink, SinkError};
use crate::db_contract::{
    ActingSessionCondition, ChangeKind, Contact, InvitationHandle, InvitationIssuance,
    InvitationStore, PhoneOnlyInvitation, PresentedInvitation, PresentedSession, PrincipalRole,
    Recorded, SessionStore, StoreError,
};
use crate::dpop::base64url;
use crate::host_authorizer::admin_operation::{
    AdminOperation, AdminOperationEffect, AdminOperationRefusal, AdminOperationRefused,
};
use crate::host_authorizer::audit::{AdminAuditDeps, run_admin_operation_recorded};
use crate::host_authorizer::human_approval::{HumanApprovalInput, HumanApprovalRefusal};
use crate::host_authorizer::{ActorId, HostAuthorized, HostAuthorizer, ResourceId, principal_ref};
use crate::invitation::INVITATION_VALUE_BYTES;
use crate::ports::{Rng, RngError};
use crate::reauth_gate::rejection::ReauthGateRejection;
use crate::reauth_gate::{ReauthGateRefusal, check_recent_auth, resolve_session};
use lifetime::InvitationLifetime;

pub(crate) mod lifetime;
#[cfg(test)]
mod store_tests;
#[cfg(test)]
mod tests;

/// 発行の要求。操作者は受けず、提示されたセッションからだけ取る。
pub(crate) struct InvitationIssueRequest<'a> {
    pub(crate) presented: &'a PresentedSession,
    /// 認可に問う対象。意味は未決で、そのまま渡す。
    pub(crate) resource: &'a ResourceId,
    /// 招待で作る本人の役割。認可に問う操作・保存・記録の種別は、この 1 つの値から決める。
    /// 指定の無い発行は `Member` を渡す。
    pub(crate) role: PrincipalRole,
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
/// `role` は認可に問うた操作と同じ値で、実装はこの値を招待に保存する。
/// 印の扱いは [`AdminOperationEffect`] と同じ（`HOST-16`）。
pub(crate) trait InvitationIssueEffect: Send {
    /// 発行の結果。
    type Output;

    /// 招待を発行する。
    fn apply(
        self,
        mark: &HostAuthorized<'_>,
        acting: ActingSessionCondition,
        role: PrincipalRole,
    ) -> impl Future<Output = Self::Output> + Send;
}

/// 条件を持たせて管理操作の関門へ渡す。
struct ActingIssue<E> {
    effect: E,
    acting: ActingSessionCondition,
    role: PrincipalRole,
}

impl<E: InvitationIssueEffect> AdminOperationEffect for ActingIssue<E> {
    type Output = E::Output;

    fn apply(self, mark: &HostAuthorized<'_>) -> impl Future<Output = Self::Output> + Send {
        self.effect.apply(mark, self.acting, self.role)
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
            | ReauthGateRefusal::RecoverySession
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
        role: request.role,
    };
    // wildcard を使わない。役割が足されたら、問う操作を決めるまでコンパイルが止まる。
    let operation = match request.role {
        PrincipalRole::Member => AdminOperation::Invite,
        PrincipalRole::Administrator => AdminOperation::InviteAdministrator,
    };
    run_admin_operation_recorded(deps, operation, &actor, request.resource, approval, effect)
        .await
        .map_err(InvitationIssueError::from_outcome)
}

impl InvitationIssueError {
    /// 認可を問うた後の拒否から作る。再認証で直る理由だけを分ける。
    pub(crate) fn from_outcome(outcome: AttemptOutcome<AdminOperationRefused>) -> Self {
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
            | AdminOperationRefusal::MarkMismatch
            | AdminOperationRefusal::SelfTarget => None,
        };
        Self::Refused {
            reauth,
            refused,
            recorded,
        }
    }
}

/// 発行する招待の内容。連絡先を持つので `Debug` は実装しない（`SECR-23`）。
pub(crate) struct NewInvitation {
    /// 無い・形が不正な要求は `None` で、発行を拒否する（`IDLK-26`）。
    pub(crate) contact: Option<Contact>,
    /// 有効期間。期限は入口が「発行の時刻 + この長さ」で作る。
    pub(crate) lifetime: InvitationLifetime,
    /// 設定（`AuthConfig::phone_only_invitation`）の値を渡す。
    pub(crate) phone_only: PhoneOnlyInvitation,
}

/// 発行した招待の平文。所有権を消費して 1 回だけ取り出す（`LIFE-6`）。
/// `Clone`・`PartialEq`・`Display` を持たず、`Debug` は固定の文字列（`SECR-11`・`SECR-23`）。
pub(crate) struct IssuedInvitation(SecretString);

impl IssuedInvitation {
    /// 招待の値を move で渡す。
    pub(crate) fn into_plaintext(self) -> SecretString {
        self.0
    }
}

impl fmt::Debug for IssuedInvitation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IssuedInvitation(..)")
    }
}

/// 関門を通った後の失敗。値・連絡先を運ばない（`SECR-23`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InvitationWriteError {
    /// 連絡先が無い（`IDLK-26`）。
    ContactMissing,
    /// 電話番号の連絡先を、設定が許していない。
    PhoneNotAllowed,
    /// 期限が時刻の桁あふれで表せない。
    InvalidExpiry,
    /// 乱数の失敗。保存先は呼ばない（`HOST-2`）。
    Random(RngError),
    /// 保存の拒否・失敗。再試行せず、`Unknown` も成功と読まない（`AUDB-28`）。
    Store(StoreError),
}

/// 発行の失敗。外向きの応答にそのまま出さない（`THRT-25`）。
#[derive(Debug)]
pub(crate) enum InvitationStoreIssueError {
    /// 関門・認可・人の確認の拒否。
    Refused(InvitationIssueError),
    /// 通った後の入力の拒否と、書き込みの失敗。
    Write(InvitationWriteError),
}

impl InvitationStoreIssueError {
    /// 関門と条件つきの発行の拒否の外向きの種類（`THRT-25`）。`None` はセッションの無効でも再認証で直る拒否でもない。
    pub(crate) fn session_rejection(&self) -> Option<ReauthGateRejection> {
        match self {
            Self::Refused(error) => error.gate_refusal().map(ReauthGateRefusal::fold),
            Self::Write(error) => match *error {
                InvitationWriteError::Store(error) => ReauthGateRejection::of_acting_write(error),
                InvitationWriteError::ContactMissing
                | InvitationWriteError::PhoneNotAllowed
                | InvitationWriteError::InvalidExpiry
                | InvitationWriteError::Random(_) => None,
            },
        }
    }
}

/// 値を作って保存の契約へ渡す。操作中のセッションの条件は保存の操作が確かめる。
/// 平文は保存が成功したときだけ `issued` に入れる。
struct StoreIssue<'a, I> {
    store: &'a I,
    rng: &'a dyn Rng,
    invitation: NewInvitation,
    issued: &'a mut Option<IssuedInvitation>,
}

impl<I: InvitationStore> StoreIssue<'_, I> {
    async fn write(
        self,
        acting: ActingSessionCondition,
        role: PrincipalRole,
    ) -> Result<(), InvitationWriteError> {
        let NewInvitation {
            contact,
            lifetime,
            phone_only,
        } = self.invitation;
        let contact = contact.ok_or(InvitationWriteError::ContactMissing)?;
        if contact.is_phone() && phone_only != PhoneOnlyInvitation::Allow {
            return Err(InvitationWriteError::PhoneNotAllowed);
        }
        let expires_at_ms = lifetime
            .expires_at_ms(acting.at_ms())
            .ok_or(InvitationWriteError::InvalidExpiry)?;
        // 失敗したらバッファは使わず捨てる（`HOST-2`）。作業用のバッファは消去しない（`SECR-22` は最善努力）。
        let mut random = [0u8; INVITATION_VALUE_BYTES];
        self.rng
            .fill(&mut random)
            .map_err(InvitationWriteError::Random)?;
        let plaintext = SecretString::new(base64url::encode(&random));
        // 非空の値なので `None` にならない。到達しない分岐は失敗に畳む（fail-closed）。
        let presented = PresentedInvitation::new(plaintext.clone())
            .ok_or(InvitationWriteError::Random(RngError::Unavailable))?;
        // 一覧と取り消しで指す識別子は、招待の値と別の乱数から作る。
        let handle = InvitationHandle::generate(self.rng).map_err(InvitationWriteError::Random)?;
        // 連絡先と期限は上で確かめたので `None` にならない。
        let issuance = InvitationIssuance::with_phone_policy(
            acting,
            presented,
            contact,
            expires_at_ms,
            phone_only,
        )
        .ok_or(InvitationWriteError::InvalidExpiry)?
        .with_role(role)
        .with_handle(handle);
        let kind = match role {
            PrincipalRole::Member => ChangeKind::Issuance,
            PrincipalRole::Administrator => ChangeKind::AdministratorInvitationIssuance,
        };
        self.store
            .issue_invitation(Recorded::new(issuance, kind))
            .await
            .map_err(InvitationWriteError::Store)?;
        *self.issued = Some(IssuedInvitation(plaintext));
        Ok(())
    }
}

impl<I: InvitationStore> InvitationIssueEffect for StoreIssue<'_, I> {
    type Output = Result<(), InvitationWriteError>;

    fn apply(
        self,
        _: &HostAuthorized<'_>,
        acting: ActingSessionCondition,
        role: PrincipalRole,
    ) -> impl Future<Output = Self::Output> + Send {
        self.write(acting, role)
    }
}

/// 関門を通ったときだけ招待の値を作って保存し、平文を返す（`LIFE-6`・`LIFE-7`・`SESS-38`）。
///
/// - 前提: CSRF の検査は呼び出し側。
/// - 戻り値: 保存が成功したときだけ平文。後から取り出す口は無い。
/// - エラー: 失敗では平文を返さず、再試行しない。関門の後の拒否は乱数も保存先も呼ばない
///   （乱数の失敗と保存の失敗を除く）。
pub(crate) async fn issue_and_store_invitation<S, H, K, I>(
    sessions: &S,
    deps: &AdminAuditDeps<'_, H, K>,
    request: InvitationIssueRequest<'_>,
    invitation: NewInvitation,
    store: &I,
    rng: &dyn Rng,
) -> Result<IssuedInvitation, InvitationStoreIssueError>
where
    S: SessionStore,
    H: HostAuthorizer,
    K: AuthEventSink,
    I: InvitationStore,
{
    let mut issued = None;
    let effect = StoreIssue {
        store,
        rng,
        invitation,
        issued: &mut issued,
    };
    issue_invitation_with_session(sessions, deps, request, effect)
        .await
        .map_err(InvitationStoreIssueError::Refused)?
        .map_err(InvitationStoreIssueError::Write)?;
    // 成功は必ず値を入れる。到達しない分岐は成功と読まない（fail-closed）。
    issued.ok_or(InvitationStoreIssueError::Write(
        InvitationWriteError::Store(StoreError::Unknown),
    ))
}
