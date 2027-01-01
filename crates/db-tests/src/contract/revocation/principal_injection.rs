//! 本人単位・認証手段の失効の途中で失敗させたとき、一部の資格情報だけが失効した状態が 0 件であることの契約テスト（TASK-608 6/8。AUDB-47）。
//!
//! 出典は `TASK-608` の記録の 1/8 節 5 と PoC-15 手順 15 (b) の「失効だけ」の状態 0 件。各段の後で止め、A・B のどの印も立たず、
//! 通知も記録も 0 件であること、続けて契約の操作を呼び直すと期待どおりそろうことを見る。
//! 「通知だけが残る状態」の主張は 7/8 が持つ。名前・型・ケースの id はすべて仮称で人の確認待ち。試験の回数は要件の値ではない（AUDB-23）。
//! 参照実装・偽の実装での合格は、組込み先の合格にも `AUDB-47` の確定にも数えない（ACPT-7）。
//! 失敗の理由は点・操作・本人の番号・欄の名前だけで、ID・セッション値・`jti` を出さない（SECR-23〜27）。

use super::credential_delete::CredentialDeleteReadBack;
use super::principal_notice::{
    PrincipalNoticeCounts, PrincipalNoticeMarks, PrincipalNoticeReadBack, PrincipalNoticeSeed,
    expected_lineage_notices, expected_session_notices,
};
use super::principal_scope::{
    PrincipalScopeFixture, PrincipalScopeMarks, PrincipalScopeReadBack, PrincipalScopeSeed,
    PrincipalScopeState, principal_scope_fixture,
};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ActingSessionAfter, ActingSessionCondition, AuthenticatedSession, ChangeKind,
    CredentialRevocation, PrincipalRevocation, PrincipalSessionsRevocation, Recorded,
    RevocationStore, StoreError,
};
use std::future::Future;

/// 点ごとの試行の回数（試験の値で要件の値ではない）。
const ATTEMPTS: usize = 20;

/// 失敗を注入する位置（仮称）。位置は文の番号でなく契約の意味で決める。
///
/// 段の順は実装の文の並びに従い、契約は順を決めない。各点は「その段の書き込みの後」で止め、その段が 0 行でも必ず通る。
/// 点を足したとき、実装する側が網羅の誤りで気付けるよう `non_exhaustive` にしない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrincipalRevokeInjection {
    /// 認証手段の失効の印の後（認証手段の口だけ）。
    AfterCredentialMark,
    /// セッションの失効の後。
    AfterSessions,
    /// 登録の失効の後（本人の口だけ）。
    AfterAgents,
    /// 系列の失効の印の後、系列の `jti` の記録の前。
    AfterLineages,
    /// 系列の `jti` の記録の後（失効の文の全部の後）。
    AfterLineageRecords,
    /// 失効の記録の後、outbox の前。
    AfterRecord,
    /// outbox の通知の後。
    AfterNotice,
    /// 全部を書いた後、commit の直前。
    BeforeCommit,
}

use PrincipalRevokeInjection as P;

/// 本人の口（`revoke_principal_with_notice`）で通る点。
pub const PRINCIPAL_POINTS: [P; 7] = [
    P::AfterSessions,
    P::AfterAgents,
    P::AfterLineages,
    P::AfterLineageRecords,
    P::AfterRecord,
    P::AfterNotice,
    P::BeforeCommit,
];
/// 全セッションの口（`revoke_principal_sessions_with_notice`）で通る点。
pub const SESSIONS_POINTS: [P; 6] = [
    P::AfterSessions,
    P::AfterLineages,
    P::AfterLineageRecords,
    P::AfterRecord,
    P::AfterNotice,
    P::BeforeCommit,
];
/// 認証手段の口（`revoke_credential_with_notice`）で通る点。
pub const CREDENTIAL_POINTS: [P; 7] = [
    P::AfterCredentialMark,
    P::AfterSessions,
    P::AfterLineages,
    P::AfterLineageRecords,
    P::AfterRecord,
    P::AfterNotice,
    P::BeforeCommit,
];

/// 試験専用の注入つきの失効（仮称）。
///
/// 契約の操作と同じ文の並びを同じトランザクションで流し、`at` の位置で失敗させて commit しない。
/// 成功も拒否も返さない。文を写した別の経路で代えない。既定の実装は置かない（HOST-23）。
pub trait PrincipalInterruptedRevoke: Send + Sync {
    /// 本人単位の失効。
    fn revoke_principal_interrupted(
        &self,
        revocation: Recorded<PrincipalRevocation>,
        at: PrincipalRevokeInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
    /// 本人の全セッションの失効（`keep_session` 以外）。
    fn revoke_principal_sessions_interrupted(
        &self,
        revocation: Recorded<PrincipalSessionsRevocation>,
        at: PrincipalRevokeInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
    /// 認証手段の失効。
    fn revoke_credential_interrupted(
        &self,
        revocation: Recorded<CredentialRevocation>,
        at: PrincipalRevokeInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

pub(super) trait Stores:
    RevocationStore
    + PrincipalScopeSeed
    + PrincipalScopeReadBack
    + PrincipalNoticeSeed
    + PrincipalNoticeReadBack
    + CredentialDeleteReadBack
    + PrincipalInterruptedRevoke
{
}
impl<T> Stores for T where
    T: RevocationStore
        + PrincipalScopeSeed
        + PrincipalScopeReadBack
        + PrincipalNoticeSeed
        + PrincipalNoticeReadBack
        + CredentialDeleteReadBack
        + PrincipalInterruptedRevoke
{
}

/// 途中失敗の注入のケース表（`AUDB-47`）。
pub fn principal_injection_cases<
    S: RevocationStore
        + PrincipalScopeSeed
        + PrincipalScopeReadBack
        + PrincipalNoticeSeed
        + PrincipalNoticeReadBack
        + CredentialDeleteReadBack
        + PrincipalInterruptedRevoke,
>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "AUDB-47/principal-injection",
            run: principal::<S>,
        },
        Case {
            id: "AUDB-47/principal-sessions-injection",
            run: sessions::<S>,
        },
        Case {
            id: "AUDB-47/credential-delete-injection",
            run: credential::<S>,
        },
    ]
}

#[derive(Clone, Copy)]
pub(super) enum Op {
    Principal,
    Sessions,
    Credential,
}

impl Op {
    pub(super) fn name(self) -> &'static str {
        match self {
            Op::Principal => "principal",
            Op::Sessions => "principal-sessions",
            Op::Credential => "credential-delete",
        }
    }
    fn seq_base(self) -> usize {
        match self {
            Op::Principal => 30001,
            Op::Sessions => 40001,
            Op::Credential => 50001,
        }
    }
}

struct Want {
    creds: [bool; 2],
    scope: PrincipalScopeState,
    notices: PrincipalNoticeCounts,
}

fn want_clean() -> Want {
    Want {
        creds: [false; 2],
        scope: PrincipalScopeState::default(),
        notices: PrincipalNoticeCounts::default(),
    }
}

fn session_marks(sessions: [bool; 2], agent: bool) -> PrincipalScopeMarks {
    PrincipalScopeMarks {
        sessions,
        agent,
        session_lineages: sessions,
        agent_lineage: agent,
    }
}

fn notice_marks(sessions: [bool; 2], agent: bool) -> PrincipalNoticeMarks {
    PrincipalNoticeMarks {
        sessions: sessions.map(expected_session_notices),
        agent: expected_session_notices(agent),
        session_lineages: sessions.map(expected_lineage_notices),
        agent_lineage: expected_lineage_notices(agent),
    }
}

/// 契約の操作を 1 回通した後の期待。本人は A の全部、全セッションは `keep`（セッション 0）以外、認証手段は A の全セッションと認証手段の印。
fn want_done(op: Op) -> Want {
    let (sessions, agent) = match op {
        Op::Principal => ([true; 2], true),
        Op::Sessions => ([false, true], false),
        Op::Credential => ([true; 2], false),
    };
    Want {
        creds: [matches!(op, Op::Credential), false],
        scope: PrincipalScopeState {
            who: [
                session_marks(sessions, agent),
                PrincipalScopeMarks::default(),
            ],
        },
        notices: PrincipalNoticeCounts {
            who: [
                notice_marks(sessions, agent),
                PrincipalNoticeMarks::default(),
            ],
            records: 1,
        },
    }
}

async fn check<S: Stores>(
    store: &S,
    fx: &PrincipalScopeFixture,
    op_at: i64,
    want: &Want,
    label: &str,
) -> Result<(), String> {
    let creds = store
        .read_credential_marks(fx)
        .await
        .map_err(|_| format!("{label}: read credentials failed"))?;
    if creds != want.creds {
        return Err(format!("{label}: credential marks differ"));
    }
    let scope = store
        .read_principal_scope(fx)
        .await
        .map_err(|_| format!("{label}: read back failed"))?;
    for who in 0..2 {
        let (g, w) = (scope.who[who], want.scope.who[who]);
        if g != w {
            let mut parts = Vec::new();
            if g.sessions != w.sessions {
                parts.push("sessions");
            }
            if g.agent != w.agent {
                parts.push("agent");
            }
            if g.session_lineages != w.session_lineages {
                parts.push("session_lineages");
            }
            if g.agent_lineage != w.agent_lineage {
                parts.push("agent_lineage");
            }
            return Err(format!(
                "{label}: partial revoke: principal {who} {}",
                parts.join(",")
            ));
        }
    }
    let got = store
        .count_principal_notices(fx, op_at)
        .await
        .map_err(|_| format!("{label}: count failed"))?;
    if let Some(who) = (0..2).find(|i| got.who[*i] != want.notices.who[*i]) {
        return Err(format!("{label}: notices principal {who} differ"));
    }
    if got.records != want.notices.records {
        return Err(format!("{label}: records differ"));
    }
    Ok(())
}

pub(super) async fn interrupted<S: Stores>(
    store: &S,
    fx: &PrincipalScopeFixture,
    op: Op,
    at: P,
    at_ms: i64,
) -> Result<(), StoreError> {
    match op {
        Op::Principal => {
            let r = PrincipalRevocation::new(fx.principal(0).clone(), at_ms);
            store
                .revoke_principal_interrupted(Recorded::new(r, ChangeKind::Revocation), at)
                .await
        }
        Op::Sessions => {
            let r = PrincipalSessionsRevocation::new(
                fx.principal(0).clone(),
                Some(fx.sessions(0)[0].clone()),
                at_ms,
            );
            store
                .revoke_principal_sessions_interrupted(Recorded::new(r, ChangeKind::Revocation), at)
                .await
        }
        Op::Credential => {
            let r = revoking_credential(fx, at_ms);
            store
                .revoke_credential_interrupted(Recorded::new(r, ChangeKind::Revocation), at)
                .await
        }
    }
}

/// 操作中のセッションも残さない認証手段の失効。
fn revoking_credential(fx: &PrincipalScopeFixture, at_ms: i64) -> CredentialRevocation {
    let session = AuthenticatedSession::new(fx.sessions(0)[0].clone(), fx.principal(0).clone());
    CredentialRevocation::new(
        ActingSessionCondition::new(session, at_ms),
        fx.credential(0).clone(),
        ActingSessionAfter::Revoke,
    )
}

pub(super) async fn finish<S: Stores>(
    store: &S,
    fx: &PrincipalScopeFixture,
    op: Op,
    at_ms: i64,
) -> Result<(), StoreError> {
    match op {
        Op::Principal => {
            let r = PrincipalRevocation::new(fx.principal(0).clone(), at_ms);
            store
                .revoke_principal_with_notice(Recorded::new(r, ChangeKind::Revocation))
                .await
        }
        Op::Sessions => {
            let r = PrincipalSessionsRevocation::new(
                fx.principal(0).clone(),
                Some(fx.sessions(0)[0].clone()),
                at_ms,
            );
            store
                .revoke_principal_sessions_with_notice(Recorded::new(r, ChangeKind::Revocation))
                .await
        }
        Op::Credential => {
            let r = revoking_credential(fx, at_ms);
            store
                .revoke_credential_with_notice(Recorded::new(r, ChangeKind::Revocation))
                .await
        }
    }
}

pub(super) fn point_name(at: P) -> &'static str {
    match at {
        P::AfterCredentialMark => "after-credential-mark",
        P::AfterSessions => "after-sessions",
        P::AfterAgents => "after-agents",
        P::AfterLineages => "after-lineages",
        P::AfterLineageRecords => "after-lineage-records",
        P::AfterRecord => "after-record",
        P::AfterNotice => "after-notice",
        P::BeforeCommit => "before-commit",
    }
}

/// 各点で止め、何も残らないこと（A・B・認証手段・通知・記録）と、呼び直しで期待どおりそろうことを見る。
fn run_op<'a, S: Stores>(store: &'a S, op: Op, points: &'static [P]) -> CaseFuture<'a> {
    Box::pin(async move {
        for (pi, at) in points.iter().enumerate() {
            for n in 0..ATTEMPTS {
                let label = format!("{} {} attempt {n}", op.name(), point_name(*at));
                // 1 試行ごとに時刻を 4 つ使う（記録の時刻が次の束と重ならない）。
                let fx = principal_scope_fixture(op.seq_base() + 4 * (pi * ATTEMPTS + n))
                    .ok_or("fixture")?;
                store
                    .seed_principal_scope(&fx)
                    .await
                    .map_err(|_| format!("{label}: seed failed"))?;
                store
                    .seed_session_clients(&fx)
                    .await
                    .map_err(|_| format!("{label}: seed clients failed"))?;
                let op_at = fx.at_ms() + 1;
                check(
                    store,
                    &fx,
                    op_at,
                    &want_clean(),
                    &format!("{label}: fixture not clean"),
                )
                .await?;
                match interrupted(store, &fx, op, *at, op_at).await {
                    Ok(()) | Err(StoreError::Rejected(_)) => {
                        return Err(format!("{label}: injection not effective"));
                    }
                    Err(_) => {}
                }
                check(store, &fx, op_at, &want_clean(), &format!("{label} after")).await?;
                finish(store, &fx, op, op_at)
                    .await
                    .map_err(|_| format!("{label}: revoke failed"))?;
                check(store, &fx, op_at, &want_done(op), &format!("{label} redo")).await?;
            }
        }
        Ok(())
    })
}

/// 本人単位の失効を各点で止めても、A・B の資格情報・通知・記録が何も変わらない。
fn principal<S: Stores>(store: &S) -> CaseFuture<'_> {
    run_op(store, Op::Principal, &PRINCIPAL_POINTS)
}

/// 全セッションの失効（`keep_session` 以外）を各点で止めても、何も変わらない。
fn sessions<S: Stores>(store: &S) -> CaseFuture<'_> {
    run_op(store, Op::Sessions, &SESSIONS_POINTS)
}

/// 認証手段の失効（`keep_session = None`）を各点で止めても、認証手段の印を含めて何も変わらない。
fn credential<S: Stores>(store: &S) -> CaseFuture<'_> {
    run_op(store, Op::Credential, &CREDENTIAL_POINTS)
}
