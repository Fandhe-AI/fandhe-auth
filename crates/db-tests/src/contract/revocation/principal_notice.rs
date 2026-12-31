//! 本人単位の失効で、確定と通知の記録が両方残ることの契約テスト（TASK-608 4/8。AUDB-47）。
//!
//! 正常系で「新しく失効した対象の通知」と「失効の記録 1 件」が残り、`keep_session`・他の本人・失効済みの対象には通知が無いことだけを見る。
//! 同じトランザクションであることの証拠は、注入（ADB-13。6/8）と変異 M13-1 が持つ。
//! 系列の通知の数え方（[`expected_lineage_notices`]）は `D-2026-12-31-3` の (3)(s)。ケースの id・型の名前はすべて仮称で人の確認待ち。
//! 参照実装・偽の実装での合格は、組込み先の合格にも `AUDB-47` の確定にも数えない（ACPT-7）。試験の回数は要件の値ではない（AUDB-23）。
//! 失敗の理由は段の名前・本人の番号・欄の名前だけで、ID・セッション値・`jti` を出さない（SECR-23〜27）。

use super::principal_scope::{
    PrincipalScopeFixture, PrincipalScopeMarks, PrincipalScopeReadBack, PrincipalScopeSeed,
    PrincipalScopeState, principal_scope_fixture,
};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ChangeKind, PrincipalRevocation, PrincipalSessionsRevocation, Recorded, RevocationStore,
    StoreError,
};
use std::future::Future;

/// 繰り返す回数（試験の値で要件の値ではない）。
const ATTEMPTS: usize = 20;

/// 本人 1 人分の通知の件数。件数だけで ID を持たない。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PrincipalNoticeMarks {
    /// セッション 0・1 の `sid` 行の通知。
    pub sessions: [usize; 2],
    /// 登録の通知。
    pub agent: usize,
    /// セッション 0・1 に属する系列の通知。
    pub session_lineages: [usize; 2],
    /// 登録に属する系列の通知。
    pub agent_lineage: usize,
}

/// 本人 A・B の通知の件数と、指定の時刻の失効の記録の件数（観測用）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PrincipalNoticeCounts {
    /// 0 = A、1 = B。
    pub who: [PrincipalNoticeMarks; 2],
    /// `op_at_ms` の時刻の失効の記録。
    pub records: usize,
}

/// 試験の準備専用（仮称）。束のセッションにクライアントを結び付ける。契約の操作ではない。既定の実装は置かない（HOST-23）。
pub trait PrincipalNoticeSeed: Send + Sync {
    /// 束の各セッションに、トークンを交換したクライアント 1 件（[`PrincipalScopeFixture::session_client_id`]）を結び付ける。
    fn seed_session_clients(
        &self,
        fixture: &PrincipalScopeFixture,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// 試験専用の読み返し（仮称・観測専用）。既定の実装は置かない（HOST-23）。
pub trait PrincipalNoticeReadBack: Send + Sync {
    /// 束の宛先ごとの、outbox に実在する通知の件数と、`op_at_ms` の時刻の失効の記録の件数。
    fn count_principal_notices(
        &self,
        fixture: &PrincipalScopeFixture,
        op_at_ms: i64,
    ) -> impl Future<Output = Result<PrincipalNoticeCounts, StoreError>> + Send;
}

/// `sid` 行（クライアントごと）と登録の通知の数え方。束はセッション・登録ごとにクライアント 1 件。
pub(super) fn expected_session_notices(newly_revoked: bool) -> usize {
    usize::from(newly_revoked)
}

/// 系列の通知の数え方（新しく失効した系列ごとに 1 件。`D-2026-12-31-3` の (3)(s)）。
pub(super) fn expected_lineage_notices(newly_revoked: bool) -> usize {
    usize::from(newly_revoked)
}

fn marks(
    sessions: [usize; 2],
    agent: usize,
    session_lineages: [usize; 2],
    agent_lineage: usize,
) -> PrincipalNoticeMarks {
    PrincipalNoticeMarks {
        sessions,
        agent,
        session_lineages,
        agent_lineage,
    }
}

#[derive(Clone, Copy)]
enum Op {
    /// 本人の全資格情報。
    Principal,
    /// `keep_session`（セッション 0）以外の全セッション。
    Sessions,
}

struct Plan {
    label: &'static str,
    seq_base: usize,
    /// 持ち主の印だけを先に立てるセッション（`revoke_session_mark_only`）。
    premark: Option<usize>,
    op: Op,
    want: PrincipalNoticeMarks,
}

/// 本人単位の失効の通知と記録のケース表（`AUDB-47`）。
pub fn principal_notice_cases<
    S: RevocationStore
        + PrincipalScopeSeed
        + PrincipalScopeReadBack
        + PrincipalNoticeSeed
        + PrincipalNoticeReadBack,
>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "AUDB-47/principal-notices",
            run: principal_notices::<S>,
        },
        Case {
            id: "AUDB-47/principal-sessions-notices",
            run: principal_sessions_notices::<S>,
        },
        Case {
            id: "AUDB-47/revoked-owner-notices",
            run: revoked_owner_notices::<S>,
        },
        Case {
            id: "AUDB-47/revoked-keep-notices",
            run: revoked_keep_notices::<S>,
        },
    ]
}

fn principal_notices<S: Stores>(store: &S) -> CaseFuture<'_> {
    run_plan(
        store,
        Plan {
            label: "principal-notices",
            seq_base: 7001,
            premark: None,
            op: Op::Principal,
            want: marks([1, 1], 1, [1, 1], 1),
        },
    )
}

fn principal_sessions_notices<S: Stores>(store: &S) -> CaseFuture<'_> {
    run_plan(
        store,
        Plan {
            label: "principal-sessions-notices",
            seq_base: 8001,
            premark: None,
            op: Op::Sessions,
            want: marks([0, 1], 0, [0, 1], 0),
        },
    )
}

fn revoked_owner_notices<S: Stores>(store: &S) -> CaseFuture<'_> {
    run_plan(
        store,
        Plan {
            label: "revoked-owner-notices",
            seq_base: 9001,
            premark: Some(1),
            op: Op::Principal,
            want: marks([1, 0], 1, [1, 1], 1),
        },
    )
}

fn revoked_keep_notices<S: Stores>(store: &S) -> CaseFuture<'_> {
    run_plan(
        store,
        Plan {
            label: "revoked-keep-notices",
            seq_base: 10001,
            premark: Some(0),
            op: Op::Sessions,
            want: marks([0, 1], 0, [1, 1], 0),
        },
    )
}

/// 4 つのケースが要る口の束。
trait Stores:
    RevocationStore
    + PrincipalScopeSeed
    + PrincipalScopeReadBack
    + PrincipalNoticeSeed
    + PrincipalNoticeReadBack
{
}
impl<T> Stores for T where
    T: RevocationStore
        + PrincipalScopeSeed
        + PrincipalScopeReadBack
        + PrincipalNoticeSeed
        + PrincipalNoticeReadBack
{
}

fn diff(label: &str, got: PrincipalNoticeCounts, want: PrincipalNoticeCounts) -> Option<String> {
    for who in 0..2 {
        let (g, w) = (got.who[who], want.who[who]);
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
            return Some(format!(
                "{label}: principal {who} differs in {}",
                parts.join(",")
            ));
        }
    }
    (got.records != want.records).then(|| format!("{label}: records differ"))
}

/// 新しく失効した対象（前は未失効で後は失効）から、通知の件数の期待を導く。確定と通知の対応を見る。
fn derived(before: PrincipalScopeMarks, after: PrincipalScopeMarks) -> PrincipalNoticeMarks {
    let newly = |b: bool, a: bool| a && !b;
    PrincipalNoticeMarks {
        sessions: [0, 1]
            .map(|i| expected_session_notices(newly(before.sessions[i], after.sessions[i]))),
        agent: expected_session_notices(newly(before.agent, after.agent)),
        session_lineages: [0, 1].map(|i| {
            expected_lineage_notices(newly(before.session_lineages[i], after.session_lineages[i]))
        }),
        agent_lineage: expected_lineage_notices(newly(before.agent_lineage, after.agent_lineage)),
    }
}

fn run_plan<S: Stores>(store: &S, plan: Plan) -> CaseFuture<'_> {
    Box::pin(async move {
        for n in 0..ATTEMPTS {
            let label = format!("{} attempt {n}", plan.label);
            // 1 試行ごとに時刻を 2 つ使う（記録の時刻が次の束と重ならない）。
            let fx = principal_scope_fixture(plan.seq_base + 2 * n).ok_or("fixture")?;
            store
                .seed_principal_scope(&fx)
                .await
                .map_err(|_| format!("{label}: seed failed"))?;
            store
                .seed_session_clients(&fx)
                .await
                .map_err(|_| format!("{label}: seed clients failed"))?;
            if let Some(slot) = plan.premark {
                store
                    .revoke_session_mark_only(&fx, 0, slot, fx.at_ms())
                    .await
                    .map_err(|_| format!("{label}: prepare failed"))?;
            }
            let op_at = fx.at_ms() + 1;
            let before = read_scope(store, &fx, &label).await?;
            let none = count(store, &fx, op_at, &label).await?;
            if let Some(d) = diff(
                &format!("{label}: fixture not clean"),
                none,
                PrincipalNoticeCounts::default(),
            ) {
                return Err(d);
            }

            call(store, &fx, plan.op, op_at, &label).await?;
            let after = read_scope(store, &fx, &label).await?;
            let got = count(store, &fx, op_at, &label).await?;
            let a = derived(before.who[0], after.who[0]);
            if a != plan.want {
                return Err(format!("{label}: table and marks disagree"));
            }
            let want = PrincipalNoticeCounts {
                who: [plan.want, PrincipalNoticeMarks::default()],
                records: 1,
            };
            if let Some(d) = diff(&format!("{label} first"), got, want) {
                return Err(d);
            }

            // 2 回目も `Ok` で、通知は増えない。
            call(store, &fx, plan.op, op_at + 1, &label).await?;
            let again = count(store, &fx, op_at, &label).await?;
            if let Some(d) = diff(&format!("{label} second"), again, want) {
                return Err(d);
            }
        }
        Ok(())
    })
}

async fn read_scope<S: PrincipalScopeReadBack>(
    store: &S,
    fx: &PrincipalScopeFixture,
    label: &str,
) -> Result<PrincipalScopeState, String> {
    store
        .read_principal_scope(fx)
        .await
        .map_err(|_| format!("{label}: read back failed"))
}

async fn count<S: PrincipalNoticeReadBack>(
    store: &S,
    fx: &PrincipalScopeFixture,
    op_at: i64,
    label: &str,
) -> Result<PrincipalNoticeCounts, String> {
    store
        .count_principal_notices(fx, op_at)
        .await
        .map_err(|_| format!("{label}: count failed"))
}

async fn call<S: RevocationStore>(
    store: &S,
    fx: &PrincipalScopeFixture,
    op: Op,
    at_ms: i64,
    label: &str,
) -> Result<(), String> {
    let res = match op {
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
    };
    if res == Ok(()) {
        Ok(())
    } else {
        Err(format!("{label}: revoke failed"))
    }
}
