//! 管理者の 5 操作（招待・再招待・停止・再開・削除）の関門（TASK-789 3/6。HAPR-20・HOST-14・HOST-16）。
//!
//! 順序は「組込み先の認可 → 印の照合 → 人の承認の条件の判定 → 状態を変える側」に固定し、どこで拒否されても
//! 状態を変える側を呼ばない（fail-closed）。結果は副作用の戻り値だけで、持ち運べる「承認済み」の値は返さない。
//! 外向きの拒否は理由を区別しない 1 種類（HOST-15・THRT-25）。
//!
//! 作らないもの: 承認の証拠の型、再認証の窓の判定（TODO(TASK-238)）、資格情報の種別の判別（TODO(TASK-781)・TODO(TASK-457)）、
//! 監査への受け渡し（TODO(TASK-724)）。渡された `bool` が事実かは本体で確かめられない。
//! 名前・置き場は仮称で人の確認待ち（`D-2026-12-11-5` の (5)(c)。`ACPT-7`）。決まるまで `pub(crate)`。

use core::fmt;
use core::future::Future;

use super::human_approval::{HumanApprovalInput, HumanApprovalOutcome, HumanApprovalRefusal};
use super::{
    ActorId, AdminAction, AdminDenyReason, HostAuthorized, HostAuthorizer, ResourceId,
    authorize_admin_action,
};

/// 関門を通す 5 つの操作。API Key の 2 操作は含めない（`api_key` が持つ）。
///
/// `#[non_exhaustive]` を付けず、`Default` と文字列からの変換は置かない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AdminOperation {
    Invite,
    Reinvite,
    Suspend,
    Resume,
    Delete,
}

impl AdminOperation {
    /// 組込み先に問う操作。wildcard を使わず、追加時に見直しを強いる。
    pub(crate) const fn action(self) -> AdminAction {
        match self {
            Self::Invite => AdminAction::Invite,
            Self::Reinvite => AdminAction::Reinvite,
            Self::Suspend => AdminAction::Suspend,
            Self::Resume => AdminAction::Resume,
            Self::Delete => AdminAction::Delete,
        }
    }
}

/// 状態を変える側の口。関門を全部通ったときだけ 1 回呼ばれる。
///
/// 印は承認の証拠ではない。実装側は保留中かなどを原子的に確かめ直す（HOST-16）。
pub(crate) trait AdminOperationEffect: Send {
    /// 状態を変えた結果。
    type Output;

    /// 状態を変える。
    fn apply(self, mark: &HostAuthorized<'_>) -> impl Future<Output = Self::Output> + Send;
}

/// 拒否の内部の理由。外向きには出さない（HOST-15）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AdminOperationRefusal {
    Host(AdminDenyReason),
    MarkMismatch,
    Approval(HumanApprovalRefusal),
}

/// 管理操作を拒否した 1 種類の値。理由によらず `Display`・`Debug` は同じ文字列で、比較・生成の道を持たない。
pub(crate) struct AdminOperationRefused {
    reason: AdminOperationRefusal,
}

impl AdminOperationRefused {
    // TODO(TASK-724): 監査へ列挙子で渡す
    pub(crate) fn reason(&self) -> AdminOperationRefusal {
        self.reason
    }
}

impl fmt::Display for AdminOperationRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("admin operation not permitted")
    }
}

impl fmt::Debug for AdminOperationRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AdminOperationRefused")
    }
}

impl std::error::Error for AdminOperationRefused {}

fn refuse(reason: AdminOperationRefusal) -> AdminOperationRefused {
    AdminOperationRefused { reason }
}

/// 組込み先に認可を 1 回問い、人の承認の条件までそろったときだけ `effect` を 1 回呼んで戻り値を返す。
///
/// 認可の拒否・応答なし・誤り、条件の欠けはどれも `effect` を呼ばず [`AdminOperationRefused`] になる。
/// 認可の応答が無い間は `Pending` のまま進まない。
pub(crate) async fn run_admin_operation<H, E>(
    host: &H,
    op: AdminOperation,
    actor: &ActorId,
    resource: &ResourceId,
    approval: HumanApprovalInput,
    effect: E,
) -> Result<E::Output, AdminOperationRefused>
where
    H: HostAuthorizer,
    E: AdminOperationEffect,
{
    let mark = match authorize_admin_action(host, actor, op.action(), resource).await {
        Ok(mark) => mark,
        Err(denied) => return Err(refuse(AdminOperationRefusal::Host(denied.reason()))),
    };
    after_authorization(&mark, op, actor, resource, approval, effect).await
}

/// 印の照合と人の承認の条件の判定を経て `effect` を呼ぶ。印が問うた操作・本人・対象と違えば拒否する（HOST-14）。
async fn after_authorization<E: AdminOperationEffect>(
    mark: &HostAuthorized<'_>,
    op: AdminOperation,
    actor: &ActorId,
    resource: &ResourceId,
    approval: HumanApprovalInput,
    effect: E,
) -> Result<E::Output, AdminOperationRefused> {
    if mark.action() != op.action() || mark.actor() != actor || mark.resource() != resource {
        return Err(refuse(AdminOperationRefusal::MarkMismatch));
    }
    match super::human_approval::judge_human_approval(mark, approval) {
        HumanApprovalOutcome::Refused(r) => Err(refuse(AdminOperationRefusal::Approval(r))),
        HumanApprovalOutcome::ConditionsMet => Ok(effect.apply(mark).await),
    }
}

#[cfg(test)]
mod tests {
    // HAPR-20 の 5 つの拒否（認可の拒否・結果なし・窓の外・確認なしの再招待・人でない主体）を各 100 件流す。
    // 〔モック〕の試験で、HAPR-20・HOST-14〜HOST-16 を満たした根拠にも確定にもしない（ACPT-7）。

    use core::future::Future;
    use core::pin::pin;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use core::task::{Context, Poll, Waker};
    use std::sync::Arc;

    use super::super::fake::{ALL_FAILURES, FakeHostAuthorizer, Injected};
    use super::super::human_approval::{HumanApprovalInput, HumanConfirmationMethod};
    use super::*;
    use crate::host_authorizer::Decision;

    const OPS: [AdminOperation; 5] = [
        AdminOperation::Invite,
        AdminOperation::Reinvite,
        AdminOperation::Suspend,
        AdminOperation::Resume,
        AdminOperation::Delete,
    ];
    const ALLOW: Injected = Injected::Respond(Decision::Allow);
    const N: usize = 100;

    /// 呼ばれた回数を数える状態を変える側。
    struct Counting(Arc<AtomicUsize>);

    impl AdminOperationEffect for Counting {
        type Output = u8;

        fn apply(self, _: &HostAuthorized<'_>) -> impl Future<Output = u8> + Send {
            self.0.fetch_add(1, Ordering::SeqCst);
            async { 7 }
        }
    }

    fn poll_n<T>(f: impl Future<Output = T>, n: usize) -> Option<T> {
        let mut f = pin!(f);
        let mut cx = Context::from_waker(Waker::noop());
        for _ in 0..n {
            if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
                return Some(v);
            }
        }
        None
    }

    fn run<T>(f: impl Future<Output = T>) -> T {
        poll_n(f, 8).expect("not ready")
    }

    fn ids(i: usize) -> (ActorId, ResourceId) {
        (
            ActorId::new(format!("actor-{i}")).unwrap(),
            ResourceId::new(format!("res-{i}")).unwrap(),
        )
    }

    fn input(s: bool, r: bool, c: bool) -> HumanApprovalInput {
        HumanApprovalInput {
            human_session: s,
            recently_authenticated: r,
            human_confirmed: c,
            method: Some(HumanConfirmationMethod::InPerson),
        }
    }

    const FULL: fn() -> HumanApprovalInput = || input(true, true, true);

    /// 5 操作 × 100 件を流し、どれも拒否で、状態を変える側が 0 回であることを確かめる。拒否の件数を返す。
    fn deny_all(
        host_outcome: Injected,
        approval: impl Fn(AdminOperation) -> HumanApprovalInput,
    ) -> usize {
        let effects = Arc::new(AtomicUsize::new(0));
        let mut refused = 0;
        for op in OPS {
            for i in 0..N {
                let host = FakeHostAuthorizer::always(host_outcome);
                let (a, r) = ids(i);
                let got = run(run_admin_operation(
                    &host,
                    op,
                    &a,
                    &r,
                    approval(op),
                    Counting(effects.clone()),
                ));
                assert!(got.is_err(), "{op:?} {i}");
                assert_eq!(host.calls(), 1);
                refused += 1;
            }
        }
        assert_eq!(effects.load(Ordering::SeqCst), 0, "状態の変化が 0 件");
        refused
    }

    #[test]
    fn hapr_20_a_host_denied() {
        for deny in ALL_FAILURES {
            assert_eq!(deny_all(deny, |_| FULL()), OPS.len() * N);
        }
    }

    #[test]
    fn hapr_20_b_no_result_arrives() {
        let effects = Arc::new(AtomicUsize::new(0));
        for op in OPS {
            for i in 0..N {
                let host = FakeHostAuthorizer::always(Injected::NoResponse);
                let (a, r) = ids(i);
                let f = run_admin_operation(&host, op, &a, &r, FULL(), Counting(effects.clone()));
                assert!(poll_n(f, 16).is_none());
                assert_eq!(host.calls(), 1);
            }
        }
        assert_eq!(effects.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn hapr_20_b_mark_for_other_operation_actor_or_resource() {
        let effects = Arc::new(AtomicUsize::new(0));
        for op in OPS {
            for i in 0..N {
                let (a, r) = ids(i);
                let (other_a, other_r) = ids(i + N);
                // 別の操作で得た印。
                let other_op = OPS[(OPS.iter().position(|o| *o == op).unwrap() + 1) % OPS.len()];
                let host = FakeHostAuthorizer::always(ALLOW);
                let mark = run(authorize_admin_action(&host, &a, other_op.action(), &r)).unwrap();
                let got = run(after_authorization(
                    &mark,
                    op,
                    &a,
                    &r,
                    FULL(),
                    Counting(effects.clone()),
                ));
                assert_eq!(
                    got.unwrap_err().reason(),
                    AdminOperationRefusal::MarkMismatch
                );
                // 別の本人・対象で得た印。
                let mark = run(authorize_admin_action(&host, &other_a, op.action(), &r)).unwrap();
                let got = run(after_authorization(
                    &mark,
                    op,
                    &a,
                    &r,
                    FULL(),
                    Counting(effects.clone()),
                ));
                assert!(got.is_err());
                let mark = run(authorize_admin_action(&host, &a, op.action(), &other_r)).unwrap();
                let got = run(after_authorization(
                    &mark,
                    op,
                    &a,
                    &r,
                    FULL(),
                    Counting(effects.clone()),
                ));
                assert!(got.is_err());
            }
        }
        assert_eq!(effects.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn hapr_20_c_outside_reauth_window() {
        assert_eq!(deny_all(ALLOW, |_| input(true, false, true)), OPS.len() * N);
    }

    #[test]
    fn hapr_20_d_reinvite_without_confirmation() {
        let effects = Arc::new(AtomicUsize::new(0));
        for method in [None, Some(HumanConfirmationMethod::Phone)] {
            for i in 0..N {
                let host = FakeHostAuthorizer::always(ALLOW);
                let (a, r) = ids(i);
                let ap = HumanApprovalInput {
                    human_confirmed: false,
                    method,
                    ..FULL()
                };
                let got = run(run_admin_operation(
                    &host,
                    AdminOperation::Reinvite,
                    &a,
                    &r,
                    ap,
                    Counting(effects.clone()),
                ));
                assert!(got.is_err());
            }
        }
        // 確認済みでも方法が無い再招待は拒否する（MethodMissing）。
        for i in 0..N {
            let host = FakeHostAuthorizer::always(ALLOW);
            let (a, r) = ids(i);
            let ap = HumanApprovalInput {
                human_confirmed: true,
                method: None,
                ..FULL()
            };
            let got = run(run_admin_operation(
                &host,
                AdminOperation::Reinvite,
                &a,
                &r,
                ap,
                Counting(effects.clone()),
            ));
            assert!(got.is_err());
        }
        assert_eq!(effects.load(Ordering::SeqCst), 0);
    }

    // (e) 人でない主体は、資格情報の種別を判別できないので `human_session = false` で渡る。型での判別は TASK-781・TASK-457。
    #[test]
    fn hapr_20_e_non_human_subject() {
        assert_eq!(deny_all(ALLOW, |_| input(false, true, true)), OPS.len() * N);
    }

    #[test]
    fn host_16_allow_alone_changes_nothing() {
        for m in [None, Some(HumanConfirmationMethod::VideoCall)] {
            let ap = HumanApprovalInput {
                method: m,
                ..input(false, false, false)
            };
            assert_eq!(deny_all(ALLOW, |_| ap), OPS.len() * N);
        }
    }

    #[test]
    fn all_conditions_met_runs_effect_once() {
        for op in OPS {
            let effects = Arc::new(AtomicUsize::new(0));
            let host = FakeHostAuthorizer::always(ALLOW);
            let (a, r) = ids(1);
            let got = run(run_admin_operation(
                &host,
                op,
                &a,
                &r,
                FULL(),
                Counting(effects.clone()),
            ));
            assert_eq!(got.ok(), Some(7));
            assert_eq!(effects.load(Ordering::SeqCst), 1);
            assert_eq!(host.requests(), vec![(a, op.action(), r)]);
        }
    }

    #[test]
    fn refusal_outward_form_is_identical() {
        use AdminOperationRefusal as R;
        use HumanApprovalRefusal as H;
        let reasons = [
            R::Host(AdminDenyReason::Denied),
            R::Host(AdminDenyReason::Unavailable),
            R::Host(AdminDenyReason::Timeout),
            R::Host(AdminDenyReason::Failed),
            R::MarkMismatch,
            R::Approval(H::NotHumanSession),
            R::Approval(H::ReauthRequired),
            R::Approval(H::NotConfirmed),
            R::Approval(H::MethodMissing),
        ];
        for r in reasons {
            let e = refuse(r);
            assert_eq!(e.to_string(), "admin operation not permitted");
            assert_eq!(format!("{e:?}"), "AdminOperationRefused");
            assert!(std::error::Error::source(&e).is_none());
        }
    }

    #[test]
    fn operation_maps_to_distinct_actions() {
        let want = [
            AdminAction::Invite,
            AdminAction::Reinvite,
            AdminAction::Suspend,
            AdminAction::Resume,
            AdminAction::Delete,
        ];
        for (op, w) in OPS.into_iter().zip(want) {
            assert_eq!(op.action(), w);
            // 列挙子が増えたらここがコンパイルで落ちる。
            match op {
                AdminOperation::Invite
                | AdminOperation::Reinvite
                | AdminOperation::Suspend
                | AdminOperation::Resume
                | AdminOperation::Delete => {}
            }
        }
    }
}
