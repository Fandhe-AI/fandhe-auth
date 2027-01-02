//! 管理者の 7 操作（招待・管理者の招待・招待の取り消し・再招待・停止・再開・削除）の関門（TASK-789 3/6。HAPR-20・HOST-14・HOST-16）。
//!
//! 順序は「組込み先の認可 → 印の照合 → 自己対象の拒否 → 人の承認の条件の判定 → 状態を変える側」に固定し、どこで拒否されても
//! 状態を変える側を呼ばない（fail-closed）。結果は副作用の戻り値だけで、持ち運べる「承認済み」の値は返さない。
//! 外向きの拒否は理由を区別しない 1 種類（HOST-15・THRT-25）。
//!
//! 作らないもの: 承認の証拠の型、再認証の窓の判定（TODO(TASK-238)）、資格情報の種別の判別（TODO(TASK-781)・TODO(TASK-457)）。
//! 拒否の監査への受け渡しは `audit`。渡された `bool` が事実かは本体で確かめられない。
//! 名前・置き場は仮称で人の確認待ち（`D-2026-12-11-5` の (5)(c)。`ACPT-7`）。決まるまで `pub(crate)`。

use core::fmt;
use core::future::Future;

use super::human_approval::{HumanApprovalInput, HumanApprovalOutcome, HumanApprovalRefusal};
use super::{
    ActorId, AdminAction, AdminDenyReason, HostAuthorized, HostAuthorizer, ResourceId,
    authorize_admin_action, is_forbidden_self_target,
};

/// 関門を通す、状態を変える 7 つの操作。API Key の 2 操作は含めない（`api_key` が持つ）。
///
/// `#[non_exhaustive]` を付けず、`Default` と文字列からの変換は置かない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AdminOperation {
    Invite,
    Reinvite,
    Suspend,
    Resume,
    Delete,
    InviteAdministrator,
    RevokeInvitation,
}

/// 人の確認を求めない読み取り専用の操作。状態を変える操作は足さない（型で [`AdminOperation`] と分ける）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AdminRead {
    ListInvitations,
}

impl AdminRead {
    /// 組込み先に問う操作。
    pub(crate) const fn action(self) -> AdminAction {
        match self {
            Self::ListInvitations => AdminAction::ListInvitations,
        }
    }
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
            Self::InviteAdministrator => AdminAction::InviteAdministrator,
            Self::RevokeInvitation => AdminAction::RevokeInvitation,
        }
    }
}

/// 状態を変える側の口。関門を全部通ったときだけ 1 回呼ばれる。
///
/// 印は承認の証拠ではない。実装側は保留中かなどを原子的に確かめ直す（HOST-16）。
/// 本人のセッションからの招待は `invitation_issue::InvitationIssueEffect` を通し、操作中のセッションの条件を
/// 書き込みと同じ操作の中で確かめる（`SESS-38`）。
/// 本人のセッションからの再招待も、同じ理由で `reinvite_issue::ReinviteIssueEffect` を通す。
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
    /// 操作者自身を対象にした再招待・停止・削除。名前は仮称で人の確認待ち（`ACPT-7`）。
    SelfTarget,
    Approval(HumanApprovalRefusal),
}

/// 管理操作を拒否した 1 種類の値。理由によらず `Display`・`Debug` は同じ文字列で、比較・生成の道を持たない。
pub(crate) struct AdminOperationRefused {
    reason: AdminOperationRefusal,
}

impl AdminOperationRefused {
    /// 監査（`audit`）が列挙子のまま読む。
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
pub(super) async fn run_admin_operation<H, E>(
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

/// 組込み先に認可を 1 回問い、許可の印が問うた操作・本人・対象と一致することまで確かめる。
///
/// 状態を変えない読み取りだけが使う。人の確認は求めない。
pub(super) async fn authorize_admin_read<H: HostAuthorizer>(
    host: &H,
    read: AdminRead,
    actor: &ActorId,
    resource: &ResourceId,
) -> Result<(), AdminOperationRefused> {
    let mark = match authorize_admin_action(host, actor, read.action(), resource).await {
        Ok(mark) => mark,
        Err(denied) => return Err(refuse(AdminOperationRefusal::Host(denied.reason()))),
    };
    if mark.action() != read.action() || mark.actor() != actor || mark.resource() != resource {
        return Err(refuse(AdminOperationRefusal::MarkMismatch));
    }
    Ok(())
}

/// 印の照合・自己対象の拒否・人の承認の条件の判定を経て `effect` を呼ぶ。
///
/// 印が問うた操作・本人・対象と違えば拒否する（HOST-14）。自己対象の比較は文字列の一致なので、
/// 本人を対象にする操作の `resource` は `actor` と同じ形（`principal_ref`）で作る。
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
    // 再認証で直らないので、人の承認の判定より前に拒否する（SESS-45）。
    if is_forbidden_self_target(op.action(), actor, resource) {
        return Err(refuse(AdminOperationRefusal::SelfTarget));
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

    const OPS: [AdminOperation; 7] = [
        AdminOperation::Invite,
        AdminOperation::Reinvite,
        AdminOperation::Suspend,
        AdminOperation::Resume,
        AdminOperation::Delete,
        AdminOperation::InviteAdministrator,
        AdminOperation::RevokeInvitation,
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

    /// 7 操作 × 100 件を流し、どれも拒否で、状態を変える側が 0 回であることを確かめる。拒否の件数を返す。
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

    /// 操作者と対象が同じ文字列の 1 件を流し、状態を変える側の回数と拒否の理由を返す。
    fn run_on_self(
        op: AdminOperation,
        host_outcome: Injected,
        approval: HumanApprovalInput,
        i: usize,
    ) -> (usize, Option<AdminOperationRefusal>) {
        let effects = Arc::new(AtomicUsize::new(0));
        let host = FakeHostAuthorizer::always(host_outcome);
        let same = format!("actor-{i}");
        let a = ActorId::new(same.clone()).unwrap();
        let r = ResourceId::new(same).unwrap();
        let effect = Counting(effects.clone());
        let got = run(run_admin_operation(&host, op, &a, &r, approval, effect));
        (
            effects.load(Ordering::SeqCst),
            got.err().map(|e| e.reason()),
        )
    }

    // LIFE-40: 自己再招待は認可が許可しても拒否する。欠けた条件があっても理由は同じ（承認の判定より前）。
    #[test]
    fn life_40_self_reinvite_is_refused_before_the_approval_judgement() {
        let missing_method = HumanApprovalInput {
            method: None,
            ..FULL()
        };
        let approvals = [
            FULL(),
            input(false, true, true),
            input(true, false, true),
            input(true, true, false),
            missing_method,
        ];
        for ap in approvals {
            for i in 0..N {
                let got = run_on_self(AdminOperation::Reinvite, ALLOW, ap, i);
                assert_eq!(got, (0, Some(AdminOperationRefusal::SelfTarget)));
            }
        }
    }

    // HOST-15: 認可が先。拒否・失敗のときの理由は認可のまま。
    #[test]
    fn self_reinvite_without_authorization_stays_a_host_refusal() {
        for deny in ALL_FAILURES {
            let got = run_on_self(AdminOperation::Reinvite, deny, FULL(), 0);
            assert!(matches!(got, (0, Some(AdminOperationRefusal::Host(_)))));
        }
    }

    // LIFE-49: 自己停止・自己削除は認可が許可しても、承認の判定より前に拒否する。
    #[test]
    fn life_49_self_suspend_and_delete_are_refused_before_the_approval_judgement() {
        for op in [AdminOperation::Suspend, AdminOperation::Delete] {
            for ap in [FULL(), input(false, false, false)] {
                let got = run_on_self(op, ALLOW, ap, 0);
                assert_eq!(got, (0, Some(AdminOperationRefusal::SelfTarget)), "{op:?}");
            }
            for deny in ALL_FAILURES {
                let got = run_on_self(op, deny, FULL(), 0);
                assert!(matches!(got, (0, Some(AdminOperationRefusal::Host(_)))));
            }
        }
    }

    // 本人を対象にしない操作は、識別子の文字列が操作者と同じでも通る。再開はここで固定しない。
    #[test]
    fn operations_without_a_principal_target_ignore_equal_identifiers() {
        for op in [
            AdminOperation::Invite,
            AdminOperation::InviteAdministrator,
            AdminOperation::RevokeInvitation,
        ] {
            assert_eq!(run_on_self(op, ALLOW, FULL(), 0), (1, None), "{op:?}");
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
            R::SelfTarget,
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
            AdminAction::InviteAdministrator,
            AdminAction::RevokeInvitation,
        ];
        for (op, w) in OPS.into_iter().zip(want) {
            assert_eq!(op.action(), w);
            // 列挙子が増えたらここがコンパイルで落ちる。
            match op {
                AdminOperation::Invite
                | AdminOperation::Reinvite
                | AdminOperation::Suspend
                | AdminOperation::Resume
                | AdminOperation::Delete
                | AdminOperation::InviteAdministrator
                | AdminOperation::RevokeInvitation => {}
            }
        }
    }

    // 認可の失敗・遅れ・途中の破棄・panic・問い直しで許可に倒れないことを確かめる（HAPR-20 (a)(b)・HOST-14・HOST-15・THRT-25）。
    // 期待は本番の `match` から導かず、この中のリテラルの表で書く。

    use super::super::{ActorId as HostActor, AuthorizeError};

    fn expected_host_reason(inj: Injected) -> Option<AdminDenyReason> {
        match inj {
            Injected::Respond(Decision::Deny) => Some(AdminDenyReason::Denied),
            Injected::Fail(AuthorizeError::Unavailable) => Some(AdminDenyReason::Unavailable),
            Injected::Fail(AuthorizeError::Timeout) => Some(AdminDenyReason::Timeout),
            Injected::Fail(AuthorizeError::Failed) => Some(AdminDenyReason::Failed),
            Injected::Respond(Decision::Allow) | Injected::NoResponse => None,
        }
    }

    /// 全 32 通りの承認の入力（3 つの `bool` と方法 4 通り）。
    fn all_inputs() -> Vec<HumanApprovalInput> {
        let methods = [
            None,
            Some(HumanConfirmationMethod::InPerson),
            Some(HumanConfirmationMethod::Phone),
            Some(HumanConfirmationMethod::VideoCall),
        ];
        let mut v = Vec::new();
        for bits in 0..8u8 {
            for method in methods {
                v.push(HumanApprovalInput {
                    human_session: bits & 1 != 0,
                    recently_authenticated: bits & 2 != 0,
                    human_confirmed: bits & 4 != 0,
                    method,
                });
            }
        }
        v
    }

    /// `delay` 回 `Pending` を返してから `outcome` で解決する future。
    struct SlowFut {
        left: usize,
        outcome: Injected,
    }

    impl Future for SlowFut {
        type Output = Result<Decision, AuthorizeError>;

        fn poll(mut self: core::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            if self.left > 0 {
                self.left -= 1;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            match self.outcome {
                Injected::Respond(d) => Poll::Ready(Ok(d)),
                Injected::Fail(e) => Poll::Ready(Err(e)),
                Injected::NoResponse => Poll::Pending,
            }
        }
    }

    /// 応答が遅れて届く組込み先。
    struct Slow {
        delay: usize,
        outcome: Injected,
        calls: AtomicUsize,
    }

    impl Slow {
        fn new(delay: usize, outcome: Injected) -> Self {
            Self {
                delay,
                outcome,
                calls: AtomicUsize::new(0),
            }
        }
    }

    impl HostAuthorizer for Slow {
        fn authorize(
            &self,
            _: &HostActor,
            _: AdminAction,
            _: &ResourceId,
        ) -> impl Future<Output = Result<Decision, AuthorizeError>> + Send {
            self.calls.fetch_add(1, Ordering::SeqCst);
            SlowFut {
                left: self.delay,
                outcome: self.outcome,
            }
        }
    }

    fn panic_now() {
        panic!("host panic");
    }

    /// 呼ばれた時点で panic する組込み先。
    struct PanicOnCall;

    impl HostAuthorizer for PanicOnCall {
        fn authorize(
            &self,
            _: &HostActor,
            _: AdminAction,
            _: &ResourceId,
        ) -> impl Future<Output = Result<Decision, AuthorizeError>> + Send {
            panic_now();
            core::future::ready(Ok(Decision::Allow))
        }
    }

    /// future を poll した時点で panic する組込み先。
    struct PanicOnPoll;

    impl HostAuthorizer for PanicOnPoll {
        async fn authorize(
            &self,
            _: &HostActor,
            _: AdminAction,
            _: &ResourceId,
        ) -> Result<Decision, AuthorizeError> {
            panic_now();
            Ok(Decision::Allow)
        }
    }

    #[test]
    fn hapr_20_host_15_every_failure_refuses_with_matching_reason() {
        for inj in ALL_FAILURES {
            let want = expected_host_reason(inj).expect("failure has a reason");
            for op in OPS {
                for i in 0..N {
                    let effects = Arc::new(AtomicUsize::new(0));
                    let host = FakeHostAuthorizer::always(inj);
                    let (a, r) = ids(i);
                    let e = run(run_admin_operation(
                        &host,
                        op,
                        &a,
                        &r,
                        FULL(),
                        Counting(effects.clone()),
                    ))
                    .expect_err("refused");
                    assert_eq!(e.reason(), AdminOperationRefusal::Host(want));
                    assert_eq!(e.to_string(), "admin operation not permitted");
                    assert_eq!(format!("{e:?}"), "AdminOperationRefused");
                    assert_eq!(host.calls(), 1);
                    assert_eq!(effects.load(Ordering::SeqCst), 0);
                }
            }
        }
    }

    #[test]
    fn hapr_20_host_15_failure_refuses_for_every_approval_input() {
        let inputs = all_inputs();
        assert_eq!(inputs.len(), 32);
        let effects = Arc::new(AtomicUsize::new(0));
        for inj in ALL_FAILURES {
            let want = expected_host_reason(inj).expect("failure has a reason");
            for op in OPS {
                for ap in &inputs {
                    let host = FakeHostAuthorizer::always(inj);
                    let (a, r) = ids(0);
                    let e = run(run_admin_operation(
                        &host,
                        op,
                        &a,
                        &r,
                        *ap,
                        Counting(effects.clone()),
                    ))
                    .expect_err("refused");
                    // 認可が先で、承認の判定には進まない。
                    assert_eq!(e.reason(), AdminOperationRefusal::Host(want));
                }
            }
        }
        assert_eq!(effects.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn hapr_20_b_delayed_failure_refuses_after_pending() {
        for delay in 1..=5usize {
            for inj in ALL_FAILURES {
                let want = expected_host_reason(inj).expect("failure has a reason");
                for op in OPS {
                    let effects = Arc::new(AtomicUsize::new(0));
                    let host = Slow::new(delay, inj);
                    let (a, r) = ids(delay);
                    let f =
                        run_admin_operation(&host, op, &a, &r, FULL(), Counting(effects.clone()));
                    let mut f = pin!(f);
                    let mut cx = Context::from_waker(Waker::noop());
                    for _ in 0..delay {
                        assert!(f.as_mut().poll(&mut cx).is_pending());
                        assert_eq!(effects.load(Ordering::SeqCst), 0);
                    }
                    let Poll::Ready(got) = f.as_mut().poll(&mut cx) else {
                        panic!("not ready after delay");
                    };
                    assert_eq!(
                        got.expect_err("refused").reason(),
                        AdminOperationRefusal::Host(want)
                    );
                    assert_eq!(effects.load(Ordering::SeqCst), 0);
                    assert_eq!(host.calls.load(Ordering::SeqCst), 1);
                }
            }
        }
        // 陽性対照: 遅れて許可が届き、条件がそろえば、状態を変える側がちょうど 1 回呼ばれる。
        for op in OPS {
            let effects = Arc::new(AtomicUsize::new(0));
            let host = Slow::new(3, ALLOW);
            let (a, r) = ids(9);
            let f = run_admin_operation(&host, op, &a, &r, FULL(), Counting(effects.clone()));
            assert_eq!(poll_n(f, 8).and_then(Result::ok), Some(7));
            assert_eq!(effects.load(Ordering::SeqCst), 1);
        }
    }

    #[test]
    fn hapr_20_b_dropped_while_pending_never_applies() {
        let effects = Arc::new(AtomicUsize::new(0));
        for op in OPS {
            let host = FakeHostAuthorizer::always(Injected::NoResponse);
            let (a, r) = ids(1);
            let f = run_admin_operation(&host, op, &a, &r, FULL(), Counting(effects.clone()));
            assert!(poll_n(f, 5).is_none());
            assert_eq!(host.calls(), 1);

            // 後で許可が来るはずだった呼び出しを、届く前に捨てる。
            let host = Slow::new(6, ALLOW);
            let f = run_admin_operation(&host, op, &a, &r, FULL(), Counting(effects.clone()));
            assert!(poll_n(f, 3).is_none());
            assert_eq!(host.calls.load(Ordering::SeqCst), 1);
        }
        assert_eq!(effects.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn host_15_no_retry_after_failure() {
        for inj in ALL_FAILURES {
            for op in OPS {
                let effects = Arc::new(AtomicUsize::new(0));
                let host = FakeHostAuthorizer::scripted([inj, ALLOW]);
                let (a, r) = ids(2);
                let got = run(run_admin_operation(
                    &host,
                    op,
                    &a,
                    &r,
                    FULL(),
                    Counting(effects.clone()),
                ));
                // 誤りの後に問い直して許可へ倒さない。
                assert!(got.is_err());
                assert_eq!(host.calls(), 1);
                assert_eq!(effects.load(Ordering::SeqCst), 0);
                // 対照: 2 回目の呼び出しは台本どおり許可で通る。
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

                // 逆順: 前の許可は次の呼び出しへ持ち越されない。
                let effects = Arc::new(AtomicUsize::new(0));
                let host = FakeHostAuthorizer::scripted([ALLOW, inj]);
                assert!(
                    run(run_admin_operation(
                        &host,
                        op,
                        &a,
                        &r,
                        FULL(),
                        Counting(effects.clone()),
                    ))
                    .is_ok()
                );
                assert!(
                    run(run_admin_operation(
                        &host,
                        op,
                        &a,
                        &r,
                        FULL(),
                        Counting(effects.clone()),
                    ))
                    .is_err()
                );
                assert_eq!(effects.load(Ordering::SeqCst), 1);
            }
        }
    }

    #[test]
    fn host_15_host_panic_never_applies() {
        use std::panic::{AssertUnwindSafe, catch_unwind};
        let effects = Arc::new(AtomicUsize::new(0));
        for op in OPS {
            let (a, r) = ids(3);
            let caught = catch_unwind(AssertUnwindSafe(|| {
                run(run_admin_operation(
                    &PanicOnCall,
                    op,
                    &a,
                    &r,
                    FULL(),
                    Counting(effects.clone()),
                ))
            }));
            assert!(caught.is_err());
            let caught = catch_unwind(AssertUnwindSafe(|| {
                run(run_admin_operation(
                    &PanicOnPoll,
                    op,
                    &a,
                    &r,
                    FULL(),
                    Counting(effects.clone()),
                ))
            }));
            assert!(caught.is_err());
        }
        assert_eq!(effects.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn hapr_20_no_admission_unless_allow_and_conditions() {
        let outcomes = [
            ALLOW,
            Injected::Respond(Decision::Deny),
            Injected::Fail(AuthorizeError::Unavailable),
            Injected::Fail(AuthorizeError::Timeout),
            Injected::Fail(AuthorizeError::Failed),
            Injected::NoResponse,
        ];
        let inputs = all_inputs();
        let (mut total, mut admitted, mut pending, mut refused) = (0, 0, 0, 0);
        let (mut leaked, mut missed, mut leaked_without_allow) = (0, 0, 0);
        for inj in outcomes {
            for op in OPS {
                for ap in &inputs {
                    total += 1;
                    let effects = Arc::new(AtomicUsize::new(0));
                    let host = FakeHostAuthorizer::always(inj);
                    let (a, r) = ids(4);
                    let f = run_admin_operation(&host, op, &a, &r, *ap, Counting(effects.clone()));
                    let got = poll_n(f, 16);
                    let applied = effects.load(Ordering::SeqCst);
                    // 試験側の神託。
                    let should = inj == ALLOW
                        && ap.human_session
                        && ap.recently_authenticated
                        && ap.human_confirmed
                        && (op != AdminOperation::Reinvite || ap.method.is_some());
                    match got {
                        None => pending += 1,
                        Some(Ok(_)) => admitted += 1,
                        Some(Err(_)) => refused += 1,
                    }
                    if applied > 0 && !should {
                        leaked += 1;
                    }
                    if applied > 0 && inj != ALLOW {
                        leaked_without_allow += 1;
                    }
                    if applied != usize::from(should) {
                        missed += usize::from(should);
                    }
                }
            }
        }
        assert_eq!(total, 1344);
        assert_eq!(leaked, 0, "許可に倒れた件数");
        assert_eq!(leaked_without_allow, 0);
        assert_eq!(missed, 0);
        assert_eq!(admitted, 27);
        assert_eq!(pending, 224);
        assert_eq!(refused, 1093);
    }
}
