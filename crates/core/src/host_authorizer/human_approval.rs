//! 人の承認を前提とする管理操作の判定（TASK-725 3/6。HOST-16・HAPR-1・HAPR-9）。
//!
//! 組込み先の認可の印 [`HostAuthorized`] を先に要求し、そのうえで人の承認の条件を本体が判定する。
//! 認可の `Allow` は人の承認を代えない。入力は `bool` と方法の列挙だけで、自由文を判定に使わない。
//! 印を受ける口 [`judge_human_approval`] と、`bool` と列挙だけを受ける `judge_conditions` に分ける（HAPR-9）。
//! 時刻・乱数・I/O を読まない（`DPOL-1`・`LIB-3`）。窓の判定と値は持たない（TODO(TASK-238)）。
//!
//! 作らないもの: 承認の証拠の型（結果は誰でも読める列挙で、承認・権限の根拠にしない）。再開・削除を含む 6 操作の関門は `admin_operation`、
//! 復旧・再招待の発行（TODO(TASK-263)）、資格情報の種別（TODO(TASK-457)・TODO(TASK-781)）。拒否の監査は `audit`。
//! 状態: 名前・置き場は仮称で人の確認待ち（`D-2026-12-11-5` の (5)(c)。`ACPT-7`）。決まるまで `pub(crate)`。

use super::{AdminAction, HostAuthorized};

/// 確認の方法（`HAPR-10`）。対面・電話・ビデオ通話の 3 つに閉じ、「その他」も自由文も無い。
///
/// `#[non_exhaustive]` を付けず、列挙子の追加を網羅 `match` のコンパイルで気づかせる。
/// `Default` と文字列からの変換は置かない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HumanConfirmationMethod {
    InPerson,
    Phone,
    VideoCall,
}

/// 判定の入力。`Default` を置かず、全欄を書かせる。組込み先が判別できない状態は偽（欄なしは `None`）で渡す。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HumanApprovalInput {
    /// 有効な本人の認証セッションである。他の資格情報・種別を判別できないときは偽。
    pub(crate) human_session: bool,
    /// 最近の認証の窓の内である。窓の判定と値は持たない。
    pub(crate) recently_authenticated: bool,
    /// 人が確認を明示した。
    pub(crate) human_confirmed: bool,
    /// 確認の方法。
    pub(crate) method: Option<HumanConfirmationMethod>,
}

/// 判定の結果。承認の証拠ではない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub(crate) enum HumanApprovalOutcome {
    ConditionsMet,
    Refused(HumanApprovalRefusal),
}

/// 拒否の理由。欠けた条件に 1 対 1 で対応し、外向きには出さない（`HOST-15`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HumanApprovalRefusal {
    NotHumanSession,
    ReauthRequired,
    NotConfirmed,
    MethodMissing,
}

/// 認可済みの操作が人の承認の条件を満たすかを判定する。全部真のときだけ `ConditionsMet`（fail-closed）。
///
/// - 結果は承認の証拠ではない。状態を変える側が保留中かなどを原子的に確かめ直す。
/// - 渡された `bool` が事実かは本体で確かめられない。種別の契約は `TASK-781`・`TASK-457` の担当。
/// - 2 つ以上欠けたときは最初に当たった 1 つを残す（`D-2026-12-22-7` の (3)(n)）。順（本人のセッション・再認証・確認・方法）は
///   仮で、人の確認待ち。呼び出し元の判断には使わない。方法を求める操作は提案。
pub(crate) fn judge_human_approval(
    mark: &HostAuthorized<'_>,
    input: HumanApprovalInput,
) -> HumanApprovalOutcome {
    judge_conditions(mark.action(), input)
}

/// 条件の判定。引数は操作・`bool`・方法の列挙だけで、文字列を受けない（HAPR-9）。
///
/// 印を経ない呼び出しを作らないため module 内に閉じる（HOST-16）。
const fn judge_conditions(action: AdminAction, input: HumanApprovalInput) -> HumanApprovalOutcome {
    // `..` を使わない。欄が増えたらここがコンパイルで落ちる（HAPR-9）。
    let HumanApprovalInput {
        human_session,
        recently_authenticated,
        human_confirmed,
        method,
    } = input;
    // 識別子は読まず、操作だけを見る（HAPR-9）。wildcard を使わず、操作の追加時に見直しを強いる。
    let method_required = match action {
        AdminAction::Reinvite => true,
        AdminAction::Invite
        | AdminAction::InviteAdministrator
        | AdminAction::Suspend
        | AdminAction::Resume
        | AdminAction::Delete
        | AdminAction::IssueApiKey
        | AdminAction::RevokeApiKey
        | AdminAction::DelegateApiKeyScope
        | AdminAction::RevokeInvitation
        | AdminAction::ListInvitations
        | AdminAction::DeleteOwnPrincipal => false,
    };
    // 方法の種類は可否を変えない。
    let method_met = match method {
        Some(HumanConfirmationMethod::InPerson)
        | Some(HumanConfirmationMethod::Phone)
        | Some(HumanConfirmationMethod::VideoCall) => true,
        None => !method_required,
    };
    if !human_session {
        return HumanApprovalOutcome::Refused(HumanApprovalRefusal::NotHumanSession);
    }
    if !recently_authenticated {
        return HumanApprovalOutcome::Refused(HumanApprovalRefusal::ReauthRequired);
    }
    if !human_confirmed {
        return HumanApprovalOutcome::Refused(HumanApprovalRefusal::NotConfirmed);
    }
    if !method_met {
        return HumanApprovalOutcome::Refused(HumanApprovalRefusal::MethodMissing);
    }
    HumanApprovalOutcome::ConditionsMet
}

#[cfg(test)]
mod tests {
    use super::super::{
        ActorId, AuthorizeError, Decision, HostAuthorizer, ResourceId, authorize_admin_action,
    };
    use super::*;
    use core::future::Future;
    use core::pin::pin;
    use core::task::{Context, Poll, Waker};

    struct AlwaysAllow;

    impl HostAuthorizer for AlwaysAllow {
        async fn authorize(
            &self,
            _: &ActorId,
            _: AdminAction,
            _: &ResourceId,
        ) -> Result<Decision, AuthorizeError> {
            Ok(Decision::Allow)
        }
    }

    fn run<T>(f: impl Future<Output = T>) -> T {
        let mut f = pin!(f);
        let mut cx = Context::from_waker(Waker::noop());
        match f.as_mut().poll(&mut cx) {
            Poll::Ready(v) => v,
            Poll::Pending => panic!("not ready"),
        }
    }

    macro_rules! assert_not_impl {
        ($t:ty: $($bound:tt)+) => {
            const _: fn() = || {
                trait AmbiguousIfImpl<A> {
                    fn some_item() {}
                }
                impl<T: ?Sized> AmbiguousIfImpl<()> for T {}
                impl<T: ?Sized + $($bound)+> AmbiguousIfImpl<u8> for T {}
                let _ = <$t as AmbiguousIfImpl<_>>::some_item;
            };
        };
    }

    assert_not_impl!(HumanApprovalOutcome: Default);
    assert_not_impl!(HumanApprovalOutcome: From<bool>);
    assert_not_impl!(HumanApprovalOutcome: From<Decision>);
    assert_not_impl!(HumanApprovalInput: Default);

    const ACTIONS: [AdminAction; 12] = [
        AdminAction::Invite,
        AdminAction::Reinvite,
        AdminAction::Suspend,
        AdminAction::IssueApiKey,
        AdminAction::RevokeApiKey,
        AdminAction::Resume,
        AdminAction::Delete,
        AdminAction::DelegateApiKeyScope,
        AdminAction::InviteAdministrator,
        AdminAction::RevokeInvitation,
        AdminAction::ListInvitations,
        AdminAction::DeleteOwnPrincipal,
    ];
    const METHODS: [Option<HumanConfirmationMethod>; 4] = [
        None,
        Some(HumanConfirmationMethod::InPerson),
        Some(HumanConfirmationMethod::Phone),
        Some(HumanConfirmationMethod::VideoCall),
    ];

    fn judge_with(
        action: AdminAction,
        actor: &str,
        resource: &str,
        input: HumanApprovalInput,
    ) -> HumanApprovalOutcome {
        let a = ActorId::new(actor).unwrap();
        let r = ResourceId::new(resource).unwrap();
        let mark = run(authorize_admin_action(&AlwaysAllow, &a, action, &r)).unwrap();
        judge_human_approval(&mark, input)
    }

    fn judge(action: AdminAction, input: HumanApprovalInput) -> HumanApprovalOutcome {
        judge_with(action, "actor-1", "res-1", input)
    }

    fn input(s: bool, r: bool, c: bool, m: Option<HumanConfirmationMethod>) -> HumanApprovalInput {
        HumanApprovalInput {
            human_session: s,
            recently_authenticated: r,
            human_confirmed: c,
            method: m,
        }
    }

    /// 試験側の独立した期待。
    fn expected(action: AdminAction, i: HumanApprovalInput) -> bool {
        let need_method = matches!(action, AdminAction::Reinvite);
        i.human_session
            && i.recently_authenticated
            && i.human_confirmed
            && (!need_method || i.method.is_some())
    }

    fn all_inputs() -> Vec<HumanApprovalInput> {
        let mut v = Vec::new();
        for bits in 0..8u8 {
            for m in METHODS {
                v.push(input(bits & 1 != 0, bits & 2 != 0, bits & 4 != 0, m));
            }
        }
        v
    }

    fn met(o: HumanApprovalOutcome) -> bool {
        matches!(o, HumanApprovalOutcome::ConditionsMet)
    }

    #[test]
    fn host_16_allow_alone_never_passes() {
        for action in ACTIONS {
            for m in METHODS {
                assert!(!met(judge(action, input(false, false, false, m))));
            }
        }
    }

    #[test]
    fn host_16_exhaustive_table() {
        let mut passed = 0;
        for action in ACTIONS {
            for i in all_inputs() {
                let got = met(judge(action, i));
                assert_eq!(got, expected(action, i), "{action:?} {i:?}");
                passed += usize::from(got);
            }
        }
        // 再招待 3、ほか 11 操作が各 4。
        assert_eq!(passed, 47);
    }

    #[test]
    fn host_16_non_human_subject_never_passes() {
        for action in ACTIONS {
            for i in all_inputs().into_iter().filter(|i| !i.human_session) {
                assert!(!met(judge(action, i)));
            }
        }
    }

    #[test]
    fn hapr_9_unconfirmed_or_stale_auth_never_passes() {
        for action in ACTIONS {
            for i in all_inputs() {
                if !i.human_confirmed || !i.recently_authenticated {
                    assert!(!met(judge(action, i)));
                }
            }
        }
    }

    #[test]
    fn single_missing_condition_returns_matching_reason() {
        let m = Some(HumanConfirmationMethod::InPerson);
        let cases = [
            (
                input(false, true, true, m),
                HumanApprovalRefusal::NotHumanSession,
            ),
            (
                input(true, false, true, m),
                HumanApprovalRefusal::ReauthRequired,
            ),
            (
                input(true, true, false, m),
                HumanApprovalRefusal::NotConfirmed,
            ),
            (
                input(true, true, true, None),
                HumanApprovalRefusal::MethodMissing,
            ),
        ];
        for (i, want) in cases {
            assert_eq!(
                judge(AdminAction::Reinvite, i),
                HumanApprovalOutcome::Refused(want)
            );
        }
    }

    #[test]
    fn hapr_9_identifiers_and_method_kind_do_not_change_outcome() {
        for action in ACTIONS {
            for i in all_inputs() {
                let base = judge(action, i);
                assert_eq!(base, judge_with(action, "other-actor", "other-res", i));
                let swapped = HumanApprovalInput {
                    method: i.method.map(|_| HumanConfirmationMethod::VideoCall),
                    ..i
                };
                assert_eq!(met(base), met(judge(action, swapped)));
            }
        }
    }

    // HAPR-9: 判定の引数の型を固定し、const 文脈で評価できる（時刻・乱数・I/O を読まない。DPOL-1）。
    const _: fn(AdminAction, HumanApprovalInput) -> HumanApprovalOutcome = judge_conditions;
    const CONST_EVAL: HumanApprovalOutcome = judge_conditions(
        AdminAction::Invite,
        HumanApprovalInput {
            human_session: true,
            recently_authenticated: true,
            human_confirmed: true,
            method: None,
        },
    );

    assert_not_impl!(HumanConfirmationMethod: Default);
    assert_not_impl!(HumanConfirmationMethod: From<String>);
    assert_not_impl!(HumanConfirmationMethod: From<&'static str>);
    assert_not_impl!(HumanConfirmationMethod: core::str::FromStr);

    #[test]
    fn hapr_9_input_has_only_bools_and_method_enum() {
        let HumanApprovalInput {
            human_session,
            recently_authenticated,
            human_confirmed,
            method,
        } = input(true, false, true, None);
        let _: [bool; 3] = [human_session, recently_authenticated, human_confirmed];
        let _: Option<HumanConfirmationMethod> = method;
        assert!(met(CONST_EVAL));
    }

    #[test]
    fn host_16_mark_entry_matches_pure_judgement() {
        for action in ACTIONS {
            for i in all_inputs() {
                assert_eq!(judge(action, i), judge_conditions(action, i));
            }
        }
    }

    #[test]
    fn all_conditions_met_passes_for_every_action() {
        let m = Some(HumanConfirmationMethod::Phone);
        for action in ACTIONS {
            assert!(met(judge(action, input(true, true, true, m))));
        }
    }

    #[test]
    fn input_is_copy_static_and_enums_are_exhaustive() {
        fn assert_copy<T: Copy + 'static>() {}
        assert_copy::<HumanApprovalInput>();
        assert_copy::<HumanApprovalOutcome>();
        assert_copy::<AdminAction>();
        assert_copy::<HumanConfirmationMethod>();
        // 列挙子が増えたらここがコンパイルで落ちる。
        for m in METHODS.into_iter().flatten() {
            match m {
                HumanConfirmationMethod::InPerson
                | HumanConfirmationMethod::Phone
                | HumanConfirmationMethod::VideoCall => {}
            }
        }
        for r in [
            HumanApprovalRefusal::NotHumanSession,
            HumanApprovalRefusal::ReauthRequired,
            HumanApprovalRefusal::NotConfirmed,
            HumanApprovalRefusal::MethodMissing,
        ] {
            match r {
                HumanApprovalRefusal::NotHumanSession
                | HumanApprovalRefusal::ReauthRequired
                | HumanApprovalRefusal::NotConfirmed
                | HumanApprovalRefusal::MethodMissing => {}
            }
        }
    }
}
