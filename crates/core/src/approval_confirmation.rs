//! 承認画面の確認の手順の判定（入力の型・結果の型・関数の形と、その判定）。
//!
//! 役割: 承認・拒否に進めるかの判定を画面に持たせず、本体の判定の結果だけを画面が受ける（`UISF-14`。検討中）。
//! 正本は `DVUI-12`・`DVUI-13`・`DVUI-15`・`HAPR-3` で、ここは新しい条件を足さない。
//! 入力は `bool` と列挙だけで、自由文を判定に使わない（`HAPR-1`・`HAPR-9`）。時刻・乱数・I/O を読まない（`DPOL-1`・`LIB-3`）。
//!
//! 規則: 承認は「確認の明示・有効なセッション・このセッションの照会・最近の認証・保留中」、拒否は最近の認証を除く
//! 4 つが全部真のときだけ [`ConfirmationOutcome::ConditionsMet`]。1 つでも欠ければ拒否（fail-closed）。
//! 組込み先が判別できない状態は偽として渡す。欠けが 1 つのときの理由は対応する 1 つ。
//! 2 つ以上欠けたときは [`judge_confirmation`] の順で 1 つ返す（暫定・提案。呼び出し元は順に依存しない）。
//!
//! 契約テスト（別実装・確認を省いた変異を同じ検査に通す）は `tests/contract_tests.rs`（`TASK-776`）。
//!
//! 作らないもの: 承認の証拠の型（結果は誰でも作れる列挙で、承認・権限の根拠にしない）。窓の判定と値、HTTP・状態コード・文言。
//! 判定と状態遷移の間に隙間があるため、遷移の側が保留中と照会者を原子的にもう一度確かめる（`DGRT-10`）。
//!
//! 状態: module 名・型の名前・置き場は仮称で人の確認待ち。決まるまで crate の外に出さない（`pub(crate)`）。
//! この型があることは `UISF-14` を満たしたことを意味しない（`ACPT-7`）。
//! TODO(TASK-177): 照会の結び付け。TODO(TASK-238): 窓の判定。
//! TODO(#5839): 置き場と公開、2 つ以上欠けたときの理由の順の人の確認（`D-2026-12-11-5` の (5)(c)）。

/// 本人が画面で選んだ操作（`DVUI-10`・`DVUI-11`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConfirmationAction {
    Approve,
    Deny,
}

/// 確認の方法。本人の画面の操作だけ（`DVUI-10`。`UISF-38` の別表示は `approval_summary` が持ち、ここでは引くのは期待の「画面操作だけで成立」の向きだけ。1 値の読みは提案）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConfirmationMethod {
    OwnScreenOperation,
}

/// 判定の入力。欄は `bool` と列挙だけ（`HAPR-9`）。`Default` を置かず、全欄を書かせる。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ConfirmationInput {
    pub(crate) action: ConfirmationAction,
    pub(crate) method: ConfirmationMethod,
    /// 本人が操作で確認を明示した。
    pub(crate) human_confirmed: bool,
    /// 有効な本人の認証セッションである（`HAPR-3`）。
    pub(crate) session_valid: bool,
    /// このセッションが最後の照会者である（`DVUI-12`・`DVUI-15`）。再認証の前の照会は偽（`DVUI-13`）。
    pub(crate) viewed_by_this_session: bool,
    /// 最近の認証の窓の内である（`DVUI-13`）。窓の判定と値は持たない。
    pub(crate) recently_authenticated: bool,
    /// 要求が保留中である（`HAPR-3`・`DGRT-10`）。
    pub(crate) pending: bool,
}

/// 判定の結果。承認の証拠ではない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub(crate) enum ConfirmationOutcome {
    ConditionsMet,
    Refused(ConfirmationRefusal),
}

/// 拒否の理由。欠けた条件に 1 対 1 で対応する。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConfirmationRefusal {
    NotConfirmed,
    SessionInvalid,
    NotViewed,
    ReauthRequired,
    NotPending,
}

/// 判定の関数の形。実装は [`judge_confirmation`]。
pub(crate) type ConfirmationRule = fn(ConfirmationInput) -> ConfirmationOutcome;

/// 確認の手順を判定する。必要な条件が全部真のときだけ `ConditionsMet`（`HAPR-3`・`DVUI-12`・`DVUI-13`）。
///
/// - 結果は承認の証拠ではない。遷移の側が保留中と照会者を原子的に確かめ直す（`DGRT-10`）。
/// - 2 つ以上欠けたときの理由の順（セッション・最近の認証・照会・保留中・確認の明示）は暫定で、呼び出し元は依存しない。
/// - 拒否は最近の認証を要らない。時刻・乱数・I/O を読まない（`DPOL-1`・`LIB-3`）。
pub(crate) const fn judge_confirmation(input: ConfirmationInput) -> ConfirmationOutcome {
    // `..` を使わない。欄や方法が増えたらここがコンパイルで落ちる（HAPR-3・HAPR-9）。
    let ConfirmationInput {
        action,
        method,
        human_confirmed,
        session_valid,
        viewed_by_this_session,
        recently_authenticated,
        pending,
    } = input;
    match method {
        ConfirmationMethod::OwnScreenOperation => {}
    }
    let recent_auth_met = match action {
        ConfirmationAction::Approve => recently_authenticated,
        ConfirmationAction::Deny => true,
    };
    if !session_valid {
        return ConfirmationOutcome::Refused(ConfirmationRefusal::SessionInvalid);
    }
    if !recent_auth_met {
        return ConfirmationOutcome::Refused(ConfirmationRefusal::ReauthRequired);
    }
    if !viewed_by_this_session {
        return ConfirmationOutcome::Refused(ConfirmationRefusal::NotViewed);
    }
    if !pending {
        return ConfirmationOutcome::Refused(ConfirmationRefusal::NotPending);
    }
    if !human_confirmed {
        return ConfirmationOutcome::Refused(ConfirmationRefusal::NotConfirmed);
    }
    ConfirmationOutcome::ConditionsMet
}

#[cfg(test)]
mod tests {
    use super::*;

    mod contract_tests;
    mod guidance_values_tests;
    mod reuse_tests;

    fn assert_copy<T: Copy + 'static>() {}

    /// HAPR-9: 欄は bool と列挙だけ。足す・型を変えるとここがコンパイルで落ちる。
    #[test]
    fn input_fields_are_bool_and_enums_only() {
        let input = ConfirmationInput {
            action: ConfirmationAction::Deny,
            method: ConfirmationMethod::OwnScreenOperation,
            human_confirmed: false,
            session_valid: false,
            viewed_by_this_session: false,
            recently_authenticated: false,
            pending: false,
        };
        let ConfirmationInput {
            action,
            method,
            human_confirmed,
            session_valid,
            viewed_by_this_session,
            recently_authenticated,
            pending,
        } = input;
        let _: ConfirmationAction = action;
        let _: ConfirmationMethod = method;
        let _: [bool; 5] = [
            human_confirmed,
            session_valid,
            viewed_by_this_session,
            recently_authenticated,
            pending,
        ];
    }

    /// HAPR-9: 文字列を運べる型は入らない（`String` を包んだ列挙も落ちる）。
    #[test]
    fn contract_types_are_copy_and_static() {
        assert_copy::<ConfirmationInput>();
        assert_copy::<ConfirmationMethod>();
        assert_copy::<ConfirmationAction>();
        assert_copy::<ConfirmationOutcome>();
        assert_copy::<ConfirmationRefusal>();
    }

    /// HAPR-3: 列挙子を wildcard なしで列挙し、承認者の種別などが足されたら気づく。
    #[test]
    fn enums_are_exhaustive_and_closed() {
        let count = |a: ConfirmationAction| match a {
            ConfirmationAction::Approve | ConfirmationAction::Deny => 2,
        };
        assert_eq!(count(ConfirmationAction::Approve), 2);
        let method = |m: ConfirmationMethod| match m {
            ConfirmationMethod::OwnScreenOperation => 1,
        };
        assert_eq!(method(ConfirmationMethod::OwnScreenOperation), 1);
        let reasons = [
            ConfirmationRefusal::NotConfirmed,
            ConfirmationRefusal::SessionInvalid,
            ConfirmationRefusal::NotViewed,
            ConfirmationRefusal::ReauthRequired,
            ConfirmationRefusal::NotPending,
        ];
        for r in reasons {
            match r {
                ConfirmationRefusal::NotConfirmed
                | ConfirmationRefusal::SessionInvalid
                | ConfirmationRefusal::NotViewed
                | ConfirmationRefusal::ReauthRequired
                | ConfirmationRefusal::NotPending => {}
            }
        }
        assert_eq!(reasons.len(), 5);
    }

    const _: ConfirmationRule = judge_confirmation;
    // DPOL-1・DPOL-3: 判定は const fn（時刻・乱数・I/O を読まない）。
    const _: ConfirmationOutcome = judge_confirmation(ConfirmationInput {
        action: ConfirmationAction::Deny,
        method: ConfirmationMethod::OwnScreenOperation,
        human_confirmed: false,
        session_valid: false,
        viewed_by_this_session: false,
        recently_authenticated: false,
        pending: false,
    });

    fn input(action: ConfirmationAction, f: [bool; 5]) -> ConfirmationInput {
        ConfirmationInput {
            action,
            method: ConfirmationMethod::OwnScreenOperation,
            human_confirmed: f[0],
            session_valid: f[1],
            viewed_by_this_session: f[2],
            recently_authenticated: f[3],
            pending: f[4],
        }
    }

    fn all_flags() -> impl Iterator<Item = [bool; 5]> {
        (0..32u8).map(|n| [n & 1 != 0, n & 2 != 0, n & 4 != 0, n & 8 != 0, n & 16 != 0])
    }

    /// UISF-14・HAPR-3: 全 64 通り。必要な条件が全部真のときだけ ConditionsMet。
    #[test]
    fn conditions_met_only_when_all_required_true() {
        let (mut approve_ok, mut deny_ok) = (0, 0);
        for f in all_flags() {
            let [confirmed, session, viewed, recent, pending] = f;
            let approve_required = [confirmed, session, viewed, recent, pending];
            let deny_required = [confirmed, session, viewed, pending];
            let a = judge_confirmation(input(ConfirmationAction::Approve, f));
            assert_eq!(
                a == ConfirmationOutcome::ConditionsMet,
                approve_required.iter().all(|b| *b)
            );
            let d = judge_confirmation(input(ConfirmationAction::Deny, f));
            assert_eq!(
                d == ConfirmationOutcome::ConditionsMet,
                deny_required.iter().all(|b| *b)
            );
            approve_ok += usize::from(a == ConfirmationOutcome::ConditionsMet);
            deny_ok += usize::from(d == ConfirmationOutcome::ConditionsMet);
        }
        assert_eq!((approve_ok, deny_ok), (1, 2));
    }

    /// HAPR-3・DVUI-12: 欠けが 1 つのときは対応する理由。
    #[test]
    fn single_missing_condition_maps_to_its_reason() {
        use ConfirmationRefusal as R;
        // [human_confirmed, session_valid, viewed, recent, pending]
        let approve = [
            ([false, true, true, true, true], R::NotConfirmed),
            ([true, false, true, true, true], R::SessionInvalid),
            ([true, true, false, true, true], R::NotViewed),
            ([true, true, true, false, true], R::ReauthRequired),
            ([true, true, true, true, false], R::NotPending),
        ];
        for (f, r) in approve {
            assert_eq!(
                judge_confirmation(input(ConfirmationAction::Approve, f)),
                ConfirmationOutcome::Refused(r)
            );
        }
        let deny = [
            ([false, true, true, false, true], R::NotConfirmed),
            ([true, false, true, false, true], R::SessionInvalid),
            ([true, true, false, false, true], R::NotViewed),
            ([true, true, true, false, false], R::NotPending),
        ];
        for (f, r) in deny {
            assert_eq!(
                judge_confirmation(input(ConfirmationAction::Deny, f)),
                ConfirmationOutcome::Refused(r)
            );
        }
    }

    /// DVUI-16: 2 つ以上欠けたら必ず拒否。セッション無効が最優先。
    #[test]
    fn multiple_missing_is_refused_and_session_first() {
        for f in all_flags() {
            for action in [ConfirmationAction::Approve, ConfirmationAction::Deny] {
                let out = judge_confirmation(input(action, f));
                if !f[1] {
                    assert_eq!(
                        out,
                        ConfirmationOutcome::Refused(ConfirmationRefusal::SessionInvalid)
                    );
                }
            }
        }
    }

    /// 拒否は最近の認証を要らず、ReauthRequired を返さない。
    #[test]
    fn deny_never_requires_reauth() {
        let ok = [true, true, true, false, true];
        assert_eq!(
            judge_confirmation(input(ConfirmationAction::Deny, ok)),
            ConfirmationOutcome::ConditionsMet
        );
        for f in all_flags() {
            assert_ne!(
                judge_confirmation(input(ConfirmationAction::Deny, f)),
                ConfirmationOutcome::Refused(ConfirmationRefusal::ReauthRequired)
            );
        }
    }

    /// DVUI-12・DVUI-15: 照会していなければ、他が全部真でも拒否。
    #[test]
    fn not_viewed_is_refused_for_both_actions() {
        for action in [ConfirmationAction::Approve, ConfirmationAction::Deny] {
            assert_eq!(
                judge_confirmation(input(action, [true, true, false, true, true])),
                ConfirmationOutcome::Refused(ConfirmationRefusal::NotViewed)
            );
        }
    }

    /// DVUI-13・SESS-47: 古い認証 -> 再認証後で再照会前 -> 再照会後。
    #[test]
    fn reauth_then_requery_flow() {
        let a = ConfirmationAction::Approve;
        assert_eq!(
            judge_confirmation(input(a, [true, true, true, false, true])),
            ConfirmationOutcome::Refused(ConfirmationRefusal::ReauthRequired)
        );
        assert_eq!(
            judge_confirmation(input(a, [true, true, false, true, true])),
            ConfirmationOutcome::Refused(ConfirmationRefusal::NotViewed)
        );
        assert_eq!(
            judge_confirmation(input(a, [true, true, true, true, true])),
            ConfirmationOutcome::ConditionsMet
        );
    }

    /// HAPR-1・HAPR-3: 確認の明示が無ければ全部拒否。
    #[test]
    fn no_explicit_confirmation_is_always_refused() {
        for f in all_flags().filter(|f| !f[0]) {
            for action in [ConfirmationAction::Approve, ConfirmationAction::Deny] {
                assert_ne!(
                    judge_confirmation(input(action, f)),
                    ConfirmationOutcome::ConditionsMet
                );
            }
        }
    }

    /// UISF-14: 関数の形に、試験の中だけの常に拒む関数を代入できる。
    #[test]
    fn rule_shape_accepts_a_function() {
        fn refuse_all(_: ConfirmationInput) -> ConfirmationOutcome {
            ConfirmationOutcome::Refused(ConfirmationRefusal::NotConfirmed)
        }
        let rule: ConfirmationRule = refuse_all;
        let out = rule(ConfirmationInput {
            action: ConfirmationAction::Approve,
            method: ConfirmationMethod::OwnScreenOperation,
            human_confirmed: true,
            session_valid: true,
            viewed_by_this_session: true,
            recently_authenticated: true,
            pending: true,
        });
        assert_eq!(
            out,
            ConfirmationOutcome::Refused(ConfirmationRefusal::NotConfirmed)
        );
        assert_ne!(out, ConfirmationOutcome::ConditionsMet);
    }
}
