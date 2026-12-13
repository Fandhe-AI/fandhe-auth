//! 承認画面の確認の手順の判定の契約（入力の型・結果の型・関数の形）。
//!
//! 役割: 承認・拒否に進めるかの判定を画面に持たせず、本体の判定の結果だけを画面が受ける（`UISF-14`。検討中）。
//! 正本は `DVUI-12`・`DVUI-13`・`DVUI-15`・`HAPR-3` で、ここは新しい条件を足さない。
//! 入力は `bool` と列挙だけで、自由文を判定に使わない（`HAPR-1`・`HAPR-9`）。時刻・乱数・I/O を読まない（`DPOL-1`・`LIB-3`）。
//!
//! 規則: 承認は「確認の明示・有効なセッション・このセッションの照会・最近の認証・保留中」、拒否は最近の認証を除く
//! 4 つが全部真のときだけ [`ConfirmationOutcome::ConditionsMet`]。1 つでも欠ければ拒否（fail-closed）。
//! 組込み先が判別できない状態は偽として渡す。欠けが 1 つのときの理由は対応する 1 つ。2 つ以上欠けたときの理由は未定。
//!
//! 作らないもの: 承認の証拠の型（結果は誰でも作れる列挙で、承認・権限の根拠にしない）。窓の判定と値、HTTP・状態コード・文言。
//! 判定と状態遷移の間に隙間があるため、遷移の側が保留中と照会者を原子的にもう一度確かめる（`DGRT-10`）。
//!
//! 状態: module 名・型の名前・置き場は仮称で人の確認待ち。決まるまで crate の外に出さない（`pub(crate)`）。
//! この型があることは `UISF-14` を満たしたことを意味しない（`ACPT-7`）。
//! TODO(#5844): 判定の実装。TODO(TASK-177): 照会の結び付け。TODO(TASK-238): 窓の判定。
//! TODO(#5839): 置き場と公開の人の確認（`D-2026-12-11-5` の (5)(c)）。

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

/// 判定の関数の形。実装は #5844。
pub(crate) type ConfirmationRule = fn(ConfirmationInput) -> ConfirmationOutcome;

#[cfg(test)]
mod tests {
    use super::*;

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
