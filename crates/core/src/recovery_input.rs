//! 復旧と招待の画面の入力欄の規則を、種類・画面の区分・判定で表す型（TASK-775 の 3/8）。
//!
//! 役割: 入力欄の種類ごとに、どの区分の画面に置いてよいかを表で持ち、判定関数で fail-closed に返す
//! （`UISF-16`・`UISF-17`。復旧コードの欄が運ぶ値の種類は `UISF-11`）。
//!
//! 境界: 入力欄の HTML・文言・属性・描画は組込み先の担当で、本体は持たない（`LIB-1`・`A-2026-10-30-11`）。
//! 本体が持つのは「どの種類の欄をどの区分の画面に置いてよいか」の判定の意味だけで、I/O・時刻・乱数を持たない（`DPOL-1`）。
//! `UISF-16`・`UISF-17` の置き場の予定は組込み先だが、受け先の記録までは今の行が有効（規則 1）。
//!
//! 規則の表（型と一致させる。試験が突き合わせる）:
//!
//! | 種類 | 置いてよい区分 | 運ぶ値の種類 | 根拠 |
//! |---|---|---|---|
//! | `RecoveryCode` | `Recovery` | `RecoverySecretKind::RecoveryCode` | `UISF-16`・`UISF-11` |
//! | `Contact` | `Other` | なし | `UISF-17` |
//!
//! `Ok` は「この規則が拒否しない」ことだけを表し、描画してよい・ほかの行の要求を満たす、とは読まない。
//! 連絡先の変更の画面の扱いは別の行が持つ。`UISF-15` に沿い、入力欄の種類は上の 2 つに固定され、
//! 鍵の復元・復号に当たる欄を持たない。
//!
//! 状態: 名前は仮称で、module 名は提案（人の確認待ち）。`UISF-15`〜`UISF-17` は検討中で、型を置いても
//! 行を満たしたことにはならない（`ACPT-7`）。

use crate::recovery_notice::RecoverySecretKind;

// 具体の画面から区分への対応と復旧の導線 0 件（UISF-16・UISF-17）は `recovery_screen` が持つ。
// 組込み先の wildcard の腕が置いてよい側に倒れないことは `tests/recovery_notice_contract.rs` が古い版の模型で確かめる（実際の組込み先のコードは確かめていない）。

/// 規則の対象になる入力欄の種類。値は持たない単位の列挙（`Display`・`From<&str>`・`FromStr`・`Default` は実装しない。`SECR-23`）。
///
/// # 組込み先への要求
///
/// `#[non_exhaustive]`（`LIB-22`）のため、組込み先の `match` は wildcard の腕が要る。
/// その腕で「置いてよい」側に倒さず、判定は [`Self::check_placement`] に任せる（`UISF-16`・`UISF-17`）。
/// ```compile_fail
/// use fandhe_auth_core::recovery_input::RecoveryInputField;
/// let _ = RecoveryInputField::from("x");
/// ```
/// ```compile_fail
/// use fandhe_auth_core::recovery_input::RecoveryInputField;
/// let _ = format!("{}", RecoveryInputField::RecoveryCode);
/// ```
/// ```compile_fail
/// use fandhe_auth_core::recovery_input::RecoveryInputField;
/// let _ = RecoveryInputField::default();
/// ```
/// ```compile_fail
/// use fandhe_auth_core::recovery_input::RecoveryInputField;
/// match RecoveryInputField::Contact {
///     RecoveryInputField::RecoveryCode => {}
///     RecoveryInputField::Contact => {}
/// }
/// ```
/// 上の `compile_fail` が import の誤りで落ちていないことの陽性対照。
/// ```
/// use fandhe_auth_core::recovery_input::{InputScreenClass, RecoveryInputField};
/// assert!(RecoveryInputField::RecoveryCode.check_placement(InputScreenClass::Recovery).is_ok());
/// assert_eq!(RecoveryInputField::ALL.len(), 2);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RecoveryInputField {
    /// 復旧コードを受け付ける欄（`UISF-16`）。
    RecoveryCode,
    /// 連絡先を新たに入力・変更する欄（`UISF-17`）。
    Contact,
}

/// 入力欄の規則が区別する画面の区分（`UISF-16`・`UISF-17` が名指すものだけ）。
/// 具体の画面から区分への対応は [`crate::recovery_screen::RecoveryScreen::input_class`]。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum InputScreenClass {
    /// 復旧の画面（全段）。
    Recovery,
    /// 登録の画面。
    Registration,
    /// 上の 2 つ以外の画面。
    Other,
}

/// 入力欄の種類ごとの属性。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct InputFieldRule {
    /// 置いてよい区分。ここに無い区分は拒否する。
    pub allowed_on: &'static [InputScreenClass],
    /// 運ぶ値の種類（`UISF-11`）。
    pub carries: Option<RecoverySecretKind>,
}

/// 置き場の違反の理由（値を含まない）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum InputFieldViolation {
    /// 復旧コードの欄が復旧の画面の外にある（`UISF-16`）。
    RecoveryCodeOutsideRecoveryScreen,
    /// 連絡先の欄が置けない区分にある（`UISF-17`）。
    ContactFieldNotAllowed,
}

impl RecoveryInputField {
    /// 種類の一覧。列挙子を足したら、ここと `rule` と試験の網羅の `match` を同じ変更で更新する。
    pub const ALL: [Self; 2] = [Self::RecoveryCode, Self::Contact];

    /// 種類の属性。wildcard の腕を置かないので、列挙子を足して属性を決めないとコンパイルで落ちる。
    pub const fn rule(self) -> InputFieldRule {
        match self {
            Self::RecoveryCode => InputFieldRule {
                allowed_on: &[InputScreenClass::Recovery],
                carries: Some(RecoverySecretKind::RecoveryCode),
            },
            Self::Contact => InputFieldRule {
                allowed_on: &[InputScreenClass::Other],
                carries: None,
            },
        }
    }

    /// 欄を `screen` に置いてよいか。`allowed_on` に無い区分は拒否する（fail-closed）。
    /// `Ok` は描画の許可ではない（上の module doc）。
    pub fn check_placement(self, screen: InputScreenClass) -> Result<(), InputFieldViolation> {
        if self.rule().allowed_on.contains(&screen) {
            return Ok(());
        }
        Err(self.violation())
    }

    /// 欄を置けないときの違反の理由。wildcard の腕を置かない。
    pub(crate) const fn violation(self) -> InputFieldViolation {
        match self {
            Self::RecoveryCode => InputFieldViolation::RecoveryCodeOutsideRecoveryScreen,
            Self::Contact => InputFieldViolation::ContactFieldNotAllowed,
        }
    }
}

// 値を運ぶ形になれば型が大きくなるので、コンパイル時に落とす。
const _: () = assert!(core::mem::size_of::<RecoveryInputField>() <= 1);

#[cfg(test)]
mod tests {
    use super::*;

    const SCREENS: [InputScreenClass; 3] = [
        InputScreenClass::Recovery,
        InputScreenClass::Registration,
        InputScreenClass::Other,
    ];

    // 網羅の match の番号で、ALL が重複なく全列挙子を覆うことを確かめる。
    #[test]
    fn input_field_all_matches_exhaustive_variants() {
        const fn ordinal(f: RecoveryInputField) -> usize {
            match f {
                RecoveryInputField::RecoveryCode => 0,
                RecoveryInputField::Contact => 1,
            }
        }
        const COUNT: usize = ordinal(RecoveryInputField::Contact) + 1;
        assert_eq!(RecoveryInputField::ALL.len(), COUNT);
        let mut seen = [false; COUNT];
        for f in RecoveryInputField::ALL {
            let o = ordinal(f);
            assert!(o < COUNT && !seen[o]);
            seen[o] = true;
        }
        assert!(seen.iter().all(|s| *s));
    }

    // 網羅の match の番号で、SCREENS が重複なく全列挙子を覆うことを確かめる。
    #[test]
    fn screens_cover_all_input_screen_class_variants() {
        const fn ordinal(s: InputScreenClass) -> usize {
            match s {
                InputScreenClass::Recovery => 0,
                InputScreenClass::Registration => 1,
                InputScreenClass::Other => 2,
            }
        }
        const COUNT: usize = ordinal(InputScreenClass::Other) + 1;
        assert_eq!(SCREENS.len(), COUNT);
        let mut seen = [false; COUNT];
        for s in SCREENS {
            let o = ordinal(s);
            assert!(o < COUNT && !seen[o]);
            seen[o] = true;
        }
        assert!(seen.iter().all(|s| *s));
    }

    // 表の期待を試験内の網羅の match で持ち、rule・check_placement と全組み合わせで一致させる。
    #[test]
    fn input_rule_table_matches_type() {
        fn expected(f: RecoveryInputField, s: InputScreenClass) -> bool {
            match (f, s) {
                (RecoveryInputField::RecoveryCode, InputScreenClass::Recovery) => true,
                (RecoveryInputField::RecoveryCode, InputScreenClass::Registration) => false,
                (RecoveryInputField::RecoveryCode, InputScreenClass::Other) => false,
                (RecoveryInputField::Contact, InputScreenClass::Recovery) => false,
                (RecoveryInputField::Contact, InputScreenClass::Registration) => false,
                (RecoveryInputField::Contact, InputScreenClass::Other) => true,
            }
        }
        for f in RecoveryInputField::ALL {
            for s in SCREENS {
                assert_eq!(f.check_placement(s).is_ok(), expected(f, s), "{f:?} {s:?}");
                assert_eq!(f.rule().allowed_on.contains(&s), expected(f, s));
            }
        }
    }

    // UISF-16: 前提=復旧コードの欄、操作=区分ごとの判定、期待=復旧の画面だけ Ok
    #[test]
    fn uisf_16_recovery_code_only_on_recovery_screen() {
        let f = RecoveryInputField::RecoveryCode;
        assert_eq!(f.check_placement(InputScreenClass::Recovery), Ok(()));
        for s in [InputScreenClass::Registration, InputScreenClass::Other] {
            assert_eq!(
                f.check_placement(s),
                Err(InputFieldViolation::RecoveryCodeOutsideRecoveryScreen)
            );
        }
    }

    // UISF-17: 前提=連絡先の欄、操作=判定、期待=登録の画面と復旧の画面で拒否
    #[test]
    fn uisf_17_contact_not_on_registration_or_recovery() {
        for s in [InputScreenClass::Registration, InputScreenClass::Recovery] {
            assert_eq!(
                RecoveryInputField::Contact.check_placement(s),
                Err(InputFieldViolation::ContactFieldNotAllowed)
            );
        }
    }

    // UISF-11: 復旧コードの欄は復旧コードの種類を運び、連絡先は 4 種のどれも運ばない。
    #[test]
    fn uisf_11_recovery_code_field_carries_recovery_code_kind() {
        assert_eq!(
            RecoveryInputField::RecoveryCode.rule().carries,
            Some(RecoverySecretKind::RecoveryCode)
        );
        assert_eq!(RecoveryInputField::Contact.rule().carries, None);
    }

    // UISF-15: 本体のこのファイルに、鍵の保管庫に当たる語が 0 件（語は組み立てて照合する）。
    #[test]
    fn uisf_15_no_key_store_term_in_module() {
        let term = concat!("va", "ult");
        let src = include_str!("recovery_input.rs").to_ascii_lowercase();
        // 試験自身の組み立て（`"va", "ult"`）は連結されていないので数えない。
        assert_eq!(src.matches(term).count(), 0);
    }

    #[test]
    fn allowed_on_is_non_empty_and_unique() {
        for f in RecoveryInputField::ALL {
            let a = f.rule().allowed_on;
            assert!(!a.is_empty());
            for (i, x) in a.iter().enumerate() {
                assert!(!a[i + 1..].contains(x));
            }
        }
    }
}
