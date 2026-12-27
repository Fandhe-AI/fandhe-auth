//! 復旧と招待の画面の列挙と、画面ごとの入力欄の区分・出すべき注記を表す型（TASK-775 の 5/8）。
//!
//! 役割: どの具体の画面が復旧・招待の画面かを列挙し、画面ごとに入力欄の区分（[`InputScreenClass`]）・置いてよい欄・
//! 出すべき注記（`UISF-15` の判定の部分）を持つ。復旧の導線は [`RecoveryPath`] の 3 つに固定する（`UISF-16`・`UISF-17`）。
//!
//! 境界: 描画・文言・経路の文字列・導線の表示は組込み先の担当で、本体は持たない（`LIB-1`・`A-2026-10-30-11`）。
//! I/O・時刻・乱数を持たない（`DPOL-1`）。`UISF-15`〜`UISF-17` の置き場の予定は組込み先だが、受け先の記録までは今の行が有効（規則 1）。
//!
//! 画面の規則表（型と一致させる。試験が突き合わせる。区分・欄・注記は `{:?}` の表記）:
//!
//! | 画面 | 区分 | 置いてよい欄 | 注記 | 根拠 |
//! |---|---|---|---|---|
//! | `RecoveryScreen::RecoveryCodeEntry` | Recovery | [RecoveryCode] | [VaultKeyNotRestored] | `UISF-15`・`UISF-16`・`IRUI-15` |
//! | `RecoveryScreen::RecoverySessionPasskeyRegistration` | Recovery | [] | [VaultKeyNotRestored] | `UISF-15`・`IRUI-16` |
//! | `RecoveryScreen::RecoveryComplete` | Recovery | [] | [VaultKeyNotRestored] | `UISF-15`・`IRUI-17` |
//! | `RecoveryScreen::ReinviteReceive` | Registration | [] | [VaultKeyNotRestored] | `UISF-15`・`UISF-17`・`IRUI-19` |
//! | `RecoveryScreen::InviteRegistration` | Registration | [] | [] | `UISF-17`・`IRUI-6` |
//!
//! 復旧の導線の表（`UISF-16` の 3 つだけ。連絡先・メールのリンク・外部 IdP・password を入口にする導線は持たない。`UISF-17`）:
//!
//! | 導線 | 根拠 |
//! |---|---|
//! | `RecoveryPath::Passkey` | `UISF-16` |
//! | `RecoveryPath::RecoveryCode` | `UISF-16` |
//! | `RecoveryPath::AdminReinviteRequest` | `UISF-16`・`IRUI-19` |
//!
//! 以下は Claude の読み・〔提案〕で、人の確認待ち。
//! - 列挙子は spec の行が名指す画面だけで、経路の文字列と文言は持たない。再招待は段に分けた記述が無いので 1 つにまとめ、全体に注記を求める。
//! - 再招待の受け取りは復旧コードの欄も連絡先の欄も拒否する側（`Registration`）に置く。
//! - 許可リストは区分の判定より狭い。復旧コードの欄は `RecoveryCodeEntry` だけに置く（`UISF-16`）。
//! - `InviteRegistration` の注記が空なのは `UISF-15` が求めていないだけで、出してはならないとは読まない。
//!
//! 列挙の外の画面: ログイン（導線のリンクは `UISF-26`）、`/passkeys` の連絡先の変更（`LGUI-42`。区分は `Other`）、
//! 管理者の招待・再招待の発行（`IRUI-22`・`IRUI-23`）、
//! 復旧コードの通常の発行・再発行（始める画面は `/passkeys` の「復旧コード」の節。`IRUI-18`・`LIFE-28`）、bootstrap（運用コマンドの経路）。
//!
//! 状態: 名前は仮称で、module 名は提案。`UISF-15`〜`UISF-17` は検討中。`UISF-25` の確定の範囲は広げない。
//! 型を置いても行を満たしたことにはならない（`ACPT-7`）。
//! 列挙に無い画面が無いことの走査は `tests/recovery_screen_scan.rs`（発見的。マクロ生成は見えない）。
//!
//! 組込み先の使い方（手順と読み違えの注意は `docs/records/task-775.md`）:
//!
//! ```
//! use fandhe_auth_core::recovery_input::RecoveryInputField;
//! use fandhe_auth_core::recovery_notice::RecoveryNotice;
//! use fandhe_auth_core::recovery_screen::RecoveryScreen;
//!
//! // 注記の識別子は組込み先が持つ。wildcard の腕は注記を出す側に倒す（UISF-15）。
//! fn notice_id(n: RecoveryNotice) -> &'static str {
//!     match n {
//!         RecoveryNotice::VaultKeyNotRestored => "vault-key-not-restored",
//!         _ => "generic-notice",
//!     }
//! }
//!
//! for screen in RecoveryScreen::ALL {
//!     for n in screen.required_notices() {
//!         assert!(!notice_id(*n).is_empty());
//!     }
//! }
//! // 欄を描く前に check_field を通す。Err なら置かない。Ok は描画の許可ではない。
//! let ok = RecoveryScreen::RecoveryCodeEntry.check_field(RecoveryInputField::RecoveryCode);
//! assert!(ok.is_ok());
//! let ng = RecoveryScreen::ReinviteReceive.check_field(RecoveryInputField::RecoveryCode);
//! assert!(ng.is_err());
//! ```

use crate::recovery_input::{InputFieldViolation, InputScreenClass, RecoveryInputField};
use crate::recovery_notice::RecoveryNotice;

// 組込み先の wildcard の腕が注記を出す側・欄を拒否する側へ倒れることは `tests/recovery_notice_contract.rs` が古い版の模型で確かめる（実際の組込み先のコードは確かめていない）。

/// 復旧と招待の画面。値は持たない単位の列挙（`Display`・`From<&str>`・`FromStr`・`Default` は実装しない）。
///
/// # 組込み先への要求
///
/// `#[non_exhaustive]`（`LIB-22`）のため、組込み先の `match` は wildcard の腕が要る。
/// その腕は、注記を出す側・欄を拒否する側に倒す（`UISF-15`・`UISF-16`・`UISF-17`）。
/// ```compile_fail
/// use fandhe_auth_core::recovery_screen::RecoveryScreen;
/// let _ = RecoveryScreen::from("x");
/// ```
/// ```compile_fail
/// use fandhe_auth_core::recovery_screen::RecoveryScreen;
/// let _ = format!("{}", RecoveryScreen::RecoveryComplete);
/// ```
/// ```compile_fail
/// use fandhe_auth_core::recovery_screen::RecoveryScreen;
/// let _ = RecoveryScreen::default();
/// ```
/// ```compile_fail
/// use fandhe_auth_core::recovery_screen::RecoveryScreen;
/// let _ = "x".parse::<RecoveryScreen>();
/// ```
/// ```compile_fail
/// use fandhe_auth_core::recovery_screen::RecoveryScreen;
/// match RecoveryScreen::RecoveryComplete {
///     RecoveryScreen::RecoveryCodeEntry => {}
///     RecoveryScreen::RecoverySessionPasskeyRegistration => {}
///     RecoveryScreen::RecoveryComplete => {}
///     RecoveryScreen::ReinviteReceive => {}
///     RecoveryScreen::InviteRegistration => {}
/// }
/// ```
/// 上の `compile_fail` が import の誤りで落ちていないことの陽性対照。
/// ```
/// use fandhe_auth_core::recovery_input::RecoveryInputField;
/// use fandhe_auth_core::recovery_screen::RecoveryScreen;
/// assert_eq!(RecoveryScreen::ALL.len(), 5);
/// assert!(RecoveryScreen::RecoveryCodeEntry.check_field(RecoveryInputField::RecoveryCode).is_ok());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RecoveryScreen {
    /// 復旧コードの入力（`UISF-16`・`IRUI-15`）。
    RecoveryCodeEntry,
    /// 復旧セッション中の passkey の登録（`IRUI-16`）。
    RecoverySessionPasskeyRegistration,
    /// 復旧の完了。新しい復旧コードの表示を含む（`IRUI-17`）。
    RecoveryComplete,
    /// 再招待の受け取りから完了まで（`IRUI-19`）。
    ReinviteReceive,
    /// 招待の受け取りと登録（`IRUI-6`・`UISF-17`）。
    InviteRegistration,
}

impl RecoveryScreen {
    /// 画面の一覧。列挙子を足したら、ここと各 `match` と試験の網羅の `match` を同じ変更で更新する。
    pub const ALL: [Self; 5] = [
        Self::RecoveryCodeEntry,
        Self::RecoverySessionPasskeyRegistration,
        Self::RecoveryComplete,
        Self::ReinviteReceive,
        Self::InviteRegistration,
    ];

    /// 入力欄の規則での区分。wildcard の腕を置かない。
    pub const fn input_class(self) -> InputScreenClass {
        match self {
            Self::RecoveryCodeEntry => InputScreenClass::Recovery,
            Self::RecoverySessionPasskeyRegistration => InputScreenClass::Recovery,
            Self::RecoveryComplete => InputScreenClass::Recovery,
            Self::ReinviteReceive => InputScreenClass::Registration,
            Self::InviteRegistration => InputScreenClass::Registration,
        }
    }

    /// 置いてよい欄。区分の判定より狭い。wildcard の腕を置かない。
    pub const fn allowed_fields(self) -> &'static [RecoveryInputField] {
        match self {
            Self::RecoveryCodeEntry => &[RecoveryInputField::RecoveryCode],
            Self::RecoverySessionPasskeyRegistration => &[],
            Self::RecoveryComplete => &[],
            Self::ReinviteReceive => &[],
            Self::InviteRegistration => &[],
        }
    }

    /// 出すべき注記（`UISF-15`）。空は「求めていない」で、出してはならないという意味ではない。
    pub const fn required_notices(self) -> &'static [RecoveryNotice] {
        match self {
            Self::RecoveryCodeEntry => &[RecoveryNotice::VaultKeyNotRestored],
            Self::RecoverySessionPasskeyRegistration => &[RecoveryNotice::VaultKeyNotRestored],
            Self::RecoveryComplete => &[RecoveryNotice::VaultKeyNotRestored],
            Self::ReinviteReceive => &[RecoveryNotice::VaultKeyNotRestored],
            Self::InviteRegistration => &[],
        }
    }

    /// 欄をこの画面に置いてよいか。区分の判定と許可リストの両方を通らなければ拒否する（fail-closed）。
    /// `Ok` は描画の許可ではない。
    /// 復旧コードの欄は `RecoveryCodeEntry` だけに置ける。同じ復旧の区分の他の画面で置くと、
    /// 違反の理由は区分の外を表す `RecoveryCodeOutsideRecoveryScreen` になる（理由は画面単位の許可リストで決まる）。
    pub fn check_field(self, field: RecoveryInputField) -> Result<(), InputFieldViolation> {
        field.check_placement(self.input_class())?;
        if self.allowed_fields().contains(&field) {
            return Ok(());
        }
        Err(field.violation())
    }
}

/// 復旧の導線（`UISF-16`）。連絡先を入口にする導線の列挙子は持たない（`UISF-17`）。
/// 導線の描画と文言は組込み先の担当。`Display`・`From<&str>`・`Default` は実装しない。
///
/// `#[non_exhaustive]`（`LIB-22`）のため、組込み先の wildcard の腕は導線を出さない側に倒す。
/// ```compile_fail
/// use fandhe_auth_core::recovery_screen::RecoveryPath;
/// let _ = RecoveryPath::from("contact");
/// ```
/// ```
/// use fandhe_auth_core::recovery_screen::RecoveryPath;
/// assert_eq!(RecoveryPath::ALL.len(), 3);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RecoveryPath {
    /// passkey での復旧の導線。
    Passkey,
    /// 復旧コードでの復旧の導線。
    RecoveryCode,
    /// 管理者に再招待を頼む案内。
    AdminReinviteRequest,
}

impl RecoveryPath {
    /// 導線の一覧。列挙子を足したら、ここと試験の網羅の `match` を同じ変更で更新する。
    pub const ALL: [Self; 3] = [
        Self::Passkey,
        Self::RecoveryCode,
        Self::AdminReinviteRequest,
    ];
}

// 値を運ぶ形になれば型が大きくなるので、コンパイル時に落とす。
const _: () = assert!(core::mem::size_of::<RecoveryScreen>() <= 1);
const _: () = assert!(core::mem::size_of::<RecoveryPath>() <= 1);

#[cfg(test)]
mod tests {
    use super::*;

    const fn screen_ordinal(s: RecoveryScreen) -> usize {
        match s {
            RecoveryScreen::RecoveryCodeEntry => 0,
            RecoveryScreen::RecoverySessionPasskeyRegistration => 1,
            RecoveryScreen::RecoveryComplete => 2,
            RecoveryScreen::ReinviteReceive => 3,
            RecoveryScreen::InviteRegistration => 4,
        }
    }

    // 前提=ALL、操作=網羅の match の番号で照合、期待=重複なく全列挙子を覆う
    #[test]
    fn recovery_screen_all_matches_exhaustive_variants() {
        const COUNT: usize = screen_ordinal(RecoveryScreen::InviteRegistration) + 1;
        assert_eq!(RecoveryScreen::ALL.len(), COUNT);
        let mut seen = [false; COUNT];
        for s in RecoveryScreen::ALL {
            let o = screen_ordinal(s);
            assert!(o < COUNT && !seen[o]);
            seen[o] = true;
        }
        assert!(seen.iter().all(|s| *s));
    }

    // UISF-16: 導線は 3 つに固定し、連絡先を入口にする列挙子を持たない（網羅の match で固定）。
    #[test]
    fn recovery_path_all_matches_exhaustive_variants() {
        const fn ordinal(p: RecoveryPath) -> usize {
            match p {
                RecoveryPath::Passkey => 0,
                RecoveryPath::RecoveryCode => 1,
                RecoveryPath::AdminReinviteRequest => 2,
            }
        }
        const COUNT: usize = ordinal(RecoveryPath::AdminReinviteRequest) + 1;
        assert_eq!(RecoveryPath::ALL.len(), COUNT);
        let mut seen = [false; COUNT];
        for p in RecoveryPath::ALL {
            let o = ordinal(p);
            assert!(o < COUNT && !seen[o]);
            seen[o] = true;
        }
        assert!(seen.iter().all(|s| *s));
    }

    fn has_spec_id(cell: &str) -> bool {
        cell.split(['`', '・', ' ']).any(|t| {
            t.split_once('-').is_some_and(|(a, b)| {
                !a.is_empty()
                    && a.chars().all(|c| c.is_ascii_uppercase())
                    && !b.is_empty()
                    && b.chars().all(|c| c.is_ascii_digit())
            })
        })
    }

    // 文書（module doc の表）と型の一致。表が 0 行なら失敗する。
    #[test]
    fn recovery_screen_doc_table_matches_code() {
        let src = include_str!("recovery_screen.rs");
        let mut names = std::collections::HashSet::new();
        for line in src.lines() {
            let Some(rest) = line.strip_prefix("//! | `RecoveryScreen::") else {
                continue;
            };
            let cols: Vec<&str> = rest
                .trim_end_matches('|')
                .split('|')
                .map(str::trim)
                .collect();
            assert_eq!(cols.len(), 5, "{line}");
            let name = cols[0].trim_end_matches('`');
            assert!(names.insert(name.to_owned()), "duplicate doc row {name}");
            let s = RecoveryScreen::ALL
                .iter()
                .find(|s| format!("{s:?}") == name)
                .unwrap_or_else(|| panic!("unknown screen {name}"));
            assert_eq!(format!("{:?}", s.input_class()), cols[1], "{name}");
            assert_eq!(format!("{:?}", s.allowed_fields()), cols[2], "{name}");
            assert_eq!(format!("{:?}", s.required_notices()), cols[3], "{name}");
            assert!(has_spec_id(cols[4]), "no spec id: {line}");
        }
        assert_eq!(names.len(), RecoveryScreen::ALL.len());
    }

    #[test]
    fn recovery_path_doc_table_matches_code() {
        let src = include_str!("recovery_screen.rs");
        let mut names = std::collections::HashSet::new();
        for line in src.lines() {
            let Some(rest) = line.strip_prefix("//! | `RecoveryPath::") else {
                continue;
            };
            let cols: Vec<&str> = rest
                .trim_end_matches('|')
                .split('|')
                .map(str::trim)
                .collect();
            assert_eq!(cols.len(), 2, "{line}");
            let name = cols[0].trim_end_matches('`');
            assert!(names.insert(name.to_owned()), "duplicate doc row {name}");
            assert!(
                RecoveryPath::ALL.iter().any(|p| format!("{p:?}") == name),
                "unknown path {name}"
            );
            assert!(has_spec_id(cols[1]), "no spec id: {line}");
        }
        assert_eq!(names.len(), RecoveryPath::ALL.len());
    }

    // 期待を試験内の網羅の match で持ち、全画面 × 全欄で check_field と一致させる。
    #[test]
    fn rule_table_matches_type() {
        fn expected(s: RecoveryScreen, f: RecoveryInputField) -> bool {
            match (s, f) {
                (RecoveryScreen::RecoveryCodeEntry, RecoveryInputField::RecoveryCode) => true,
                (RecoveryScreen::RecoveryCodeEntry, RecoveryInputField::Contact) => false,
                (RecoveryScreen::RecoverySessionPasskeyRegistration, _) => false,
                (RecoveryScreen::RecoveryComplete, _) => false,
                (RecoveryScreen::ReinviteReceive, _) => false,
                (RecoveryScreen::InviteRegistration, _) => false,
            }
        }
        for s in RecoveryScreen::ALL {
            for f in RecoveryInputField::ALL {
                let ok = expected(s, f);
                assert_eq!(s.check_field(f).is_ok(), ok, "{s:?} {f:?}");
                assert_eq!(s.allowed_fields().contains(&f), ok, "{s:?} {f:?}");
            }
        }
    }

    // 許可リストは区分の判定より広くならず、重複しない。
    #[test]
    fn allowed_fields_within_class_placement() {
        for s in RecoveryScreen::ALL {
            let a = s.allowed_fields();
            for (i, f) in a.iter().enumerate() {
                assert!(f.check_placement(s.input_class()).is_ok(), "{s:?} {f:?}");
                assert!(!a[i + 1..].contains(f));
            }
        }
    }

    // UISF-15: 前提=復旧の全段と再招待の受け取り、期待=注記が 1 件以上で、注記の無い段 0
    #[test]
    fn uisf_15_every_recovery_stage_and_reinvite_requires_notice() {
        for s in RecoveryScreen::ALL {
            let required = match s {
                RecoveryScreen::RecoveryCodeEntry
                | RecoveryScreen::RecoverySessionPasskeyRegistration
                | RecoveryScreen::RecoveryComplete
                | RecoveryScreen::ReinviteReceive => true,
                RecoveryScreen::InviteRegistration => false,
            };
            assert_eq!(
                s.required_notices()
                    .contains(&RecoveryNotice::VaultKeyNotRestored),
                required,
                "{s:?}"
            );
        }
    }

    // UISF-16: 前提=復旧コードの欄、期待=復旧コードの入力だけ Ok、ほかは復旧の画面の外という理由
    #[test]
    fn uisf_16_recovery_code_field_only_on_code_entry() {
        for s in RecoveryScreen::ALL {
            let r = s.check_field(RecoveryInputField::RecoveryCode);
            match s {
                RecoveryScreen::RecoveryCodeEntry => assert_eq!(r, Ok(())),
                RecoveryScreen::RecoverySessionPasskeyRegistration
                | RecoveryScreen::RecoveryComplete
                | RecoveryScreen::ReinviteReceive
                | RecoveryScreen::InviteRegistration => assert!(r.is_err(), "{s:?}"),
            }
        }
        assert_eq!(
            RecoveryScreen::InviteRegistration.check_field(RecoveryInputField::RecoveryCode),
            Err(InputFieldViolation::RecoveryCodeOutsideRecoveryScreen)
        );
    }

    // UISF-17: 前提=連絡先の欄、期待=列挙の全画面で拒否（登録の画面と復旧の画面に 0 個）
    #[test]
    fn uisf_17_contact_field_rejected_on_every_listed_screen() {
        for s in RecoveryScreen::ALL {
            assert_eq!(
                s.check_field(RecoveryInputField::Contact),
                Err(InputFieldViolation::ContactFieldNotAllowed),
                "{s:?}"
            );
            assert!(!s.allowed_fields().contains(&RecoveryInputField::Contact));
        }
        assert_eq!(
            RecoveryScreen::InviteRegistration.input_class(),
            InputScreenClass::Registration
        );
    }

    // UISF-16・UISF-17: 導線は passkey・復旧コード・管理者への再招待の依頼の 3 つで、連絡先を入口にしない。
    #[test]
    fn uisf_16_17_recovery_paths_are_fixed_three() {
        for p in RecoveryPath::ALL {
            match p {
                RecoveryPath::Passkey
                | RecoveryPath::RecoveryCode
                | RecoveryPath::AdminReinviteRequest => {}
            }
        }
        assert_eq!(RecoveryPath::ALL.len(), 3);
    }
}
