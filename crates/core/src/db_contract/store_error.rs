//! 契約の誤りの 3 分類の型 `StoreError`（TASK-586 1/6。AUDB-5・AUDB-30）。
//!
//! 呼び出し元は組込み先の DB 実装と契約テスト。分類は DB ごとの実装の中で行い、この型は DB の誤りコード・
//! ロックの名前・問い合わせ文を持たない（AUDB-5・AUDB-3・DPOL-37）。
//! 拒否の種類は #707、成否不明の扱いは #710、拒否を再試行しない試験は #711 で足す。
//! 名前・置き場・列挙子の名前は仮称で、人の確認待ち（ACPT-7）。型を置いただけで AUDB-5・AUDB-30 を満たしたことにはならない。

use std::fmt;

// TODO(TASK-586): 成否不明の扱いと呼び出し元への伝え方を #710 で書き足す（AUDB-28）。
/// 契約の誤りの 3 分類。
///
/// - 再試行で解ける失敗: [`Retryable`](Self::Retryable)
/// - 契約の結果としての拒否: [`Rejected`](Self::Rejected)。再試行しない契約（AUDB-30。試験は #711）
/// - 成否不明: [`Unknown`](Self::Unknown)
///
/// 欄を持たず、SQLSTATE・ロックの名前・秘密値を運べない（SECR-23）。
/// 内部の分類で、利用者への応答にそのまま出さない（THRT-25）。
///
/// 外の crate では網羅の `match` を書けない（`LIB-22`）。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::StoreError;
/// fn f(e: StoreError) -> u8 {
///     match e {
///         StoreError::Retryable => 0,
///         StoreError::Rejected => 1,
///         StoreError::Unknown => 2,
///     }
/// }
/// ```
///
/// 陽性対照（`_` 付きは通る）。
///
/// ```
/// use fandhe_auth_core::db_contract::StoreError;
/// fn f(e: StoreError) -> u8 {
///     match e {
///         StoreError::Retryable => 0,
///         _ => 1,
///     }
/// }
/// ```
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreError {
    /// 再試行で解ける失敗。
    Retryable,
    /// 契約の結果としての拒否。
    Rejected,
    /// 成否不明。
    Unknown,
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // D-2026-11-20-13: 誤りの文言は固定の英文
        f.write_str(match self {
            Self::Retryable => "store operation failed; retry may succeed",
            Self::Rejected => "store operation rejected as a contract outcome",
            Self::Unknown => "store operation outcome unknown",
        })
    }
}

impl std::error::Error for StoreError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn every_kind() -> [StoreError; 3] {
        // 網羅の match: 列挙子が増えるとここでコンパイルが止まる
        let probe = |e: StoreError| match e {
            StoreError::Retryable | StoreError::Rejected | StoreError::Unknown => e,
        };
        [
            probe(StoreError::Retryable),
            probe(StoreError::Rejected),
            probe(StoreError::Unknown),
        ]
    }

    fn has_db_word(s: &str) -> bool {
        let l = s.to_ascii_lowercase();
        let words = [
            "sqlstate",
            "lock",
            "deadlock",
            "serializ",
            "unique",
            "constraint",
            "postgres",
            "pg_",
            "sqlx",
            "select",
            "insert",
            "update",
            "delete",
        ];
        if words.iter().any(|w| l.contains(w)) {
            return true;
        }
        // SQLSTATE のコードの形（数字を含む英数字 5 文字）
        l.split(|c: char| !c.is_ascii_alphanumeric())
            .any(|t| t.len() == 5 && t.chars().any(|c| c.is_ascii_digit()))
    }

    #[test]
    fn variants_are_distinct() {
        let all = every_kind();
        for (i, a) in all.iter().enumerate() {
            for b in &all[i + 1..] {
                assert_ne!(a, b);
                assert_ne!(a.to_string(), b.to_string());
            }
            assert!(!a.to_string().is_empty());
        }
    }

    #[test]
    fn rendered_text_has_no_db_specific_words() {
        for e in every_kind() {
            assert!(!has_db_word(&e.to_string()), "{e}");
            assert!(!has_db_word(&format!("{e:?}")), "{e:?}");
        }
    }

    #[test]
    fn word_detector_positive_control() {
        assert!(has_db_word("23505"));
        assert!(has_db_word("could not obtain lock"));
        assert!(has_db_word("SQLSTATE"));
        assert!(!has_db_word("outcome unknown"));
    }
}
