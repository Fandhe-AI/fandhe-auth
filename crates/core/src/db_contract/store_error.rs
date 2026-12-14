//! 契約の誤りの 3 分類の型 `StoreError` と拒否の種類 `Rejection`（TASK-586 1/6・2/6。AUDB-5・AUDB-30）。
//!
//! 呼び出し元は組込み先の DB 実装と契約テスト。分類は DB ごとの実装の中で行い、この型は DB の誤りコード・
//! ロックの名前・問い合わせ文を持たない（AUDB-5・AUDB-3・DPOL-37）。
//! 拒否の種類は [`Rejection`]（TASK-586 2/6）。成否不明の扱いは #710、拒否を再試行しない試験は #711 で足す。
//! DB ごとの分類の枠の例は `tests/db_contract_classify/`（TASK-586 3/6。〔モック〕。実際の実装は組込み先）。
//! 名前・置き場・列挙子の名前は仮称で、人の確認待ち（ACPT-7）。型を置いただけで AUDB-5・AUDB-30 を満たしたことにはならない。

use std::fmt;

// TODO(TASK-586): 成否不明の扱いと呼び出し元への伝え方を #710 で書き足す（AUDB-28）。
/// 契約の誤りの 3 分類。
///
/// - 再試行で解ける失敗: [`Retryable`](Self::Retryable)
/// - 契約の結果としての拒否: [`Rejected`](Self::Rejected)（種類は [`Rejection`]）。再試行しない契約（AUDB-30。試験は #711）
/// - 成否不明: [`Unknown`](Self::Unknown)
///
/// 保持するのは欄を持たない [`Rejection`] だけで、SQLSTATE・ロックの名前・秘密値を運べない（SECR-23）。
/// 内部の分類で、利用者への応答にそのまま出さない（THRT-25）。
///
/// 外の crate では網羅の `match` を書けない（`LIB-22`）。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::StoreError;
/// fn f(e: StoreError) -> u8 {
///     match e {
///         StoreError::Retryable => 0,
///         StoreError::Rejected(_) => 1,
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
    /// 契約の結果としての拒否。種類は [`Rejection`]。
    Rejected(Rejection),
    /// 成否不明。
    Unknown,
}

/// 契約の結果としての拒否の種類（AUDB-5）。
///
/// 分類は DB ごとの実装の中で行い、この型は DB の誤りコード・ロックの名前・問い合わせ文を持たない
/// （AUDB-5・AUDB-3・DPOL-37）。欄を持たず秘密値を運べない（SECR-23）。
/// 内部の分類で、利用者への応答にそのまま出さない。存在の手掛かりになる（THRT-25）。
/// 名前・種類の数は仮称で、人の確認待ち（ACPT-7）。
///
/// 外の crate では網羅の `match` を書けない（`LIB-22`）。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::Rejection;
/// fn f(r: Rejection) -> u8 {
///     match r {
///         Rejection::AlreadyRegistered => 0,
///         Rejection::AlreadyConsumed => 1,
///         Rejection::Expired => 2,
///         Rejection::Reused => 3,
///     }
/// }
/// ```
///
/// 陽性対照（`_` 付きは通る）。
///
/// ```
/// use fandhe_auth_core::db_contract::Rejection;
/// fn f(r: Rejection) -> u8 {
///     match r {
///         Rejection::Expired => 0,
///         _ => 1,
///     }
/// }
/// ```
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rejection {
    /// 登録済み。
    AlreadyRegistered,
    /// 消費済み。
    AlreadyConsumed,
    /// 期限切れ。
    Expired,
    /// 再利用。
    Reused,
}

impl fmt::Display for Rejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // D-2026-11-20-13: 誤りの文言は固定の英文
        f.write_str(match self {
            Self::AlreadyRegistered => "already registered",
            Self::AlreadyConsumed => "already consumed",
            Self::Expired => "expired",
            Self::Reused => "reused",
        })
    }
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // D-2026-11-20-13: 誤りの文言は固定の英文
        match self {
            Self::Retryable => f.write_str("store operation failed; retry may succeed"),
            Self::Rejected(k) => write!(f, "store operation rejected as a contract outcome: {k}"),
            Self::Unknown => f.write_str("store operation outcome unknown"),
        }
    }
}

impl std::error::Error for StoreError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn every_rejection() -> [Rejection; 4] {
        // 網羅の match: 列挙子が増えるとここでコンパイルが止まる
        let probe = |r: Rejection| match r {
            Rejection::AlreadyRegistered
            | Rejection::AlreadyConsumed
            | Rejection::Expired
            | Rejection::Reused => r,
        };
        [
            probe(Rejection::AlreadyRegistered),
            probe(Rejection::AlreadyConsumed),
            probe(Rejection::Expired),
            probe(Rejection::Reused),
        ]
    }

    fn every_kind() -> Vec<StoreError> {
        // 網羅の match: 列挙子が増えるとここでコンパイルが止まる
        let probe = |e: StoreError| match e {
            StoreError::Retryable | StoreError::Rejected(_) | StoreError::Unknown => e,
        };
        let mut v = vec![probe(StoreError::Retryable), probe(StoreError::Unknown)];
        v.extend(every_rejection().map(|r| probe(StoreError::Rejected(r))));
        v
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
        assert_eq!(all.len(), 6);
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
        for r in every_rejection() {
            assert!(!has_db_word(&r.to_string()), "{r}");
            assert!(!has_db_word(&format!("{r:?}")), "{r:?}");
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
