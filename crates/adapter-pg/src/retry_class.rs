//! 失敗の SQLSTATE を再試行の扱いへ写す分類（試験専用の参照実装。値・回数は持たない）。
//!
//! SQLSTATE の対応は DB ごとの実装（組込み先）の担当で、ここは参照実装の分類である。
//! 参照実装の合格は組込み先の合格に数えない（ACPT-7）。再試行の上限・間隔は設定値で、ここに置かない。
//!
//! | 分類 | SQLSTATE | 扱い |
//! | --- | --- | --- |
//! | `RestartTransaction` | `40001`・`40P01` | 巻き戻して最初から上限つきで再試行（AUDB-29） |
//! | `RestartAfterBackoff` | `55P03` | 間隔を空けて最初から再試行（AUDB-31。移管済み。実行は組込み先） |
//! | `RollbackAndReclassifyOrigin` | `25P02` | ROLLBACK の後、元の誤りで分類し直す（同上） |
//! | `ReconnectAfterBackoff` | `53300` | 再試行ではなく間隔を空けて再接続（AUDB-31・AUDB-32。移管済み。実行は組込み先） |
//! | `NotRetried` | 上記以外・コードなし | 再試行しない。各ストアの既存の分類に委ねる（AUDB-5・AUDB-28・AUDB-30） |

/// 失敗の再試行の扱い。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetryClass {
    /// 40001・40P01（AUDB-29）。
    RestartTransaction,
    /// 55P03（AUDB-31。移管済み。実行は組込み先）。
    RestartAfterBackoff,
    /// 25P02（AUDB-31。移管済み。実行は組込み先）。
    RollbackAndReclassifyOrigin,
    /// 53300（AUDB-31・AUDB-32。移管済み。実行は組込み先）。
    ReconnectAfterBackoff,
    /// 再試行の対象外。完了不明・接続断・一意制約違反を再試行に倒さない。
    NotRetried,
}

/// SQLSTATE から再試行の扱いを決める。大文字小文字は区別し、未知・コードなしは `NotRetried`。
#[must_use]
pub fn retry_class(code: Option<&str>) -> RetryClass {
    match code {
        // AUDB-29: 直列化の失敗・デッドロック
        Some("40001" | "40P01") => RetryClass::RestartTransaction,
        // AUDB-31: ロックの待機の打ち切り
        Some("55P03") => RetryClass::RestartAfterBackoff,
        // AUDB-31: 中断したトランザクション
        Some("25P02") => RetryClass::RollbackAndReclassifyOrigin,
        // AUDB-31・AUDB-32: 接続数の上限
        Some("53300") => RetryClass::ReconnectAfterBackoff,
        // AUDB-5・AUDB-28・AUDB-30: それ以外は再試行しない
        _ => RetryClass::NotRetried,
    }
}

/// `25P02` の後に、中断の元の誤りのコードで分類し直す。
/// 元が無い・元も `25P02` のときは `NotRetried`（無限の繰り返しを作らない）。
#[must_use]
pub fn reclassify_aborted(origin: Option<&str>) -> RetryClass {
    match retry_class(origin) {
        RetryClass::RollbackAndReclassifyOrigin => RetryClass::NotRetried,
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIVE: [(&str, RetryClass); 5] = [
        ("40001", RetryClass::RestartTransaction),
        ("40P01", RetryClass::RestartTransaction),
        ("55P03", RetryClass::RestartAfterBackoff),
        ("25P02", RetryClass::RollbackAndReclassifyOrigin),
        ("53300", RetryClass::ReconnectAfterBackoff),
    ];

    const NEGATIVE: [Option<&str>; 9] = [
        None,
        Some("23505"),
        Some("40003"),
        Some("08006"),
        Some("08007"),
        Some("57P01"),
        Some("XX000"),
        Some(""),
        Some("40p01"),
    ];

    #[test]
    fn audb29_audb31_five_codes_classified() {
        for (code, want) in FIVE {
            assert_eq!(retry_class(Some(code)), want, "{code}");
        }
    }

    #[test]
    fn audb28_audb30_negative_controls_not_retried() {
        for code in NEGATIVE {
            assert_eq!(retry_class(code), RetryClass::NotRetried, "{code:?}");
        }
    }

    #[test]
    fn audb31_reclassify_uses_origin() {
        assert_eq!(
            reclassify_aborted(Some("40001")),
            RetryClass::RestartTransaction
        );
        assert_eq!(
            reclassify_aborted(Some("55P03")),
            RetryClass::RestartAfterBackoff
        );
        assert_eq!(
            reclassify_aborted(Some("53300")),
            RetryClass::ReconnectAfterBackoff
        );
        for origin in [Some("25P02"), None, Some("40003")] {
            assert_eq!(reclassify_aborted(origin), RetryClass::NotRetried);
        }
    }

    #[test]
    fn audb31_reclassify_never_returns_reclassify_again() {
        let all = FIVE.iter().map(|(c, _)| Some(*c)).chain(NEGATIVE);
        for origin in all {
            assert_ne!(
                reclassify_aborted(origin),
                RetryClass::RollbackAndReclassifyOrigin,
                "{origin:?}"
            );
        }
    }

    #[test]
    fn audb29_five_codes_map_to_four_retry_classes() {
        // 網羅の match で、列挙子の追加時にコンパイルを止める。
        fn is_retry(c: RetryClass) -> bool {
            match c {
                RetryClass::RestartTransaction
                | RetryClass::RestartAfterBackoff
                | RetryClass::RollbackAndReclassifyOrigin
                | RetryClass::ReconnectAfterBackoff => true,
                RetryClass::NotRetried => false,
            }
        }
        assert!(FIVE.iter().all(|(_, c)| is_retry(*c)));
        let mut kinds: Vec<_> = FIVE.iter().map(|(_, c)| format!("{c:?}")).collect();
        kinds.sort();
        kinds.dedup();
        assert_eq!(kinds.len(), 4);
    }
}
