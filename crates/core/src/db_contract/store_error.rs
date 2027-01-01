//! 契約の誤りの 3 分類の型 `StoreError` と拒否の種類 `Rejection`（TASK-586 1/6・2/6。AUDB-5・AUDB-30）。
//!
//! 呼び出し元は組込み先の DB 実装と契約テスト。分類は DB ごとの実装の中で行い、この型は DB の誤りコード・
//! ロックの名前・問い合わせ文を持たない（AUDB-5・AUDB-3・DPOL-37）。
//! 拒否の種類は [`Rejection`]（TASK-586 2/6）。成否不明の扱いは [`StoreError::Unknown`] の doc（TASK-586 5/6。AUDB-28）、拒否を再試行しない試験は `tests/db_contract_classify/rejection_not_retried.rs`（〔モック〕）。
//! DB ごとの分類の枠の例は `tests/db_contract_classify/`（TASK-586 3/6。〔モック〕。実際の実装は組込み先）。
//! 名前・置き場・列挙子の名前は仮称で、人の確認待ち（ACPT-7）。型を置いただけで AUDB-5・AUDB-30 を満たしたことにはならない。

use std::fmt;

/// 契約の誤りの 3 分類。
///
/// - 再試行で解ける失敗: [`Retryable`](Self::Retryable)
/// - 契約の結果としての拒否: [`Rejected`](Self::Rejected)（種類は [`Rejection`]）。再試行しない契約（AUDB-30）
/// - 成否不明: [`Unknown`](Self::Unknown)
///
/// 保持するのは欄を持たない [`Rejection`] だけで、SQLSTATE・ロックの名前・秘密値を運べない（SECR-23）。
/// 内部の分類で、利用者への応答にそのまま出さない（THRT-25）。
///
/// 呼び出し元の扱い（AUDB-28・AUDB-30）:
///
/// - `Retryable`: 実装の中で、トランザクションの最初から上限つきで再試行してよい。値は実装（組込み先）が決める。
/// - `Rejected`: 契約の結果。再試行しない。
/// - `Unknown`: 成功と読まず失敗として扱い、そのまま繰り返さない（列挙子の doc）。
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
///
/// 呼び出し元で `Retryable` と `Unknown` を別に扱う例（`Unknown` は成功にしない）。
///
/// ```
/// use fandhe_auth_core::db_contract::StoreError;
/// fn handle(e: StoreError) -> Result<(), StoreError> {
///     match e {
///         StoreError::Retryable => Err(e), // 成功と読まない。上限つきの再試行は実装の中で済ませ、尽きたら失敗で返す
///         StoreError::Unknown => Err(e),   // 失敗として返す。成功として外へ返さない
///         _ => Err(e),
///     }
/// }
/// assert!(handle(StoreError::Unknown).is_err());
/// ```
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreError {
    /// 再試行で解ける失敗。
    Retryable,
    /// 契約の結果としての拒否。種類は [`Rejection`]。
    Rejected(Rejection),
    /// 成否不明。操作が反映されたか分からない失敗（AUDB-28）。
    ///
    /// - 呼び出し元は成功と読まず、失敗として扱う。結果を成功として外へ返さない。
    /// - `Retryable` と違い、そのまま繰り返さない。反映済みかもしれず、二重になりうるため。
    /// - 再試行してよいのは、要求 ID（冪等キー）を持ち、その一意制約で二重を防ぐ操作だけ。
    ///   再試行の前に要求 ID で照会する（`A-2026-10-16-9`。その操作の契約は TASK-604）。
    /// - 要求 ID を持たない操作は再試行せず、失敗として止めて呼び出し元へ伝える。
    /// - DB ごとの実装は、分類できない失敗を成功・拒否と読まず、この値に倒す（AUDB-5）。
    /// - 利用者への応答にそのまま出さない（THRT-25）。
    ///
    /// 扱いの文言は仮称で、人の確認待ち（ACPT-7）。文書にしただけで AUDB-28 を満たしたことにはならない。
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
///         Rejection::CapacityReached => 4,
///         Rejection::AlreadyLinked => 5,
///         Rejection::LastLoginMethod => 6,
///         Rejection::Collision => 7,
///         Rejection::ActorNotAccepted => 8,
///         Rejection::DifferentLedger => 9,
///         Rejection::UnregisteredLedger => 10,
///         Rejection::LedgerRecordRequired => 11,
///         Rejection::StateMismatch => 12,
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
    /// 全体の上限に達した（仮称。`Rejection` に足すかは未決。TASK-609 3/8）。
    CapacityReached,
    /// 連結済み（外部 Identity の連結。`IDLK-2`・`IDLK-3`。仮称。TASK-751 4/8）。
    AlreadyLinked,
    /// 最後の認証手段（解除の後にログインできる手段が残らない。`IDLK-8`。仮称。TASK-794 2/6）。
    LastLoginMethod,
    /// 一意性の制約の違反による衝突（`DGRT-23`。今はユーザーコードの HMAC だけ。仮称）。
    ///
    /// 再試行しない契約の結果（`AUDB-30`）。作り直すかは呼び出し元が決める（`TASK-414`）。値を運ばない。
    Collision,
    /// 状態を変える台帳の記録を actor なしか自動の actor で（`AUDB-68`）、または印を自動の印でない actor（人を含む）で追記しようとした（仮称）。
    ///
    /// DB の実装ではなく core の追記の入口が返す。再試行しない（`AUDB-30`）。値を運ばない。
    ActorNotAccepted,
    /// 台帳の記録の ID が、DB に登録した台帳の ID と違う（仮称。#8234）。運用の失敗で、利用者への応答に出さない
    /// （THRT-25）。
    DifferentLedger,
    /// DB に台帳の ID が登録されていない（仮称。#8234）。扱いは [`Self::DifferentLedger`] と同じ。
    UnregisteredLedger,
    /// 台帳の ID を登録した DB に、台帳の記録を示さない passkey の削除・復旧の完了・本人の停止と再開を出した
    /// （仮称。#8303。名前は最初の版の公開の前に人が確定する。#8304）。扱いは [`Self::DifferentLedger`] と同じ。
    /// 本人の停止は、台帳の ID を登録していない DB でも同じ拒否にする（番号 362。人の確認待ち。#1870）。
    LedgerRecordRequired,
    /// 本人の状態か版が期待と違う（本人の不在を含む）か、添えた記録の番号が保存した版より大きくない
    /// （仮称。`LIFE-50`・`LIFE-55`）。存在の手掛かりになるので利用者への応答に出さない（THRT-25）。
    StateMismatch,
}

impl fmt::Display for Rejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // D-2026-11-20-13: 誤りの文言は固定の英文
        f.write_str(match self {
            Self::AlreadyRegistered => "already registered",
            Self::AlreadyConsumed => "already consumed",
            Self::Expired => "expired",
            Self::Reused => "reused",
            Self::CapacityReached => "capacity reached",
            Self::AlreadyLinked => "already linked",
            Self::LastLoginMethod => "last login method",
            Self::Collision => "collision",
            Self::ActorNotAccepted => "actor not accepted",
            Self::DifferentLedger => "different ledger",
            Self::UnregisteredLedger => "unregistered ledger",
            Self::LedgerRecordRequired => "ledger record required",
            Self::StateMismatch => "state mismatch",
        })
    }
}

impl StoreError {
    /// 未対応の既定の実装が返す値（成否不明と同じ [`Unknown`](Self::Unknown)。fail-closed。`HOST-23`）。
    /// 契約側で分類しないため、値の構築はこの型の定義の中に置く（`AUDB-5`・`AUDB-30`）。
    ///
    /// 呼んでよいのは trait の既定の実装だけ（今は `EnrollmentStore` の許可の 3 操作）。可視性は契約側の module の中に限り、
    /// 契約側の走査 C2（`contract_side`）が、許した形（ファイル・行・件数）以外の呼び出しと可視性の拡大を検知する。
    pub(super) const fn unsupported() -> Self {
        Self::Unknown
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

    fn every_rejection() -> [Rejection; 13] {
        // 網羅の match: 列挙子が増えるとここでコンパイルが止まる
        let probe = |r: Rejection| match r {
            Rejection::AlreadyRegistered
            | Rejection::AlreadyConsumed
            | Rejection::Expired
            | Rejection::Reused
            | Rejection::CapacityReached
            | Rejection::AlreadyLinked
            | Rejection::LastLoginMethod
            | Rejection::Collision
            | Rejection::ActorNotAccepted
            | Rejection::DifferentLedger
            | Rejection::UnregisteredLedger
            | Rejection::LedgerRecordRequired
            | Rejection::StateMismatch => r,
        };
        [
            probe(Rejection::AlreadyRegistered),
            probe(Rejection::AlreadyConsumed),
            probe(Rejection::Expired),
            probe(Rejection::Reused),
            probe(Rejection::CapacityReached),
            probe(Rejection::AlreadyLinked),
            probe(Rejection::LastLoginMethod),
            probe(Rejection::Collision),
            probe(Rejection::ActorNotAccepted),
            probe(Rejection::DifferentLedger),
            probe(Rejection::UnregisteredLedger),
            probe(Rejection::LedgerRecordRequired),
            probe(Rejection::StateMismatch),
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
        assert_eq!(all.len(), 15);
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
