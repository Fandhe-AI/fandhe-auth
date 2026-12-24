//! 墓標の台帳の契約（参照: `AUDB-68`。名前は仮称で人の確認待ち）。
//!
//! 台帳は業務の DB の外にある追記だけの保存先で、DB の復元で失効・停止・削除が戻らないようにする。
//! 台帳と DB は 1 つのトランザクションにできないので、保存先ごとに trait を分ける。
//! この段は操作の形だけを置く。どの操作もトランザクション・接続・ロック・DB の誤りコードを署名に出さない
//! （AUDB-3・AUDB-5・DPOL-37）。

use super::StoreError;
use std::future::Future;
use std::num::NonZeroU32;

/// 台帳の番号（1 以上）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LedgerSeq(i64);

impl LedgerSeq {
    /// 1 以上の値から作る。0・負は `None`。
    pub fn new(value: i64) -> Option<Self> {
        (value >= 1).then_some(Self(value))
    }

    /// 番号の値。
    pub fn get(self) -> i64 {
        self.0
    }
}

/// 台帳の記録の種類（列挙子の名前は仮称）。
///
/// 種類は後から足す（`non_exhaustive`）ので、網羅の `match` は外から書けない。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::LedgerEntryKind as K;
/// fn f(k: K) -> u8 {
///     match k {
///         K::CredentialRemoval | K::RecoveryCredentialRemoval | K::PrincipalSuspension => 1,
///         K::PrincipalReactivation | K::PrincipalDeletion | K::SigningKeyRetirement => 1,
///         K::ApiKeyRevocation | K::PrincipalApiKeysRevocation | K::IdentityUnlink => 1,
///         K::TotpRemoval | K::ContactChange | K::ConsentWithdrawal => 1,
///         K::ConnectionDisable | K::ConnectionReenable => 1,
///     }
/// }
/// ```
///
/// `_` の腕があれば書ける。
///
/// ```
/// use fandhe_auth_core::db_contract::LedgerEntryKind as K;
/// fn f(k: K) -> u8 {
///     match k {
///         K::CredentialRemoval | K::RecoveryCredentialRemoval | K::PrincipalSuspension => 1,
///         K::PrincipalReactivation | K::PrincipalDeletion | K::SigningKeyRetirement => 1,
///         K::ApiKeyRevocation | K::PrincipalApiKeysRevocation | K::IdentityUnlink => 1,
///         K::TotpRemoval | K::ContactChange | K::ConsentWithdrawal => 1,
///         K::ConnectionDisable | K::ConnectionReenable => 1,
///         _ => 2,
///     }
/// }
/// assert_eq!(f(K::CredentialRemoval), 1);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum LedgerEntryKind {
    /// passkey の削除。
    CredentialRemoval,
    /// 復旧での旧い passkey の全削除。
    RecoveryCredentialRemoval,
    /// 本人の停止。
    PrincipalSuspension,
    /// 本人の再開。
    PrincipalReactivation,
    /// 本人の削除。
    PrincipalDeletion,
    /// 署名鍵の退役。
    SigningKeyRetirement,
    /// API Key か PAT の 1 本の失効。
    ApiKeyRevocation,
    /// 復旧・再招待での API Key と PAT のまとめての失効（本人ごとに 1 件）。
    PrincipalApiKeysRevocation,
    /// 外部 Identity の連結の解除。
    IdentityUnlink,
    /// TOTP を外すこと。
    TotpRemoval,
    /// 連絡先の変更。
    ContactChange,
    /// 同意を外すこと。
    ConsentWithdrawal,
    /// 接続の無効化。
    ConnectionDisable,
    /// 接続の再有効化。
    ConnectionReenable,
}

/// 追記する 1 件。
///
/// actor の無い記録を追記できる口を公開しないため、crate の外から作れる構築子はまだ無い（fail-closed）。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::{LedgerEntryKind, NewLedgerEntry};
/// let _ = NewLedgerEntry { kind: LedgerEntryKind::TotpRemoval, at_ms: 0 };
/// ```
///
/// 型と読み出しは外から使える。
///
/// ```
/// use fandhe_auth_core::db_contract::{LedgerEntryKind, NewLedgerEntry};
/// fn read(e: &NewLedgerEntry) -> (LedgerEntryKind, i64) {
///     (e.kind(), e.at_ms())
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewLedgerEntry {
    kind: LedgerEntryKind,
    at_ms: i64,
}

impl NewLedgerEntry {
    /// 記録の種類。
    pub fn kind(&self) -> LedgerEntryKind {
        self.kind
    }

    /// 操作の時刻（ミリ秒）。
    pub fn at_ms(&self) -> i64 {
        self.at_ms
    }
}

/// 台帳から読み戻した 1 件。公開の構築子はまだ無い。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerRecord {
    seq: LedgerSeq,
    kind: LedgerEntryKind,
    at_ms: i64,
}

impl LedgerRecord {
    /// 採番された番号。
    pub fn seq(&self) -> LedgerSeq {
        self.seq
    }

    /// 記録の種類。
    pub fn kind(&self) -> LedgerEntryKind {
        self.kind
    }

    /// 操作の時刻（ミリ秒）。
    pub fn at_ms(&self) -> i64 {
        self.at_ms
    }
}

/// 再適用に渡す記録の並び。番号は狭義の昇順（重複・逆順は作れない）。空は可。
///
/// 昇順は抜けが無いことを意味しない。欠番を許すので、型も並びだけを受ける実装も欠番と抜けを区別できない。
/// 抜かさずに渡すのは呼び出し元の義務（[`LedgerApplicationStore::reapply_ledger_records`]）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerReapplyBatch {
    records: Vec<LedgerRecord>,
}

impl LedgerReapplyBatch {
    /// 番号が狭義の昇順でなければ `None`。
    pub fn new(records: Vec<LedgerRecord>) -> Option<Self> {
        records
            .windows(2)
            .all(|w| matches!(w, [a, b] if a.seq < b.seq))
            .then_some(Self { records })
    }

    /// 記録の並び。
    pub fn records(&self) -> &[LedgerRecord] {
        &self.records
    }
}

/// 再適用の結果。
///
/// 残り: 接続の「無効にし直す」「有効に戻す」の 2 つの一覧（ORST-4 の案）はまだ持たない。
/// 足すときは `new` の引数を変えず、足すメソッドにする（TODO(#867)）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerReapplyReport {
    applied_seq: Option<LedgerSeq>,
    skipped_without_actor: Vec<LedgerSeq>,
}

impl LedgerReapplyReport {
    /// 適用済みの番号と、actor が無くて適用しなかった番号から作る（実装する側が使う）。
    pub fn new(applied_seq: Option<LedgerSeq>, skipped_without_actor: Vec<LedgerSeq>) -> Self {
        Self {
            applied_seq,
            skipped_without_actor,
        }
    }

    /// 再適用の後の適用済みの番号（[`LedgerApplicationStore::applied_ledger_seq`] と同じ意味）。
    pub fn applied_seq(&self) -> Option<LedgerSeq> {
        self.applied_seq
    }

    /// actor が無くて適用しなかった記録の番号。
    pub fn skipped_without_actor(&self) -> &[LedgerSeq] {
        &self.skipped_without_actor
    }
}

/// 業務の DB の外の、追記だけの台帳（仮称。AUDB-68）。
///
/// 台帳へ書く口は [`TombstoneLedger::append_ledger_entry`] の 1 つだけで、更新・削除は置かない。
/// 型は原子性と順序を縛れない。実装（組込み先）と呼び出し元の義務で、契約テストで確かめる。
///
/// ```
/// use fandhe_auth_core::db_contract::*;
/// use std::future::{ready, Future};
/// use std::num::NonZeroU32;
/// struct Unit;
/// impl TombstoneLedger for Unit {
///     fn append_ledger_entry(&self, _: &NewLedgerEntry) -> impl Future<Output = Result<LedgerSeq, StoreError>> + Send {
///         ready(Err(StoreError::Unknown))
///     }
///     fn last_ledger_seq(&self) -> impl Future<Output = Result<Option<LedgerSeq>, StoreError>> + Send {
///         ready(Err(StoreError::Unknown))
///     }
///     fn read_ledger_records_after(&self, _: Option<LedgerSeq>, _: NonZeroU32) -> impl Future<Output = Result<Vec<LedgerRecord>, StoreError>> + Send {
///         ready(Err(StoreError::Unknown))
///     }
/// }
/// fn assert_ledger<T: TombstoneLedger>() {}
/// assert_ledger::<Unit>();
/// ```
///
/// 操作は必須で、本体の無い実装は通らない（既定の実装で緩めない。HOST-23）。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::TombstoneLedger;
/// struct Unit;
/// impl TombstoneLedger for Unit {}
/// ```
pub trait TombstoneLedger: Send + Sync {
    /// 1 件を採番して追記し、採番した番号を返す。
    ///
    /// - 採番と追記は保存先の 1 つの原子的な操作。番号は単調に増えて重複せず、欠番は許す。追記済みの記録は変えない（AUDB-2）。
    /// - 保存先の形は `docs/records/` の TASK-27 の記録のうち名前が `ledger-store-check.md` で終わるものの「利用者の決定」。
    /// - 呼び出し元は `Ok` を得てから DB を更新し、`Err` なら DB を更新せず失敗を返す（ORST-9）。
    /// - `Unknown` は書けたと読まず、そのまま繰り返さない（AUDB-28）。
    fn append_ledger_entry(
        &self,
        entry: &NewLedgerEntry,
    ) -> impl Future<Output = Result<LedgerSeq, StoreError>> + Send;

    /// 最後に追記した番号（読み取りだけ）。空なら `Ok(None)`。失敗を `None` に倒さない。
    fn last_ledger_seq(&self)
    -> impl Future<Output = Result<Option<LedgerSeq>, StoreError>> + Send;

    /// `after` より後の記録を番号の昇順で最大 `limit` 件返す（読み取りだけ。`None` は先頭から）。
    ///
    /// - `after` の直後の記録から、番号の小さい順に、ある記録を抜かさずに返す。`limit` で切れるのは後ろだけ。
    /// - 返した最大の番号以下に、後から記録が増えない。
    /// - 失敗を空の並びに倒さず `Err` を返す。
    fn read_ledger_records_after(
        &self,
        after: Option<LedgerSeq>,
        limit: NonZeroU32,
    ) -> impl Future<Output = Result<Vec<LedgerRecord>, StoreError>> + Send;
}

/// 業務の DB の側の、台帳の適用の契約（仮称。AUDB-68・AUDB-70）。
///
/// ```
/// use fandhe_auth_core::db_contract::*;
/// use std::future::{ready, Future};
/// struct Unit;
/// impl LedgerApplicationStore for Unit {
///     fn applied_ledger_seq(&self) -> impl Future<Output = Result<Option<LedgerSeq>, StoreError>> + Send {
///         ready(Err(StoreError::Unknown))
///     }
///     fn reapply_ledger_records(&self, _: &LedgerReapplyBatch) -> impl Future<Output = Result<LedgerReapplyReport, StoreError>> + Send {
///         ready(Err(StoreError::Unknown))
///     }
/// }
/// fn assert_store<T: LedgerApplicationStore>() {}
/// assert_store::<Unit>();
/// ```
///
/// 操作は必須で、本体の無い実装は通らない（HOST-23）。
///
/// ```compile_fail
/// use fandhe_auth_core::db_contract::LedgerApplicationStore;
/// struct Unit;
/// impl LedgerApplicationStore for Unit {}
/// ```
pub trait LedgerApplicationStore: Send + Sync {
    /// そこまでの全部が適用済みの最後の番号（単なる最大ではない）。減らない。失敗を `None` に倒さない。
    ///
    /// 未決（決める人は利用者）: actor の無い記録を越えて進めるか。AUDB-70 の案（Claude の案）は、
    /// 警報の後に「適用しない」と記録して済みと数え、越えて進める。
    fn applied_ledger_seq(
        &self,
    ) -> impl Future<Output = Result<Option<LedgerSeq>, StoreError>> + Send;

    /// 台帳の記録を DB に適用する。本人確認・復旧・権限は判断しない（ORST-13）。
    ///
    /// - DB の更新と適用済みの番号の更新は 1 つのトランザクション（AUDB-68）。冪等で、同時に流しても二重に適用しない。
    /// - 同じ対象は番号が最大の記録に合わせ、削除は戻さない。より新しい番号が適用済みなら状態を戻さない（ORST-5）。
    /// - actor の無い記録は適用せず、番号を結果で返す。その番号を越えて進めるかは未決
    ///   （[`LedgerApplicationStore::applied_ledger_seq`]）。
    /// - 前提: `batch` に渡すのは、適用済みの番号（かそれより前）を `after` にして
    ///   [`TombstoneLedger::read_ledger_records_after`] で読んだ結果を、先頭も途中も抜かさないものに限る。
    ///   実装と呼び出し元は、この前提を満たさない並びで適用済みの番号を進めない（抜けた失効・削除が再適用されなくなる）。
    /// - 前提: 呼び出し元は、復元か書き込みの失敗かの判定の結果か、運用担当の記録を固定するまで本操作を呼ばない
    ///   （手動でも自動でも。ORST-13・AUDB-70）。先に番号が進むと見分ける手掛かりが消え、古い許可が残ったまま発行が再開しうる。
    /// - 未決（決める人は利用者）: 業務側の記録を同じ単位で残す形（[`super::Recorded`] で受けるか。HOST-11）。
    fn reapply_ledger_records(
        &self,
        batch: &LedgerReapplyBatch,
    ) -> impl Future<Output = Result<LedgerReapplyReport, StoreError>> + Send;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(seq: i64) -> LedgerRecord {
        LedgerRecord {
            seq: LedgerSeq(seq),
            kind: LedgerEntryKind::PrincipalDeletion,
            at_ms: 7,
        }
    }

    #[test]
    fn batch_accepts_empty_and_strictly_ascending() {
        assert!(LedgerReapplyBatch::new(Vec::new()).is_some());
        let batch = LedgerReapplyBatch::new(vec![record(1), record(3), record(4)]).unwrap();
        let seqs: Vec<i64> = batch.records().iter().map(|r| r.seq().get()).collect();
        assert_eq!(seqs, [1, 3, 4]);
    }

    #[test]
    fn batch_rejects_duplicate_and_descending() {
        assert!(LedgerReapplyBatch::new(vec![record(2), record(2)]).is_none());
        assert!(LedgerReapplyBatch::new(vec![record(3), record(2)]).is_none());
        assert!(LedgerReapplyBatch::new(vec![record(1), record(3), record(2)]).is_none());
    }

    #[test]
    fn accessors_return_stored_values() {
        let r = record(5);
        assert_eq!((r.seq().get(), r.at_ms()), (5, 7));
        assert_eq!(r.kind(), LedgerEntryKind::PrincipalDeletion);
        let e = NewLedgerEntry {
            kind: LedgerEntryKind::TotpRemoval,
            at_ms: 9,
        };
        assert_eq!((e.kind(), e.at_ms()), (LedgerEntryKind::TotpRemoval, 9));
    }
}
