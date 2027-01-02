//! 台帳の実装。`<root>/ledger.id` に台帳の ID、`<root>/records/<番号>` に 1 記録 1 ファイル。

use std::fmt;
use std::fs;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};

use fandhe_auth_core::db_contract::{
    LedgerHead, LedgerId, LedgerPage, LedgerReceipt, LedgerSeq, NewLedgerEntry, StoreError,
    TombstoneLedger,
};

use super::{
    Published, create_root, failed, hex, number_name, numbers, publish, random_16, record, unhex,
};

const ID_FILE: &str = "ledger.id";
const RECORDS: &str = "records";

fn next_number(last: Option<i64>) -> Result<i64, StoreError> {
    last.unwrap_or(0).checked_add(1).ok_or(StoreError::Unknown)
}

/// ローカルのディレクトリの台帳。開発・検証用で、本番の保存先に使わない。
///
/// 限界は module の doc。台帳の ID は控えず、操作のたびに読む。
pub struct LocalDirLedger {
    root: PathBuf,
}

impl LocalDirLedger {
    /// 新しいディレクトリに空の台帳を作る。`root` が既にあれば何も変えず `Err`。
    pub fn create(root: impl Into<PathBuf>) -> Result<Self, StoreError> {
        let root = root.into();
        create_root(&root, RECORDS)?;
        // ID は最後に公開する。途中で止まった保存先は開けない。
        let id = hex(&random_16()?);
        match publish(&root, &root, ID_FILE, id.as_bytes())? {
            Published::Done => Ok(Self { root }),
            Published::Exists => Err(StoreError::Unknown),
        }
    }

    /// 作成済みの台帳を開く。ID を読めなければ `Err`。何も作らない。
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, StoreError> {
        let ledger = Self { root: root.into() };
        ledger.id()?;
        Ok(ledger)
    }

    fn id(&self) -> Result<LedgerId, StoreError> {
        let text = fs::read_to_string(self.root.join(ID_FILE)).map_err(failed)?;
        let bytes = unhex(&text).and_then(|b| <[u8; 16]>::try_from(b).ok());
        bytes.map(LedgerId::new).ok_or(StoreError::Unknown)
    }

    /// `op` の前後で読んだ台帳の ID が同じときだけ、ID と結果を返す。
    ///
    /// 1 回の読みではない（限界は module の doc）。`op` が書いた記録は、`Err` でも残る。
    fn with_unchanged_id<T>(
        &self,
        op: impl FnOnce(LedgerId) -> Result<T, StoreError>,
    ) -> Result<(LedgerId, T), StoreError> {
        let id = self.id()?;
        let value = op(id)?;
        if self.id()? != id {
            return Err(StoreError::Unknown);
        }
        Ok((id, value))
    }

    /// 最後の番号。1 からの並びに欠けがあれば `Err`。
    fn last(&self, records: &Path) -> Result<Option<i64>, StoreError> {
        let mut expected = 1;
        let mut last = None;
        for number in numbers(records)? {
            // 一覧の走査中に足されたファイルは出ないことがあるので、直接確かめる。
            for missing in expected..number {
                if !records
                    .join(number_name(missing))
                    .try_exists()
                    .map_err(failed)?
                {
                    return Err(StoreError::Unknown);
                }
            }
            expected = number.saturating_add(1);
            last = Some(number);
        }
        Ok(last)
    }
}

impl fmt::Debug for LocalDirLedger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LocalDirLedger(..)")
    }
}

impl TombstoneLedger for LocalDirLedger {
    async fn append_ledger_entry(
        &self,
        entry: &NewLedgerEntry,
    ) -> Result<LedgerReceipt, StoreError> {
        let (id, number) = self.with_unchanged_id(|id| {
            let body = record::encode(id, entry)?;
            let records = self.root.join(RECORDS);
            let mut number = next_number(self.last(&records)?)?;
            // 同じ番号を先に取られたら次の番号へ進む。
            while publish(&self.root, &records, &number_name(number), body.as_bytes())?
                == Published::Exists
            {
                number = next_number(Some(number))?;
            }
            Ok(number)
        })?;
        let seq = LedgerSeq::new(number).ok_or(StoreError::Unknown)?;
        Ok(LedgerReceipt::new(id, seq))
    }

    async fn ledger_head(&self) -> Result<LedgerHead, StoreError> {
        let (id, last) = self.with_unchanged_id(|_| self.last(&self.root.join(RECORDS)))?;
        Ok(LedgerHead::new(id, last.and_then(LedgerSeq::new)))
    }

    async fn read_ledger_records_after(
        &self,
        after: Option<LedgerSeq>,
        limit: NonZeroU32,
    ) -> Result<LedgerPage, StoreError> {
        let (id, page) = self.with_unchanged_id(|id| {
            let records = self.root.join(RECORDS);
            let last = self.last(&records)?.unwrap_or(0);
            let mut page = Vec::new();
            let mut number = after.map_or(0, LedgerSeq::get);
            while number < last && page.len() < limit.get() as usize {
                number += 1;
                let text = fs::read_to_string(records.join(number_name(number))).map_err(failed)?;
                let seq = LedgerSeq::new(number).ok_or(StoreError::Unknown)?;
                page.push(record::decode(id, seq, &text)?);
            }
            Ok(page)
        })?;
        Ok(LedgerPage::new(id, page))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbering_stops_at_the_upper_limit() {
        assert_eq!(next_number(None), Ok(1));
        assert_eq!(next_number(Some(1)), Ok(2));
        assert_eq!(next_number(Some(i64::MAX)), Err(StoreError::Unknown));
    }

    // AUDB-68: 操作の途中で台帳の ID が変わったら、結果を返さない。
    #[test]
    fn an_id_that_changes_during_an_operation_is_an_error() {
        let name = format!("fandhe-local-ledger-{}", hex(&random_16().expect("random")));
        let root = std::env::temp_dir().join(name);
        let ledger = LocalDirLedger::create(&root).expect("create");
        let unchanged = ledger.with_unchanged_id(|_| Ok(()));
        let changed = ledger.with_unchanged_id(|id| {
            let mut other = id.to_bytes();
            other[0] ^= 1;
            fs::write(root.join(ID_FILE), hex(&other)).map_err(failed)
        });
        let _ = fs::remove_dir_all(&root);
        assert!(unchanged.is_ok());
        assert_eq!(changed.map(|_| ()), Err(StoreError::Unknown));
    }
}
