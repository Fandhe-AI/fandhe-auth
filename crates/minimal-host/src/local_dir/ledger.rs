//! 台帳の実装。`<root>/ledger.id` に台帳の ID、`<root>/records-<台帳の ID>/<番号>` に 1 記録 1 ファイル。

use std::fmt;
#[cfg(test)]
use std::fs;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};

use fandhe_auth_core::db_contract::{
    LedgerHead, LedgerId, LedgerPage, LedgerReceipt, LedgerRecord, LedgerSeq, NewLedgerEntry,
    StoreError, TombstoneLedger,
};

use super::{
    Published, create_root, failed, hex, number_name, numbers, publish, random_16, read_text,
    record, unhex,
};

const ID_FILE: &str = "ledger.id";
const RECORDS: &str = "records";

/// 記録のディレクトリの名前。
fn records_name(id: LedgerId) -> String {
    format!("{RECORDS}-{}", hex(&id.to_bytes()))
}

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
        let ledger = Self { root: root.into() };
        let id = LedgerId::new(random_16()?);
        create_root(&ledger.root, &records_name(id))?;
        // ID は最後に公開する。途中で止まった保存先は開けない。
        let text = hex(&id.to_bytes());
        match publish(&ledger.root, &ledger.root, ID_FILE, text.as_bytes())? {
            Published::Done => Ok(ledger),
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
        let text = read_text(&self.root.join(ID_FILE))?;
        let bytes = unhex(&text).and_then(|b| <[u8; 16]>::try_from(b).ok());
        bytes.map(LedgerId::new).ok_or(StoreError::Unknown)
    }

    /// 台帳 `id` の記録の置き場。番号と ID を同じパスで結び付けるので、別の台帳の上では「無い」で誤りになる。
    fn records_dir(&self, id: LedgerId) -> PathBuf {
        self.root.join(records_name(id))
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

    fn read_record(
        &self,
        records: &Path,
        id: LedgerId,
        seq: LedgerSeq,
    ) -> Result<LedgerRecord, StoreError> {
        let text = read_text(&records.join(number_name(seq.get())))?;
        record::decode(id, seq, &text)
    }

    /// 台帳 `id` へ追記して番号を返す。
    fn append_as(&self, id: LedgerId, entry: &NewLedgerEntry) -> Result<LedgerSeq, StoreError> {
        let body = record::encode(id, entry)?;
        let records = self.records_dir(id);
        let mut number = next_number(self.last(&records)?)?;
        // 同じ番号を先に取られたら次の番号へ進む。
        while publish(&self.root, &records, &number_name(number), body.as_bytes())?
            == Published::Exists
        {
            number = next_number(Some(number))?;
        }
        LedgerSeq::new(number).ok_or(StoreError::Unknown)
    }

    /// 台帳 `id` の最後の番号。その記録を読めなければ `Err`。
    fn head_as(&self, id: LedgerId) -> Result<Option<LedgerSeq>, StoreError> {
        let records = self.records_dir(id);
        let last = self.last(&records)?.and_then(LedgerSeq::new);
        if let Some(seq) = last {
            self.read_record(&records, id, seq)?;
        }
        Ok(last)
    }

    /// 台帳 `id` の `after` より後の記録。
    fn records_as(
        &self,
        id: LedgerId,
        after: Option<LedgerSeq>,
        limit: NonZeroU32,
    ) -> Result<Vec<LedgerRecord>, StoreError> {
        let records = self.records_dir(id);
        let last = self.last(&records)?.unwrap_or(0);
        let mut page = Vec::new();
        let mut number = after.map_or(0, LedgerSeq::get);
        while number < last && page.len() < limit.get() as usize {
            number += 1;
            let seq = LedgerSeq::new(number).ok_or(StoreError::Unknown)?;
            page.push(self.read_record(&records, id, seq)?);
        }
        Ok(page)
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
        let id = self.id()?;
        Ok(LedgerReceipt::new(id, self.append_as(id, entry)?))
    }

    async fn ledger_head(&self) -> Result<LedgerHead, StoreError> {
        let id = self.id()?;
        Ok(LedgerHead::new(id, self.head_as(id)?))
    }

    async fn read_ledger_records_after(
        &self,
        after: Option<LedgerSeq>,
        limit: NonZeroU32,
    ) -> Result<LedgerPage, StoreError> {
        let id = self.id()?;
        Ok(LedgerPage::new(id, self.records_as(id, after, limit)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fandhe_auth_core::db_contract::{LedgerActor, LedgerChange, LedgerWriterId, PrincipalId};

    #[test]
    fn numbering_stops_at_the_upper_limit() {
        assert_eq!(next_number(None), Ok(1));
        assert_eq!(next_number(Some(1)), Ok(2));
        assert_eq!(next_number(Some(i64::MAX)), Err(StoreError::Unknown));
    }

    fn entry() -> NewLedgerEntry {
        let id = PrincipalId::new(vec![1; 16]).expect("principal");
        NewLedgerEntry::new(
            LedgerChange::principal_suspension(id.clone()),
            LedgerActor::Principal(id),
            1,
            LedgerWriterId::new([1; 16]),
        )
        .expect("entry")
    }

    // AUDB-68: ID を読んだ後で保存先が別の台帳へ替わったら、別の台帳の結果を元の ID で返さない。
    #[test]
    fn a_store_swapped_after_reading_the_id_is_an_error() {
        let name = format!("fandhe-local-ledger-{}", hex(&random_16().expect("random")));
        let base = std::env::temp_dir().join(name);
        fs::create_dir(&base).expect("scratch");
        let [root, other, aside] = ["ledger", "other", "aside"].map(|n| base.join(n));
        let ledger = LocalDirLedger::create(&root).expect("create");
        let foreign = LocalDirLedger::create(&other).expect("other");
        let id = ledger.id().expect("id");
        let foreign_id = foreign.id().expect("foreign id");
        let limit = NonZeroU32::MIN.saturating_add(9);

        // 空の台帳の先頭・空の並び・追記と、記録がある台帳への同じ操作。
        for filled in [false, true] {
            if filled {
                foreign.append_as(foreign_id, &entry()).expect("foreign");
            }
            fs::rename(&root, &aside).expect("aside");
            fs::rename(&other, &root).expect("swap");
            let appended = ledger.append_as(id, &entry());
            let head = ledger.head_as(id);
            let page = ledger.records_as(id, None, limit);
            let untouched = ledger.records_as(foreign_id, None, limit);
            fs::rename(&root, &other).expect("swap back");
            fs::rename(&aside, &root).expect("restore");
            assert_eq!(appended, Err(StoreError::Unknown));
            assert_eq!(head, Err(StoreError::Unknown));
            assert_eq!(page.map(|p| p.len()), Err(StoreError::Unknown));
            assert_eq!(untouched.map(|p| p.len()), Ok(usize::from(filled)));
        }
        let own = ledger.append_as(id, &entry());
        let _ = fs::remove_dir_all(&base);
        assert_eq!(own.map(LedgerSeq::get), Ok(1));
    }
}
