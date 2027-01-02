//! 復元の世代の実装。`<root>/values/<世代>` の中身は同じ世代の 10 進で、今の世代は最大の番号。

use std::fmt;
use std::fs;
use std::path::PathBuf;

use fandhe_auth_core::db_contract::{
    GenerationAdvance, GenerationStore, RestoreGeneration, StoreError,
};

use super::{Published, create_root, failed, number_name, numbers, publish};

const VALUES: &str = "values";

/// ローカルのディレクトリの世代の保存先。開発・検証用で、本番の保存先に使わない。
///
/// 限界は module の doc。値は控えず、操作のたびに読む。
pub struct LocalDirGenerationStore {
    root: PathBuf,
}

impl LocalDirGenerationStore {
    /// 契約の外の明示の準備。新しいディレクトリに最初の値を書く。`root` が既にあれば何も変えず `Err`。
    ///
    /// 一度作った保存先を失った後の作り直しに使わない（`ORST-1`・`ORST-17`）。
    pub fn create(
        root: impl Into<PathBuf>,
        initial: RestoreGeneration,
    ) -> Result<Self, StoreError> {
        let store = Self { root: root.into() };
        create_root(&store.root, VALUES)?;
        match store.put(initial)? {
            Published::Done => Ok(store),
            Published::Exists => Err(StoreError::Unknown),
        }
    }

    /// 作成済みの保存先を開く。値を読めなければ `Err`。何も作らない。
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, StoreError> {
        let store = Self { root: root.into() };
        store.read()?;
        Ok(store)
    }

    fn put(&self, value: RestoreGeneration) -> Result<Published, StoreError> {
        publish(
            &self.root,
            &self.root.join(VALUES),
            &number_name(value.get()),
            value.get().to_string().as_bytes(),
        )
    }

    fn read(&self) -> Result<RestoreGeneration, StoreError> {
        let values = self.root.join(VALUES);
        let last = numbers(&values)?.pop_last().ok_or(StoreError::Unknown)?;
        let text = fs::read_to_string(values.join(number_name(last))).map_err(failed)?;
        if text != last.to_string() {
            return Err(StoreError::Unknown);
        }
        RestoreGeneration::new(last).ok_or(StoreError::Unknown)
    }
}

impl fmt::Debug for LocalDirGenerationStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LocalDirGenerationStore(..)")
    }
}

impl GenerationStore for LocalDirGenerationStore {
    async fn current_generation(&self) -> Result<RestoreGeneration, StoreError> {
        self.read()
    }

    async fn advance_generation(
        &self,
        from: RestoreGeneration,
    ) -> Result<GenerationAdvance, StoreError> {
        let current = self.read()?;
        if current != from {
            return Ok(GenerationAdvance::Unmatched { current });
        }
        let next = from.get().checked_add(1).and_then(RestoreGeneration::new);
        let next = next.ok_or(StoreError::Unknown)?;
        match self.put(next)? {
            Published::Done => Ok(GenerationAdvance::Advanced(next)),
            Published::Exists => Ok(GenerationAdvance::Unmatched {
                current: self.read()?,
            }),
        }
    }
}
