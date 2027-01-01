//! 発行の記録の保存先の試験用のメモリ実装（止める・遅らせる・失敗させる・読み返す）。

use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fandhe_auth_adapter_pg::{
    IssuanceRecordCopy, IssuanceRecordSink, IssuanceRoute, IssuanceSinkError,
};

/// 保存した中身（経路と事象の時刻）。
type Content = (IssuanceRoute, i64);

#[derive(Clone, Default)]
pub struct MemorySink {
    records: Arc<Mutex<Vec<(String, Content)>>>,
    failures: Arc<Mutex<HashMap<String, IssuanceSinkError>>>,
    down: Arc<AtomicBool>,
    delay_ms: Arc<AtomicU64>,
}

impl MemorySink {
    pub fn set_available(&self, available: bool) {
        self.down.store(!available, Ordering::SeqCst);
    }

    pub fn set_delay(&self, delay: Duration) {
        let ms = u64::try_from(delay.as_millis()).expect("delay");
        self.delay_ms.store(ms, Ordering::SeqCst);
    }

    /// 追記を通さずに 1 件を置く（中身の食い違いの仕込み）。
    pub fn plant(&self, record_id: &str, route: IssuanceRoute, at_ms: i64) {
        let mut records = self.records.lock().expect("records");
        records.push((record_id.to_owned(), (route, at_ms)));
    }

    /// この ID の追記を、決めた誤りで失敗させる。
    pub fn fail(&self, record_id: &str, error: IssuanceSinkError) {
        let mut failures = self.failures.lock().expect("failures");
        failures.insert(record_id.to_owned(), error);
    }

    pub fn content(&self, record_id: &str) -> Option<(IssuanceRoute, i64)> {
        let records = self.records.lock().expect("records");
        records
            .iter()
            .find(|(id, _)| id == record_id)
            .map(|(_, content)| *content)
    }

    pub fn ids(&self) -> Vec<String> {
        let records = self.records.lock().expect("records");
        records.iter().map(|(id, _)| id.clone()).collect()
    }
}

impl IssuanceRecordSink for MemorySink {
    fn append(
        &self,
        record: &IssuanceRecordCopy,
    ) -> impl Future<Output = Result<(), IssuanceSinkError>> + Send {
        let id = record.record_id().to_owned();
        let content = (record.route(), record.at_ms());
        async move {
            let delay = self.delay_ms.load(Ordering::SeqCst);
            if delay > 0 {
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
            if self.down.load(Ordering::SeqCst) {
                return Err(IssuanceSinkError::Unavailable);
            }
            if let Some(error) = self.failures.lock().expect("failures").get(&id) {
                return Err(*error);
            }
            let mut records = self.records.lock().expect("records");
            match records.iter().find(|(stored, _)| *stored == id) {
                Some((_, stored)) if *stored == content => Ok(()),
                Some(_) => Err(IssuanceSinkError::Conflict),
                None => {
                    records.push((id, content));
                    Ok(())
                }
            }
        }
    }
}
