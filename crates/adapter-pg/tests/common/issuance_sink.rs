//! 発行の記録の保存先の試験用のメモリ実装（止める・遅らせる・読み返す）。

use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fandhe_auth_adapter_pg::{IssuanceRecordCopy, IssuanceRecordSink, IssuanceSinkError};

#[derive(Clone, Default)]
pub struct MemorySink {
    records: Arc<Mutex<Vec<IssuanceRecordCopy>>>,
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

    pub fn ids(&self) -> Vec<String> {
        let records = self.records.lock().expect("records");
        records.iter().map(|r| r.record_id().to_owned()).collect()
    }
}

impl IssuanceRecordSink for MemorySink {
    fn append(
        &self,
        record: &IssuanceRecordCopy,
    ) -> impl Future<Output = Result<(), IssuanceSinkError>> + Send {
        let record = record.clone();
        async move {
            let delay = self.delay_ms.load(Ordering::SeqCst);
            if delay > 0 {
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
            if self.down.load(Ordering::SeqCst) {
                return Err(IssuanceSinkError::Unavailable);
            }
            let mut records = self.records.lock().expect("records");
            match records.iter().find(|r| r.record_id() == record.record_id()) {
                Some(stored) if *stored == record => Ok(()),
                Some(_) => Err(IssuanceSinkError::Conflict),
                None => {
                    records.push(record);
                    Ok(())
                }
            }
        }
    }
}
