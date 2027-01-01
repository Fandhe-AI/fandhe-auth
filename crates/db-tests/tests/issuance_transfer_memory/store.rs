//! 転送の完了を待つ構成の試験用のメモリ実装。
//!
//! 記録の ID は復元の対象の外で採る（乱数の ID の代わり）。位置は業務の側の状態で、復元で戻る。

use std::future::{Future, ready};
use std::sync::{Mutex, MutexGuard};

use fandhe_auth_core::db_contract::{IssuanceRecordTransfer, Rejection, StoreError};
use fandhe_auth_db_tests::contract::issuance_transfer::{IssuanceTransferProbe, TransferRoute};

use super::broken::Fault;

/// 業務の DB にあたる状態。
#[derive(Debug, Clone, Default)]
pub struct Business {
    /// 用意した値が消費済みか。
    consumed: Vec<bool>,
    /// commit 済みの記録（位置, ID）。
    records: Vec<(u64, String)>,
    position: u64,
}

#[derive(Default)]
struct State {
    business: Business,
    sink: Vec<(u64, String)>,
    down: bool,
    ids: u64,
    /// commit の後に `Unknown` を返した値の番号。
    unknown: Vec<usize>,
}

#[derive(Default)]
pub struct MemoryIssuance {
    state: Mutex<State>,
    fault: Option<Fault>,
}

enum Stop {
    None,
    BeforeTransfer,
    RecordFailure,
}

impl MemoryIssuance {
    pub fn broken(fault: Fault) -> Self {
        Self {
            fault: Some(fault),
            ..Self::default()
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().expect("state")
    }

    pub fn snapshot(&self) -> Business {
        self.lock().business.clone()
    }

    /// 用意の表は戻さない（戻った後に用意する番号が重ならないようにする）。
    pub fn restore(&self, snapshot: Business) {
        let mut s = self.lock();
        s.business.records = snapshot.records;
        s.business.position = snapshot.position;
    }

    fn send(&self, s: &mut State, record: (u64, String)) -> bool {
        if s.down {
            return false;
        }
        if self.fault == Some(Fault::WriteTwice) {
            s.sink.extend([record.clone(), record]);
        } else if !s.sink.iter().any(|r| r.1 == record.1) {
            s.sink.push(record);
        }
        true
    }

    fn run(&self, prepared: u64, stop: Stop) -> Result<(), StoreError> {
        let mut s = self.lock();
        let index = usize::try_from(prepared).map_err(|_| StoreError::Unknown)?;
        if *s.business.consumed.get(index).ok_or(StoreError::Unknown)? {
            if self.fault == Some(Fault::SucceedOnReplayAfterUnknown) && s.unknown.contains(&index)
            {
                return Ok(());
            }
            if self.fault == Some(Fault::RejectionAsUnknownWhileDown) && s.down {
                return Err(StoreError::Unknown);
            }
            return Err(StoreError::Rejected(Rejection::AlreadyConsumed));
        }
        s.ids += 1;
        let record = (s.business.position + 1, format!("record-{}", s.ids));
        if matches!(stop, Stop::RecordFailure) {
            if self.fault == Some(Fault::SendBeforeCommit) {
                self.send(&mut s, record);
            }
            return Err(StoreError::Unknown);
        }
        s.business.consumed[index] = true;
        s.business.position = record.0;
        s.business.records.push(record.clone());
        if matches!(stop, Stop::BeforeTransfer) || self.fault == Some(Fault::SucceedBeforeReceipt) {
            return Ok(());
        }
        if self.fault == Some(Fault::JudgeByPosition) && s.sink.iter().any(|r| r.0 >= record.0) {
            return Ok(());
        }
        if self.send(&mut s, record) {
            return Ok(());
        }
        match self.fault {
            Some(Fault::SucceedOnTimeout) => Ok(()),
            Some(Fault::TimeoutAsRetryable) => Err(StoreError::Retryable),
            Some(Fault::TimeoutAsRejected) => Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
            _ => {
                s.unknown.push(index);
                Err(StoreError::Unknown)
            }
        }
    }
}

impl IssuanceRecordTransfer for MemoryIssuance {
    fn transfer_pending_issuance_records(
        &self,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut s = self.lock();
        let mut records = s.business.records.clone();
        if self.fault == Some(Fault::BackfillDropsOne) {
            records.pop();
        }
        let mut result = Ok(());
        for record in records {
            if !self.send(&mut s, record) {
                if self.fault != Some(Fault::BackfillOkWhileDown) {
                    result = Err(StoreError::Retryable);
                }
                break;
            }
        }
        ready(result)
    }
}

impl IssuanceTransferProbe for MemoryIssuance {
    fn prepare_issuance(
        &self,
        _: TransferRoute,
    ) -> impl Future<Output = Result<u64, StoreError>> + Send {
        let mut s = self.lock();
        s.business.consumed.push(false);
        ready(Ok(s.business.consumed.len() as u64 - 1))
    }

    fn issue(&self, prepared: u64) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(self.run(prepared, Stop::None))
    }

    fn issue_stopping_before_transfer(
        &self,
        prepared: u64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(self.run(prepared, Stop::BeforeTransfer))
    }

    fn issue_with_record_failure(
        &self,
        prepared: u64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(self.run(prepared, Stop::RecordFailure))
    }

    fn set_sink_available(&self, available: bool) {
        self.lock().down = !available;
    }

    fn committed_records(&self) -> impl Future<Output = Result<Vec<String>, StoreError>> + Send {
        ready(Ok(self
            .lock()
            .business
            .records
            .iter()
            .map(|r| r.1.clone())
            .collect()))
    }

    fn sink_records(&self) -> impl Future<Output = Result<Vec<String>, StoreError>> + Send {
        ready(Ok(self.lock().sink.iter().map(|r| r.1.clone()).collect()))
    }
}
