//! 接続の登録の契約ケース（AUDB-83）を、試験専用の偽の実装で確かめる（TASK-800 2/6）。
//! 偽の実装はメモリ実装（TASK-716）でも DB の実装でもなく、`tests/` の中だけに置く。

use fandhe_auth_core::db_contract::{ExternalRegistration, ExternalStore, Rejection, StoreError};
use fandhe_auth_core::external_login::{ConnectionId, PluginId};
use fandhe_auth_db_tests::contract;
use fandhe_auth_db_tests::runner::{Report, run_cases};
use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

fn block_on<F: Future>(fut: F) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

/// 一度だけ `Pending` を返してから進む future（並列の交錯を起こす）。
struct YieldOnce(bool);
impl Future for YieldOnce {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.0 {
            Poll::Ready(())
        } else {
            self.0 = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

#[derive(Clone, Copy)]
enum Mode {
    Correct,
    /// 同じ ID があれば「登録済み」を返す。
    CorrectRejectsDup,
    /// 確かめずに足す。
    AppendsOnReput,
    /// ロックを外して読み、yield の後に足す（読んでから書く 2 操作）。
    SplitReadThenWrite,
    /// 再 put を `Retryable` で返す。
    RetryableOnReput,
    /// 再 put で SAML の対応表を空にして置き換える。
    DropsMapOnReput,
    /// `list` が失敗する。
    ListFails,
}

struct Fake(Mode, Mutex<Vec<ExternalRegistration>>);
impl Fake {
    fn new(m: Mode) -> Self {
        Self(m, Mutex::new(Vec::new()))
    }
}

fn has(v: &[ExternalRegistration], id: &ConnectionId) -> bool {
    v.iter().any(|r| r.connection_id() == id)
}

impl ExternalStore for Fake {
    async fn put_connection_registration(
        &self,
        reg: &ExternalRegistration,
    ) -> Result<(), StoreError> {
        YieldOnce(false).await;
        match self.0 {
            Mode::AppendsOnReput | Mode::ListFails => {
                self.1.lock().expect("lock").push(reg.clone());
                Ok(())
            }
            Mode::SplitReadThenWrite => {
                let exists = has(&self.1.lock().expect("lock"), reg.connection_id());
                YieldOnce(false).await;
                if !exists {
                    self.1.lock().expect("lock").push(reg.clone());
                }
                Ok(())
            }
            Mode::Correct
            | Mode::CorrectRejectsDup
            | Mode::RetryableOnReput
            | Mode::DropsMapOnReput => {
                let mut m = self.1.lock().expect("lock");
                if !has(&m, reg.connection_id()) {
                    m.push(reg.clone());
                    return Ok(());
                }
                match self.0 {
                    Mode::CorrectRejectsDup => {
                        Err(StoreError::Rejected(Rejection::AlreadyRegistered))
                    }
                    Mode::RetryableOnReput => Err(StoreError::Retryable),
                    Mode::DropsMapOnReput => {
                        m.retain(|r| r.connection_id() != reg.connection_id());
                        m.push(ExternalRegistration::new(
                            reg.connection_id().clone(),
                            PluginId::new("audb83-plugin").map_err(|_| StoreError::Unknown)?,
                            reg.method(),
                            BTreeMap::new(),
                        ));
                        Ok(())
                    }
                    _ => Ok(()),
                }
            }
        }
    }

    fn list_connection_registrations(
        &self,
    ) -> impl Future<Output = Result<Vec<ExternalRegistration>, StoreError>> + Send {
        std::future::ready(if matches!(self.0, Mode::ListFails) {
            Err(StoreError::Unknown)
        } else {
            Ok(self.1.lock().expect("lock").clone())
        })
    }
}

fn run(m: Mode) -> Report {
    block_on(run_cases(
        "fake",
        move || Fake::new(m),
        &contract::external::cases(),
    ))
}

fn failed_ids(r: &Report) -> Vec<&'static str> {
    let mut v: Vec<_> = r
        .outcomes
        .iter()
        .filter(|o| o.failure.is_some())
        .map(|o| o.id)
        .collect();
    v.sort_unstable();
    v
}

const REPUT: &str = "AUDB-83/reput-idempotent";
const CONCURRENT: &str = "AUDB-83/concurrent-put";

#[test]
fn correct_store_passes() {
    let r = run(Mode::Correct);
    assert_eq!((r.executed(), r.failed()), (2, 0));
}

#[test]
fn store_rejecting_duplicates_passes() {
    let r = run(Mode::CorrectRejectsDup);
    assert_eq!((r.executed(), r.failed()), (2, 0));
}

#[test]
fn store_appending_on_reput_fails_both_cases() {
    let r = run(Mode::AppendsOnReput);
    assert_eq!(failed_ids(&r), [CONCURRENT, REPUT]);
}

#[test]
fn store_splitting_read_and_write_fails_the_concurrent_case() {
    let r = run(Mode::SplitReadThenWrite);
    assert_eq!(failed_ids(&r), [CONCURRENT]);
}

#[test]
fn store_returning_retryable_on_reput_fails_the_reput_case() {
    let r = run(Mode::RetryableOnReput);
    assert!(failed_ids(&r).contains(&REPUT));
}

#[test]
fn store_dropping_the_map_on_reput_fails_the_reput_case() {
    let r = run(Mode::DropsMapOnReput);
    assert!(failed_ids(&r).contains(&REPUT));
}

#[test]
fn store_failing_list_fails_both_cases() {
    let r = run(Mode::ListFails);
    assert_eq!(failed_ids(&r), [CONCURRENT, REPUT]);
}
