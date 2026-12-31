//! 第三者の組込み先に見立てた、開始した値の保存の口の実装と、契約ケースの実行（`OCL-49`・LIB-11・#8097）。
//!
//! - 本体の公開 API と std だけで書く。`client` は試験だけの依存なので、実装は `src/` に置かない。
//! - 保存先の役は 1 つの `Mutex` で、lock を保つ 1 区間が 1 つの原子的な操作に当たる。
//! - 模擬の合格は確定の根拠にしない（ACPT-7）。

use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use fandhe_auth_client::pending_port::{
    PendingConsume, PendingPeek, PendingPut, PendingStartKey, PendingStartStore,
    PendingStoreFailed, SealedPending,
};
use fandhe_auth_db_tests::contract::pending_start_store::{
    EnvironmentFailed, PendingStartStoreEnvironment,
};
use fandhe_auth_db_tests::suite::{ExpiredRowDeletion, Verdict, pending_start_store_report};

/// 応答 1 回の上限。
const LIMIT: Duration = Duration::from_millis(500);
/// 環境の今の時刻。この保存先は自分の時計を持たないので、固定の値でよい。
const NOW: i64 = 2_000_000_000;

struct Row {
    key: PendingStartKey,
    /// `None` は消費済みの印。
    sealed: Option<SealedPending>,
    expires_at: i64,
}

type Table = Arc<Mutex<Vec<Row>>>;

struct Store {
    table: Table,
    /// わざと入れる欠陥: 消費の判定と変更を、別の区間にする。
    split_consume: bool,
}

/// 同じ鍵の行を探す。
fn find<'a>(rows: &'a mut [Row], key: &PendingStartKey) -> Option<&'a mut Row> {
    rows.iter_mut()
        .find(|row| row.key.as_secret().expose() == key.as_secret().expose())
}

/// 1 回だけ譲る。
async fn yield_once() {
    let mut yielded = false;
    std::future::poll_fn(move |cx| {
        if yielded {
            Poll::Ready(())
        } else {
            yielded = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    })
    .await
}

impl Store {
    fn rows(&self) -> std::sync::MutexGuard<'_, Vec<Row>> {
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl PendingStartStore for Store {
    async fn put(
        &self,
        key: PendingStartKey,
        sealed: SealedPending,
        expires_at_unix_secs: i64,
    ) -> Result<PendingPut, PendingStoreFailed> {
        yield_once().await;
        let mut rows = self.rows();
        if find(&mut rows, &key).is_some() {
            return Ok(PendingPut::AlreadyExists);
        }
        rows.push(Row {
            key,
            sealed: Some(sealed),
            expires_at: expires_at_unix_secs,
        });
        Ok(PendingPut::Stored)
    }

    async fn peek(&self, key: &PendingStartKey) -> Result<PendingPeek, PendingStoreFailed> {
        yield_once().await;
        Ok(match find(&mut self.rows(), key) {
            Some(row) => match &row.sealed {
                Some(sealed) => PendingPeek::Pending(sealed.clone()),
                None => PendingPeek::Consumed,
            },
            None => PendingPeek::NotFound,
        })
    }

    async fn consume_once(
        &self,
        key: &PendingStartKey,
        now_unix_secs: i64,
    ) -> Result<PendingConsume, PendingStoreFailed> {
        yield_once().await;
        let early = if self.split_consume {
            let read = find(&mut self.rows(), key).and_then(|row| row.sealed.clone());
            yield_once().await;
            read
        } else {
            None
        };
        let mut rows = self.rows();
        let Some(row) = find(&mut rows, key) else {
            return Ok(PendingConsume::NotFound);
        };
        Ok(match early.or_else(|| row.sealed.clone()) {
            None => PendingConsume::AlreadyConsumed,
            Some(sealed) => {
                row.sealed = None;
                if now_unix_secs >= row.expires_at {
                    PendingConsume::Expired
                } else {
                    PendingConsume::Consumed(sealed)
                }
            }
        })
    }

    async fn purge_expired(&self, now_unix_secs: i64) -> Result<u64, PendingStoreFailed> {
        yield_once().await;
        let mut rows = self.rows();
        let before = rows.len();
        rows.retain(|row| row.expires_at > now_unix_secs);
        u64::try_from(before - rows.len()).map_err(|_| PendingStoreFailed)
    }
}

struct Host {
    split_consume: bool,
}

impl PendingStartStoreEnvironment for Host {
    type Records = Table;
    type Store = Store;

    async fn new_records(&self) -> Result<Table, EnvironmentFailed> {
        Ok(Table::default())
    }

    async fn open(&self, records: &Table) -> Result<Store, EnvironmentFailed> {
        Ok(Store {
            table: Arc::clone(records),
            split_consume: self.split_consume,
        })
    }

    fn now_unix_secs(&self) -> i64 {
        NOW
    }
}

/// future を、完了するか上限の時間が過ぎるまで進める（この保存先は他のスレッドを待たない）。
fn advance(mut task: std::pin::Pin<&mut (dyn Future<Output = ()> + '_)>, _limit: Duration) {
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..1_000 {
        if task.as_mut().poll(&mut cx).is_ready() {
            return;
        }
    }
}

#[test]
fn the_third_party_store_passes_every_case() {
    let report = pending_start_store_report(
        "third-party",
        &Host {
            split_consume: false,
        },
        advance,
        LIMIT,
        ExpiredRowDeletion::PurgeOnly,
    );
    report.assert_clean();
    assert_eq!(report.executed(), 13);
}

#[test]
fn a_split_consume_is_caught() {
    let report = pending_start_store_report(
        "split consume",
        &Host {
            split_consume: true,
        },
        advance,
        LIMIT,
        ExpiredRowDeletion::PurgeOnly,
    );
    let failed: Vec<&str> = report
        .outcomes()
        .iter()
        .filter(|(_, verdict)| *verdict != Verdict::Passed)
        .map(|&(name, _)| name)
        .collect();
    assert_eq!(failed, ["concurrent consume"]);
}
