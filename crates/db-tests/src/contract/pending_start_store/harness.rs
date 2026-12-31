//! ケースが口と環境を呼ぶ部品。全ての呼び出しに上限の時間を掛ける。

use std::cell::Cell;
use std::future::Future;
use std::hash::{BuildHasher, RandomState};
use std::io::Write;
use std::pin::pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::Poll;
use std::time::Duration;

use fandhe_auth_client::pending_port::{
    PendingConsume, PendingPeek, PendingPut, PendingStartKey, PendingStartStore,
    PendingStoreFailed, SealedPending,
};
use fandhe_auth_secret::SecretString;

use super::{EnvironmentFailed, ExpiredRowDeletion, PendingStartStoreEnvironment, Task};
use crate::contract::plugin::inspect::same;
use crate::contract::session_token_store::{UnconfirmedReason, Verdict};

const SLOW: &str = "a call did not complete within the response limit";
const ENVIRONMENT: &str = "the test environment failed";
const UNEXPECTED: &str = "the store returned a result the case does not know";

/// 合格でない終わり方。
#[derive(Debug)]
pub(crate) enum PendingStop {
    Failed(&'static str),
    Unconfirmed(UnconfirmedReason),
}

impl From<&'static str> for PendingStop {
    fn from(reason: &'static str) -> Self {
        PendingStop::Failed(reason)
    }
}

pub(crate) type PendingOutcome = Result<(), PendingStop>;

pub(super) fn ensure(ok: bool, reason: &'static str) -> PendingOutcome {
    if ok {
        Ok(())
    } else {
        Err(PendingStop::Failed(reason))
    }
}

/// 進める関数と、応答 1 回の上限。
#[derive(Clone, Copy)]
pub(crate) struct PendingDrive<'a> {
    pub(crate) advance: &'a dyn Fn(Task<'_>, Duration),
    pub(crate) limit: Duration,
}

impl PendingDrive<'_> {
    fn finish<F: Future>(&self, fut: F) -> Result<F::Output, &'static str> {
        let mut out = None;
        {
            let task = pin!(async { out = Some(fut.await) });
            (self.advance)(task, self.limit);
        }
        out.ok_or(SLOW)
    }
}

/// 2 つの future を同じ poll の周回で進める。
pub(super) async fn both<T>(
    first: impl Future<Output = T>,
    second: impl Future<Output = T>,
) -> (T, T) {
    let (mut first, mut second) = (pin!(first), pin!(second));
    let (mut one, mut two) = (None, None);
    std::future::poll_fn(move |cx| {
        if one.is_none()
            && let Poll::Ready(out) = first.as_mut().poll(cx)
        {
            one = Some(out);
        }
        if two.is_none()
            && let Poll::Ready(out) = second.as_mut().poll(cx)
        {
            two = Some(out);
        }
        match (one.take(), two.take()) {
            (Some(one), Some(two)) => Poll::Ready((one, two)),
            (done_one, done_two) => {
                (one, two) = (done_one, done_two);
                Poll::Pending
            }
        }
    })
    .await
}

/// 実行ごと・呼び出しごとに違う、長さ `len` の合成値。
fn synthetic(len: usize) -> SecretString {
    // 大文字・小文字・記号の扱いで値が変わる保存先を見つける（全て base64url の文字）。
    let mut text = String::from("-_Az");
    text.push_str(&synthetic_text(len.saturating_sub(text.len())));
    SecretString::new(text)
}

/// 実行ごと・呼び出しごとに違う、長さ `len` の 16 進の文字列。
pub(crate) fn synthetic_text(len: usize) -> String {
    static SERIAL: AtomicU64 = AtomicU64::new(0);
    let mut text = String::with_capacity(len + 16);
    while text.len() < len {
        let serial = SERIAL.fetch_add(1, Ordering::Relaxed);
        text.push_str(&format!("{:016x}", RandomState::new().hash_one(serial)));
    }
    text.truncate(len);
    text
}

/// 1 行分の鍵と値。鍵の長さは、本体が作る鍵（SHA-256 の base64url）に合わせる。
pub(super) struct SyntheticRow {
    pub(super) key: SecretString,
    pub(super) value: SecretString,
}

impl SyntheticRow {
    pub(super) fn new() -> Self {
        Self::sized(64)
    }

    /// 鍵が英字の大文字と小文字だけで違う 2 行。
    pub(super) fn case_twins() -> [Self; 2] {
        let body = synthetic_text(39);
        ["-_Az", "-_aZ"].map(|head| SyntheticRow {
            key: SecretString::new(format!("{head}{body}")),
            value: synthetic(64),
        })
    }

    pub(super) fn sized(value_len: usize) -> Self {
        SyntheticRow {
            key: synthetic(43),
            value: synthetic(value_len),
        }
    }
}

/// 読んだ結果。値は持たず、期待の値と同じかだけを持つ。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PendingSeen {
    /// 未消費で、期待の値。
    Pending,
    /// 消費して、期待の値を受け取った。
    Consumed,
    /// 値は返ったが、期待の値でない。
    OtherValue,
    /// 消費済み（`peek` の `Consumed` と `consume_once` の `AlreadyConsumed`）。
    Used,
    Expired,
    NotFound,
}

/// 返った結果の種類だけ。値は比べずに捨てる（失敗を起こすケースが使う）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PendingAnswer {
    /// 値が返った（`Pending`・`Consumed(値)`）。
    Value,
    /// 消費済み。
    Used,
    Expired,
    NotFound,
    /// 口が `Err` を返した。
    Failure,
}

/// 全ケースに共通の、環境と進め方。
pub(crate) struct PendingCx<'a, E> {
    pub(crate) env: &'a E,
    pub(crate) drive: PendingDrive<'a>,
    pub(crate) expired_rows: ExpiredRowDeletion,
    /// ケースを始める前に名前を出す。
    pub(crate) announce: bool,
    /// 宣言によって、期限の過ぎた行の `NotFound` を認めたことがある。
    pub(crate) accepted_not_found: Cell<bool>,
    /// 止めた書き込みを単独で通して、記録が使用済みに変わった。
    pub(crate) late_write_observed: Cell<bool>,
}

impl<'a, E> PendingCx<'a, E> {
    pub(crate) fn new(
        env: &'a E,
        drive: PendingDrive<'a>,
        expired_rows: ExpiredRowDeletion,
    ) -> Self {
        PendingCx {
            env,
            drive,
            expired_rows,
            announce: false,
            accepted_not_found: Cell::new(false),
            late_write_observed: Cell::new(false),
        }
    }
}

impl<E: PendingStartStoreEnvironment> PendingCx<'_, E> {
    pub(super) fn call_env<T>(
        &self,
        fut: impl Future<Output = Result<T, EnvironmentFailed>>,
    ) -> Result<T, &'static str> {
        self.drive
            .finish(fut)?
            .map_err(|EnvironmentFailed| ENVIRONMENT)
    }

    /// 空の新しい保存先と、その 2 つの口。
    pub(super) fn open_two(&self) -> Result<[PendingPort<'_, E::Store>; 2], &'static str> {
        let records = self.call_env(self.env.new_records())?;
        let open = || {
            let store = self.call_env(self.env.open(&records))?;
            Ok::<_, &'static str>(PendingPort {
                drive: self.drive,
                store,
            })
        };
        Ok([open()?, open()?])
    }

    pub(super) fn open(&self) -> Result<PendingPort<'_, E::Store>, &'static str> {
        let [port, _] = self.open_two()?;
        Ok(port)
    }
}

/// 1 つのインスタンスの口。
pub(super) struct PendingPort<'a, S> {
    drive: PendingDrive<'a>,
    store: S,
}

fn put_call<'s, S: PendingStartStore>(
    store: &'s S,
    entry: &SyntheticRow,
    expires_at: i64,
) -> impl Future<Output = Result<PendingPut, PendingStoreFailed>> + 's {
    store.put(
        PendingStartKey::new(entry.key.clone()),
        SealedPending::new(entry.value.clone()),
        expires_at,
    )
}

fn consumed_as(result: PendingConsume, value: &SecretString) -> Result<PendingSeen, &'static str> {
    match result {
        PendingConsume::Consumed(sealed) if same(sealed.as_secret(), value) => {
            Ok(PendingSeen::Consumed)
        }
        PendingConsume::Consumed(_) => Ok(PendingSeen::OtherValue),
        PendingConsume::AlreadyConsumed => Ok(PendingSeen::Used),
        PendingConsume::Expired => Ok(PendingSeen::Expired),
        PendingConsume::NotFound => Ok(PendingSeen::NotFound),
        _ => Err(UNEXPECTED),
    }
}

impl<S: PendingStartStore> PendingPort<'_, S> {
    fn done<T>(
        &self,
        fut: impl Future<Output = Result<T, PendingStoreFailed>>,
        failed: &'static str,
    ) -> Result<T, &'static str> {
        self.drive.finish(fut)?.map_err(|PendingStoreFailed| failed)
    }

    pub(super) fn put(
        &self,
        entry: &SyntheticRow,
        expires_at: i64,
    ) -> Result<PendingPut, &'static str> {
        self.done(put_call(&self.store, entry, expires_at), "put failed")
    }

    pub(super) fn stored(&self, entry: &SyntheticRow, expires_at: i64) -> PendingOutcome {
        ensure(
            self.put(entry, expires_at)? == PendingPut::Stored,
            "setup: a new key was not stored",
        )
    }

    pub(super) fn peek(&self, entry: &SyntheticRow) -> Result<PendingSeen, &'static str> {
        let key = PendingStartKey::new(entry.key.clone());
        match self.done(self.store.peek(&key), "peek failed")? {
            PendingPeek::Pending(sealed) if same(sealed.as_secret(), &entry.value) => {
                Ok(PendingSeen::Pending)
            }
            PendingPeek::Pending(_) => Ok(PendingSeen::OtherValue),
            PendingPeek::Consumed => Ok(PendingSeen::Used),
            PendingPeek::NotFound => Ok(PendingSeen::NotFound),
            _ => Err(UNEXPECTED),
        }
    }

    pub(super) fn consume(
        &self,
        entry: &SyntheticRow,
        now: i64,
    ) -> Result<PendingSeen, &'static str> {
        let key = PendingStartKey::new(entry.key.clone());
        let result = self.done(self.store.consume_once(&key, now), "consume_once failed")?;
        consumed_as(result, &entry.value)
    }

    /// 失敗を仕掛けるために、環境へ渡す口。
    pub(super) fn store(&self) -> &S {
        &self.store
    }

    pub(super) fn answer_peek(&self, entry: &SyntheticRow) -> Result<PendingAnswer, &'static str> {
        let key = PendingStartKey::new(entry.key.clone());
        match self.drive.finish(self.store.peek(&key))? {
            Ok(PendingPeek::Pending(_)) => Ok(PendingAnswer::Value),
            Ok(PendingPeek::Consumed) => Ok(PendingAnswer::Used),
            Ok(PendingPeek::NotFound) => Ok(PendingAnswer::NotFound),
            Ok(_) => Err(UNEXPECTED),
            Err(PendingStoreFailed) => Ok(PendingAnswer::Failure),
        }
    }

    pub(super) fn answer_consume(
        &self,
        entry: &SyntheticRow,
        now: i64,
    ) -> Result<PendingAnswer, &'static str> {
        let key = PendingStartKey::new(entry.key.clone());
        match self.drive.finish(self.store.consume_once(&key, now))? {
            Ok(PendingConsume::Consumed(_)) => Ok(PendingAnswer::Value),
            Ok(PendingConsume::AlreadyConsumed) => Ok(PendingAnswer::Used),
            Ok(PendingConsume::Expired) => Ok(PendingAnswer::Expired),
            Ok(PendingConsume::NotFound) => Ok(PendingAnswer::NotFound),
            Ok(_) => Err(UNEXPECTED),
            Err(PendingStoreFailed) => Ok(PendingAnswer::Failure),
        }
    }

    pub(super) fn purge(&self, now: i64) -> Result<u64, &'static str> {
        self.done(self.store.purge_expired(now), "purge_expired failed")
    }

    /// 2 つの口から、同じ鍵へ別の値の `put` を同時に出す。
    pub(super) fn put_both(
        &self,
        other: &Self,
        entries: [&SyntheticRow; 2],
        expires_at: i64,
    ) -> Result<[PendingPut; 2], &'static str> {
        let [first, second] = entries;
        let (one, two) = self.drive.finish(both(
            put_call(&self.store, first, expires_at),
            put_call(&other.store, second, expires_at),
        ))?;
        let failed = |PendingStoreFailed| "a concurrent put failed";
        Ok([one.map_err(failed)?, two.map_err(failed)?])
    }

    /// 2 つの口から、同じ鍵の `consume_once` を同時に出す。
    pub(super) fn consume_both(
        &self,
        other: &Self,
        entry: &SyntheticRow,
        now: i64,
    ) -> Result<[PendingSeen; 2], &'static str> {
        let key = PendingStartKey::new(entry.key.clone());
        let (one, two) = self.drive.finish(both(
            self.store.consume_once(&key, now),
            other.store.consume_once(&key, now),
        ))?;
        let failed = |PendingStoreFailed| "a concurrent consume_once failed";
        Ok([
            consumed_as(one.map_err(failed)?, &entry.value)?,
            consumed_as(two.map_err(failed)?, &entry.value)?,
        ])
    }
}

/// 1 つのケース。
pub(crate) type PendingCase<E> = fn(&PendingCx<'_, E>) -> PendingOutcome;

/// ケースを順に流す。
pub(crate) fn run<E: PendingStartStoreEnvironment>(
    cases: &[(&'static str, PendingCase<E>)],
    cx: &PendingCx<'_, E>,
) -> Vec<(&'static str, Verdict)> {
    cases
        .iter()
        .map(|&(name, case)| {
            if cx.announce {
                // 固まったときの手がかり。試験の出力の取り込みに隠れないように直接書く。
                let _ = writeln!(std::io::stderr().lock(), "pending start store case: {name}");
            }
            let verdict = match case(cx) {
                Ok(()) => Verdict::Passed,
                Err(PendingStop::Failed(reason)) => Verdict::Failed(reason),
                Err(PendingStop::Unconfirmed(reason)) => Verdict::Unconfirmed(reason),
            };
            (name, verdict)
        })
        .collect()
}
