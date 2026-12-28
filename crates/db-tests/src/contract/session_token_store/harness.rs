//! ケースが口と環境を呼ぶ部品。全ての呼び出しに上限の時間を掛ける。
//! refresh は番号と合成値の表で照らす。読み戻しは「なし・番号・不明（表に無い値）」を分け、不明は
//! どの期待とも比べずに不合格にする（「なし」と取り違えない）。

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fandhe_auth_client::refresh_coalesce::session_refresh::{
    RenewedTokens, SendMark, SessionTokenStore, StoreRenewed, StoredRefresh,
};
use fandhe_auth_client::refresh_coalesce::shared::SessionLock;
use fandhe_auth_secret::SecretString;

use super::{
    EnvironmentFailed, KeySlot, SessionTokenStoreEnvironment, Task, TimePassage, UnconfirmedReason,
    Verdict,
};
use crate::contract::plugin::inspect::same;

/// 記録を作るときの refresh の番号。
pub(super) const FIRST: u64 = 1;
pub(super) const SECOND: u64 = 2;
/// 再ログインで書く番号。
pub(super) const OTHER: u64 = 900;
/// 期待に使う番号の全部。
const NUMBERS: [u64; 10] = [FIRST, SECOND, 10, 11, 20, 21, 22, 23, 50, OTHER];
const ACCESS_OFFSET: u64 = 1_000;

/// 手で poll するときの上限。[`poll_advance`] はミリ秒を poll の回数に読み替える。
pub(crate) const POLL_BOUND: Duration = Duration::from_millis(1_000);

pub(super) const SLOW: &str = "a call did not complete within the response limit";
pub(super) const ENVIRONMENT: &str = "the test environment failed";
const BACKWARDS: &str = "a generation went backwards";
pub(super) const NOT_ACQUIRED: &str = "setup: acquire did not complete";
const UNKNOWN_REFRESH: &str = "read back a refresh that the case never wrote";
/// 排他を持っている間の別の操作（2 つ目の取得・別の口の操作）を待つ時間の、応答の上限に対する倍率。
pub(super) const HELD_TIMES: u32 = 4;

/// 合格でない終わり方。
#[derive(Debug)]
pub(crate) enum Stop {
    Failed(&'static str),
    Unconfirmed(UnconfirmedReason),
}

impl From<&'static str> for Stop {
    fn from(reason: &'static str) -> Self {
        Stop::Failed(reason)
    }
}

pub(crate) type Outcome = Result<(), Stop>;

pub(super) fn ensure(ok: bool, reason: &'static str) -> Outcome {
    if ok {
        Ok(())
    } else {
        Err(Stop::Failed(reason))
    }
}

/// `polls` 回までに完了すれば結果を返す。
pub(super) fn poll_up_to<F: Future + ?Sized>(
    mut fut: Pin<&mut F>,
    polls: usize,
) -> Option<F::Output> {
    let mut cx = Context::from_waker(Waker::noop());
    (0..polls).find_map(|_| match fut.as_mut().poll(&mut cx) {
        Poll::Ready(output) => Some(output),
        Poll::Pending => None,
    })
}

/// 非同期ランタイム無しで進める関数（模擬専用の入口）。`limit` のミリ秒の数だけ poll する。
pub(crate) fn poll_advance(task: Task<'_>, limit: Duration) {
    let polls = usize::try_from(limit.as_millis()).unwrap_or(usize::MAX);
    let _ = poll_up_to(task, polls);
}

/// 進める関数と、応答 1 回の上限。
#[derive(Clone, Copy)]
pub(crate) struct Drive<'a> {
    pub(crate) advance: &'a dyn Fn(Task<'_>, Duration),
    pub(crate) limit: Duration,
}

impl Drive<'_> {
    /// 上限の `times` 倍まで進める。完了しなければ `None`。
    pub(super) fn run<F: Future>(&self, fut: F, times: u32) -> Option<F::Output> {
        let mut pending = Pending::new(fut);
        pending.advance(*self, times);
        pending.out
    }
}

/// 途中まで進めて、後で続けられる呼び出し。
pub(super) struct Pending<F: Future> {
    fut: Pin<Box<F>>,
    out: Option<F::Output>,
}

impl<F: Future> Pending<F> {
    pub(super) fn new(fut: F) -> Self {
        Pending {
            fut: Box::pin(fut),
            out: None,
        }
    }

    /// 上限の `times` 倍まで進め、完了していれば真。
    pub(super) fn advance(&mut self, drive: Drive<'_>, times: u32) -> bool {
        if self.out.is_none() {
            let (fut, out) = (&mut self.fut, &mut self.out);
            let task = std::pin::pin!(async move { *out = Some(fut.as_mut().await) });
            (drive.advance)(task, drive.limit.saturating_mul(times));
        }
        self.out.is_some()
    }

    pub(super) fn take(self) -> Option<F::Output> {
        self.out
    }
}

/// 全 future を同じ poll の周回で進める。
pub(super) async fn join_all<'a, T>(
    mut futs: Vec<Pin<Box<dyn Future<Output = T> + 'a>>>,
) -> Vec<T> {
    let mut out: Vec<Option<T>> = futs.iter().map(|_| None).collect();
    std::future::poll_fn(move |cx: &mut Context<'_>| {
        let mut pending = false;
        for (f, slot) in futs.iter_mut().zip(out.iter_mut()) {
            if slot.is_none() {
                match f.as_mut().poll(cx) {
                    Poll::Ready(v) => *slot = Some(v),
                    Poll::Pending => pending = true,
                }
            }
        }
        if pending {
            Poll::Pending
        } else {
            Poll::Ready(out.iter_mut().filter_map(Option::take).collect())
        }
    })
    .await
}

/// 1 組の記録で使う合成値の表。値は組ごとに変える。
pub(super) struct Values {
    base: u64,
    /// [`NUMBERS`] の順の合成値。
    known: [SecretString; NUMBERS.len()],
}

impl Values {
    fn new() -> Self {
        static SERIAL: AtomicU64 = AtomicU64::new(0);
        let seconds = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let serial = SERIAL.fetch_add(1, Ordering::Relaxed);
        let base = (seconds % 1_000_000) * 1_000_000 + serial % 1_000_000 + 1;
        Values {
            base,
            known: NUMBERS.map(|number| synthetic(base, number)),
        }
    }

    pub(super) fn secret(&self, number: u64) -> SecretString {
        synthetic(self.base, number)
    }

    /// 値の番号。表に無い値（不明）は `None`。
    pub(super) fn number(&self, value: &SecretString) -> Option<u64> {
        NUMBERS
            .into_iter()
            .zip(&self.known)
            .find_map(|(number, known)| same(value, known).then_some(number))
    }

    pub(super) fn renewed(&self, number: u64) -> RenewedTokens {
        RenewedTokens::new(self.secret(number + ACCESS_OFFSET), self.secret(number))
    }
}

fn synthetic(base: u64, number: u64) -> SecretString {
    SecretString::new((base * 10_000 + number).to_string())
}

/// 全ケースに共通の、環境と進め方。
pub(crate) struct Cx<'a, E> {
    pub(crate) env: &'a E,
    pub(crate) drive: Drive<'a>,
}

impl<E: SessionTokenStoreEnvironment> Cx<'_, E> {
    /// 有効で印の無い新しい記録を作る。
    pub(super) fn fresh(&self) -> Result<Records<'_, E>, &'static str> {
        let values = Values::new();
        let records = self.call(
            self.env
                .new_records(&values.secret(FIRST), &values.secret(SECOND)),
        )?;
        Ok(Records {
            cx: self,
            records,
            values,
        })
    }

    pub(super) fn call<T>(
        &self,
        fut: impl Future<Output = Result<T, EnvironmentFailed>>,
    ) -> Result<T, &'static str> {
        self.drive
            .run(fut, 1)
            .ok_or(SLOW)?
            .map_err(|EnvironmentFailed| ENVIRONMENT)
    }
}

pub(super) struct Records<'a, E: SessionTokenStoreEnvironment> {
    pub(super) cx: &'a Cx<'a, E>,
    records: E::Records,
    pub(super) values: Values,
}

impl<E: SessionTokenStoreEnvironment> Records<'_, E> {
    /// この記録を指す、別のインスタンスの口。
    pub(super) fn open(&self) -> Result<Port<'_, E>, &'static str> {
        let store = self.cx.call(self.cx.env.open(&self.records))?;
        let keys = [KeySlot::First, KeySlot::Second, KeySlot::Absent]
            .map(|slot| self.cx.env.key(&self.records, slot));
        Ok(Port {
            records: self,
            store,
            keys,
        })
    }
}

/// 環境の口が返す排他の印。
type ExclusionGuard<E> = <<E as SessionTokenStoreEnvironment>::Store as SessionLock<
    <E as SessionTokenStoreEnvironment>::Key,
>>::Guard;

/// 1 つのインスタンスの口。
pub(super) struct Port<'a, E: SessionTokenStoreEnvironment> {
    pub(super) records: &'a Records<'a, E>,
    pub(super) store: E::Store,
    keys: [E::Key; 3],
}

impl<E: SessionTokenStoreEnvironment> Port<'_, E> {
    pub(super) fn key(&self, slot: KeySlot) -> &E::Key {
        let [first, second, absent] = &self.keys;
        match slot {
            KeySlot::First => first,
            KeySlot::Second => second,
            KeySlot::Absent => absent,
        }
    }

    pub(super) fn drive(&self) -> Drive<'_> {
        self.records.cx.drive
    }

    pub(super) fn values(&self) -> &Values {
        &self.records.values
    }

    /// 口の操作を 1 回、上限まで進める。`failed` は口が `Err` を返したときの理由。
    fn done<T, F>(&self, fut: F, failed: &'static str) -> Result<T, &'static str>
    where
        F: Future<Output = Result<T, <E::Store as SessionLock<E::Key>>::Error>>,
    {
        self.drive().run(fut, 1).ok_or(SLOW)?.map_err(|_| failed)
    }

    pub(super) fn generation(&self, slot: KeySlot) -> Result<u64, &'static str> {
        self.done(self.store.generation(self.key(slot)), "generation failed")
    }

    /// 始めの世代との差。戻った世代は不合格。
    pub(super) fn since(&self, generation: u64, base: u64) -> Result<u64, &'static str> {
        generation.checked_sub(base).ok_or(BACKWARDS)
    }

    pub(super) fn begin(
        &self,
        slot: KeySlot,
        observed: u64,
    ) -> Result<StoredRefresh, &'static str> {
        self.done(
            self.store.begin_refresh(self.key(slot), observed),
            "begin failed",
        )
    }

    /// 印が置けることを確かめ、返った refresh の番号と印の番号を返す。
    pub(super) fn current(
        &self,
        slot: KeySlot,
        observed: u64,
        reason: &'static str,
    ) -> Result<(Option<u64>, SendMark), &'static str> {
        match self.begin(slot, observed)? {
            StoredRefresh::Current { refresh, mark } => Ok((self.values().number(&refresh), mark)),
            _ => Err(reason),
        }
    }

    pub(super) fn mark(
        &self,
        slot: KeySlot,
        observed: u64,
        reason: &'static str,
    ) -> Result<SendMark, &'static str> {
        self.current(slot, observed, reason).map(|(_, mark)| mark)
    }

    pub(super) fn unresolved(&self, slot: KeySlot, observed: u64, reason: &'static str) -> Outcome {
        let stayed = matches!(self.begin(slot, observed)?, StoredRefresh::Unresolved);
        ensure(stayed, reason)
    }

    pub(super) fn release(
        &self,
        slot: KeySlot,
        observed: u64,
        mark: SendMark,
    ) -> Result<(), &'static str> {
        self.done(
            self.store.release_mark(self.key(slot), observed, mark),
            "release failed",
        )
    }

    pub(super) fn save(
        &self,
        slot: KeySlot,
        observed: u64,
        number: u64,
    ) -> Result<StoreRenewed, &'static str> {
        let tokens = self.values().renewed(number);
        self.done(
            self.store.store_renewed(self.key(slot), observed, &tokens),
            "store failed",
        )
    }

    pub(super) fn stored(&self, slot: KeySlot, observed: u64, number: u64) -> Outcome {
        ensure(
            self.save(slot, observed, number)? == StoreRenewed::Stored,
            super::cases::NOT_STORED,
        )
    }

    pub(super) fn lock_once(
        &self,
        slot: KeySlot,
        reason: &'static str,
    ) -> Result<(ExclusionGuard<E>, u64), &'static str> {
        self.drive()
            .run(self.store.acquire(self.key(slot)), 1)
            .ok_or(reason)?
            .map_err(|_| "acquire failed")
    }

    pub(super) fn revoke(&self, slot: KeySlot) -> Result<(), &'static str> {
        let cx = self.records.cx;
        cx.call(cx.env.revoke(&self.store, self.key(slot)))
    }

    pub(super) fn login_again(&self, slot: KeySlot) -> Result<(), &'static str> {
        let cx = self.records.cx;
        let refresh = self.values().secret(OTHER);
        cx.call(cx.env.login_again(&self.store, self.key(slot), &refresh))
    }

    pub(super) fn pass_time(&self) -> Outcome {
        let cx = self.records.cx;
        match cx.call(cx.env.pass_time(&self.store))? {
            TimePassage::Passed => Ok(()),
            TimePassage::Unsupported => Err(Stop::Unconfirmed(UnconfirmedReason::TimeNotPassed)),
        }
    }

    /// 世代・保存中の refresh の番号（無ければ `None`）・記録の有無。表に無い値を読み戻したら誤り。
    pub(super) fn snapshot(&self, slot: KeySlot) -> Result<(u64, Option<u64>, bool), &'static str> {
        let cx = self.records.cx;
        let record = cx.call(cx.env.read_back(&self.store, self.key(slot)))?;
        let number = match &record.refresh {
            None => None,
            Some(value) => Some(self.values().number(value).ok_or(UNKNOWN_REFRESH)?),
        };
        Ok((record.generation, number, record.present))
    }
}

/// 1 つのケース。
pub(crate) type Case<E> = fn(&Cx<'_, E>) -> Outcome;

/// ケースを順に流す。
pub(crate) fn run<E: SessionTokenStoreEnvironment>(
    cases: &[(&'static str, Case<E>)],
    cx: &Cx<'_, E>,
) -> Vec<(&'static str, Verdict)> {
    cases
        .iter()
        .map(|&(name, case)| {
            let verdict = match case(cx) {
                Ok(()) => Verdict::Passed,
                Err(Stop::Failed(reason)) => Verdict::Failed(reason),
                Err(Stop::Unconfirmed(reason)) => Verdict::Unconfirmed(reason),
            };
            (name, verdict)
        })
        .collect()
}
