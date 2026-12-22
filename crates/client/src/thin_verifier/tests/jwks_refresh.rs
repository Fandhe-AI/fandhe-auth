//! JWKS の取り直しの試験（TASK-370 5/8）。偽の時計と偽の取得の口で future を手で poll し、実時間では待たない。
//! 秒の値は試験用の仮の値で、要件の値ではない。`SIGN-45` の再試験ではない。

use std::convert::Infallible;
use std::future::{Future, poll_fn};
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant};

use super::*;
use crate::thin_verifier::jwks_refresh::{
    FetchedJwks, IntervalRejected, JwksFetchFailed, JwksKeys, JwksSource, RefreshIntervals,
    RefreshTimer, jwks_refresh,
};

const PERIOD: u64 = 100;
const FLOOR: u64 = 10;
const MAX_STALE: u64 = 300;

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

fn intervals() -> RefreshIntervals {
    RefreshIntervals::new(secs(PERIOD), secs(FLOOR), secs(MAX_STALE)).unwrap()
}

/// 手で進める時計。待ちは起こさず、試験の側が poll する。
#[derive(Clone)]
struct FakeTimer(Arc<Mutex<Instant>>);

impl FakeTimer {
    fn advance(&self, d: Duration) {
        *self.0.lock().unwrap() += d;
    }
}

impl RefreshTimer for FakeTimer {
    fn now(&self) -> Instant {
        *self.0.lock().unwrap()
    }

    fn sleep(&self, duration: Duration) -> impl Future<Output = ()> + Send {
        let timer = self.clone();
        let deadline = timer.now() + duration;
        poll_fn(move |_| {
            if timer.now() >= deadline {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
    }
}

#[derive(Clone)]
enum Reply {
    Keys(Vec<&'static str>, Option<Duration>),
    Fail,
    /// 応答が差し替わるまで返さない。
    Hang,
}

struct FakeSource {
    reply: Mutex<Reply>,
    calls: AtomicUsize,
}

impl FakeSource {
    fn set(&self, reply: Reply) {
        *self.reply.lock().unwrap() = reply;
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl JwksSource for FakeSource {
    fn fetch(&self) -> impl Future<Output = Result<FetchedJwks, JwksFetchFailed>> + Send {
        self.calls.fetch_add(1, Ordering::SeqCst);
        poll_fn(|_| match self.reply.lock().unwrap().clone() {
            Reply::Keys(kids, max_age) => Poll::Ready(Ok(FetchedJwks {
                keys: kids
                    .into_iter()
                    .map(|k| key_for(k, AllowedAlg::Es256))
                    .collect(),
                max_age,
            })),
            Reply::Fail => Poll::Ready(Err(JwksFetchFailed)),
            Reply::Hang => Poll::Pending,
        })
    }
}

#[derive(Default)]
struct WakeCount(AtomicUsize);

impl Wake for WakeCount {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

struct Rig {
    timer: FakeTimer,
    source: FakeSource,
    wakes: Arc<WakeCount>,
}

impl Rig {
    fn new(reply: Reply) -> Self {
        Self {
            timer: FakeTimer(Arc::new(Mutex::new(Instant::now()))),
            source: FakeSource {
                reply: Mutex::new(reply),
                calls: AtomicUsize::new(0),
            },
            wakes: Arc::default(),
        }
    }

    fn poll(&self, run: Pin<&mut impl Future<Output = Infallible>>) {
        let waker = Waker::from(Arc::clone(&self.wakes));
        assert!(run.poll(&mut Context::from_waker(&waker)).is_pending());
    }

    fn advance_and_poll(&self, d: u64, run: Pin<&mut impl Future<Output = Infallible>>) {
        self.timer.advance(secs(d));
        self.poll(run);
    }

    fn select(&self, keys: &JwksKeys, kid: &str) -> Result<(), Rejection> {
        let snapshot = keys.snapshot(self.timer.now());
        keys.select(header(kid), &snapshot).map(|_| ())
    }

    fn kids(&self, keys: &JwksKeys) -> Vec<String> {
        keys.snapshot(self.timer.now())
            .iter()
            .map(|k| k.kid.clone())
            .collect()
    }
}

fn header(kid: &str) -> HeaderChecked {
    let jws = jws_with(
        "ES256",
        Some("JWT"),
        Some(kid),
        claims(TokenKind::Id),
        "sig",
    );
    check_header(&policy(TokenKind::Id), jws).unwrap()
}

fn keys_reply(kids: &[&'static str]) -> Reply {
    Reply::Keys(kids.to_vec(), None)
}

#[test]
fn fetches_at_start_then_every_period() {
    let rig = Rig::new(keys_reply(&["k1"]));
    let (_keys, mut driver) = jwks_refresh(intervals());
    let mut run = pin!(driver.run(&rig.source, &rig.timer));
    rig.poll(run.as_mut());
    assert_eq!(rig.source.calls(), 1);
    rig.advance_and_poll(PERIOD - 1, run.as_mut());
    assert_eq!(rig.source.calls(), 1);
    rig.advance_and_poll(1, run.as_mut());
    assert_eq!(rig.source.calls(), 2);
}

#[test]
fn max_age_shortens_the_wait_but_not_below_the_floor() {
    for (max_age, expected) in [(30, 30), (1, FLOOR), (PERIOD * 2, PERIOD)] {
        let rig = Rig::new(Reply::Keys(vec!["k1"], Some(secs(max_age))));
        let (_keys, mut driver) = jwks_refresh(intervals());
        let mut run = pin!(driver.run(&rig.source, &rig.timer));
        rig.poll(run.as_mut());
        rig.advance_and_poll(expected - 1, run.as_mut());
        assert_eq!(rig.source.calls(), 1, "max_age={max_age}");
        rig.advance_and_poll(1, run.as_mut());
        assert_eq!(rig.source.calls(), 2, "max_age={max_age}");
    }
}

#[test]
fn unknown_kid_is_rejected_at_once_and_refetched_after_the_floor() {
    let rig = Rig::new(keys_reply(&["k1"]));
    let (keys, mut driver) = jwks_refresh(intervals());
    let mut run = pin!(driver.run(&rig.source, &rig.timer));
    rig.poll(run.as_mut());
    rig.source.set(keys_reply(&["k1", "k2"]));

    assert_eq!(rig.select(&keys, "k2"), Err(Rejection::UnknownKid));
    assert_eq!(rig.source.calls(), 1, "select must not fetch");
    assert_eq!(rig.wakes.0.load(Ordering::SeqCst), 1, "driver is woken");

    rig.advance_and_poll(FLOOR - 1, run.as_mut());
    assert_eq!(rig.source.calls(), 1);
    rig.advance_and_poll(1, run.as_mut());
    assert_eq!(rig.source.calls(), 2);
    assert_eq!(rig.select(&keys, "k2"), Ok(()));
}

#[test]
fn other_rejections_do_not_trigger_a_refetch() {
    let rig = Rig::new(keys_reply(&["k1"]));
    let (keys, mut driver) = jwks_refresh(intervals());
    let mut run = pin!(driver.run(&rig.source, &rig.timer));
    rig.poll(run.as_mut());

    let rs = [key_for("k1", AllowedAlg::Rs256)];
    assert_eq!(
        keys.select(header("k1"), &rs).map(|_| ()),
        Err(Rejection::KeyAlgMismatch)
    );
    let twice = [
        key_for("k1", AllowedAlg::Es256),
        key_for("k1", AllowedAlg::Es256),
    ];
    assert_eq!(
        keys.select(header("k1"), &twice).map(|_| ()),
        Err(Rejection::Malformed)
    );
    rig.advance_and_poll(FLOOR, run.as_mut());
    assert_eq!(rig.source.calls(), 1);
}

#[test]
fn unknown_kid_flood_is_bounded_by_the_floor() {
    let rig = Rig::new(keys_reply(&["k1"]));
    let floor = secs(2);
    let intervals = RefreshIntervals::new(secs(PERIOD), floor, secs(MAX_STALE)).unwrap();
    let (keys, mut driver) = jwks_refresh(intervals);
    let mut run = pin!(driver.run(&rig.source, &rig.timer));
    rig.poll(run.as_mut());

    let mut accepted = 0;
    for _ in 0..1_000 {
        accepted += usize::from(rig.select(&keys, "forged").is_ok());
        rig.poll(run.as_mut());
        rig.timer.advance(Duration::from_millis(10));
    }
    rig.poll(run.as_mut());
    assert_eq!(accepted, 0);
    // 10 秒を下限 2 秒で割った回数と、起動の 1 回。
    assert_eq!(rig.source.calls(), 6);
}

#[test]
fn notification_during_a_fetch_is_not_lost() {
    let rig = Rig::new(Reply::Hang);
    let (keys, mut driver) = jwks_refresh(intervals());
    let mut run = pin!(driver.run(&rig.source, &rig.timer));
    rig.poll(run.as_mut());
    assert_eq!(rig.select(&keys, "k2"), Err(Rejection::UnknownKid));
    rig.source.set(keys_reply(&["k1"]));
    rig.poll(run.as_mut());
    assert_eq!(rig.source.calls(), 1);
    rig.advance_and_poll(FLOOR, run.as_mut());
    assert_eq!(rig.source.calls(), 2);
    // 取り直した後は定期の周期に戻る。
    rig.advance_and_poll(FLOOR, run.as_mut());
    assert_eq!(rig.source.calls(), 2);
}

#[test]
fn failure_keeps_the_previous_keys_and_retries_after_the_floor() {
    let rig = Rig::new(keys_reply(&["k1"]));
    let (keys, mut driver) = jwks_refresh(intervals());
    let mut run = pin!(driver.run(&rig.source, &rig.timer));
    rig.poll(run.as_mut());
    rig.source.set(Reply::Fail);
    rig.advance_and_poll(PERIOD, run.as_mut());
    assert_eq!(rig.source.calls(), 2);
    assert_eq!(rig.kids(&keys), ["k1"]);

    rig.advance_and_poll(FLOOR - 1, run.as_mut());
    assert_eq!(rig.source.calls(), 2);
    rig.source.set(keys_reply(&["k2"]));
    rig.advance_and_poll(1, run.as_mut());
    assert_eq!(rig.source.calls(), 3);
    assert_eq!(rig.kids(&keys), ["k2"]);
}

#[test]
fn empty_or_duplicated_key_sets_do_not_replace_the_current_one() {
    for broken in [keys_reply(&[]), keys_reply(&["k2", "k2"])] {
        let rig = Rig::new(keys_reply(&["k1"]));
        let (keys, mut driver) = jwks_refresh(intervals());
        let mut run = pin!(driver.run(&rig.source, &rig.timer));
        rig.poll(run.as_mut());
        rig.source.set(broken);
        rig.advance_and_poll(PERIOD, run.as_mut());
        assert_eq!(rig.source.calls(), 2);
        assert_eq!(rig.kids(&keys), ["k1"]);
    }
}

#[test]
fn keys_are_dropped_after_max_stale() {
    let rig = Rig::new(keys_reply(&["k1"]));
    let (keys, mut driver) = jwks_refresh(intervals());
    assert!(rig.kids(&keys).is_empty(), "nothing fetched yet");
    let mut run = pin!(driver.run(&rig.source, &rig.timer));
    rig.poll(run.as_mut());
    rig.source.set(Reply::Fail);
    rig.advance_and_poll(MAX_STALE, run.as_mut());
    assert_eq!(rig.kids(&keys), ["k1"]);
    rig.timer.advance(Duration::from_nanos(1));
    assert!(rig.kids(&keys).is_empty());
    assert_eq!(rig.select(&keys, "k1"), Err(Rejection::UnknownKid));
}

#[test]
fn successful_refreshes_restart_max_stale() {
    let rig = Rig::new(keys_reply(&["k1"]));
    let (keys, mut driver) = jwks_refresh(intervals());
    let mut run = pin!(driver.run(&rig.source, &rig.timer));
    rig.poll(run.as_mut());
    // 合計 400 秒で、初回の取得からは MAX_STALE を超える。
    for _ in 0..4 {
        rig.advance_and_poll(PERIOD, run.as_mut());
    }
    assert_eq!(rig.source.calls(), 5);
    assert_eq!(rig.kids(&keys), ["k1"]);
}

#[test]
fn max_stale_counts_from_the_start_of_the_fetch() {
    // 取得にかかる時間。周期より短くして、取り直しを挟まない。
    const FETCH: u64 = 50;
    let rig = Rig::new(Reply::Hang);
    let (keys, mut driver) = jwks_refresh(intervals());
    let mut run = pin!(driver.run(&rig.source, &rig.timer));
    rig.poll(run.as_mut());
    rig.source.set(keys_reply(&["k1"]));
    rig.advance_and_poll(FETCH, run.as_mut());
    assert_eq!(rig.source.calls(), 1);

    // ここからは poll せず、時計だけを進める（取り直しで起点が動かないように）。
    rig.timer.advance(secs(MAX_STALE - FETCH));
    assert_eq!(rig.kids(&keys), ["k1"]);
    rig.timer.advance(Duration::from_nanos(1));
    assert!(rig.kids(&keys).is_empty());
    assert_eq!(rig.select(&keys, "k1"), Err(Rejection::UnknownKid));
}

#[test]
fn unknown_kid_after_the_floor_is_refetched_without_waiting_for_the_period() {
    let rig = Rig::new(keys_reply(&["k1"]));
    let (keys, mut driver) = jwks_refresh(intervals());
    let mut run = pin!(driver.run(&rig.source, &rig.timer));
    rig.poll(run.as_mut());
    rig.source.set(keys_reply(&["k1", "k2"]));
    // 下限は過ぎ、定期の周期には届かない時点。
    rig.advance_and_poll(FLOOR + 1, run.as_mut());
    assert_eq!(rig.source.calls(), 1);

    assert_eq!(rig.select(&keys, "k2"), Err(Rejection::UnknownKid));
    assert_eq!(rig.wakes.0.load(Ordering::SeqCst), 1, "driver is woken");
    rig.poll(run.as_mut());
    assert_eq!(rig.source.calls(), 2);
    assert_eq!(rig.select(&keys, "k2"), Ok(()));
}

#[test]
fn unfit_use_or_kty_triggers_a_refetch() {
    for (use_sig, kty_matches) in [(false, true), (true, false)] {
        let rig = Rig::new(keys_reply(&["k1"]));
        let (keys, mut driver) = jwks_refresh(intervals());
        let mut run = pin!(driver.run(&rig.source, &rig.timer));
        rig.poll(run.as_mut());

        let unfit = [JwkEntry {
            use_sig,
            kty_matches,
            ..key_for("k1", AllowedAlg::Es256)
        }];
        assert_eq!(
            keys.select(header("k1"), &unfit).map(|_| ()),
            Err(Rejection::UnknownKid)
        );
        rig.advance_and_poll(FLOOR - 1, run.as_mut());
        assert_eq!(rig.source.calls(), 1);
        rig.advance_and_poll(1, run.as_mut());
        assert_eq!(rig.source.calls(), 2);
    }
}

#[test]
fn dropping_run_mid_fetch_keeps_the_floor_and_the_notification() {
    let rig = Rig::new(keys_reply(&["k1"]));
    let (keys, mut driver) = jwks_refresh(intervals());
    {
        let mut run = pin!(driver.run(&rig.source, &rig.timer));
        rig.poll(run.as_mut());
        assert_eq!(rig.select(&keys, "k2"), Err(Rejection::UnknownKid));
        rig.source.set(Reply::Hang);
        rig.advance_and_poll(FLOOR, run.as_mut());
        assert_eq!(rig.source.calls(), 2);
    }
    rig.source.set(keys_reply(&["k1", "k2"]));
    let mut run = pin!(driver.run(&rig.source, &rig.timer));
    rig.advance_and_poll(FLOOR - 1, run.as_mut());
    assert_eq!(rig.source.calls(), 2);
    rig.advance_and_poll(1, run.as_mut());
    assert_eq!(rig.source.calls(), 3);
    assert_eq!(rig.select(&keys, "k2"), Ok(()));
}

#[test]
fn zero_durations_are_rejected() {
    let (ok, zero) = (secs(1), Duration::ZERO);
    for (p, f, s) in [(zero, ok, ok), (ok, zero, ok), (ok, ok, zero)] {
        assert_eq!(
            RefreshIntervals::new(p, f, s).map(|_| ()),
            Err(IntervalRejected)
        );
    }
}

#[test]
fn debug_output_is_redacted_and_run_is_send() {
    fn assert_send<T: Send>(_: &T) {}
    let rig = Rig::new(keys_reply(&["kid-marker"]));
    let (keys, mut driver) = jwks_refresh(intervals());
    assert_eq!(format!("{driver:?}"), "JwksRefreshDriver(<redacted>)");
    {
        let mut run = pin!(driver.run(&rig.source, &rig.timer));
        assert_send(&run);
        rig.poll(run.as_mut());
    }
    assert_eq!(format!("{keys:?}"), "JwksKeys(<redacted>)");
    let snapshot = keys.snapshot(rig.timer.now());
    assert!(!format!("{snapshot:?}").contains("kid-marker"));
}
