//! `Clock`・`Rng` の契約テストと変異（`HOST-1`・`HOST-2`・`HOST-24`・`HOST-25`）。試験ビルドだけ。
//!
//! 検査関数は実装を `dyn` で受け、合格の試験と変異の試験が同じ関数を使う。
//! 範囲外: 組込み先が流せる提供形（`TASK-718`）。`Clock` の期限切れの種別は人の判断待ち（`D-2026-11-21-8` の D8）。
//! 限界: 〔仮想〕の確認で、`HOST-1`・`HOST-2` の充足や確定の根拠にしない（`ACPT-7`）。
//! 乱数の検査は明らかな欠陥だけを見つけ、暗号論的な強さは示さない。時刻の単位や実時刻との一致は見ない。
//! 回数は PoC のパラメータで、要件の値ではない。違反は種別だけを持ち、バイト列・時刻の値を持たない（`SECR-23`）。

use super::fixed::{FixedClock, FixedRng};
use super::{Clock, Rng, RngError};
use std::collections::HashSet;
use std::hash::{BuildHasher, DefaultHasher, Hasher, RandomState};
use std::sync::atomic::{AtomicI64, AtomicU64, AtomicUsize, Ordering::SeqCst};
use std::sync::{Barrier, Mutex};
use std::thread::{self, ThreadId};

#[derive(Debug, PartialEq, Eq)]
enum Violation {
    Decreased,
    FixedByte,
    RepeatedOutput,
    RepeatedWithinCall,
    Failed(RngError),
    WrongFailure,
    Boundary,
}

const SEQ_READS: usize = 1_000;
const THREADS: usize = 64;
const PER_THREAD: usize = 100;
const FILL_LENS: [usize; 8] = [1, 7, 8, 9, 16, 32, 33, 64];
const FILL_ROUNDS: usize = 64;
const PREFILL: u8 = 0xAA;

/// `HOST-1`: 連続の読み取りで値が減らない。
fn check_clock_sequential(c: &dyn Clock) -> Result<(), Violation> {
    let mut prev = c.now();
    for _ in 1..SEQ_READS {
        let v = c.now();
        if v < prev {
            return Err(Violation::Decreased);
        }
        prev = v;
    }
    Ok(())
}

/// `HOST-25`: 先に終わった読み取りの値より、後から始めた読み取りの値が小さくない。
/// 重なった読み取りの順序は問わない（正しい実装を誤って落とさない）。
fn check_clock_concurrent(c: &dyn Clock) -> Result<(), Violation> {
    let max = AtomicI64::new(i64::MIN);
    let step = || {
        let floor = max.load(SeqCst);
        let v = c.now();
        max.fetch_max(v, SeqCst);
        v >= floor
    };
    let barrier = Barrier::new(THREADS);
    let ok = thread::scope(|s| {
        let hs: Vec<_> = (0..THREADS)
            .map(|_| {
                s.spawn(|| {
                    barrier.wait();
                    (0..PER_THREAD).fold(true, |ok, _| step() && ok)
                })
            })
            .collect();
        let results: Vec<bool> = hs.into_iter().map(|h| h.join().unwrap()).collect();
        results.into_iter().all(|ok| ok)
    });
    // 全スレッドの終了後に、呼び出し元のスレッドでもう 1 回確かめる。
    if ok && step() {
        Ok(())
    } else {
        Err(Violation::Decreased)
    }
}

/// `HOST-2`・`HOST-24`: 長さ分を埋め、位置・呼び出しの間・1 回の中で偏らない。
fn check_rng_fill(r: &dyn Rng) -> Result<(), Violation> {
    r.fill(&mut []).map_err(Violation::Failed)?;
    for len in FILL_LENS {
        let mut outs: Vec<Vec<u8>> = Vec::with_capacity(FILL_ROUNDS);
        for _ in 0..FILL_ROUNDS {
            let mut buf = vec![PREFILL; len];
            r.fill(&mut buf).map_err(Violation::Failed)?;
            outs.push(buf);
        }
        // (a) 全ての位置が 2 種以上の値を取る（未充填・0 埋め・定数を見つける）。
        for pos in 0..len {
            if outs.iter().all(|o| o[pos] == outs[0][pos]) {
                return Err(Violation::FixedByte);
            }
        }
        // (b) 長さ 16 以上は呼び出しの間で出力が全て違う。短い長さは正しい乱数でも重複しうるので見ない。
        if len >= 16 && outs.iter().collect::<HashSet<_>>().len() != outs.len() {
            return Err(Violation::RepeatedOutput);
        }
        // (c) 長さ 32 以上は 1 回の中の 16 バイトの塊が全て違う。
        if len >= 32 {
            for o in &outs {
                let (chunks, _) = o.as_chunks::<16>();
                if chunks.iter().collect::<HashSet<_>>().len() != chunks.len() {
                    return Err(Violation::RepeatedWithinCall);
                }
            }
        }
    }
    Ok(())
}

/// `HOST-25`: 並行の呼び出しで出力が重複しない。
fn check_rng_concurrent(r: &dyn Rng) -> Result<(), Violation> {
    let barrier = Barrier::new(THREADS);
    let outs: Vec<Result<Vec<[u8; 16]>, RngError>> = thread::scope(|s| {
        let hs: Vec<_> = (0..THREADS)
            .map(|_| {
                s.spawn(|| {
                    barrier.wait();
                    (0..PER_THREAD)
                        .map(|_| {
                            let mut b = [PREFILL; 16];
                            r.fill(&mut b).map(|()| b)
                        })
                        .collect()
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let mut seen = HashSet::new();
    for per_thread in outs {
        for b in per_thread.map_err(Violation::Failed)? {
            if !seen.insert(b) {
                return Err(Violation::RepeatedOutput);
            }
        }
    }
    Ok(())
}

/// `HOST-24` の追記: 期限切れを注入した実装は `Err(Timeout)` を返す（`Ok`・別の種別は不合格）。
fn check_rng_timeout(r: &dyn Rng) -> Result<(), Violation> {
    match r.fill(&mut [0u8; 16]) {
        Err(RngError::Timeout) => Ok(()),
        _ => Err(Violation::WrongFailure),
    }
}

/// `HOST-1`・`AUDB-16`: 期限の 1 ms 前は有効、ちょうど・1 ms 後は無効。
fn check_expiry_boundary(
    expires_at: i64,
    valid: &dyn Fn(&dyn Clock) -> bool,
) -> Result<(), Violation> {
    for (now, want) in [
        (expires_at - 1, true),
        (expires_at, false),
        (expires_at + 1, false),
    ] {
        if valid(&FixedClock::new(now)) != want {
            return Err(Violation::Boundary);
        }
    }
    Ok(())
}

// --- 陽性対照の実装 ---

/// 呼ぶたびに 1 ms 進む時計。
struct TickingClock(AtomicI64);

impl Clock for TickingClock {
    fn now(&self) -> i64 {
        self.0.fetch_add(1, SeqCst)
    }
}

/// 標準ライブラリの `RandomState` を使う独立の乱数（`FixedRng` の式に合わせた検査でないことを示す）。
struct HashRng(AtomicU64);

impl Rng for HashRng {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        // 呼び出しごとの通し番号も混ぜ、`RandomState` の鍵の扱いに依らず列が変わるようにする。
        let call = self.0.fetch_add(1, SeqCst);
        let state = RandomState::new();
        for (i, chunk) in buf.chunks_mut(8).enumerate() {
            let mut h = state.build_hasher();
            h.write_u64(call);
            h.write_usize(i);
            chunk.copy_from_slice(&h.finish().to_le_bytes()[..chunk.len()]);
        }
        Ok(())
    }
}

/// 常に同じ失敗を返す乱数。
struct FailingRng(RngError);

impl Rng for FailingRng {
    fn fill(&self, _: &mut [u8]) -> Result<(), RngError> {
        Err(self.0)
    }
}

// --- 変異 ---

/// `at` 番目（0 始まり）の読み取りだけ、直前より 1 ms 小さい値を返す。
struct RewindingClock {
    at: usize,
    n: AtomicUsize,
}

impl Clock for RewindingClock {
    fn now(&self) -> i64 {
        let i = self.n.fetch_add(1, SeqCst);
        let base = i64::try_from(i).unwrap() * 10;
        if i == self.at { base - 11 } else { base }
    }
}

/// スレッドごとに値が違い、後から現れたスレッドほど小さい（スレッド内では増える）。
struct PerThreadClock(Mutex<std::collections::HashMap<ThreadId, i64>>);

impl Clock for PerThreadClock {
    fn now(&self) -> i64 {
        let mut m = self.0.lock().unwrap();
        let k = i64::try_from(m.len()).unwrap();
        let v = m
            .entry(thread::current().id())
            .or_insert(1_000_000 - k * 1_000);
        *v += 1;
        *v
    }
}

/// `f(呼び出しの番号, buf)` で埋める乱数。
struct FnRng<F: Fn(u64, &mut [u8]) + Send + Sync>(AtomicI64, F);

impl<F: Fn(u64, &mut [u8]) + Send + Sync> Rng for FnRng<F> {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        let n = u64::try_from(self.0.fetch_add(1, SeqCst)).unwrap();
        (self.1)(n, buf);
        Ok(())
    }
}

fn fn_rng<F: Fn(u64, &mut [u8]) + Send + Sync>(f: F) -> FnRng<F> {
    FnRng(AtomicI64::new(1), f)
}

/// 位置ごと・呼び出しごとに違う決定的な出力（変異の素材）。
fn good(n: u64, buf: &mut [u8]) {
    for (i, b) in buf.iter_mut().enumerate() {
        let mut h = DefaultHasher::new();
        h.write_u64(n);
        h.write_usize(i);
        *b = h.finish().to_le_bytes()[0];
    }
}

/// スレッドごとに同じ初期値から始まる乱数。
struct PerThreadSeedRng(Mutex<std::collections::HashMap<ThreadId, FixedRng>>);

impl Rng for PerThreadSeedRng {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        let mut m = self.0.lock().unwrap();
        m.entry(thread::current().id())
            .or_insert_with(|| FixedRng::new(1))
            .fill(buf)
    }
}

// --- 合格の試験 ---

#[test]
fn host1_clocks_pass_sequential_and_concurrent() {
    let fixed = FixedClock::new(1_700_000_000_123);
    assert_eq!(check_clock_sequential(&fixed), Ok(()));
    assert_eq!(check_clock_concurrent(&fixed), Ok(()));
    let tick = TickingClock(AtomicI64::new(0));
    assert_eq!(check_clock_sequential(&tick), Ok(()));
    assert_eq!(check_clock_concurrent(&tick), Ok(()));
}

#[test]
fn host2_rngs_pass_fill_and_concurrent() {
    assert_eq!(check_rng_fill(&FixedRng::new(1)), Ok(()));
    assert_eq!(check_rng_concurrent(&FixedRng::new(1)), Ok(()));
    assert_eq!(check_rng_fill(&HashRng(AtomicU64::new(0))), Ok(()));
    assert_eq!(check_rng_concurrent(&HashRng(AtomicU64::new(0))), Ok(()));
}

#[test]
fn host24_timeout_rng_passes_timeout_check() {
    assert_eq!(check_rng_timeout(&FailingRng(RngError::Timeout)), Ok(()));
}

use crate::invitation::InviteValueChecked as Checked;

/// 前段が許可する口で値の検査を通す。
fn checked_invite(
    value: &fandhe_auth_secret::SecretString,
    format: &crate::invitation::InviteValueFormat,
) -> Checked {
    use crate::attempt_gate::AttemptDecision;
    use crate::attempt_gate::fake::{FakeAttemptGate, Injected};
    use core::future::Future;
    let gate = FakeAttemptGate::always(Injected::Respond(AttemptDecision::Allow));
    let mut f = core::pin::pin!(crate::invitation::check_invite_value(
        &gate,
        Some(value),
        format
    ));
    let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
    match f.as_mut().poll(&mut cx) {
        core::task::Poll::Ready(v) => v.unwrap(),
        core::task::Poll::Pending => panic!("not ready"),
    }
}

fn invite_valid_at(expires_at: i64, c: &dyn Clock) -> bool {
    use crate::invitation::*;
    use fandhe_auth_secret::SecretString;
    let format = InviteValueFormat::new(8, 16).unwrap();
    let value = SecretString::new("x".repeat(12));
    let checked = checked_invite(&value, &format);
    let rec = InviteRecord::Found(InviteRecordView::new(expires_at, InviteUseState::Unused));
    decide_invite_start(checked, &rec, c.now()).is_ok()
}

#[test]
fn host1_invite_decision_passes_expiry_boundary() {
    let exp = 1_700_000_000_000;
    assert_eq!(
        check_expiry_boundary(exp, &|c| invite_valid_at(exp, c)),
        Ok(())
    );
}

#[test]
fn host1_consumed_invite_stays_rejected_when_time_goes_back() {
    use crate::invitation::*;
    use fandhe_auth_secret::SecretString;
    let exp = 1_700_000_000_000;
    let format = InviteValueFormat::new(8, 16).unwrap();
    let value = SecretString::new("x".repeat(12));
    let rec = InviteRecord::Found(InviteRecordView::new(exp, InviteUseState::Consumed));
    for now in [exp - 1_000_000, exp - 1, exp, exp + 1] {
        let checked = checked_invite(&value, &format);
        assert!(decide_invite_start(checked, &rec, FixedClock::new(now).now()).is_err());
    }
}

// --- 変異の試験（期待する違反の種別まで照合する） ---

#[test]
fn host1_mutant_rewinding_clock_is_detected() {
    for at in [1, 500, SEQ_READS - 1] {
        let c = RewindingClock {
            at,
            n: AtomicUsize::new(0),
        };
        assert_eq!(
            check_clock_sequential(&c),
            Err(Violation::Decreased),
            "at {at}"
        );
    }
}

#[test]
fn host25_mutant_per_thread_clock_is_detected_only_concurrently() {
    let seq = PerThreadClock(Mutex::default());
    assert_eq!(check_clock_sequential(&seq), Ok(()));
    let conc = PerThreadClock(Mutex::default());
    assert_eq!(check_clock_concurrent(&conc), Err(Violation::Decreased));
}

#[test]
fn host2_mutants_leaving_positions_fixed_are_detected() {
    let cases: [(&str, Box<dyn Rng>); 4] = [
        ("constant", Box::new(fn_rng(|_, b| b.fill(0x42)))),
        ("untouched", Box::new(fn_rng(|_, _| {}))),
        (
            "last byte unwritten",
            Box::new(fn_rng(|n, b| {
                let k = b.len().saturating_sub(1);
                good(n, &mut b[..k]);
            })),
        ),
        (
            "zero after 16 bytes",
            Box::new(fn_rng(|n, b| {
                good(n, b);
                b.iter_mut().skip(16).for_each(|x| *x = 0);
            })),
        ),
    ];
    for (name, r) in &cases {
        assert_eq!(
            check_rng_fill(r.as_ref()),
            Err(Violation::FixedByte),
            "{name}"
        );
    }
}

#[test]
fn host2_mutant_period_two_is_detected() {
    let r = fn_rng(|n, b| good(n % 2, b));
    assert_eq!(check_rng_fill(&r), Err(Violation::RepeatedOutput));
}

#[test]
fn host24_mutants_repeating_within_call_are_detected() {
    // 全バイトを呼び出しの番号で埋める。
    let by_count = fn_rng(|n, b| b.fill(n.to_le_bytes()[0]));
    assert_eq!(
        check_rng_fill(&by_count),
        Err(Violation::RepeatedWithinCall)
    );
    // 8 バイトの塊を反復する。
    let blocks = fn_rng(|n, b| {
        let mut block = [0u8; 8];
        good(n, &mut block);
        for (x, v) in b.iter_mut().zip(block.iter().cycle()) {
            *x = *v;
        }
    });
    assert_eq!(check_rng_fill(&blocks), Err(Violation::RepeatedWithinCall));
}

#[test]
fn host25_mutant_per_thread_seed_is_detected_only_concurrently() {
    let r = PerThreadSeedRng(Mutex::default());
    assert_eq!(check_rng_fill(&r), Ok(()));
    assert_eq!(check_rng_concurrent(&r), Err(Violation::RepeatedOutput));
}

#[test]
fn host24_mutant_always_unavailable_is_detected() {
    let r = FailingRng(RngError::Unavailable);
    assert_eq!(
        check_rng_fill(&r),
        Err(Violation::Failed(RngError::Unavailable))
    );
}

#[test]
fn host24_mutants_hiding_timeout_are_detected() {
    let zero_ok = fn_rng(|_, b| b.fill(0));
    assert_eq!(check_rng_timeout(&zero_ok), Err(Violation::WrongFailure));
    let other = FailingRng(RngError::Unavailable);
    assert_eq!(check_rng_timeout(&other), Err(Violation::WrongFailure));
}

#[test]
fn host1_mutant_inclusive_boundary_is_detected() {
    let exp = 1_700_000_000_000;
    assert_eq!(
        check_expiry_boundary(exp, &|c| c.now() <= exp),
        Err(Violation::Boundary)
    );
}
