//! 同じ refresh の同時提示の枠の自己試験（AUDB-19・ADB-11。TASK-595 1/8）。
//! 偽の store だけで流し、DB は使わない。メモリ実装でも DB の実装でもなく、合格は `AUDB-19` の根拠にならない（ACPT-7）。

use fandhe_auth_core::db_contract::RefreshJti;
use fandhe_auth_core::db_contract::{
    NewRefresh, Recorded, RefreshRotation, RefreshRotationOutcome, Rejection, StoreError,
    TokenStore,
};
use fandhe_auth_db_tests::contract::token::concurrent::{
    ConcurrentPresentConfig, DEFAULT_TRIALS, Parallelism, TimingDistribution,
    check_relogin_required, check_revocation_records, judge_exactly_one_rotation, present_all,
    present_and_judge_all, present_and_judge_all_timed, present_once, present_once_timed,
    trial_jtis,
};
use fandhe_auth_db_tests::contract::token::{
    RefreshReuseEffects, RefreshReuseReadBack, RefreshSeed,
};
use std::collections::hash_map::DefaultHasher;
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::hash::{Hash, Hasher};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

fn digest(plain: &str) -> u64 {
    let mut h = DefaultHasher::new();
    plain.hash(&mut h);
    h.finish()
}

fn block_on<F: Future>(fut: F) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    // 完了しない future で無限ループにしない。fake は 1 回の poll で終わるので上限は十分に大きい。
    for _ in 0..10_000 {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
    }
    panic!("future did not complete within the poll limit");
}

#[derive(Clone, Copy)]
enum Mode {
    Normal,
    RotateRetryable,
    RotateRejected,
    SeedFails,
    /// 再利用で系列を失効するが、記録から最新の jti（勝者の新しい値）を落とす。
    RecordMissesWinner,
    /// 再利用で系列を失効するが、記録を書かない。
    NoRecord,
    /// 消費を見ずに全件を成功にする（非原子的な消費）。
    AllWin,
    /// 負けを再利用でなく拒否にする。
    LoserRejected,
    /// 負けを再利用と返すが系列を失効しない。
    ReuseWithoutRevoke,
    /// 成功は 1 件のまま、負けのうち系列ごとに先着 k 件が再試行できる失敗を返す。
    LosersRetryable(usize),
    /// 成功は 1 件のまま、負けのうち系列ごとに 1 件が成否不明を返す。
    LoserUnknown,
}

/// 系列ごとの jti と失効の状態（読み返し用）。
#[derive(Default)]
struct Lineage {
    jtis: Vec<Vec<u8>>,
    revoked: bool,
    /// 負けに誤りを返した件数。
    surfaced: usize,
}

#[derive(Default)]
struct State {
    lineages: Vec<Lineage>,
    by_digest: HashMap<u64, (usize, Vec<u8>)>,
    consumed_jti: HashSet<Vec<u8>>,
    records: HashSet<Vec<u8>>,
}

struct Fake {
    mode: Mode,
    seeded: Mutex<HashSet<Vec<u8>>>,
    consumed: Mutex<HashSet<u64>>,
    state: Mutex<State>,
    running: AtomicUsize,
    max_running: AtomicUsize,
}

impl Fake {
    fn new(mode: Mode) -> Self {
        Self {
            mode,
            seeded: Mutex::default(),
            consumed: Mutex::default(),
            state: Mutex::default(),
            running: AtomicUsize::new(0),
            max_running: AtomicUsize::new(0),
        }
    }
}

/// 最初の poll で実行中に数えて 1 回 Pending を返し、次の poll で判定する。
struct Yield {
    first: bool,
}
impl Future for Yield {
    type Output = ();
    fn poll(mut self: std::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.first {
            self.first = false;
            cx.waker().wake_by_ref();
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    }
}

impl RefreshSeed for Fake {
    fn seed_refresh(
        &self,
        first: &NewRefresh,
        _: &fandhe_auth_core::db_contract::AuthCodeClientId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let r = if matches!(self.mode, Mode::SeedFails) {
            Err(StoreError::Retryable)
        } else if self
            .seeded
            .lock()
            .unwrap()
            .insert(first.jti().as_bytes().to_vec())
        {
            Ok(())
        } else {
            Err(StoreError::Retryable)
        };
        if r.is_ok() {
            let mut st = self.state.lock().unwrap();
            let id = st.lineages.len();
            let jti = first.jti().as_bytes().to_vec();
            st.lineages.push(Lineage {
                jtis: vec![jti.clone()],
                revoked: false,
                surfaced: 0,
            });
            st.by_digest
                .insert(digest(first.secret().expose()), (id, jti));
        }
        std::future::ready(r)
    }
}

impl TokenStore for Fake {
    fn revoke_refresh_lineage(
        &self,
        _: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::RefreshLineageRevocation,
        >,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn rotate_refresh(
        &self,
        rotation: Recorded<RefreshRotation>,
    ) -> impl Future<Output = Result<RefreshRotationOutcome, StoreError>> + Send {
        let (change, _) = rotation.into_parts();
        let from = digest(change.presented().secret().expose());
        let next_digest = digest(change.next().secret().expose());
        let next_jti = change.next().jti().as_bytes().to_vec();
        async move {
            let now = self.running.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_running.fetch_max(now, Ordering::SeqCst);
            Yield { first: true }.await;
            self.running.fetch_sub(1, Ordering::SeqCst);
            match self.mode {
                Mode::RotateRetryable => Err(StoreError::Retryable),
                Mode::RotateRejected => Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
                _ => {
                    let first_time = self.consumed.lock().unwrap().insert(from)
                        || matches!(self.mode, Mode::AllWin);
                    let mut st = self.state.lock().unwrap();
                    let owner = st.by_digest.get(&from).cloned();
                    let surface = match self.mode {
                        Mode::LosersRetryable(k) => Some((k, StoreError::Retryable)),
                        Mode::LoserUnknown => Some((1, StoreError::Unknown)),
                        _ => None,
                    };
                    if first_time {
                        if let Some((id, jti)) = owner {
                            st.consumed_jti.insert(jti);
                            st.lineages[id].jtis.push(next_jti.clone());
                            st.by_digest.insert(next_digest, (id, next_jti));
                        }
                        Ok(RefreshRotationOutcome::Rotated)
                    } else if matches!(self.mode, Mode::LoserRejected) {
                        Err(StoreError::Rejected(Rejection::AlreadyConsumed))
                    } else if matches!(self.mode, Mode::ReuseWithoutRevoke) {
                        Ok(RefreshRotationOutcome::ReuseDetected)
                    } else if let Some((limit, error)) = surface
                        && let Some((id, _)) = owner
                        && st.lineages[id].surfaced < limit
                    {
                        st.lineages[id].surfaced += 1;
                        Err(error)
                    } else {
                        if let Some((id, _)) = owner {
                            st.lineages[id].revoked = true;
                            let mut all = st.lineages[id].jtis.clone();
                            match self.mode {
                                Mode::NoRecord => all.clear(),
                                Mode::RecordMissesWinner => {
                                    all.pop();
                                }
                                _ => {}
                            }
                            st.records.extend(all);
                        }
                        Ok(RefreshRotationOutcome::ReuseDetected)
                    }
                }
            }
        }
    }
}

impl RefreshReuseReadBack for Fake {
    fn count_refresh_effects(
        &self,
        jtis: &[RefreshJti],
        _now_ms: i64,
    ) -> impl Future<Output = Result<RefreshReuseEffects, StoreError>> + Send {
        let st = self.state.lock().unwrap();
        let mut out = RefreshReuseEffects {
            stored: 0,
            active: 0,
            revoked_records: 0,
        };
        for j in jtis {
            let b = j.as_bytes();
            let Some(l) = st.lineages.iter().find(|l| l.jtis.iter().any(|x| x == b)) else {
                continue;
            };
            out.stored += 1;
            if !l.revoked && !st.consumed_jti.contains(b) {
                out.active += 1;
            }
            if st.records.contains(b) {
                out.revoked_records += 1;
            }
        }
        std::future::ready(Ok(out))
    }
}

fn cfg(p: Parallelism, trials: u32) -> ConcurrentPresentConfig {
    ConcurrentPresentConfig::new(p)
        .with_trials(trials)
        .expect("trials")
}

#[test]
fn config_defaults_and_validation() {
    assert_eq!(Parallelism::ALL.map(Parallelism::count), [2, 64]);
    assert_ne!(Parallelism::Two.label(), Parallelism::SixtyFour.label());
    let d = ConcurrentPresentConfig::new(Parallelism::Two);
    assert_eq!(d.trials(), DEFAULT_TRIALS);
    assert_eq!(DEFAULT_TRIALS, 100);
    assert!(d.is_contract_scale());
    assert!(d.with_trials(0).is_none());
    let small = d.with_trials(5).expect("5");
    assert_eq!(small.trials(), 5);
    assert!(!small.is_contract_scale());
}

#[test]
fn presents_concurrently_at_both_widths() {
    for p in Parallelism::ALL {
        let fake = Fake::new(Mode::Normal);
        let run = block_on(present_all(&fake, cfg(p, 3))).expect("run");
        assert_eq!(run.trials().len(), 3);
        for t in run.trials() {
            assert_eq!(t.presented(), p.count());
            assert_eq!(t.rotated(), 1);
            assert_eq!(t.reuse_detected(), p.count() - 1);
            assert_eq!(t.failed(), 0);
        }
        assert!(run.every_trial_presented());
        assert_eq!(fake.max_running.load(Ordering::SeqCst), p.count());
    }
}

#[test]
fn trial_count_follows_config() {
    for n in [1, 3, DEFAULT_TRIALS] {
        let fake = Fake::new(Mode::Normal);
        let run = block_on(present_all(&fake, cfg(Parallelism::SixtyFour, n))).expect("run");
        assert_eq!(run.trials().len(), n as usize);
        assert_eq!(run.config().trials(), n);
    }
}

#[test]
fn widths_do_not_collide_but_reuse_of_a_store_is_an_error() {
    let fake = Fake::new(Mode::Normal);
    block_on(present_all(&fake, cfg(Parallelism::Two, 2))).expect("two");
    block_on(present_all(&fake, cfg(Parallelism::SixtyFour, 2))).expect("sixty-four");
    assert!(block_on(present_all(&fake, cfg(Parallelism::Two, 2))).is_err());
}

#[test]
fn out_of_range_trial_is_an_error() {
    let fake = Fake::new(Mode::Normal);
    let c = cfg(Parallelism::Two, 2);
    assert!(block_on(present_once(&fake, &c, 2)).is_err());
    assert!(block_on(present_once(&fake, &c, 1)).is_ok());
}

#[test]
fn classifies_failures_separately() {
    let fake = Fake::new(Mode::RotateRetryable);
    let t = block_on(present_once(&fake, &cfg(Parallelism::Two, 1), 0)).expect("once");
    assert_eq!((t.failed(), t.rejected(), t.rotated()), (2, 0, 0));
    assert_eq!(t.total(), t.presented());
    let fake = Fake::new(Mode::RotateRejected);
    let t = block_on(present_once(&fake, &cfg(Parallelism::Two, 1), 0)).expect("once");
    assert_eq!((t.failed(), t.rejected(), t.rotated()), (0, 2, 0));
    assert_eq!(t.total(), t.presented());
}

#[test]
fn seed_failure_is_an_error_without_values() {
    let fake = Fake::new(Mode::SeedFails);
    let e = block_on(present_all(&fake, cfg(Parallelism::SixtyFour, 2))).expect_err("seed");
    assert!(e.contains("seed failed"));
    assert!(
        !e.contains("cc00") && !e.contains("cd00") && !e.contains("0xcc") && !e.contains("0xcd")
    );
}

fn check_all(fake: &Fake, p: Parallelism, trials: u32) -> Result<(), String> {
    let c = cfg(p, trials);
    for t in 0..trials {
        let tally = block_on(present_once(fake, &c, t)).expect("once");
        block_on(check_revocation_records(fake, &c, t, &tally))?;
    }
    Ok(())
}

#[test]
fn consistent_records_pass_at_both_widths() {
    for p in Parallelism::ALL {
        let fake = Fake::new(Mode::Normal);
        check_all(&fake, p, 3).expect("consistent");
    }
}

#[test]
fn record_missing_the_winner_jti_is_detected() {
    for p in Parallelism::ALL {
        let fake = Fake::new(Mode::RecordMissesWinner);
        let e = check_all(&fake, p, 1).expect_err("partial records");
        assert!(e.contains("partial"), "{e}");
    }
}

#[test]
fn revocation_without_records_is_detected() {
    for p in Parallelism::ALL {
        let fake = Fake::new(Mode::NoRecord);
        let e = check_all(&fake, p, 1).expect_err("no records");
        assert!(e.contains("disagree"), "{e}");
    }
}

#[test]
fn trial_jtis_cover_the_first_value_and_every_next_value() {
    let c = cfg(Parallelism::SixtyFour, 2);
    assert_eq!(trial_jtis(&c, 0).expect("jtis").len(), 65);
    assert_ne!(trial_jtis(&c, 0), trial_jtis(&c, 1));
    assert!(trial_jtis(&c, 2).is_err());
}

#[test]
fn exactly_one_rotation_and_relogin_pass_at_both_widths() {
    for p in Parallelism::ALL {
        let fake = Fake::new(Mode::Normal);
        let report = block_on(present_and_judge_all(&fake, cfg(p, DEFAULT_TRIALS))).expect("run");
        report.verdict().expect("verdict");
        assert_eq!(report.relogin_trials(), DEFAULT_TRIALS);
    }
}

#[test]
fn judge_rejects_wrong_outcomes() {
    for (mode, needle) in [
        (Mode::AllWin, "rotated"),
        (Mode::LoserRejected, "rejected"),
        (Mode::RotateRetryable, "rejected or failed"),
    ] {
        for p in Parallelism::ALL {
            let fake = Fake::new(mode);
            let e = block_on(present_and_judge_all(&fake, cfg(p, 2))).expect_err("must fail");
            assert!(e.contains(needle), "{e}");
            assert!(!e.contains("cc00") && !e.contains("cd00"), "{e}");
        }
    }
}

/// `AUDB-82`・`Q-2026-11-02-7` の (c): 成功がちょうど 1 件でも、誤りが 1 件でも返れば不合格。
///
/// 理由まで照合する。失敗の件数を許す緩和でも、後段の別の理由で `Err` になりうるため。
#[test]
fn one_surfaced_error_with_exactly_one_rotation_is_rejected() {
    const REASON: &str = "rejected or failed outcome";
    for p in Parallelism::ALL {
        let count = p.count();
        let mut cases = vec![
            (Mode::LosersRetryable(1), 1),
            (Mode::LosersRetryable(count - 1), count - 1),
            (Mode::LoserUnknown, 1),
        ];
        // 2 並列では上の 2 つが同じ形になる。
        if count == 2 {
            cases.remove(1);
        }
        for (mode, k) in cases {
            let fake = Fake::new(mode);
            let c = cfg(p, 2);
            for trial in 0..c.trials() {
                let t = block_on(present_once(&fake, &c, trial)).expect("once");
                assert_eq!(
                    (t.rotated(), t.failed(), t.reuse_detected(), t.rejected()),
                    (1, k, count - 1 - k, 0)
                );
                let e = judge_exactly_one_rotation(&c, trial, &t).expect_err("must fail");
                assert!(e.ends_with(REASON), "{e}");
            }
            let e = block_on(present_and_judge_all(&Fake::new(mode), c)).expect_err("must fail");
            assert!(e.ends_with(REASON), "{e}");
        }
    }
}

#[test]
fn reuse_without_lineage_revocation_is_detected() {
    for p in Parallelism::ALL {
        let fake = Fake::new(Mode::ReuseWithoutRevoke);
        let e = block_on(present_and_judge_all(&fake, cfg(p, 2))).expect_err("must fail");
        assert!(e.contains("trial 0"), "{e}");
    }
}

#[test]
fn below_contract_scale_is_not_a_verdict() {
    let fake = Fake::new(Mode::Normal);
    let report = block_on(present_and_judge_all(&fake, cfg(Parallelism::Two, 5))).expect("run");
    assert!(report.verdict().is_err());
}

#[test]
fn relogin_check_detects_missing_storage_and_remaining_active() {
    // stored != 2: 何も提示していない（保存が 0 件）。
    let fake = Fake::new(Mode::Normal);
    let c = cfg(Parallelism::Two, 1);
    let e = block_on(check_relogin_required(&fake, &c, 0)).expect_err("stored");
    assert!(e.contains("stored count"), "{e}");
    // active != 0: 負けを再利用と返すが系列を失効しない。
    let fake = Fake::new(Mode::ReuseWithoutRevoke);
    block_on(present_once(&fake, &c, 0)).expect("once");
    let e = block_on(check_relogin_required(&fake, &c, 0)).expect_err("active");
    assert!(e.contains("active refresh remains"), "{e}");
}

/// 同期の遅延を入れる包み（計時の範囲の自己試験。実測の閾値ではない）。
struct Slow {
    inner: Fake,
    seed_delay: std::time::Duration,
    rotate_delay: std::time::Duration,
}

impl RefreshSeed for Slow {
    fn seed_refresh(
        &self,
        first: &NewRefresh,
        client: &fandhe_auth_core::db_contract::AuthCodeClientId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::thread::sleep(self.seed_delay);
        self.inner.seed_refresh(first, client)
    }
}

impl TokenStore for Slow {
    fn revoke_refresh_lineage(
        &self,
        r: Recorded<fandhe_auth_core::db_contract::RefreshLineageRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner.revoke_refresh_lineage(r)
    }
    async fn rotate_refresh(
        &self,
        rotation: Recorded<RefreshRotation>,
    ) -> Result<RefreshRotationOutcome, StoreError> {
        // 遅延は future の poll の中で入れる（計時の区間の内側）。
        std::thread::sleep(self.rotate_delay);
        self.inner.rotate_refresh(rotation).await
    }
}

impl RefreshReuseReadBack for Slow {
    fn count_refresh_effects(
        &self,
        jtis: &[RefreshJti],
        now_ms: i64,
    ) -> impl Future<Output = Result<RefreshReuseEffects, StoreError>> + Send {
        self.inner.count_refresh_effects(jtis, now_ms)
    }
}

#[test]
fn distribution_uses_nearest_rank() {
    let hundred: Vec<u64> = (1..=100).rev().collect();
    let d = TimingDistribution::from_nanos(&hundred).expect("samples");
    assert_eq!((d.count(), d.min(), d.max()), (100, 1, 100));
    assert_eq!((d.p50(), d.p95(), d.p99()), (50, 95, 99));
    let ten: Vec<u64> = (1..=10).collect();
    let d = TimingDistribution::from_nanos(&ten).expect("samples");
    assert_eq!((d.p95(), d.p99()), (10, 10));
    assert!(TimingDistribution::from_nanos(&[]).is_none());
    let one = TimingDistribution::from_nanos(&[7]).expect("one");
    assert_eq!((one.p50(), one.p95(), one.p99(), one.max()), (7, 7, 7, 7));
    let dup = TimingDistribution::from_nanos(&[9, 3, 3, 9]).expect("dup");
    assert_eq!((dup.min(), dup.max(), dup.p50()), (3, 9, 3));
}

#[test]
fn max_over_min_is_integer_milli_and_never_divides_by_zero() {
    let d = TimingDistribution::from_nanos(&[5, 2]).expect("samples");
    assert_eq!(d.max_over_min_milli(), Some(2500));
    let zero = TimingDistribution::from_nanos(&[0, 5]).expect("samples");
    assert_eq!(zero.max_over_min_milli(), None);
    let big = TimingDistribution::from_nanos(&[1, u64::MAX]).expect("samples");
    assert_eq!(big.max_over_min_milli(), Some(u64::MAX));
}

#[test]
fn timed_run_records_one_sample_per_trial_and_hides_values() {
    let fake = Fake::new(Mode::Normal);
    let report = block_on(present_and_judge_all_timed(
        &fake,
        ConcurrentPresentConfig::new(Parallelism::SixtyFour),
    ))
    .expect("timed run");
    assert_eq!(report.trial_nanos().len(), DEFAULT_TRIALS as usize);
    assert!(report.report().verdict().is_ok());
    assert_eq!(report.distribution().count(), DEFAULT_TRIALS as usize);
    let line = report.summary_line();
    assert!(line.contains("parallel=64 trials=100 contract_scale=true"));
    assert!(line.contains("interval=present_window"));
    assert!(line.ends_with("class=measured"));
    for hidden in ["cc00", "cd00", "CC", "CD"] {
        assert!(!line.contains(hidden), "{hidden}");
    }
    assert!(report.trial_line(99).is_some());
    assert!(report.trial_line(100).is_none());
}

#[test]
fn below_contract_scale_is_marked_in_the_summary() {
    let fake = Fake::new(Mode::Normal);
    let report =
        block_on(present_and_judge_all_timed(&fake, cfg(Parallelism::Two, 5))).expect("timed run");
    assert_eq!(report.trial_nanos().len(), 5);
    assert!(
        report
            .summary_line()
            .contains("trials=5 contract_scale=false")
    );
}

#[test]
fn failed_judgement_returns_no_distribution() {
    for mode in [
        Mode::AllWin,
        Mode::LoserRejected,
        Mode::RotateRetryable,
        Mode::ReuseWithoutRevoke,
    ] {
        let fake = Fake::new(mode);
        let r = block_on(present_and_judge_all_timed(&fake, cfg(Parallelism::Two, 3)));
        assert!(r.is_err());
    }
}

#[test]
fn timed_tally_matches_untimed() {
    let a = Fake::new(Mode::Normal);
    let b = Fake::new(Mode::Normal);
    let c = cfg(Parallelism::Two, 1);
    let plain = block_on(present_once(&a, &c, 0)).expect("plain");
    let (timed, _) = block_on(present_once_timed(&b, &c, 0)).expect("timed");
    assert_eq!(plain, timed);
}

#[test]
fn window_covers_the_rotations_but_not_the_seed() {
    use std::time::Duration;
    let rotate = Duration::from_millis(2);
    let slow = Slow {
        inner: Fake::new(Mode::Normal),
        seed_delay: Duration::from_millis(300),
        rotate_delay: rotate,
    };
    let config = cfg(Parallelism::Two, 1);
    let report = block_on(present_and_judge_all_timed(&slow, config)).expect("timed run");
    let ns = report.trial_nanos()[0];
    // 2 本の回転が同期の遅延を持つので、区間はその合計以上。seed の遅延は入らない。
    assert!(ns >= 2 * rotate.as_nanos() as u64, "{ns}");
    assert!(ns < Duration::from_millis(300).as_nanos() as u64, "{ns}");
}
