//! 2 インスタンスの契約規模の試験（TASK-325 6/8。OCL-56・AUDB-20・AUDB-19）。
//! `RenewedElsewhere` は、直後に共有の記録を読み直して値を得たときだけ成功と数える。
//! この数え方と並列数の 2 通りは Claude の読みで、決定ではない。
//! 模擬の合格は確定の根拠にしない（ACPT-7）。

use std::sync::{Barrier, Mutex};
use std::thread;

use super::sharing::{Gate, GatedPort, drive};
use super::unbundled::{WIDTHS, config, fixture};
use super::*;
use crate::contract::{VerdictError, verdict};
use crate::frame::{CompareReport, Composition, DEFAULT_TRIALS, TrialError, TrialTally, Width};

/// 新しい組の両方を保存する共有の記録。アクセストークンは書いた世代と一緒に持つ。
#[derive(Clone)]
struct PairStore {
    inner: Store,
    /// (世代, アクセストークンの番号)
    access: Arc<Mutex<Option<(u64, u64)>>>,
    /// 陰性対照では `false` にして、アクセストークンを保存しない。
    keep_access: bool,
}

impl PairStore {
    /// 呼び出し側の読み直し。記録が有効で、今の世代の値があるときだけ返す。
    fn reread(&self) -> Option<u64> {
        let (generation, access) = (*self.access.lock().expect("access"))?;
        let now = self.inner.lock.peek(KEY);
        (now.present && now.generation == generation).then_some(access)
    }
}

impl SessionLock<u32> for PairStore {
    type Guard = MemGuard;
    type Error = MockError;

    fn generation(&self, key: &u32) -> impl Future<Output = Result<u64, MockError>> {
        self.inner.generation(key)
    }

    fn acquire(&self, key: &u32) -> impl Future<Output = Result<(MemGuard, u64), MockError>> {
        self.inner.acquire(key)
    }
}

impl SessionTokenStore<u32> for PairStore {
    fn release_mark(
        &self,
        key: &u32,
        observed: u64,
        mark: SendMark,
    ) -> impl Future<Output = Result<(), MockError>> {
        self.inner.release_mark(key, observed, mark)
    }

    fn begin_refresh(
        &self,
        key: &u32,
        observed: u64,
    ) -> impl Future<Output = Result<StoredRefresh, MockError>> {
        self.inner.begin_refresh(key, observed)
    }

    async fn store_renewed(
        &self,
        key: &u32,
        observed: u64,
        tokens: &RenewedTokens,
    ) -> Result<StoreRenewed, MockError> {
        let result = self.inner.store_renewed(key, observed, tokens).await;
        // 排他を持つ間に書き終える。
        if self.keep_access && result == Ok(StoreRenewed::Stored) {
            let access = RefreshId::from_secret(tokens.access_token()).number();
            *self.access.lock().expect("access") = Some((observed + 1, access));
        }
        result
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Setup {
    Shared,
    /// 陰性対照: 排他と送信前の印を外す。
    Unshared,
    /// 陰性対照: アクセストークンを保存しない。
    AccessNotStored,
    /// 陰性対照: 全要求を 1 インスタンスに寄せる。
    OneInstance,
}

/// 1 試行の数え。`direct`・`reread` はインスタンスごと。
struct Trial {
    tally: TrialTally,
    direct: [usize; 2],
    reread: [usize; 2],
    acquires: usize,
    max_held: usize,
    generation: u64,
}

impl Trial {
    /// 2 インスタンスが実際に競い、片方が送って他方が読み直したか。
    fn crossed(&self) -> bool {
        let n = self.tally.requested / 2;
        let split = (self.direct == [n, 0] && self.reread == [0, n])
            || (self.direct == [0, n] && self.reread == [n, 0]);
        split && (self.acquires, self.max_held, self.generation) == (2, 1, 1)
    }
}

fn pair_store(fx: &Fixture, keep_access: bool) -> PairStore {
    PairStore {
        inner: fx.store.clone(),
        access: Arc::default(),
        keep_access,
    }
}

/// `total` 件を 2 インスタンスに交互に割り当て、送信の直前にそろえて流す。
fn run_trial(trial: usize, setup: Setup, total: usize) -> Result<Trial, TrialError> {
    let provider = FakeProvider::new();
    run_trial_on(trial, setup, total, &provider)
}

fn run_trial_on(
    trial: usize,
    setup: Setup,
    total: usize,
    provider: &FakeProvider,
) -> Result<Trial, TrialError> {
    let composition = match setup {
        Setup::Unshared => Composition::Unbundled,
        _ => Composition::Bundled,
    };
    let fx = fixture(composition, provider.initial());
    let store = pair_store(&fx, setup != Setup::AccessNotStored);
    let gate = Gate {
        width: total,
        state: Mutex::default(),
    };
    let instances = [(), ()].map(|()| {
        SessionRefresher::new(
            store.clone(),
            GatedPort {
                provider,
                gate: &gate,
            },
        )
    });
    let assigned = |i: usize| match setup {
        Setup::OneInstance => 0,
        _ => i % 2,
    };
    let start = Barrier::new(total);
    // 要求ごとの (インスタンス, 結果, 読み直した値)。
    let got: Vec<(usize, Got, Option<u64>)> = thread::scope(|s| {
        let handles: Vec<_> = (0..total)
            .map(|i| {
                let at = assigned(i);
                let entry = &instances[at];
                let (start, gate, store) = (&start, &gate, &store);
                s.spawn(move || {
                    start.wait();
                    let fut = Box::pin(async { view(entry.run(KEY, 0).await) });
                    let got = drive(fut, || gate.arrive());
                    let reread = (got == Got::Elsewhere).then(|| store.reread()).flatten();
                    (at, got, reread)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().expect("request thread"))
            .collect()
    });
    // 次の更新が値を変えるので、件数は先に取る。
    let (arrivals, max_in_flight) = (provider.arrivals(), provider.max_in_flight());
    let (acquires, max_held) = (fx.store.lock.acquires(), fx.store.lock.max_held());
    let generation = fx.store.lock.generation_of(KEY);
    let stored = fx.store.lock.read(KEY);
    let access = stored.number() + ACCESS_OFFSET;
    let (mut direct, mut reread) = ([0; 2], [0; 2]);
    let (mut rejected, mut failed) = (0, 0);
    for (at, got, read) in got {
        match got {
            Got::Access(v) if v == access => direct[at] += 1,
            Got::Elsewhere if read == Some(access) => reread[at] += 1,
            Got::Elsewhere => failed += 1,
            Got::Failed(SessionRefreshError::Rejected) => rejected += 1,
            _ => return Err(TrialError::Indeterminate { trial }),
        }
    }
    let relogin_required = !provider.is_valid(stored);
    // 両方のインスタンスの次の更新と、保存した refresh の有効性を突き合わせる。
    for entry in &instances {
        let observed = fx.store.lock.generation_of(KEY);
        let next = block_on(Box::pin(async { view(entry.run(KEY, observed).await) }));
        match next {
            Got::Failed(SessionRefreshError::Rejected) => assert!(relogin_required),
            Got::Access(_) => assert!(!relogin_required),
            _ => return Err(TrialError::Indeterminate { trial }),
        }
    }
    Ok(Trial {
        tally: TrialTally {
            requested: total,
            renewed: direct.iter().chain(&reread).sum(),
            rejected,
            failed,
            provider_arrivals: arrivals,
            max_in_flight,
            relogin_required,
        },
        direct,
        reread,
        acquires,
        max_held,
        generation,
    })
}

/// 契約規模で流し、束ねる構成の結果として `verdict` に渡せる形にする。
fn bundled_report(
    width: Width,
    setup: Setup,
    total: usize,
    provider: fn() -> FakeProvider,
) -> CompareReport {
    let tallies = (0..DEFAULT_TRIALS)
        .map(|trial| {
            run_trial_on(trial, setup, total, &provider())
                .expect("trial")
                .tally
        })
        .collect();
    CompareReport {
        config: config(Composition::Bundled, width),
        tallies,
    }
}

/// 合計を幅にそろえる形と、インスタンスごとを幅にそろえる形の両方を流す。
#[test]
fn two_instances_renew_every_request_without_a_new_login() {
    for width in WIDTHS {
        for total in [width.get(), 2 * width.get()] {
            let trials: Vec<Trial> = (0..DEFAULT_TRIALS)
                .map(|trial| run_trial(trial, Setup::Shared, total).expect("trial"))
                .collect();
            for t in &trials {
                assert!(t.crossed(), "{:?} {:?}", t.direct, t.reread);
                let c = &t.tally;
                assert_eq!((c.requested, c.renewed), (total, total));
                assert_eq!((c.rejected, c.failed), (0, 0));
                assert_eq!((c.provider_arrivals, c.max_in_flight), (1, 1));
            }
            let report = CompareReport {
                config: config(Composition::Bundled, width),
                tallies: trials.into_iter().map(|t| t.tally).collect(),
            };
            assert_eq!(verdict(&report), Ok(()));
            assert_eq!(report.relogin_trials(), 0);
            println!(
                "two-instances width={} requested={total} direct={} reread={} arrivals=1 relogin_trials=0",
                width.get(),
                total / 2,
                total / 2
            );
        }
    }
}

/// 陰性対照: 排他と印を外すと、インスタンスごとに 1 件ずつ送って再ログインになる。
#[test]
fn control_two_unshared_instances_fail_the_bundled_verdict() {
    for width in WIDTHS {
        let report = bundled_report(width, Setup::Unshared, width.get(), FakeProvider::new);
        assert!(report.tallies.iter().all(|t| t.provider_arrivals == 2));
        assert_eq!(
            verdict(&report),
            Err(VerdictError::ReloginTrials {
                composition: Composition::Bundled,
                width,
                relogin: DEFAULT_TRIALS,
                trials: DEFAULT_TRIALS,
            })
        );
    }
}

/// 陰性対照: 系列を失効しない Provider で再ログインが 0 でも、到達件数で落ちる。
#[test]
fn control_two_unshared_instances_fail_on_arrivals_without_revocation() {
    for width in WIDTHS {
        let report = bundled_report(
            width,
            Setup::Unshared,
            width.get(),
            FakeProvider::without_reuse_revocation,
        );
        assert_eq!(report.relogin_trials(), 0);
        assert_eq!(
            verdict(&report),
            Err(VerdictError::ProviderArrivals {
                trial: 0,
                arrivals: 2,
            })
        );
    }
}

/// 陰性対照: `RenewedElsewhere` を受けただけでは成功と数えない。
#[test]
fn control_elsewhere_without_a_stored_access_token_is_not_renewed() {
    for width in WIDTHS {
        let total = width.get();
        let report = bundled_report(width, Setup::AccessNotStored, total, FakeProvider::new);
        assert_eq!(report.relogin_trials(), 0);
        assert!(report.tallies.iter().all(|t| t.provider_arrivals == 1));
        assert_eq!(
            verdict(&report),
            Err(VerdictError::NotAllRenewed {
                trial: 0,
                renewed: total / 2,
                requested: total,
            })
        );
    }
}

/// 陰性対照: 1 インスタンスに寄った流れは、2 インスタンスの競合と数えない。
#[test]
fn control_one_instance_does_not_count_as_crossed() {
    for width in WIDTHS {
        let t = run_trial(0, Setup::OneInstance, width.get()).expect("trial");
        assert_eq!(t.tally.renewed, width.get());
        assert!(!t.crossed());
    }
}

/// 失効で世代が進んだ場合の `RenewedElsewhere` は、読み直しても値を得ない。
#[test]
fn elsewhere_after_a_revocation_yields_no_access_token() {
    let provider = FakeProvider::new();
    let fx = Fixture::new(provider.initial());
    let store = pair_store(&fx, true);
    // 幅 0 の門は待たせない。
    let gate = Gate {
        width: 0,
        state: Mutex::default(),
    };
    let [a, b] = [(), ()].map(|()| {
        SessionRefresher::new(
            store.clone(),
            GatedPort {
                provider: &provider,
                gate: &gate,
            },
        )
    });
    let first = block_on(Box::pin(async { view(a.run(KEY, 0).await) }));
    assert_eq!(store.reread().map(Got::Access), Some(first));
    revoke_record(&fx.store.lock);
    // 最初の更新の後の世代を渡し、`Elsewhere` の原因を失効だけにする。
    let second = block_on(Box::pin(async { view(b.run(KEY, 1).await) }));
    assert_eq!(second, Got::Elsewhere);
    assert_eq!(store.reread(), None);
    assert_eq!(provider.arrivals(), 1);
}

/// 記録が有効でも、世代が進んだ後に残る前の世代のアクセストークンは、読み直しで返さない。
#[test]
fn a_stored_access_token_from_an_older_generation_is_not_reread() {
    let provider = FakeProvider::new();
    let fx = Fixture::new(provider.initial());
    let store = pair_store(&fx, true);
    let gate = Gate {
        width: 0,
        state: Mutex::default(),
    };
    let entry = SessionRefresher::new(
        store.clone(),
        GatedPort {
            provider: &provider,
            gate: &gate,
        },
    );
    let first = block_on(Box::pin(async { view(entry.run(KEY, 0).await) }));
    assert_eq!(store.reread().map(Got::Access), Some(first));
    write_elsewhere(&fx.store.lock);
    // 記録は有効のままで世代だけが進み、アクセストークンは前の世代の値が残る。
    let now = fx.store.lock.peek(KEY);
    assert_eq!((now.present, now.generation), (true, 2));
    assert!(store.access.lock().expect("access").is_some());
    assert_eq!(store.reread(), None);
}
