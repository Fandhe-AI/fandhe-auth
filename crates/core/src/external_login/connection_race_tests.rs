//! 接続の無効化と完了の競合の試験（TASK-746 5/6。`PLG-40` (2)(3)・`PLG-32`・`THRT-25`）。
//! 前後は時刻やスリープでなく、錠の中で進める論理時計で判定する。作成の数え役は〔仮想〕で、合格は `PLG-40` を満たしたことを意味しない（`ACPT-7`）。
//! 限界: 口が「呼ばれた時点の確定を反映して答える」前提の判定で、複数インスタンスの見え方や古い値を返す口は検出できない（組込み先の口の契約）。
//! 検査と作成の間の窓は残り、通しの確認は `TASK-724`・`TASK-752`。繰り返しの回数は `PLG-40` (2) の操作の回数。

use std::sync::{Barrier, Mutex};

use super::complete_error::CompleteRejectReason as R;
use super::connection_status::{
    ConnectionStatus, ConnectionStatusEntry, ConnectionStatusLookup, ConnectionStatusUnavailable,
};
use super::connection_status_tests::{Rig, conn, reason};
use super::flow_store_tests::presented;
use super::{CompleteError, ConnectionId};
use fandhe_auth_secret::SecretString;

pub(super) type Seen = Vec<(u64, ConnectionStatus)>;
type Run = (Rig, SecretString, u64, Result<(), CompleteError>, Seen);

const ROUNDS: usize = 100;
const WORKERS: usize = 8;

struct Inner {
    status: ConnectionStatus,
    tick: u64,
}

/// 状態と論理時計を 1 つの錠で守る共有の口の本体。
pub(super) struct RaceLookup(Mutex<Inner>);

impl RaceLookup {
    pub(super) fn new() -> Self {
        Self(Mutex::new(Inner {
            status: ConnectionStatus::Enabled,
            tick: 0,
        }))
    }
    /// 戻った時点を無効化の確定とし、その印を返す。
    pub(super) fn disable(&self) -> u64 {
        let mut g = self.0.lock().unwrap();
        g.status = ConnectionStatus::Disabled;
        g.tick += 1;
        g.tick
    }
    fn set(&self, s: ConnectionStatus) {
        let mut g = self.0.lock().unwrap();
        g.status = s;
        g.tick += 1;
    }
    pub(super) fn now(&self) -> u64 {
        let mut g = self.0.lock().unwrap();
        g.tick += 1;
        g.tick
    }
}

/// 流れごとの見え方。読んだ（印, 状態）を積む。
pub(super) struct View<'a> {
    shared: &'a RaceLookup,
    seen: Mutex<Seen>,
    disable_after_read: bool,
}

impl<'a> View<'a> {
    pub(super) fn new(shared: &'a RaceLookup) -> Self {
        Self {
            shared,
            seen: Mutex::new(Vec::new()),
            disable_after_read: false,
        }
    }
    pub(super) fn seen(&self) -> Seen {
        self.seen.lock().unwrap().clone()
    }
}

impl ConnectionStatusLookup for View<'_> {
    fn status(
        &self,
        id: &ConnectionId,
    ) -> Result<Option<ConnectionStatusEntry>, ConnectionStatusUnavailable> {
        let (tick, status) = {
            let mut g = self.shared.0.lock().unwrap();
            g.tick += 1;
            (g.tick, g.status)
        };
        self.seen.lock().unwrap().push((tick, status));
        if self.disable_after_read {
            self.shared.disable();
        }
        Ok(Some(ConnectionStatusEntry::new(id.clone(), status)))
    }
}

/// 各回の不変条件: 結果は成功か `ConnectionDisabled`／`StateConsumed` だけで、作成は成功のときだけ 1。
fn check_outcome(rig: &Rig, r: &Result<(), CompleteError>) {
    match r {
        Ok(()) => assert_eq!(rig.created(), 1),
        Err(e) => {
            assert!(matches!(
                e.reason(),
                R::ConnectionDisabled | R::StateConsumed
            ));
            assert_eq!(rig.created(), 0);
        }
    }
}

/// 無効化と完了（`workers` 本）を同時に出す。戻りは (確定の印, 各完了の (開始の印, 結果, 見え方))。
fn race(workers: usize) -> (u64, Vec<Run>) {
    let shared = RaceLookup::new();
    let rigs: Vec<Rig> = (0..workers).map(|_| Rig::new()).collect();
    let states: Vec<_> = rigs.iter().map(|r| presented(&r.start("flow-1"))).collect();
    let barrier = Barrier::new(workers + 1);
    let mut confirmed = 0;
    let mut out = Vec::new();
    std::thread::scope(|sc| {
        let hs: Vec<_> = rigs
            .iter()
            .zip(&states)
            .map(|(rig, st)| {
                let (shared, barrier) = (&shared, &barrier);
                sc.spawn(move || {
                    let view = View::new(shared);
                    barrier.wait();
                    let started = shared.now();
                    let r = rig.complete(st, &conn("corp-idp"), &view);
                    (started, r, view.seen())
                })
            })
            .collect();
        let d = sc.spawn(|| {
            barrier.wait();
            shared.disable()
        });
        confirmed = d.join().unwrap();
        for h in hs {
            out.push(h.join().unwrap());
        }
    });
    let out = rigs
        .into_iter()
        .zip(states)
        .zip(out)
        .map(|((rig, st), (s, r, seen))| (rig, st, s, r, seen))
        .collect();
    (confirmed, out)
}

#[test]
fn plg40_2_completion_started_after_disable_confirmed_never_succeeds() {
    for _ in 0..ROUNDS {
        let (confirmed, runs) = race(1);
        for (rig, _, started, r, _) in &runs {
            check_outcome(rig, r);
            if *started > confirmed {
                assert!(matches!(r, Err(e) if e.reason() == R::ConnectionDisabled));
                assert_eq!(rig.created(), 0);
            }
        }
    }
}

#[test]
fn plg40_2_outcome_follows_status_read_at_completion() {
    for _ in 0..ROUNDS {
        let (confirmed, runs) = race(WORKERS);
        for (rig, _, started, r, seen) in &runs {
            check_outcome(rig, r);
            assert_eq!(seen.len(), 1, "口の呼び出しは 1 回");
            let (tick, status) = seen[0];
            assert_eq!(status == ConnectionStatus::Enabled, tick < confirmed);
            assert_eq!(r.is_ok(), tick < confirmed);
            if *started > confirmed {
                assert!(r.is_err());
            }
        }
    }
}

#[test]
fn plg40_2_concurrent_presentations_of_one_state_win_at_most_once() {
    for _ in 0..ROUNDS {
        let shared = RaceLookup::new();
        let rig = Rig::new();
        let st = presented(&rig.start("flow-1"));
        let barrier = Barrier::new(WORKERS + 1);
        let mut results = Vec::new();
        let mut confirmed = 0;
        std::thread::scope(|sc| {
            let hs: Vec<_> = (0..WORKERS)
                .map(|_| {
                    let (shared, barrier, rig, st) = (&shared, &barrier, &rig, &st);
                    sc.spawn(move || {
                        let view = View::new(shared);
                        barrier.wait();
                        let started = shared.now();
                        (started, rig.complete(st, &conn("corp-idp"), &view))
                    })
                })
                .collect();
            let d = sc.spawn(|| {
                barrier.wait();
                shared.disable()
            });
            confirmed = d.join().unwrap();
            for h in hs {
                results.push(h.join().unwrap());
            }
        });
        let wins = results.iter().filter(|(_, r)| r.is_ok()).count();
        assert!(wins <= 1);
        assert_eq!(rig.created(), wins);
        for (started, r) in &results {
            match r {
                Ok(()) => assert!(*started < confirmed),
                Err(e) => assert!(matches!(
                    e.reason(),
                    R::StateConsumed | R::ConnectionDisabled
                )),
            }
        }
    }
}

#[test]
fn plg40_2_deterministic_interleavings() {
    // (a) 読む前に確定: 必ず拒否。
    let shared = RaceLookup::new();
    let rig = Rig::new();
    let st = presented(&rig.start("flow-1"));
    shared.disable();
    let r = rig.complete(&st, &conn("corp-idp"), &View::new(&shared));
    assert_eq!(reason(r), R::ConnectionDisabled);
    assert_eq!(rig.created(), 0);

    // (b) 有効を読んだ後・作成の前に確定: 成功しうる。検査と作成の間の窓が残ることの記録。
    // 確定の後に始まった完了ではないので `PLG-40` (2) の期待には反しない。作成側の結線は TASK-724・TASK-752。
    let shared = RaceLookup::new();
    let rig = Rig::new();
    let st = presented(&rig.start("flow-1"));
    let mut view = View::new(&shared);
    view.disable_after_read = true;
    assert!(rig.complete(&st, &conn("corp-idp"), &view).is_ok());
    assert_eq!(rig.created(), 1);
    // 確定の後に始まる次の完了は成功しない。
    let st2 = presented(&rig.start("flow-2"));
    let r = rig.complete(&st2, &conn("corp-idp"), &View::new(&shared));
    assert_eq!(reason(r), R::ConnectionDisabled);
    assert_eq!(rig.created(), 1);
}

#[test]
fn plg40_2_3_replay_after_race_never_succeeds() {
    // 競合した完了の `state` 自体を出し直す。成功した流れも拒否された流れも `StateConsumed`（R10）。
    // 再有効化（`reenable`）の後でも成功は増えず、作成の数は競合の直後から変わらない。
    for reenable in [false, true] {
        let (_, runs) = race(WORKERS);
        let shared = RaceLookup::new();
        if !reenable {
            shared.disable();
        }
        for (rig, st, _, r, _) in &runs {
            let before = rig.created();
            assert_eq!(before, usize::from(r.is_ok()));
            for _ in 0..2 {
                let again = rig.complete(st, &conn("corp-idp"), &View::new(&shared));
                assert_eq!(reason(again), R::StateConsumed);
            }
            assert_eq!(rig.created(), before);
        }
    }
}

#[test]
fn plg40_2_flapping_status_each_outcome_matches_what_was_read() {
    for _ in 0..ROUNDS / 10 {
        let shared = RaceLookup::new();
        let rigs: Vec<Rig> = (0..WORKERS).map(|_| Rig::new()).collect();
        let states: Vec<_> = rigs.iter().map(|r| presented(&r.start("flow-1"))).collect();
        let stop = std::sync::atomic::AtomicBool::new(false);
        // assert が panic しても `flapper` を止める（止まらないと `scope` が待ち続けてハングする）。
        struct StopOnDrop<'a>(&'a std::sync::atomic::AtomicBool);
        impl Drop for StopOnDrop<'_> {
            fn drop(&mut self) {
                self.0.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }
        let barrier = Barrier::new(WORKERS + 1);
        std::thread::scope(|sc| {
            let _guard = StopOnDrop(&stop);
            let flapper = sc.spawn(|| {
                barrier.wait();
                let mut on = false;
                while !stop.load(std::sync::atomic::Ordering::SeqCst) {
                    shared.set(if on {
                        ConnectionStatus::Enabled
                    } else {
                        ConnectionStatus::Disabled
                    });
                    on = !on;
                    std::thread::yield_now();
                }
            });
            let hs: Vec<_> = rigs
                .iter()
                .zip(&states)
                .map(|(rig, st)| {
                    let (shared, barrier) = (&shared, &barrier);
                    sc.spawn(move || {
                        let view = View::new(shared);
                        barrier.wait();
                        let r = rig.complete(st, &conn("corp-idp"), &view);
                        (r, view.seen())
                    })
                })
                .collect();
            for (h, rig) in hs.into_iter().zip(&rigs) {
                let (r, seen) = h.join().unwrap();
                assert_eq!(seen.len(), 1);
                // 結果は完了の時点で読んだ状態とだけ一致する。
                assert_eq!(r.is_ok(), seen[0].1 == ConnectionStatus::Enabled);
                check_outcome(rig, &r);
            }
            drop(_guard);
            flapper.join().unwrap();
        });
    }
}

#[test]
fn plg32_race_rejections_look_the_same_and_leak_nothing() {
    let (_, runs) = race(WORKERS);
    let mut surfaces = Vec::new();
    for (rig, st, _, r, _) in &runs {
        // 競合した `state` 自体の出し直し（消費済みの拒否）。
        let shared = RaceLookup::new();
        shared.disable();
        let e = rig
            .complete(st, &conn("corp-idp"), &View::new(&shared))
            .unwrap_err();
        surfaces.push((
            st.expose().to_string(),
            super::secrecy_scan::error_surface(&e),
        ));
        // 競合で出た `ConnectionDisabled` の拒否そのもの。
        if let Err(e) = r
            && e.reason() == R::ConnectionDisabled
        {
            surfaces.push((
                st.expose().to_string(),
                super::secrecy_scan::error_surface(e),
            ));
        }
    }
    // 競合の結果によらず、無効化の確定後の完了の拒否（`ConnectionDisabled`）を確定的に 1 件加える。
    {
        let rig = Rig::new();
        let st = presented(&rig.start("flow-1"));
        let shared = RaceLookup::new();
        shared.disable();
        let e = rig
            .complete(&st, &conn("corp-idp"), &View::new(&shared))
            .unwrap_err();
        assert_eq!(e.reason(), R::ConnectionDisabled);
        surfaces.push((
            st.expose().to_string(),
            super::secrecy_scan::error_surface(&e),
        ));
    }
    let want = surfaces[0].1.clone();
    for (state_value, s) in &surfaces {
        assert_eq!(*s, want);
        for t in s {
            assert!(!t.contains("corp-idp"), "leaked");
            assert!(!t.contains(state_value.as_str()), "leaked");
        }
    }
}
