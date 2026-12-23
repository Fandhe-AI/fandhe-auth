//! 接続の無効化と失効を通した経路の負の試験と競合の試験（TASK-754 5/6。`IDLK-10`・`PLG-40`・`AUDB-78`）。
//! 完了の検査は本番の順で流すが、成功の後のセッションの確立は未結線（`TASK-724`・`TASK-752`）なので、
//! 模擬の store に行を置いて表す〔仮想〕〔モック〕。合格は各行を満たしたことを意味しない（`ACPT-7`）。
//! 停止した本人の拒否は、本人の状態の型が無いので確かめていない（`TASK-266`・`TASK-267`）。
//! 前後は時刻やスリープでなく `RaceLookup` の論理時計で判定する。繰り返しの回数は要件の値ではない。

use std::sync::{Barrier, mpsc};

use super::complete_error::CompleteRejectReason as R;
use super::connection_race_tests::{RaceLookup, Seen, View};
use super::connection_status::ConnectionStatus;
use super::connection_status_tests::{Answer, Rig, SwitchLookup, conn, enabled, reason};
use super::flow_store_tests::{presented, run};
use super::{CompleteError, FlowPurpose};
use crate::connection_revocation::revoke_established_by_connection;
use crate::connection_revocation::tests::{Behavior, Fake};

/// `Rig` が開始する接続（接続 C）。
const C: &str = "corp-idp";
const ROUNDS: usize = 100;
const WORKERS: usize = 8;
const AT_MS: i64 = 500;
const PURPOSES: [FlowPurpose; 3] = [FlowPurpose::Login, FlowPurpose::Link, FlowPurpose::StepUp];

/// 事前の行。番号 0・1 が C、2 が別の接続 D、3 が接続 ID の無い手段（passkey など）。
const BEFORE: [(Option<&str>, u8); 4] =
    [(Some(C), 1), (Some(C), 2), (Some("conn-d"), 1), (None, 1)];
/// `BEFORE` を C だけ失効させた後の状態。
const AFTER: [Option<i64>; 4] = [Some(AT_MS), Some(AT_MS), None, None];

fn revoke(store: &Fake) {
    let got = run(revoke_established_by_connection(store, conn(C), AT_MS));
    assert!(got == Ok(()), "revoked");
}

/// 完了の検査を流し、成功したときだけセッションの行を置く〔仮想〕。
fn complete_then_establish(
    rig: &Rig,
    store: &Fake,
    flow: &str,
    lookup: &SwitchLookup,
) -> Result<usize, CompleteError> {
    let st = presented(&rig.start(flow));
    rig.complete(&st, &conn(C), lookup)?;
    Ok(store.establish(Some(conn(C)), 3))
}

#[test]
fn idlk_10_disabled_connection_rejects_every_purpose() {
    for purpose in PURPOSES {
        for (status, succeeds) in [
            (ConnectionStatus::Enabled, true),
            (ConnectionStatus::Disabled, false),
        ] {
            let rig = Rig::new();
            let lk = SwitchLookup::new(Answer::Status(status));
            let st = presented(&rig.start_for("flow-1", purpose));
            let r = rig.complete_for(&st, &conn(C), purpose, &lk);
            if succeeds {
                assert!(r.is_ok(), "enabled control");
            } else {
                assert_eq!(reason(r), R::ConnectionDisabled);
            }
            assert_eq!(rig.created(), usize::from(succeeds));
        }
    }
}

#[test]
fn idlk_10_after_disable_and_revoke_only_connection_sessions_are_revoked() {
    let store = Fake::new(Behavior::Matching, &BEFORE);
    let rig = Rig::new();
    let lk = enabled();
    lk.set(Answer::Status(ConnectionStatus::Disabled));
    revoke(&store);
    assert!(store.state() == AFTER, "only connection C is revoked");
    for flow in ["flow-1", "flow-2"] {
        let r = complete_then_establish(&rig, &store, flow, &lk);
        assert_eq!(
            r.expect_err("must be rejected").reason(),
            R::ConnectionDisabled
        );
    }
    assert_eq!(rig.created(), 0);
    assert_eq!(store.state().len(), BEFORE.len(), "no new session");
}

#[test]
fn idlk_10_reenabled_connection_logs_in_again_without_reviving_sessions() {
    let store = Fake::new(Behavior::Matching, &BEFORE);
    let rig = Rig::new();
    let lk = SwitchLookup::new(Answer::Status(ConnectionStatus::Disabled));
    revoke(&store);
    let rejected = presented(&rig.start("flow-1"));
    let r = rig.complete(&rejected, &conn(C), &lk);
    assert_eq!(reason(r), R::ConnectionDisabled);

    lk.set(Answer::Status(ConnectionStatus::Enabled));
    let r = rig.complete(&rejected, &conn(C), &lk);
    assert_eq!(reason(r), R::StateConsumed);
    let row = complete_then_establish(&rig, &store, "flow-2", &lk).expect("new login");
    let state = store.state();
    assert!(state[..BEFORE.len()] == AFTER, "revoked sessions stay");
    assert!(state[row].is_none(), "new session is alive");
}

#[test]
fn idlk_10_deterministic_interleavings_of_completion_and_revocation() {
    // (a) 確立 → 無効化 → 失効: C に残るセッションは無い。
    let store = Fake::new(Behavior::Matching, &BEFORE);
    let (rig, lk) = (Rig::new(), enabled());
    let row = complete_then_establish(&rig, &store, "flow-1", &lk).expect("enabled");
    lk.set(Answer::Status(ConnectionStatus::Disabled));
    revoke(&store);
    assert!(store.state()[row] == Some(AT_MS), "revoked");

    // (b) 無効化の確定 → 完了の開始: 拒否し、行は増えない。
    let store = Fake::new(Behavior::Matching, &BEFORE);
    let rig = Rig::new();
    let lk = SwitchLookup::new(Answer::Status(ConnectionStatus::Disabled));
    revoke(&store);
    let r = complete_then_establish(&rig, &store, "flow-1", &lk);
    assert_eq!(
        r.expect_err("must be rejected").reason(),
        R::ConnectionDisabled
    );
    assert_eq!(store.state().len(), BEFORE.len());

    // (c) 検査の通過 → 無効化 → 失効 → 確立: 手順の順序の写し（確立は未結線）。
    // 行は試験が置くので常に未失効で、窓の固定ではない。本番で窓を塞いでもこの確かめは落ちない。
    let store = Fake::new(Behavior::Matching, &BEFORE);
    let (rig, lk) = (Rig::new(), enabled());
    let st = presented(&rig.start("flow-1"));
    rig.complete(&st, &conn(C), &lk).expect("enabled");
    lk.set(Answer::Status(ConnectionStatus::Disabled));
    revoke(&store);
    let row = store.establish(Some(conn(C)), 3);
    assert!(
        store.state()[row].is_none(),
        "the row placed by this test is not revoked"
    );
}

struct Completion {
    started: u64,
    result: Result<(), R>,
    seen: Seen,
    /// 成功の後に置いた行の番号。
    row: Option<usize>,
}

struct Observed {
    /// 無効化の確定の印。
    confirmed: u64,
    completions: Vec<Completion>,
    state: Vec<Option<i64>>,
}

/// 完了 `WORKERS` 本と「無効化の確定 → 失効の入口」を同時に出す。
/// 無効化は完了の検査が `gate` 本戻るまで待つ（`gate` 本の成功が時刻に頼らず起きる）。
fn race(behavior: Behavior, gate: usize) -> Observed {
    let store = Fake::new(behavior, &BEFORE);
    let shared = RaceLookup::new();
    let rigs: Vec<Rig> = (0..WORKERS).map(|_| Rig::new()).collect();
    let states: Vec<_> = rigs.iter().map(|r| presented(&r.start("flow-1"))).collect();
    let barrier = Barrier::new(WORKERS + 1);
    let (done, checked) = mpsc::channel();
    let (confirmed, revoked, completions) = std::thread::scope(|sc| {
        let hs: Vec<_> = rigs
            .iter()
            .zip(&states)
            .map(|(rig, st)| {
                let (shared, barrier, store) = (&shared, &barrier, &store);
                let done = done.clone();
                sc.spawn(move || {
                    let view = View::new(shared);
                    barrier.wait();
                    let started = shared.now();
                    let result = rig.complete(st, &conn(C), &view).map_err(|e| e.reason());
                    // 待つ側が先に終われば送り先は無い。
                    let _ = done.send(());
                    let row = result.is_ok().then(|| store.establish(Some(conn(C)), 3));
                    Completion {
                        started,
                        result,
                        seen: view.seen(),
                        row,
                    }
                })
            })
            .collect();
        // 完了側が全て落ちたら `recv` が失敗し、待ち続けない。
        drop(done);
        let (shared, barrier, store) = (&shared, &barrier, &store);
        let d = sc.spawn(move || {
            barrier.wait();
            for _ in 0..gate {
                checked.recv().expect("completion");
            }
            let confirmed = shared.disable();
            let revoked = run(revoke_established_by_connection(store, conn(C), AT_MS));
            (confirmed, revoked)
        });
        let (confirmed, revoked) = d.join().unwrap();
        let completions = hs.into_iter().map(|h| h.join().unwrap()).collect();
        (confirmed, revoked, completions)
    });
    assert!(revoked == Ok(()), "revoked");
    Observed {
        confirmed,
        completions,
        state: store.state(),
    }
}

/// 競合の後に成り立つ条件。破れた条件の名前を返す。
fn judge(o: &Observed) -> Result<(), &'static str> {
    if o.state.get(..BEFORE.len()) != Some(&AFTER[..]) {
        return Err("sessions before the race");
    }
    for c in &o.completions {
        let read_enabled = matches!(
            c.seen[..],
            [(tick, ConnectionStatus::Enabled)] if tick < o.confirmed
        );
        if c.result.is_ok() && c.started > o.confirmed {
            return Err("success after the disable was confirmed");
        }
        if c.result.is_err_and(|r| r != R::ConnectionDisabled) {
            return Err("unexpected rejection reason");
        }
        if let Some(row) = c.row
            && o.state[row].is_none()
            && !read_enabled
        {
            return Err("surviving session without an earlier enabled read");
        }
    }
    let succeeded = o.completions.iter().filter(|c| c.result.is_ok()).count();
    if o.state.len() != BEFORE.len() + succeeded {
        return Err("session count");
    }
    Ok(())
}

#[test]
fn idlk_10_concurrent_completion_and_revocation_keep_the_invariants() {
    for round in 0..ROUNDS {
        // 0 は全てが競合する回。
        let gate = round % WORKERS;
        let observed = race(Behavior::Matching, gate);
        assert_eq!(judge(&observed), Ok(()));
        let succeeded = observed.completions.iter().filter(|c| c.result.is_ok());
        assert!(succeeded.count() >= gate, "successes before the disable");
    }
}

#[test]
fn idlk_10_the_judgement_rejects_broken_revocations() {
    for behavior in [Behavior::NoOp, Behavior::All] {
        assert_eq!(judge(&race(behavior, 0)), Err("sessions before the race"));
    }
}

/// 確定の印を 5 とした、完了 1 本分の観測。
fn observed(
    started: u64,
    result: Result<(), R>,
    seen: Seen,
    row: Option<usize>,
    added: &[Option<i64>],
) -> Observed {
    Observed {
        confirmed: 5,
        completions: vec![Completion {
            started,
            result,
            seen,
            row,
        }],
        state: [&AFTER[..], added].concat(),
    }
}

#[test]
fn idlk_10_the_judgement_rejects_each_broken_observation() {
    let enabled_read = || vec![(1, ConnectionStatus::Enabled)];
    let row = Some(BEFORE.len());
    let valid = observed(1, Ok(()), enabled_read(), row, &[None]);
    assert_eq!(judge(&valid), Ok(()));
    for (broken, want) in [
        (
            observed(6, Ok(()), enabled_read(), row, &[None]),
            "success after the disable was confirmed",
        ),
        (
            observed(1, Err(R::StateConsumed), Vec::new(), None, &[]),
            "unexpected rejection reason",
        ),
        (
            observed(1, Ok(()), Vec::new(), row, &[None]),
            "surviving session without an earlier enabled read",
        ),
        (
            observed(1, Ok(()), enabled_read(), None, &[]),
            "session count",
        ),
    ] {
        assert_eq!(judge(&broken), Err(want));
    }
}
