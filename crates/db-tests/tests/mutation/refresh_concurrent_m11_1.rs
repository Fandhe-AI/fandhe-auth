//! 変異 M11-1 のモデル〔モック〕: 回転の消費を「消費済みかを読む」と「条件なしで書く」の 2 往復に分ける形
//! （AUDB-19・AUDB-2。ADB-11）。
//!
//! 共有の模擬の保存を DB に見立て、往復ごとに順を譲る。判定と枠がこの形を落とせることの自己試験にとどまり、
//! M11-1 の検知の根拠にしない。本命は PG に当てる `crates/adapter-pg/tests/refresh_concurrent_m11_1_pg.rs`。
//! 自己試験の試行数は既定（100）未満で、契約の判定には使わない（AUDB-23）。結果は毎回同じ（`join_all` が決まった順で回す）。
//! 模擬での検知は `AUDB-19` の確定にも組込み先の合格にも数えない（ACPT-7）。不合格の理由は件数だけ（SECR-23〜27）。

use super::frame::{Detection, Mutant, MutationSummary, Shape, run_mutant};
use super::{block_on, yield_once};
use fandhe_auth_core::db_contract::{
    NewRefresh, Recorded, RefreshLineageRevocation, RefreshRotation, RefreshRotationOutcome,
    Rejection, StoreError, TokenStore,
};
use fandhe_auth_db_tests::contract::token::RefreshSeed;
use fandhe_auth_db_tests::contract::token::concurrent::{
    ConcurrentPresentConfig, Parallelism, judge_exactly_one_rotation, present_once,
};
use fandhe_auth_db_tests::runner::{Case, CaseFuture, run_cases};
use std::collections::HashMap;
use std::collections::hash_map::DefaultHasher;
use std::future::Future;
use std::hash::{Hash, Hasher};
use std::sync::Mutex;

/// 自己試験の試行数（既定未満。契約の判定には使わない）。
const SELF_TEST_TRIALS: u32 = 5;

/// 値の印（試験専用で暗号用ではない）。値そのものは保持しない。
fn digest(plain: &str) -> u64 {
    let mut h = DefaultHasher::new();
    plain.hash(&mut h);
    h.finish()
}

/// 消費済みかを保存の行ごとに持つ。
type Rows = HashMap<u64, bool>;

struct Refreshes {
    split: bool,
    rows: Mutex<Rows>,
}

fn control() -> Refreshes {
    Refreshes {
        split: false,
        rows: Mutex::default(),
    }
}

fn m11_1() -> Refreshes {
    Refreshes {
        split: true,
        rows: Mutex::default(),
    }
}

impl Refreshes {
    async fn rotate(
        &self,
        rotation: Recorded<RefreshRotation>,
    ) -> Result<RefreshRotationOutcome, StoreError> {
        let (change, _) = rotation.into_parts();
        let key = digest(change.presented().secret().expose());
        let next = digest(change.next().secret().expose());
        if !self.split {
            // 対照: 読みと書きが 1 往復の原子的な処理。
            yield_once().await;
            let mut rows = self.rows.lock().expect("lock");
            return match rows.get(&key).copied() {
                None => Err(StoreError::Rejected(Rejection::Expired)),
                Some(true) => Ok(RefreshRotationOutcome::ReuseDetected),
                Some(false) => {
                    rows.insert(key, true);
                    rows.insert(next, false);
                    Ok(RefreshRotationOutcome::Rotated)
                }
            };
        }
        // M11-1: 読む往復の後に、条件なしで消費済みへ書く往復。間で他の提示が同じ未消費を読む。
        yield_once().await;
        let read = self.rows.lock().expect("lock").get(&key).copied();
        match read {
            None => Err(StoreError::Rejected(Rejection::Expired)),
            Some(true) => Ok(RefreshRotationOutcome::ReuseDetected),
            Some(false) => {
                yield_once().await;
                let mut rows = self.rows.lock().expect("lock");
                rows.insert(key, true);
                rows.insert(next, false);
                Ok(RefreshRotationOutcome::Rotated)
            }
        }
    }
}

impl TokenStore for Refreshes {
    fn rotate_refresh(
        &self,
        rotation: Recorded<RefreshRotation>,
    ) -> impl Future<Output = Result<RefreshRotationOutcome, StoreError>> + Send {
        self.rotate(rotation)
    }

    fn revoke_refresh_lineage(
        &self,
        _: Recorded<RefreshLineageRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

impl RefreshSeed for Refreshes {
    fn seed_refresh(
        &self,
        first: &NewRefresh,
        _: &fandhe_auth_core::db_contract::AuthCodeClientId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.rows
            .lock()
            .expect("lock")
            .insert(digest(first.secret().expose()), false);
        std::future::ready(Ok(()))
    }
}

async fn race(s: &Refreshes, p: Parallelism) -> Result<(), String> {
    let config = ConcurrentPresentConfig::new(p)
        .with_trials(SELF_TEST_TRIALS)
        .ok_or_else(|| "trials".to_owned())?;
    for trial in 0..config.trials() {
        let tally = present_once(s, &config, trial).await?;
        judge_exactly_one_rotation(&config, trial, &tally)?;
    }
    Ok(())
}

fn two(s: &Refreshes) -> CaseFuture<'_> {
    Box::pin(race(s, Parallelism::Two))
}

fn sixty_four(s: &Refreshes) -> CaseFuture<'_> {
    Box::pin(race(s, Parallelism::SixtyFour))
}

fn table() -> Vec<Case<Refreshes>> {
    vec![
        Case {
            id: "ADB-11/concurrent-2",
            run: two,
        },
        Case {
            id: "ADB-11/concurrent-64",
            run: sixty_four,
        },
    ]
}

/// 回転の消費を読みと書きの 2 往復に分ける（AUDB-19）。
const M11_1: Mutant = Mutant {
    id: "M11-1",
    shape: Shape::SplitReadThenWrite,
    targets: &["ADB-11/concurrent-2", "ADB-11/concurrent-64"],
};

fn detect(m: &Mutant, build: fn() -> Refreshes) -> Detection {
    block_on(run_mutant(
        ("control", control, &table()),
        (m, build, &table()),
    ))
}

#[test]
fn control_passes_both_widths() {
    let r = block_on(run_cases("sim", control, &table()));
    assert_eq!((r.executed(), r.failed()), (2, 0));
}

#[test]
fn m11_1_is_detected_at_both_widths() {
    assert_eq!(
        detect(&M11_1, m11_1),
        Detection::Detected {
            failed: vec!["ADB-11/concurrent-2", "ADB-11/concurrent-64"]
        }
    );
}

#[test]
fn m11_1_fails_because_rotated_count_is_not_one() {
    let r = block_on(run_cases("m11-1", m11_1, &table()));
    assert_eq!(r.failed(), 2);
    for o in r.outcomes() {
        let msg = o.failure().unwrap_or_default().to_string();
        assert!(msg.contains("rotated count is not exactly one"), "{msg}");
    }
}

#[test]
fn control_as_mutant_is_undetected() {
    assert_eq!(
        detect(&M11_1, control),
        Detection::Undetected { failed: vec![] }
    );
}

#[test]
fn summary_counts_the_detection() {
    let mut summary = MutationSummary::default();
    summary.push(&M11_1, detect(&M11_1, m11_1));
    assert_eq!((summary.executed(), summary.undetected()), (1, 0));
}
