//! 変異 M9-1・M10-1: refresh の回転と再利用の壊れ方（TASK-594 6/6。ADB-9・ADB-10・AUDB-17・AUDB-18）。本物の契約ケース表を流して検知を確かめる。
//!
//! - M9-1: 旧い値の消費と新しい値の発行を別々の自動 commit にする。注入点で止まると消費だけが残る。
//! - M10-1: 再提示を検知しても系列の失効・jti の記録・通知を書かず、`ReuseDetected` だけを返す。
//!
//! 変異の定義の置き場は `02-poc-plan.md` の ADB-9・ADB-10 の行。PG の表に当てる検知の全数は TASK-627。
//! 模擬での検知は `AUDB-17`・`AUDB-18` の確定にも組込み先の合格にも数えない（ACPT-7）。
//! 再利用の検知と登録の失効の分離（AUDB-55）・各段の注入は TASK-622、同時の提示（AUDB-19・M11-1）は TASK-595 の範囲で、この模擬には入れない。
//! 不合格の理由には段の名前・件数だけを入れ、値・jti を入れない（SECR-23〜27）。

use super::block_on;
use super::frame::{Detection, Mutant, MutationSummary, Shape, run_mutant};
use fandhe_auth_core::db_contract::{
    ChangeKind, NewRefresh, PresentedRefresh, Recorded, RefreshJti, RefreshRotation,
    RefreshRotationOutcome, Rejection, StoreError, TokenStore,
};
use fandhe_auth_db_tests::contract;
use fandhe_auth_db_tests::contract::token::{
    RefreshInterruptedRotate, RefreshReuseEffects, RefreshReuseReadBack, RefreshSeed,
    RotateInjection,
};
use fandhe_auth_db_tests::runner::{Case, TableRun, run_cases};
use fandhe_auth_secret::SecretString;
use std::collections::hash_map::DefaultHasher;
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::hash::{Hash, Hasher};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

/// 値の印（試験専用で暗号用ではない）。値そのものは保持しない。
fn digest(plain: &str) -> u64 {
    let mut h = DefaultHasher::new();
    plain.hash(&mut h);
    h.finish()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Control,
    M9_1,
    M10_1,
}

#[derive(Clone)]
struct Row {
    jti: Vec<u8>,
    lineage: u64,
    exp: i64,
    consumed: bool,
}

#[derive(Clone, Default)]
struct State {
    rows: HashMap<u64, Row>,
    revoked_lineages: HashSet<u64>,
    records: HashSet<Vec<u8>>,
    notices: usize,
    next_lineage: u64,
}

/// 対照と変異の差は `mode` だけ。トランザクションは状態の写しで表し、commit で本体へ戻す。
struct Refreshes {
    mode: Mode,
    state: Mutex<State>,
    commits: AtomicUsize,
}

fn make(mode: Mode) -> Refreshes {
    Refreshes {
        mode,
        state: Mutex::default(),
        commits: AtomicUsize::new(0),
    }
}

fn control() -> Refreshes {
    make(Mode::Control)
}
fn m9_1() -> Refreshes {
    make(Mode::M9_1)
}
fn m10_1() -> Refreshes {
    make(Mode::M10_1)
}

type Outcome = Result<RefreshRotationOutcome, StoreError>;

impl Refreshes {
    fn commit(&self, guard: &mut State, tx: &State) {
        *guard = tx.clone();
        self.commits.fetch_add(1, Ordering::SeqCst);
    }

    fn commits(&self) -> usize {
        self.commits.load(Ordering::SeqCst)
    }

    fn run(&self, rotation: Recorded<RefreshRotation>, stop: Option<RotateInjection>) -> Outcome {
        let (change, _) = rotation.into_parts();
        let key = digest(change.presented().secret().expose());
        let now = change.now_ms();
        let mut guard = self.state.lock().expect("lock");
        let mut tx = guard.clone();
        let uniform = Err(StoreError::Rejected(Rejection::Expired));
        let Some(row) = tx.rows.get(&key).cloned() else {
            return uniform;
        };
        if row.consumed {
            if self.mode == Mode::M10_1 {
                return Ok(RefreshRotationOutcome::ReuseDetected);
            }
            tx.revoked_lineages.insert(row.lineage);
            let jtis: Vec<Vec<u8>> = tx
                .rows
                .values()
                .filter(|r| r.lineage == row.lineage)
                .map(|r| r.jti.clone())
                .collect();
            tx.records.extend(jtis);
            tx.notices += 1;
            self.commit(&mut guard, &tx);
            return Ok(RefreshRotationOutcome::ReuseDetected);
        }
        if now >= row.exp || tx.revoked_lineages.contains(&row.lineage) {
            return uniform;
        }
        let separate = self.mode == Mode::M9_1;
        tx.rows.get_mut(&key).expect("row").consumed = true;
        if separate {
            self.commit(&mut guard, &tx);
        }
        if stop == Some(RotateInjection::AfterConsume) {
            return Err(StoreError::Unknown);
        }
        tx.rows.insert(
            digest(change.next().secret().expose()),
            Row {
                jti: change.next().jti().as_bytes().to_vec(),
                lineage: row.lineage,
                exp: change.next().expires_at_ms(),
                consumed: false,
            },
        );
        if separate {
            self.commit(&mut guard, &tx);
        }
        if stop.is_some() {
            return Err(StoreError::Unknown);
        }
        if !separate {
            self.commit(&mut guard, &tx);
        }
        Ok(RefreshRotationOutcome::Rotated)
    }
}

impl TokenStore for Refreshes {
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
    ) -> impl Future<Output = Outcome> + Send {
        std::future::ready(self.run(rotation, None))
    }
}

impl RefreshInterruptedRotate for Refreshes {
    fn rotate_refresh_interrupted(
        &self,
        rotation: Recorded<RefreshRotation>,
        at: RotateInjection,
    ) -> impl Future<Output = Outcome> + Send {
        std::future::ready(self.run(rotation, Some(at)))
    }
}

impl RefreshSeed for Refreshes {
    fn seed_refresh(
        &self,
        first: &NewRefresh,
        _: &fandhe_auth_core::db_contract::AuthCodeClientId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut st = self.state.lock().expect("lock");
        st.next_lineage += 1;
        let lineage = st.next_lineage;
        st.rows.insert(
            digest(first.secret().expose()),
            Row {
                jti: first.jti().as_bytes().to_vec(),
                lineage,
                exp: first.expires_at_ms(),
                consumed: false,
            },
        );
        std::future::ready(Ok(()))
    }
}

impl RefreshReuseReadBack for Refreshes {
    fn count_refresh_effects(
        &self,
        jtis: &[RefreshJti],
        now_ms: i64,
    ) -> impl Future<Output = Result<RefreshReuseEffects, StoreError>> + Send {
        let st = self.state.lock().expect("lock");
        let mut out = RefreshReuseEffects {
            stored: 0,
            active: 0,
            revoked_records: 0,
        };
        for j in jtis {
            let b = j.as_bytes();
            if let Some(row) = st.rows.values().find(|r| r.jti == b) {
                out.stored += 1;
                if !row.consumed && !st.revoked_lineages.contains(&row.lineage) && now_ms < row.exp
                {
                    out.active += 1;
                }
            }
            if st.records.contains(b) {
                out.revoked_records += 1;
            }
        }
        std::future::ready(Ok(out))
    }
}

/// 回転・注入・再利用の 3 つの表を 1 つにしたもの（5 件）。
fn all_cases() -> Vec<Case<Refreshes>> {
    let mut cases = contract::token::rotation_cases::<Refreshes>();
    cases.extend(contract::token::injection_cases::<Refreshes>());
    cases.extend(contract::token::reuse_cases::<Refreshes>());
    cases
}

fn only(ids: &[&str]) -> Vec<Case<Refreshes>> {
    all_cases()
        .into_iter()
        .filter(|c| ids.contains(&c.id))
        .collect()
}

/// 旧い値の消費と新しい値の発行を別々の自動 commit にする（AUDB-17）。
const M9_1: Mutant = Mutant {
    id: "M9-1",
    shape: Shape::SeparateAutocommit,
    targets: &["ADB-9/injection"],
};

/// 再提示を検知しても系列を失効させない（AUDB-18）。形は M3-2 の `SkipsReplayRevocation` を流用する（名前は仮称・人の確認待ち）。
const M10_1: Mutant = Mutant {
    id: "M10-1",
    shape: Shape::SkipsReplayRevocation,
    targets: &["ADB-10/reuse"],
};

fn detect(m: &Mutant, build: fn() -> Refreshes) -> Detection {
    block_on(run_mutant(
        ("control", control, &all_cases()),
        (m, build, &all_cases()),
    ))
}

fn report(build: fn() -> Refreshes, table: &[Case<Refreshes>]) -> TableRun {
    block_on(run_cases("sim", build, table))
}

fn failure_of(r: &TableRun, id: &str) -> String {
    r.outcomes()
        .iter()
        .find(|o| o.id() == id)
        .and_then(|o| o.failure().map(str::to_string))
        .unwrap_or_default()
}

#[test]
fn control_passes_all_tables() {
    let r = report(control, &all_cases());
    assert_eq!((r.executed(), r.failed()), (5, 0));
}

#[test]
fn m9_1_is_detected() {
    assert_eq!(
        detect(&M9_1, m9_1),
        Detection::Detected {
            failed: vec!["ADB-9/injection"]
        }
    );
}

#[test]
fn m9_1_fails_because_consumed_value_cannot_be_retried() {
    let msg = failure_of(&report(m9_1, &all_cases()), "ADB-9/injection");
    assert!(msg.contains("AfterConsume"), "{msg}");
    assert!(
        msg.contains("retry with the same values was not Rotated"),
        "{msg}"
    );
}

#[test]
fn m9_1_is_not_detected_by_rotation_and_chain_alone() {
    let table = only(&["ADB-9/rotate", "ADB-9/chain"]);
    assert_eq!(table.len(), 2);
    for build in [control, m9_1] {
        assert_eq!(report(build, &table).failed(), 0);
    }
}

#[test]
fn m10_1_is_detected() {
    assert_eq!(
        detect(&M10_1, m10_1),
        Detection::Detected {
            failed: vec!["ADB-10/reuse"]
        }
    );
}

#[test]
fn m10_1_fails_at_the_effects_step() {
    let msg = failure_of(&report(m10_1, &all_cases()), "ADB-10/reuse");
    assert!(msg.contains("after replay: effects"), "{msg}");
    assert!(!msg.contains("was not ReuseDetected"), "{msg}");
}

#[test]
fn m10_1_is_not_detected_by_rotation_tables_alone() {
    let table = only(&[
        "ADB-9/rotate",
        "ADB-9/reject-uniform",
        "ADB-9/injection",
        "ADB-9/chain",
    ]);
    assert_eq!(table.len(), 4);
    assert_eq!(report(m10_1, &table).failed(), 0);
}

#[test]
fn control_as_mutant_is_undetected() {
    for m in [&M9_1, &M10_1] {
        assert_eq!(detect(m, control), Detection::Undetected { failed: vec![] });
    }
}

struct Pair {
    plain: SecretString,
    jti: Vec<u8>,
}

impl Pair {
    fn new(n: u8) -> Self {
        Self {
            plain: SecretString::new(format!("sim-{:016x}", digest(&format!("pair-{n}")))),
            jti: vec![n; 16],
        }
    }

    fn issue(&self, exp: i64) -> NewRefresh {
        let jti = RefreshJti::new(self.jti.clone()).expect("jti");
        NewRefresh::new(jti, self.plain.clone(), exp).expect("refresh")
    }

    fn jti(&self) -> RefreshJti {
        RefreshJti::new(self.jti.clone()).expect("jti")
    }
}

fn client() -> fandhe_auth_core::db_contract::AuthCodeClientId {
    fandhe_auth_core::db_contract::AuthCodeClientId::new(b"mutation-client".to_vec())
        .expect("client id")
}

fn rotate(s: &Refreshes, from: &Pair, to: &Pair, now: i64) -> Outcome {
    let presented = PresentedRefresh::new(from.plain.clone()).expect("presented");
    let rotation =
        RefreshRotation::new(presented, client(), to.issue(1_000_000), now).expect("rotation");
    let rec = Recorded::new(rotation, ChangeKind::Issuance).with_kind(ChangeKind::Revocation);
    block_on(s.rotate_refresh(rec))
}

fn seeded(build: fn() -> Refreshes) -> (Refreshes, [Pair; 4]) {
    let s = build();
    let p = [Pair::new(1), Pair::new(2), Pair::new(3), Pair::new(4)];
    block_on(s.seed_refresh(&p[0].issue(1_000_000), &client())).expect("seed");
    (s, p)
}

#[test]
fn m9_1_uses_two_commits_per_rotation() {
    for (build, want) in [(control as fn() -> Refreshes, 1), (m9_1, 2)] {
        let (s, p) = seeded(build);
        assert_eq!(
            rotate(&s, &p[0], &p[1], 10),
            Ok(RefreshRotationOutcome::Rotated)
        );
        assert_eq!(s.commits(), want);
    }
}

#[test]
fn reuse_writes_lineage_records_in_one_commit_only_in_control() {
    for (build, commits, notices, revoked) in
        [(control as fn() -> Refreshes, 3, 1, 3), (m10_1, 2, 0, 0)]
    {
        let (s, p) = seeded(build);
        assert_eq!(
            rotate(&s, &p[0], &p[1], 10),
            Ok(RefreshRotationOutcome::Rotated)
        );
        assert_eq!(
            rotate(&s, &p[1], &p[2], 11),
            Ok(RefreshRotationOutcome::Rotated)
        );
        assert_eq!(
            rotate(&s, &p[0], &p[3], 12),
            Ok(RefreshRotationOutcome::ReuseDetected)
        );
        let jtis = [p[0].jti(), p[1].jti(), p[2].jti()];
        let got = block_on(s.count_refresh_effects(&jtis, 13)).expect("effects");
        assert_eq!(got.revoked_records, revoked);
        assert_eq!(s.commits(), commits);
        assert_eq!(s.state.lock().expect("lock").notices, notices);
    }
}

#[test]
fn summary_records_m9_1_and_m10_1() {
    let mut summary = MutationSummary::default();
    summary.push(&M9_1, detect(&M9_1, m9_1));
    summary.push(&M10_1, detect(&M10_1, m10_1));
    assert_eq!(summary.executed(), 2);
    assert_eq!(summary.undetected(), 0);
}
