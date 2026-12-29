//! refresh の回転の契約ケース（AUDB-17）を、試験専用の偽の実装で確かめる（TASK-594 2/6）。
//! 偽の実装はメモリ実装（TASK-716）でも DB の実装でもない。値は保持せず、std のハッシュ値（試験専用で暗号用ではない）だけを持つ。
//! 変異 M9-1・M10-1 の本試験は `mutation/token_m9_m10.rs`。ここは表そのものの検知力の確認。

use fandhe_auth_core::db_contract::{
    AuthCodeClientId, NewRefresh, Recorded, RefreshJti, RefreshLineageRevocation, RefreshRotation,
    RefreshRotationOutcome, Rejection, StoreError, TokenStore,
};
use fandhe_auth_db_tests::contract;
use fandhe_auth_db_tests::contract::token::{
    RefreshInterruptedRotate, RefreshReuseEffects, RefreshReuseReadBack, RefreshSeed,
    RotateInjection,
};
use fandhe_auth_db_tests::runner::{TableRun, run_cases};
use std::collections::hash_map::DefaultHasher;
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::hash::{Hash, Hasher};
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

fn block_on<F: Future>(fut: F) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

fn digest(plain: &str) -> u64 {
    let mut h = DefaultHasher::new();
    plain.hash(&mut h);
    h.finish()
}

/// 壊し方。`Correct` が対照。
#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Correct,
    /// 新しいものを発行しない。
    NoIssue,
    /// 旧いものを消費しない。
    NoConsume,
    /// 期限の判定が `now <= exp`。
    InclusiveExpiry,
    /// 拒否のときにも発行する。
    IssueOnReject,
    /// 注入の位置までの段を確定してから失敗を返す（文ごとに別のトランザクション）。
    SeparateCommits,
    /// 注入を無視して普通に回す。
    IgnoreInjection,
    /// 再提示を拒否で返し、何も変えない。
    RejectOnReuse,
    /// `ReuseDetected` を返すが系列を失効しない。
    NoLineageRevoke,
    /// 提示された jti だけを失効に記録する。
    PartialRecords,
    /// 再利用の経路でも新しいものを発行する。
    IssueOnReuse,
    /// 系列を失効させるが jti の失効の記録を書かない。
    LineageNoRecords,
    /// 未知の値の失効でも記録を書く（拒否が行を変える）。
    LineageRecordOnUnknown,
    /// 失効の口が系列を失効させない。
    LineageNoRevoke,
    /// 回転が発行先を照合しない。
    RotateIgnoresClient,
    /// 別のクライアントの提示を拒否するが、旧いものを消費する。
    ConsumesOnOtherClient,
    /// 別のクライアントの提示を拒否するが、新しいものを保存する。
    IssuesOnOtherClient,
    /// 別のクライアントの消費済みの提示を再利用として扱う。
    OtherClientReplayIsReuse,
    /// 失効の口が発行先を照合しない。
    RevokeIgnoresClient,
    /// 別のクライアントを別の拒否の種別で返す。
    OtherClientRejectedDifferently,
    /// 発行先を先頭の一致だけで通す。
    PrefixClientMatch,
    /// 発行先の大小を無視する。
    CaseInsensitiveClient,
    /// 提示の末尾の空白を落として比べる。
    TrimsClient,
}

struct Row {
    jti: Vec<u8>,
    lineage: u64,
    exp: i64,
    consumed: bool,
}

#[derive(Default)]
struct State {
    rows: HashMap<u64, Row>,
    revoked_lineages: HashSet<u64>,
    records: HashSet<Vec<u8>>,
    next_lineage: u64,
    /// 系列の発行先。
    clients: HashMap<u64, Vec<u8>>,
}

impl State {
    fn owns(&self, lineage: u64, client: &AuthCodeClientId, mode: Mode) -> bool {
        let Some(owner) = self.clients.get(&lineage) else {
            return false;
        };
        let given = client.as_bytes();
        match mode {
            Mode::PrefixClientMatch => owner.starts_with(given) || given.starts_with(owner),
            Mode::CaseInsensitiveClient => owner.eq_ignore_ascii_case(given),
            Mode::TrimsClient => owner.as_slice() == given.trim_ascii_end(),
            _ => owner.as_slice() == given,
        }
    }
}

struct Fake {
    mode: Mode,
    state: Mutex<State>,
}

impl Fake {
    fn new(mode: Mode) -> Self {
        Self {
            mode,
            state: Mutex::default(),
        }
    }
}

impl RefreshSeed for Fake {
    fn seed_refresh(
        &self,
        first: &NewRefresh,
        client: &AuthCodeClientId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut st = self.state.lock().expect("lock");
        st.next_lineage += 1;
        let lineage = st.next_lineage;
        st.clients.insert(lineage, client.as_bytes().to_vec());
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

impl RefreshInterruptedRotate for Fake {
    fn rotate_refresh_interrupted(
        &self,
        rotation: Recorded<RefreshRotation>,
        at: RotateInjection,
    ) -> impl Future<Output = Result<RefreshRotationOutcome, StoreError>> + Send {
        match self.mode {
            Mode::IgnoreInjection => return self.rotate(rotation),
            Mode::SeparateCommits => {
                let (change, _) = rotation.into_parts();
                let key = digest(change.presented().secret().expose());
                let mut st = self.state.lock().expect("lock");
                let lineage = st.rows.get(&key).map(|r| r.lineage).unwrap_or(0);
                if let Some(row) = st.rows.get_mut(&key) {
                    row.consumed = true;
                }
                if at != RotateInjection::AfterConsume {
                    st.rows.insert(
                        digest(change.next().secret().expose()),
                        Row {
                            jti: change.next().jti().as_bytes().to_vec(),
                            lineage,
                            exp: change.next().expires_at_ms(),
                            consumed: false,
                        },
                    );
                }
            }
            _ => {}
        }
        std::future::ready(Err(StoreError::Unknown))
    }
}

impl TokenStore for Fake {
    fn rotate_refresh(
        &self,
        rotation: Recorded<RefreshRotation>,
    ) -> impl Future<Output = Result<RefreshRotationOutcome, StoreError>> + Send {
        self.rotate(rotation)
    }

    fn revoke_refresh_lineage(
        &self,
        revocation: Recorded<RefreshLineageRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.revoke_lineage(revocation)
    }
}

impl Fake {
    fn revoke_lineage(
        &self,
        revocation: Recorded<RefreshLineageRevocation>,
    ) -> std::future::Ready<Result<(), StoreError>> {
        let (change, records) = revocation.into_parts();
        if !records
            .iter()
            .any(|r| r.kind() == fandhe_auth_core::db_contract::ChangeKind::Revocation)
        {
            return std::future::ready(Err(StoreError::Unknown));
        }
        let key = digest(change.presented().secret().expose());
        let mut guard = self.state.lock().expect("lock");
        let st = &mut *guard;
        let lineage = st.rows.get(&key).map(|r| r.lineage);
        let lineage = lineage.filter(|l| {
            self.mode == Mode::RevokeIgnoresClient || st.owns(*l, change.client(), self.mode)
        });
        let uniform = Err(StoreError::Rejected(Rejection::Expired));
        let Some(lineage) = lineage.filter(|l| !st.revoked_lineages.contains(l)) else {
            if self.mode == Mode::LineageRecordOnUnknown {
                st.records.insert(vec![0xEE; 16]);
                for row in st.rows.values() {
                    st.records.insert(row.jti.clone());
                }
            }
            return std::future::ready(uniform);
        };
        if self.mode != Mode::LineageNoRevoke {
            st.revoked_lineages.insert(lineage);
        }
        if self.mode != Mode::LineageNoRecords {
            for row in st.rows.values().filter(|r| r.lineage == lineage) {
                st.records.insert(row.jti.clone());
            }
        }
        std::future::ready(Ok(()))
    }
}

impl RefreshReuseReadBack for Fake {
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

impl Fake {
    fn rotate(
        &self,
        rotation: Recorded<RefreshRotation>,
    ) -> std::future::Ready<Result<RefreshRotationOutcome, StoreError>> {
        let (change, _) = rotation.into_parts();
        let key = digest(change.presented().secret().expose());
        let next_key = digest(change.next().secret().expose());
        let next_jti = change.next().jti().as_bytes().to_vec();
        let next_exp = change.next().expires_at_ms();
        let now = change.now_ms();
        let mut guard = self.state.lock().expect("lock");
        let st = &mut *guard;
        let new_row = |lineage| Row {
            jti: next_jti.clone(),
            lineage,
            exp: next_exp,
            consumed: false,
        };
        let Some((lineage, consumed, exp)) =
            st.rows.get(&key).map(|r| (r.lineage, r.consumed, r.exp))
        else {
            if self.mode == Mode::IssueOnReject {
                st.clients.insert(0, change.client().as_bytes().to_vec());
                st.rows.insert(next_key, new_row(0));
            }
            return std::future::ready(Err(StoreError::Rejected(Rejection::Expired)));
        };
        let as_reuse = consumed && self.mode == Mode::OtherClientReplayIsReuse;
        if self.mode != Mode::RotateIgnoresClient
            && !as_reuse
            && !st.owns(lineage, change.client(), self.mode)
        {
            let mut rejection = Rejection::Expired;
            match self.mode {
                Mode::ConsumesOnOtherClient => {
                    st.rows.get_mut(&key).expect("row").consumed = true;
                }
                Mode::IssuesOnOtherClient => {
                    st.rows.insert(next_key, new_row(lineage));
                }
                Mode::OtherClientRejectedDifferently => rejection = Rejection::AlreadyConsumed,
                _ => {}
            }
            return std::future::ready(Err(StoreError::Rejected(rejection)));
        }
        if consumed {
            let r = match self.mode {
                Mode::RejectOnReuse => Err(StoreError::Rejected(Rejection::Expired)),
                mode => {
                    if mode != Mode::NoLineageRevoke {
                        st.revoked_lineages.insert(lineage);
                    }
                    for (k, row) in st.rows.iter().filter(|(_, r)| r.lineage == lineage) {
                        if mode == Mode::PartialRecords && *k != key {
                            continue;
                        }
                        st.records.insert(row.jti.clone());
                    }
                    if mode == Mode::IssueOnReuse {
                        st.rows.insert(next_key, new_row(lineage));
                    }
                    Ok(RefreshRotationOutcome::ReuseDetected)
                }
            };
            return std::future::ready(r);
        }
        let fresh = if self.mode == Mode::InclusiveExpiry {
            now <= exp
        } else {
            now < exp
        };
        let live = fresh && !st.revoked_lineages.contains(&lineage);
        let r = if live {
            if self.mode != Mode::NoConsume {
                st.rows.get_mut(&key).expect("row").consumed = true;
            }
            if self.mode != Mode::NoIssue {
                st.rows.insert(next_key, new_row(lineage));
            }
            Ok(RefreshRotationOutcome::Rotated)
        } else {
            if self.mode == Mode::IssueOnReject {
                st.rows.insert(next_key, new_row(lineage));
            }
            Err(StoreError::Rejected(Rejection::Expired))
        };
        std::future::ready(r)
    }
}

fn run(mode: Mode) -> TableRun {
    block_on(run_cases(
        "fake",
        || Fake::new(mode),
        &contract::token::rotation_cases(),
    ))
}

fn failed(report: &TableRun) -> Vec<usize> {
    (0..report.executed())
        .filter(|i| report.outcomes()[*i].failure().is_some())
        .collect()
}

#[test]
fn correct_store_passes() {
    let r = run(Mode::Correct);
    assert_eq!((r.executed(), r.failed()), (2, 0));
}

#[test]
fn store_that_does_not_issue_fails_the_rotation_case() {
    assert_eq!(failed(&run(Mode::NoIssue)), vec![0]);
}

#[test]
fn store_that_does_not_consume_fails_the_rotation_case() {
    assert_eq!(failed(&run(Mode::NoConsume)), vec![0]);
}

#[test]
fn store_with_inclusive_expiry_fails_the_boundary_case() {
    assert_eq!(failed(&run(Mode::InclusiveExpiry)), vec![1]);
}

#[test]
fn store_that_issues_on_reject_fails_the_reject_case() {
    assert_eq!(failed(&run(Mode::IssueOnReject)), vec![1]);
}

fn run_injection(mode: Mode) -> TableRun {
    block_on(run_cases(
        "fake",
        || Fake::new(mode),
        &contract::token::injection_cases(),
    ))
}

#[test]
fn correct_store_passes_the_injection_table() {
    let r = run_injection(Mode::Correct);
    assert_eq!((r.executed(), r.failed()), (2, 0));
}

#[test]
fn store_that_commits_statements_separately_fails_the_injection_case() {
    assert_eq!(failed(&run_injection(Mode::SeparateCommits)), vec![0]);
}

#[test]
fn store_that_ignores_the_injection_fails_the_injection_case() {
    assert_eq!(failed(&run_injection(Mode::IgnoreInjection)), vec![0]);
}

#[test]
fn store_that_does_not_issue_fails_the_injection_and_chain_cases() {
    assert_eq!(failed(&run_injection(Mode::NoIssue)), vec![0, 1]);
}

fn run_reuse(mode: Mode) -> TableRun {
    block_on(run_cases(
        "fake",
        || Fake::new(mode),
        &contract::token::reuse_cases(),
    ))
}

#[test]
fn correct_store_passes_the_reuse_table() {
    let r = run_reuse(Mode::Correct);
    assert_eq!((r.executed(), r.failed()), (1, 0));
}

#[test]
fn stores_that_break_reuse_detection_fail_the_reuse_case() {
    for mode in [
        Mode::RejectOnReuse,
        Mode::NoLineageRevoke,
        Mode::PartialRecords,
        Mode::IssueOnReuse,
    ] {
        assert_eq!(failed(&run_reuse(mode)), vec![0]);
    }
}

#[test]
fn store_that_rejects_a_replay_also_fails_the_rotation_case() {
    assert_eq!(failed(&run(Mode::RejectOnReuse)), vec![0]);
}

fn run_lineage(mode: Mode) -> TableRun {
    block_on(run_cases(
        "fake",
        || Fake::new(mode),
        &contract::token::lineage_revocation_cases(),
    ))
}

#[test]
fn correct_store_passes_the_lineage_revocation_table() {
    let r = run_lineage(Mode::Correct);
    assert_eq!((r.executed(), r.failed()), (1, 0));
}

#[test]
fn store_that_writes_no_revocation_records_fails_the_lineage_case() {
    assert_eq!(failed(&run_lineage(Mode::LineageNoRecords)), vec![0]);
}

#[test]
fn store_that_changes_rows_on_a_rejected_revocation_fails_the_lineage_case() {
    assert_eq!(failed(&run_lineage(Mode::LineageRecordOnUnknown)), vec![0]);
}

#[test]
fn store_that_does_not_revoke_the_lineage_fails_the_lineage_case() {
    assert_eq!(failed(&run_lineage(Mode::LineageNoRevoke)), vec![0]);
}

#[test]
fn suite_ids_match_the_grant_suite_table() {
    // TASK-609 8/8: 流したケースの ID が一式の対応表と過不足なく一致する（AUDB-48）。
    let r = run_lineage(Mode::Correct);
    assert_eq!(r.failed(), 0);
    contract::grant_suite::assert_table_matches(
        "token::lineage_revocation_cases",
        r.outcomes().iter().map(|o| o.id()).collect(),
    );
}

/// 発行先の表（[0] 未消費、[1] 消費済み、[2] 系列の失効、[3] 同時の提示）。値は不合格になるケースの位置。
const CLIENT_BINDING_EXPECTED: &[(Mode, &[usize])] = &[
    (Mode::Correct, &[]),
    (Mode::RotateIgnoresClient, &[0, 1, 3]),
    (Mode::ConsumesOnOtherClient, &[0, 3]),
    (Mode::IssuesOnOtherClient, &[0, 1, 3]),
    (Mode::OtherClientReplayIsReuse, &[1, 3]),
    (Mode::RevokeIgnoresClient, &[2]),
    (Mode::OtherClientRejectedDifferently, &[0, 1, 3]),
    (Mode::PrefixClientMatch, &[0, 1, 2]),
    (Mode::CaseInsensitiveClient, &[0, 1, 2]),
    (Mode::TrimsClient, &[0, 1, 2]),
];

#[test]
fn each_broken_store_fails_the_expected_client_binding_cases() {
    for (i, (mode, want)) in CLIENT_BINDING_EXPECTED.iter().enumerate() {
        let r = block_on(run_cases(
            "fake",
            || Fake::new(*mode),
            &contract::token::client_binding::client_binding_cases(),
        ));
        assert_eq!(r.executed(), 4, "0 件や欠けを合格と読まない（AUDB-6）");
        assert_eq!(failed(&r), *want, "row {i}");
    }
}
