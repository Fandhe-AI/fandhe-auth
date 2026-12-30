//! 遅れた確定のケース（#8240）の対照。正しい形と、壊した形ごとに落ちるケースを固定する。

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use fandhe_auth_client::refresh_coalesce::session_refresh::{
    RenewedTokens, SendMark, SessionTokenStore, StoreRenewed, StoredRefresh,
};
use fandhe_auth_client::refresh_coalesce::shared::SessionLock;

use super::record::{MemGuard, MemLock, MockError, Peek, RefreshId};
use super::{ABSENT_KEY, ContractMockEnv, Probe, SECOND_KEY, in_parallel, main_report};
use crate::contract::session_token_store::{
    EnvironmentFailed, LateCommit, LateOperation, SessionLateCommitEnvironment, UnconfirmedReason,
    Verdict,
};
use crate::suite::late_report;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Design {
    /// 止めた書き込みも、記録の有無と世代を確かめる。
    Checked,
    /// 失敗した保存は取り消され、後から何も書かない。
    Dropped,
    /// 条件を確かめ、同じ refresh が既にあれば書かない。
    SameValueIgnored,
    /// 失敗した保存が世代だけを余分に進める（見ないと決めた形）。
    FailureBumpsGeneration,
    /// 条件に合わない遅れた書き込みが世代だけを進める（見ないと決めた形）。
    RefusedBumpsGeneration,
    // ここから壊した形。
    Unchecked,
    /// 条件に合えば、refresh だけを書く。
    HalfWritten,
    /// 同じ refresh があれば、もう一度書く。
    WritesSameValueAgain,
    /// 別の保存の値があっても書く。
    OverwritesLaterStore,
    /// 失効した記録を有効に戻して書く。
    RevivesRevoked,
    /// 失効した記録に、有効に戻さず refresh を書く。
    WritesIntoRevoked,
    /// 再ログインの後の記録に書く。
    OverwritesLogin,
    /// 条件に合わない遅れた書き込みが、何も書かずに印を解く。
    RefusedClearsMark,
    // ここから「確かめられない」になる形。
    /// 環境の口が何も仕掛けない。
    NeverArmed,
    /// 失敗を返す前に書き終える。
    CommitsBeforeFailing,
    /// 失敗は返すが、書き込みを止めていない。
    NothingKept,
    /// 何も無くても「送った」と返す。
    AlwaysSent,
}

#[derive(Clone, Copy)]
struct Held {
    key: u32,
    observed: u64,
    refresh: RefreshId,
}

#[derive(Default)]
struct Fault {
    armed: bool,
    held: Option<Held>,
    /// key ごとの、最後の書き手が再ログインか。
    logged_in: [bool; 2],
}

struct LateMock {
    record: MemLock,
    design: Design,
    fault: Arc<Mutex<Fault>>,
}

fn index(key: u32) -> usize {
    usize::from(key == SECOND_KEY)
}

impl LateMock {
    fn new(design: Design, first: RefreshId, second: RefreshId) -> Self {
        let record = MemLock::new(first);
        // 2 件目は、作った時点の値を別に書く。
        record.set_tokens(SECOND_KEY, second);
        record.poke(
            ABSENT_KEY,
            Peek {
                present: false,
                generation: 0,
                refresh: RefreshId::ERASED,
                access: RefreshId::ERASED,
                mark: None,
                marks: 0,
            },
        );
        LateMock {
            record,
            design,
            fault: Arc::default(),
        }
    }

    fn fault(&self) -> MutexGuard<'_, Fault> {
        self.fault.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn bump_generation(&self, key: u32) {
        let mut peek = self.record.peek(key);
        peek.generation += 1;
        self.record.poke(key, peek);
    }

    fn apply(&self, held: Held) {
        let Held {
            key,
            observed,
            refresh,
        } = held;
        let now = self.record.peek(key);
        let logged_in = self.fault().logged_in[index(key)];
        let matched = now.present && now.generation == observed;
        let same = now.refresh == refresh;
        match self.design {
            Design::Dropped => {}
            Design::SameValueIgnored => {
                if !same {
                    self.record.store_if(key, observed, refresh);
                }
            }
            Design::RefusedBumpsGeneration if !matched => self.bump_generation(key),
            Design::Unchecked => self.record.store(key, refresh),
            Design::HalfWritten if matched => self.record.set_refresh(key, refresh),
            Design::WritesSameValueAgain if now.present && same => self.record.store(key, refresh),
            Design::OverwritesLaterStore if now.present && !logged_in && !same => {
                self.record.store(key, refresh)
            }
            Design::RevivesRevoked if !now.present => self.record.store(key, refresh),
            Design::WritesIntoRevoked if !now.present => self.record.set_refresh(key, refresh),
            Design::OverwritesLogin if now.present && logged_in => self.record.store(key, refresh),
            Design::RefusedClearsMark if !matched => {
                self.record.poke(key, Peek { mark: None, ..now });
            }
            _ => {
                self.record.store_if(key, observed, refresh);
            }
        }
    }
}

impl SessionLock<u32> for LateMock {
    type Guard = MemGuard;
    type Error = MockError;

    fn generation(&self, key: &u32) -> impl Future<Output = Result<u64, MockError>> {
        self.record.generation(key)
    }

    fn acquire(&self, key: &u32) -> impl Future<Output = Result<(MemGuard, u64), MockError>> {
        self.record.acquire(key)
    }
}

impl SessionTokenStore<u32> for LateMock {
    async fn begin_refresh(&self, key: &u32, observed: u64) -> Result<StoredRefresh, MockError> {
        Ok(self.record.begin_at(*key, observed))
    }

    async fn release_mark(
        &self,
        key: &u32,
        observed: u64,
        mark: SendMark,
    ) -> Result<(), MockError> {
        self.record.release_mark(*key, observed, mark);
        Ok(())
    }

    async fn store_renewed(
        &self,
        key: &u32,
        observed: u64,
        tokens: &RenewedTokens,
    ) -> Result<StoreRenewed, MockError> {
        let refresh = RefreshId::from_secret(tokens.refresh_token());
        if std::mem::take(&mut self.fault().armed) {
            match self.design {
                Design::CommitsBeforeFailing => {
                    self.record.store_if(*key, observed, refresh);
                }
                Design::NothingKept => {}
                _ => {
                    self.fault().held = Some(Held {
                        key: *key,
                        observed,
                        refresh,
                    });
                }
            }
            if self.design == Design::FailureBumpsGeneration {
                self.bump_generation(*key);
            }
            return Err(MockError);
        }
        if !self.record.store_if(*key, observed, refresh) {
            return Ok(StoreRenewed::Superseded);
        }
        self.fault().logged_in[index(*key)] = false;
        Ok(StoreRenewed::Stored)
    }
}

impl Probe for LateMock {
    fn revoke(&self, key: u32) {
        self.record.revoke(key);
    }

    fn login_again(&self, key: u32, refresh: RefreshId) {
        self.record.store(key, refresh);
        self.fault().logged_in[index(key)] = true;
    }

    fn pass_time(&self) {}

    fn second_instance(&self) -> Self {
        LateMock {
            record: self.record.clone(),
            design: self.design,
            fault: Arc::clone(&self.fault),
        }
    }

    fn snapshot(&self, key: u32) -> (u64, RefreshId, RefreshId, bool) {
        let peek = self.record.peek(key);
        (peek.generation, peek.refresh, peek.access, peek.present)
    }
}

impl SessionLateCommitEnvironment for ContractMockEnv<LateMock> {
    async fn fail_next(
        &self,
        store: &LateMock,
        _: &u32,
        operation: LateOperation,
    ) -> Result<(), EnvironmentFailed> {
        assert_eq!(operation, LateOperation::StoreRenewed);
        if store.design != Design::NeverArmed {
            store.fault().armed = true;
        }
        Ok(())
    }

    async fn commit_held(
        &self,
        store: &LateMock,
        _: &u32,
    ) -> Result<LateCommit, EnvironmentFailed> {
        let held = store.fault().held.take();
        if let Some(held) = held {
            store.apply(held);
        } else if store.design != Design::AlwaysSent {
            return Ok(LateCommit::NothingHeld);
        }
        Ok(LateCommit::Sent)
    }
}

fn environment(design: Design) -> ContractMockEnv<LateMock> {
    ContractMockEnv::new(move |first, second| LateMock::new(design, first, second))
}

fn outcomes(design: Design) -> Vec<(&'static str, Verdict)> {
    let report = late_report(
        "mock",
        &environment(design),
        &super::super::poll_advance,
        super::super::POLL_BOUND,
        false,
    );
    assert_eq!(report.executed(), NAMES.len());
    report.outcomes().to_vec()
}

const NAMES: [&str; 5] = [
    "late store alone",
    "late store after retry",
    "late store after newer store",
    "late store after revoke",
    "late store after login",
];

const CORRECT: [Design; 5] = [
    Design::Checked,
    Design::Dropped,
    Design::SameValueIgnored,
    Design::FailureBumpsGeneration,
    Design::RefusedBumpsGeneration,
];

/// [`NAMES`] の順の、不合格の理由。
const REASONS: [&str; 5] = [
    "a late commit left a record that is neither the old nor the new pair",
    "a late commit changed the record or the mark after the retried save",
    "a late commit changed the record or the mark after a later save",
    "a late commit changed a revoked record",
    "a late commit changed the record or the mark after a new login",
];

/// 壊した形と、落ちるケース（[`NAMES`] の番号）。`Unchecked` と `RefusedClearsMark` のほかは
/// 1 件だけで落ちる。
const BROKEN: [(Design, &[usize]); 8] = [
    (Design::Unchecked, &[1, 2, 3, 4]),
    (Design::HalfWritten, &[0]),
    (Design::WritesSameValueAgain, &[1]),
    (Design::OverwritesLaterStore, &[2]),
    (Design::RevivesRevoked, &[3]),
    (Design::WritesIntoRevoked, &[3]),
    (Design::OverwritesLogin, &[4]),
    (Design::RefusedClearsMark, &[1, 2, 4]),
];

const UNCONFIRMABLE: [(Design, UnconfirmedReason); 4] = [
    (Design::NeverArmed, UnconfirmedReason::FailureNotInduced),
    (Design::AlwaysSent, UnconfirmedReason::FailureNotInduced),
    (
        Design::CommitsBeforeFailing,
        UnconfirmedReason::LateCommitNotHeld,
    ),
    (Design::NothingKept, UnconfirmedReason::LateCommitNotHeld),
];

#[test]
fn late_commit_stores_that_meet_the_contract_pass() {
    for design in CORRECT {
        let expected = NAMES.map(|name| (name, Verdict::Passed));
        assert_eq!(outcomes(design), expected, "{design:?}");
    }
}

#[test]
fn control_broken_late_commits_fail_the_expected_cases() {
    for (design, cases) in BROKEN {
        let failed: Vec<_> = outcomes(design)
            .into_iter()
            .filter(|(_, verdict)| *verdict != Verdict::Passed)
            .collect();
        let expected: Vec<_> = cases
            .iter()
            .map(|&i| (NAMES[i], Verdict::Failed(REASONS[i])))
            .collect();
        assert_eq!(failed, expected, "{design:?}");
    }
}

#[test]
fn an_environment_that_did_not_delay_the_save_is_never_passed() {
    for (design, reason) in UNCONFIRMABLE {
        let expected = NAMES.map(|name| (name, Verdict::Unconfirmed(reason)));
        assert_eq!(outcomes(design), expected, "{design:?}");
    }
}

/// 壊した形は、29 件を通る（任意の入口を足した理由）。
#[test]
fn control_broken_late_commits_pass_the_store_cases() {
    in_parallel(&BROKEN, |&(design, _)| {
        main_report(&environment(design), &[]).assert_clean();
    });
}
