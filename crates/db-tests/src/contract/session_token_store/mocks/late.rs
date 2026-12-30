//! 遅れた確定のケース（#8240）の対照。正しい形と、壊した形ごとに落ちるケースを固定する。

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use fandhe_auth_client::refresh_coalesce::session_refresh::{
    RenewedTokens, SendMark, SessionTokenStore, StoreRenewed, StoredRefresh,
};
use fandhe_auth_client::refresh_coalesce::shared::SessionLock;

use super::record::{MemGuard, MemLock, MockError, Peek, RefreshId};
use super::{ABSENT_KEY, ContractMockEnv, KEY, Probe, SECOND_KEY, main_report};
use crate::contract::session_token_store::{
    EnvironmentFailed, LateCommit, LateOperation, SessionLateCommitEnvironment, UnconfirmedReason,
    Verdict,
};
use crate::suite::{SessionTokenStoreReport, late_report};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Design {
    /// 止めた書き込みも、記録の有無と世代を確かめる。
    Checked,
    /// 失敗した保存は取り消され、後から何も書かない。
    Dropped,
    /// 失効で値を消し、止めた書き込みは条件を確かめる。
    ErasesOnRevoke,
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
    /// 条件に合う遅れた書き込みが、値を書かず印だけを解く。
    CommitOnlyUnmarks,
    /// 同じく、世代も進める。
    CommitOnlyAdvances,
    /// 値を書き、世代を進めない。
    CommitKeepsGeneration,
    /// 値を書き、印を残す。
    CommitKeepsMark,
    /// 失敗を返した時点で、印だけが消える。
    FailureClearsMark,
    /// 遅れた書き込みが、別の key の世代も進める。
    TouchesOtherKey,
    /// 失効の後の遅れた書き込みで、古い世代の開始だけが通るようになる。
    RevokedBeginWorksAgain,
    /// 同じく、保存だけが通るようになる。
    RevokedStoreWorksAgain,
    /// 拒んだ遅れた書き込みの後に、古い世代の開始が通る。
    StaleBeginWorksAgain,
    /// 同じく、古い世代の保存が成立を返す。
    StaleStoreWorksAgain,
    /// 同じく、古い世代の保存が、不成立を返しながら書く。
    StaleStoreWritesButRefuses,
    /// 遅れた書き込みが書けた後、同じ呼び直しがもう一度成立を返す。
    WrittenRetryAccepted,
    /// 失敗を返した時点で、別の key の印が消える。
    FailureClearsOtherMark,
    /// 遅れた書き込みが、別の key の印を解く。
    CommitClearsOtherMark,
    /// 遅れた書き込みが、記録の無い key に記録を作る。
    CommitCreatesAbsent,
    /// 失効した記録で遅れた書き込みを拒んだ後、次の保存が不成立を返しながら値だけを書く。
    RevokedRefusedSaveWrites,
    /// 同じく、今の世代を渡した保存の後に、読み戻しは変えないまま開始が通るようになる。
    RevokedSaveReopensBegin,
    /// 同じく、今の世代を渡した保存が、不成立を返しながら記録を有効に戻す。
    RevokedSecondSaveRevives,
    /// 失敗した保存が世代だけを 1 つ戻し、後から何も書かない。次の書き込みは 2 つ進める。
    FailureRewindsGeneration,
    // ここから「確かめられない」になる形。
    /// 環境の口が何も仕掛けない。
    NeverArmed,
    /// 失敗を返す前に書き終える。
    CommitsBeforeFailing,
    /// 失敗は返すが、書き込みを止めていない。
    NothingKept,
    /// 何も無くても「送った」と返す。
    AlwaysSent,
    // 見つけられない形（合格し、書き込みが見えた数が 0 になる）。
    /// 仕掛けて止めた書き込みを捨てて、「送った」と返す。
    SentWithoutSending,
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
    /// 失効の後に開始か保存が通るようになった、遅れた書き込みの渡した世代。
    reopened: Option<u64>,
    /// 失効の後の保存で、どの世代の開始も通るようになった。
    begin_open: bool,
    /// 戻した世代を、次の書き込みで余分に進めて追いつかせる。
    rewound: bool,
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
        let mock = LateMock {
            record,
            design,
            fault: Arc::default(),
        };
        // 戻す分があるように、世代を 1 にしておく。
        if design == Design::FailureRewindsGeneration {
            mock.bump_generation(KEY);
        }
        mock
    }

    fn catch_up(&self, key: u32) {
        if key != SECOND_KEY && std::mem::take(&mut self.fault().rewound) {
            self.bump_generation(key);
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

    fn clear_mark(&self, key: u32) {
        let now = self.record.peek(key);
        self.record.poke(key, Peek { mark: None, ..now });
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
            Design::Dropped | Design::SentWithoutSending | Design::FailureRewindsGeneration => {}
            Design::CommitOnlyUnmarks if matched => {
                self.record.poke(key, Peek { mark: None, ..now });
            }
            Design::CommitOnlyAdvances if matched => self.record.advance(key),
            Design::CommitKeepsGeneration if matched => {
                self.record.set_refresh(key, refresh);
                self.record.set_access(key, refresh.access());
            }
            Design::CommitKeepsMark if matched => {
                self.record.store_if(key, observed, refresh);
                let mark = now.mark;
                self.record.poke(
                    key,
                    Peek {
                        mark,
                        ..self.record.peek(key)
                    },
                );
            }
            Design::TouchesOtherKey => {
                self.record.store_if(key, observed, refresh);
                self.record.advance(SECOND_KEY);
            }
            Design::RevokedBeginWorksAgain
            | Design::RevokedStoreWorksAgain
            | Design::RevokedRefusedSaveWrites
            | Design::RevokedSaveReopensBegin
            | Design::RevokedSecondSaveRevives
                if !now.present =>
            {
                self.fault().reopened = Some(observed);
            }
            Design::StaleBeginWorksAgain
            | Design::StaleStoreWorksAgain
            | Design::StaleStoreWritesButRefuses
                if now.present && !matched =>
            {
                self.fault().reopened = Some(observed);
            }
            Design::WrittenRetryAccepted if matched => {
                self.record.store_if(key, observed, refresh);
                self.fault().reopened = Some(observed);
            }
            Design::CommitClearsOtherMark => {
                self.record.store_if(key, observed, refresh);
                self.clear_mark(SECOND_KEY);
            }
            Design::CommitCreatesAbsent => {
                self.record.store_if(key, observed, refresh);
                self.record.store(ABSENT_KEY, refresh);
            }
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
        let begins_again = matches!(
            self.design,
            Design::RevokedBeginWorksAgain | Design::StaleBeginWorksAgain
        );
        let open = begins_again && self.fault().reopened == Some(observed);
        if *key != SECOND_KEY && (open || self.fault().begin_open) {
            return Ok(StoredRefresh::Current {
                refresh: self.record.peek(*key).refresh.to_secret(),
                mark: SendMark::new(1),
            });
        }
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
            if self.design == Design::FailureClearsMark {
                let now = self.record.peek(*key);
                self.record.poke(*key, Peek { mark: None, ..now });
            }
            if self.design == Design::FailureClearsOtherMark {
                self.clear_mark(SECOND_KEY);
            }
            if self.design == Design::FailureRewindsGeneration {
                let mut peek = self.record.peek(*key);
                peek.generation -= 1;
                self.record.poke(*key, peek);
                self.fault().rewound = true;
            }
            if self.design == Design::FailureBumpsGeneration {
                self.bump_generation(*key);
            }
            return Err(MockError);
        }
        if self.design == Design::RevokedStoreWorksAgain
            && *key != SECOND_KEY
            && self.fault().reopened.is_some()
        {
            return Ok(StoreRenewed::Stored);
        }
        if *key != SECOND_KEY && self.fault().reopened.is_some() {
            match self.design {
                Design::RevokedRefusedSaveWrites => {
                    self.record.set_refresh(*key, refresh);
                    return Ok(StoreRenewed::Superseded);
                }
                Design::RevokedSaveReopensBegin
                    if self.record.peek(*key).generation == observed =>
                {
                    self.fault().begin_open = true;
                    return Ok(StoreRenewed::Superseded);
                }
                Design::RevokedSecondSaveRevives
                    if self.record.peek(*key).generation == observed =>
                {
                    self.record.store(*key, refresh);
                    return Ok(StoreRenewed::Superseded);
                }
                _ => {}
            }
        }
        if *key != SECOND_KEY && self.fault().reopened == Some(observed) {
            match self.design {
                Design::StaleStoreWorksAgain | Design::WrittenRetryAccepted => {
                    return Ok(StoreRenewed::Stored);
                }
                Design::StaleStoreWritesButRefuses => {
                    self.record.store(*key, refresh);
                    return Ok(StoreRenewed::Superseded);
                }
                _ => {}
            }
        }
        if !self.record.store_if(*key, observed, refresh) {
            return Ok(StoreRenewed::Superseded);
        }
        self.catch_up(*key);
        self.fault().logged_in[index(*key)] = false;
        Ok(StoreRenewed::Stored)
    }
}

impl Probe for LateMock {
    fn revoke(&self, key: u32) {
        self.record.revoke(key);
        self.catch_up(key);
        if self.design == Design::ErasesOnRevoke {
            self.record.set_refresh(key, RefreshId::ERASED);
            self.record.set_access(key, RefreshId::ERASED);
        }
    }

    fn login_again(&self, key: u32, refresh: RefreshId) {
        self.record.store(key, refresh);
        self.catch_up(key);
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

fn report(design: Design) -> SessionTokenStoreReport {
    late_report(
        "mock",
        &environment(design),
        &super::super::poll_advance,
        super::super::POLL_BOUND,
        false,
    )
}

fn outcomes(design: Design) -> Vec<(&'static str, Verdict)> {
    let report = report(design);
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

const CORRECT: [Design; 6] = [
    Design::Checked,
    Design::ErasesOnRevoke,
    Design::Dropped,
    Design::SameValueIgnored,
    Design::FailureBumpsGeneration,
    Design::RefusedBumpsGeneration,
];

const ALONE: &str = "a late commit left a record that is neither the old nor the new pair";
const MARK_LOST: &str = "a late commit that wrote nothing cleared the send mark";
const SAME_GENERATION: &str = "a late commit wrote the new pair without advancing the generation";
const MARK_KEPT: &str = "a late commit wrote the new pair and left no usable record to send from";
const FAILED_CLEARED_MARK: &str = "a failed store cleared the send mark";
const OTHER_KEY: &str = "a failed store or a late commit changed another key";
const REPLAYED: &str = "the same save was not refused after the late commit wrote";
const BACKWARDS: &str = "a generation went backwards";
const RETRIED: &str = "a late commit changed the record or the mark after the retried save";
const OVERWROTE: &str = "a late commit changed the record or the mark after a later save";
const REVIVED: &str = "a late commit changed a revoked record";
const LOGIN: &str = "a late commit changed the record or the mark after a new login";

/// 5 件とも、戻った世代で落ちる。
const BACKWARDS_EVERY: [(usize, &str); 5] = [
    (0, BACKWARDS),
    (1, BACKWARDS),
    (2, BACKWARDS),
    (3, BACKWARDS),
    (4, BACKWARDS),
];

/// 5 件とも別の key で落ちる。
const OTHER_EVERY: [(usize, &str); 5] = [
    (0, OTHER_KEY),
    (1, OTHER_KEY),
    (2, OTHER_KEY),
    (3, OTHER_KEY),
    (4, OTHER_KEY),
];

/// 壊した形と、落ちるケース（[`NAMES`] の番号）とその理由。
type Broken = (Design, &'static [(usize, &'static str)]);

const BROKEN: [Broken; 27] = [
    (
        Design::Unchecked,
        &[(1, RETRIED), (2, OVERWROTE), (3, REVIVED), (4, LOGIN)],
    ),
    (Design::HalfWritten, &[(0, ALONE)]),
    (Design::CommitOnlyUnmarks, &[(0, MARK_LOST)]),
    (Design::CommitOnlyAdvances, &[(0, MARK_LOST)]),
    (Design::CommitKeepsGeneration, &[(0, SAME_GENERATION)]),
    (Design::CommitKeepsMark, &[(0, MARK_KEPT)]),
    (Design::WritesSameValueAgain, &[(1, RETRIED)]),
    (Design::OverwritesLaterStore, &[(2, OVERWROTE)]),
    (Design::RevivesRevoked, &[(3, REVIVED)]),
    (Design::WritesIntoRevoked, &[(3, REVIVED)]),
    (Design::RevokedBeginWorksAgain, &[(3, REVIVED)]),
    (Design::RevokedStoreWorksAgain, &[(3, REVIVED)]),
    (Design::RevokedRefusedSaveWrites, &[(3, REVIVED)]),
    (Design::RevokedSecondSaveRevives, &[(3, REVIVED)]),
    (Design::RevokedSaveReopensBegin, &[(3, REVIVED)]),
    (Design::OverwritesLogin, &[(4, LOGIN)]),
    (
        Design::RefusedClearsMark,
        &[(1, RETRIED), (2, OVERWROTE), (4, LOGIN)],
    ),
    (
        Design::FailureClearsMark,
        &[
            (0, FAILED_CLEARED_MARK),
            (1, FAILED_CLEARED_MARK),
            (2, FAILED_CLEARED_MARK),
            (3, FAILED_CLEARED_MARK),
            (4, FAILED_CLEARED_MARK),
        ],
    ),
    (
        Design::StaleBeginWorksAgain,
        &[(1, RETRIED), (2, OVERWROTE), (4, LOGIN)],
    ),
    (
        Design::StaleStoreWorksAgain,
        &[(1, RETRIED), (2, OVERWROTE), (4, LOGIN)],
    ),
    (
        Design::StaleStoreWritesButRefuses,
        &[(1, RETRIED), (2, OVERWROTE), (4, LOGIN)],
    ),
    (Design::WrittenRetryAccepted, &[(0, REPLAYED)]),
    (Design::FailureClearsOtherMark, &OTHER_EVERY),
    (Design::CommitClearsOtherMark, &OTHER_EVERY),
    (Design::CommitCreatesAbsent, &OTHER_EVERY),
    (Design::TouchesOtherKey, &OTHER_EVERY),
    (Design::FailureRewindsGeneration, &BACKWARDS_EVERY),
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
            .map(|&(i, reason)| (NAMES[i], Verdict::Failed(reason)))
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

/// 壊した形は、29 件を通る（任意の入口を足した理由）。29 件は失敗を仕掛けず、壊した所はどれも
/// 動かないので、代表の 1 形だけを流す。
#[test]
fn control_broken_late_commits_pass_the_store_cases() {
    main_report(&environment(Design::Unchecked), &[]).assert_clean();
}

/// 合否では見つからない形と、情報の行の数。仕掛けた後だけ嘘をつく環境は、後から何も書かない
/// 保存先と同じ結果になる。
#[test]
fn the_late_write_line_reports_whether_the_held_write_changed_the_record() {
    for (design, changed) in [
        (Design::Checked, 1),
        (Design::Dropped, 0),
        (Design::SentWithoutSending, 0),
    ] {
        let report = report(design);
        report.assert_clean();
        let line = format!(
            "late write observed in late store alone (information only, not a verdict): {changed} of 1"
        );
        assert!(report.to_string().contains(&line), "{design:?}: {report}");
    }
}
