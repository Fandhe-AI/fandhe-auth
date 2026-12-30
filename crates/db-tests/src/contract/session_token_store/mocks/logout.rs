//! ログアウトの 12 件の対照と模擬（TASK-325。#8248）。29 件は `revoke_session` を呼ばないので、壊した形が
//! 29 件を通ることと 12 件で落ちることを並べて見る。模擬の合格は確定の根拠にしない（ACPT-7）。

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use fandhe_auth_client::refresh_coalesce::session_logout::SessionLogoutStore;
use fandhe_auth_client::refresh_coalesce::session_refresh::{
    RenewedTokens, SendMark, SessionTokenStore, StoreRenewed, StoredRefresh,
};
use fandhe_auth_client::refresh_coalesce::shared::SessionLock;
use fandhe_auth_secret::SecretString;

use super::record::{MemGuard, MemLock, MockError, Peek, RefreshId};
use super::{
    ABSENT_KEY, ContractMockEnv, EnvironmentFailed, KEY, Probe, SECOND_KEY,
    SessionTokenStoreReport, Verdict, in_parallel, main_report, yield_once,
};
use crate::contract::session_token_store::{
    POLL_BOUND, SessionLogoutStoreEnvironment, poll_advance,
};
use crate::suite::logout_report;

/// ログアウトの作り。1 つの模擬に 1 つだけ。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Design {
    // ここから契約どおりの形。
    /// 1 つの依頼で失効し、値は残す。
    Keeps,
    /// 1 つの依頼で失効し、値を消す。
    Erases,
    /// 失効済みの記録には refresh を返さない。
    NothingWhenRevoked,
    /// 世代を読んでから条件つきで書き、変わっていればやり直す。
    CasRetry,
    /// どの操作も、key ごとの行の lock を依頼の間だけ持つ。
    RowLock,
    /// 変わっていれば、何も書かずに `Err`。
    FailsOnConflict,
    /// 変わっていれば、書いてから `Err`。
    AppliesThenFailsOnConflict,
    // ここから壊した形。
    RevokesThenReads,
    ReadsThenRevokes,
    KeepsGeneration,
    KeepsMark,
    NothingWhenMarked,
    FailsWhenMarked,
    WaitsForExclusion,
    FailsWhileHeld,
    NothingWhenMoved,
    ReturnsOwnCopy,
    FailsForAbsent,
    CreatesAbsent,
    AlwaysNothing,
    DoesNotRevoke,
    IgnoresKey,
    ErasesAgainWithoutAdvancing,
    ReturnsOtherWhenRevoked,
    AdvancesLater,
    ClearsMarkLater,
    MarksThenFailsOnConflict,
    OwnFlagIgnored,
    BeginChecksLogoutEarly,
    StoreChecksLogoutEarly,
    NothingOnConflict,
    RewindsThenFailsOnConflict,
    KeepsMarkThenFailsOnConflict,
    WritesThenFailsOnConflict,
    PoisonsThenFailsOnConflict,
    StoreRevivesThenFails,
}

#[derive(Default)]
struct Shared {
    /// ログアウトだけが立てる欄を使う形の、立った key。
    logged_out: BTreeSet<u32>,
    /// 行の lock を持たれている key。
    rows: BTreeSet<u32>,
}

struct LogoutMock {
    record: MemLock,
    design: Design,
    shared: Arc<Mutex<Shared>>,
    /// この口が最初に読んだ世代と refresh。
    copy: Mutex<Option<(u64, RefreshId)>>,
    waits: Arc<AtomicUsize>,
}

/// 行の lock。drop で解く。
struct Row<'a> {
    shared: &'a Mutex<Shared>,
    key: u32,
}

impl Drop for Row<'_> {
    fn drop(&mut self) {
        self.shared.lock().expect("shared").rows.remove(&self.key);
    }
}

impl LogoutMock {
    fn new(design: Design, first: RefreshId, second: RefreshId, waits: Arc<AtomicUsize>) -> Self {
        let record = MemLock::new(first);
        record.poke(SECOND_KEY, fresh_row(true, second));
        record.poke(ABSENT_KEY, fresh_row(false, RefreshId::ERASED));
        LogoutMock {
            record,
            design,
            shared: Arc::default(),
            copy: Mutex::new(None),
            waits,
        }
    }

    /// 依頼を 1 件送る。応答までに 1 回は待つ。行の lock の形は、lock を持ってから待つ。
    async fn request(&self, key: u32) -> Option<Row<'_>> {
        if self.design != Design::RowLock {
            yield_once().await;
            return None;
        }
        while !self.shared.lock().expect("shared").rows.insert(key) {
            self.waits.fetch_add(1, Ordering::SeqCst);
            yield_once().await;
        }
        let row = Row {
            shared: &self.shared,
            key,
        };
        yield_once().await;
        Some(row)
    }

    fn logged_out(&self, key: u32) -> bool {
        self.shared
            .lock()
            .expect("shared")
            .logged_out
            .contains(&key)
    }

    /// 失効・世代の加算・印の消去を 1 回で行い、直前の refresh を返す。
    fn revoke_and_take(&self, key: u32) -> RefreshId {
        let before = self.record.peek(key);
        self.record.revoke(key);
        if self.design == Design::Erases {
            erase(&self.record, key);
        }
        before.refresh
    }

    /// 存在しない key は、世代 0 で値の無い失効した行になっている。
    fn absent(&self, key: u32) -> bool {
        key == ABSENT_KEY && self.record.peek(key).generation == 0
    }
}

fn fresh_row(present: bool, refresh: RefreshId) -> Peek {
    let access = if refresh == RefreshId::ERASED {
        RefreshId::ERASED
    } else {
        refresh.access()
    };
    Peek {
        present,
        generation: 0,
        refresh,
        access,
        mark: None,
        marks: 0,
    }
}

fn erase(record: &MemLock, key: u32) {
    record.set_tokens(key, RefreshId::ERASED);
    record.set_access(key, RefreshId::ERASED);
}

fn some(refresh: RefreshId) -> Option<SecretString> {
    (refresh != RefreshId::ERASED).then(|| refresh.to_secret())
}

impl SessionLock<u32> for LogoutMock {
    type Guard = MemGuard;
    type Error = MockError;

    async fn generation(&self, key: &u32) -> Result<u64, MockError> {
        let _row = self.request(*key).await;
        let now = self.record.peek(*key);
        self.copy
            .lock()
            .expect("copy")
            .get_or_insert((now.generation, now.refresh));
        Ok(now.generation)
    }

    async fn acquire(&self, key: &u32) -> Result<(MemGuard, u64), MockError> {
        self.record.acquire(key).await
    }
}

impl SessionTokenStore<u32> for LogoutMock {
    async fn begin_refresh(&self, key: &u32, observed: u64) -> Result<StoredRefresh, MockError> {
        let early = self.design == Design::BeginChecksLogoutEarly && self.logged_out(*key);
        let _row = self.request(*key).await;
        if self.design == Design::BeginChecksLogoutEarly {
            yield_once().await;
            if early {
                return Ok(StoredRefresh::Missing);
            }
            // ログアウトの欄は先に読んだだけなので、間のログアウトを見落とす。
            if self.logged_out(*key) {
                let mut now = self.record.peek(*key);
                now.marks += 1;
                self.record.poke(*key, now);
                return Ok(StoredRefresh::Current {
                    refresh: now.refresh.to_secret(),
                    mark: SendMark::new(now.marks),
                });
            }
        }
        Ok(self.record.begin_at(*key, observed))
    }

    async fn release_mark(
        &self,
        key: &u32,
        observed: u64,
        mark: SendMark,
    ) -> Result<(), MockError> {
        let _row = self.request(*key).await;
        self.record.release_mark(*key, observed, mark);
        Ok(())
    }

    async fn store_renewed(
        &self,
        key: &u32,
        observed: u64,
        tokens: &RenewedTokens,
    ) -> Result<StoreRenewed, MockError> {
        let next = RefreshId::from_secret(tokens.refresh_token());
        let checked = matches!(
            self.design,
            Design::StoreChecksLogoutEarly | Design::StoreRevivesThenFails
        ) && self.record.is_present(*key)
            && self.record.generation_of(*key) == observed;
        let _row = self.request(*key).await;
        if checked {
            // 先に確かめた条件で書くので、間のログアウトの後でも有効に戻す。
            yield_once().await;
            if self.logged_out(*key) {
                self.record.store(*key, next);
                return match self.design {
                    Design::StoreRevivesThenFails => Err(MockError),
                    _ => Ok(StoreRenewed::Stored),
                };
            }
        }
        Ok(if self.record.store_if(*key, observed, next) {
            StoreRenewed::Stored
        } else {
            StoreRenewed::Superseded
        })
    }
}

impl SessionLogoutStore<u32> for LogoutMock {
    async fn revoke_session(&self, key: &u32) -> Result<Option<SecretString>, MockError> {
        let key = if self.design == Design::IgnoresKey {
            KEY
        } else {
            *key
        };
        if self.design == Design::WaitsForExclusion {
            let _held = self.record.acquire(&key).await?;
        }
        if self.design == Design::FailsWhileHeld && self.record.holders_of(key) > 0 {
            return Err(MockError);
        }
        let _row = self.request(key).await;
        if self.absent(key) {
            return match self.design {
                Design::FailsForAbsent => Err(MockError),
                Design::CreatesAbsent => {
                    self.record.store(key, self.record.peek(KEY).refresh);
                    Ok(None)
                }
                _ => Ok(None),
            };
        }
        let before = self.record.peek(key);
        match self.design {
            Design::Keeps
            | Design::Erases
            | Design::RowLock
            | Design::WaitsForExclusion
            | Design::FailsWhileHeld
            | Design::FailsForAbsent
            | Design::CreatesAbsent
            | Design::IgnoresKey
            | Design::BeginChecksLogoutEarly
            | Design::StoreChecksLogoutEarly
            | Design::StoreRevivesThenFails => {
                if matches!(
                    self.design,
                    Design::BeginChecksLogoutEarly
                        | Design::StoreChecksLogoutEarly
                        | Design::StoreRevivesThenFails
                ) {
                    self.shared.lock().expect("shared").logged_out.insert(key);
                }
                Ok(some(self.revoke_and_take(key)))
            }
            Design::NothingWhenRevoked => {
                let taken = self.revoke_and_take(key);
                Ok(some(taken).filter(|_| before.present))
            }
            Design::CasRetry => {
                let mut read = before.generation;
                loop {
                    yield_once().await;
                    let now = self.record.peek(key).generation;
                    if now == read {
                        return Ok(some(self.revoke_and_take(key)));
                    }
                    read = now;
                }
            }
            Design::FailsOnConflict => {
                yield_once().await;
                if self.record.peek(key) != before {
                    return Err(MockError);
                }
                Ok(some(self.revoke_and_take(key)))
            }
            Design::AppliesThenFailsOnConflict => {
                yield_once().await;
                let moved = self.record.peek(key) != before;
                let taken = self.revoke_and_take(key);
                if moved {
                    Err(MockError)
                } else {
                    Ok(some(taken))
                }
            }
            Design::MarksThenFailsOnConflict => {
                yield_once().await;
                if self.record.peek(key) != before {
                    self.record.remove_without_bump(key);
                    return Err(MockError);
                }
                Ok(some(self.revoke_and_take(key)))
            }
            Design::NothingOnConflict => {
                yield_once().await;
                if self.record.peek(key) != before {
                    return Ok(None);
                }
                Ok(some(self.revoke_and_take(key)))
            }
            Design::RewindsThenFailsOnConflict => {
                yield_once().await;
                if self.record.peek(key) != before {
                    let mut now = self.record.peek(key);
                    now.generation = before.generation.saturating_sub(1);
                    self.record.poke(key, now);
                    return Err(MockError);
                }
                Ok(some(self.revoke_and_take(key)))
            }
            Design::KeepsMarkThenFailsOnConflict => {
                yield_once().await;
                let now = self.record.peek(key);
                let taken = self.revoke_and_take(key);
                if now != before {
                    let mut after = self.record.peek(key);
                    after.mark = Some(now.marks.max(1));
                    self.record.poke(key, after);
                    return Err(MockError);
                }
                Ok(some(taken))
            }
            Design::WritesThenFailsOnConflict => {
                yield_once().await;
                let moved = self.record.peek(key) != before;
                let taken = self.revoke_and_take(key);
                if moved {
                    self.record.set_tokens(key, taken.other());
                    return Err(MockError);
                }
                Ok(some(taken))
            }
            Design::PoisonsThenFailsOnConflict => {
                if self.logged_out(key) {
                    return Ok(None);
                }
                yield_once().await;
                if self.record.peek(key) != before {
                    self.shared.lock().expect("shared").logged_out.insert(key);
                    return Err(MockError);
                }
                Ok(some(self.revoke_and_take(key)))
            }
            Design::RevokesThenReads => {
                self.record.revoke(key);
                yield_once().await;
                Ok(some(self.record.peek(key).refresh))
            }
            Design::ReadsThenRevokes => {
                yield_once().await;
                self.record.revoke(key);
                Ok(some(before.refresh))
            }
            Design::KeepsGeneration => {
                self.record.remove_without_bump(key);
                Ok(some(before.refresh))
            }
            Design::KeepsMark => {
                self.revoke_and_take(key);
                let mut now = self.record.peek(key);
                now.mark = before.mark;
                self.record.poke(key, now);
                Ok(some(before.refresh))
            }
            Design::NothingWhenMarked => {
                if before.mark.is_some() {
                    return Ok(None);
                }
                Ok(some(self.revoke_and_take(key)))
            }
            Design::FailsWhenMarked => {
                if before.mark.is_some() {
                    return Err(MockError);
                }
                Ok(some(self.revoke_and_take(key)))
            }
            Design::NothingWhenMoved => {
                let seen = self.copy.lock().expect("copy").map(|(g, _)| g);
                if seen.is_some_and(|g| g != before.generation) {
                    return Ok(None);
                }
                Ok(some(self.revoke_and_take(key)))
            }
            Design::ReturnsOwnCopy => {
                let copy = self.copy.lock().expect("copy").map(|(_, r)| r);
                let taken = self.revoke_and_take(key);
                Ok(some(copy.unwrap_or(taken)))
            }
            Design::AlwaysNothing => {
                self.revoke_and_take(key);
                Ok(None)
            }
            Design::DoesNotRevoke => Ok(some(before.refresh)),
            Design::ErasesAgainWithoutAdvancing => {
                if before.present {
                    return Ok(some(self.revoke_and_take(key)));
                }
                erase(&self.record, key);
                Ok(None)
            }
            Design::ReturnsOtherWhenRevoked => {
                let taken = self.revoke_and_take(key);
                Ok(some(if before.present { taken } else { taken.other() }))
            }
            Design::AdvancesLater => {
                self.record.remove_without_bump(key);
                yield_once().await;
                self.record.advance(key);
                Ok(some(before.refresh))
            }
            Design::ClearsMarkLater => {
                self.record.revoke(key);
                yield_once().await;
                let mut now = self.record.peek(key);
                now.mark = None;
                self.record.poke(key, now);
                Ok(some(before.refresh))
            }
            Design::OwnFlagIgnored => {
                // 開始と保存が見ない欄を立て、世代と印だけを動かす。
                self.shared.lock().expect("shared").logged_out.insert(key);
                self.record.advance(key);
                Ok(some(before.refresh))
            }
        }
    }
}

impl Probe for LogoutMock {
    fn revoke(&self, key: u32) {
        self.record.revoke(key);
        if self.design == Design::Erases {
            erase(&self.record, key);
        }
    }

    fn login_again(&self, key: u32, refresh: RefreshId) {
        self.shared.lock().expect("shared").logged_out.remove(&key);
        self.record.store(key, refresh);
    }

    fn pass_time(&self) {}

    fn second_instance(&self) -> Self {
        LogoutMock {
            record: self.record.clone(),
            design: self.design,
            shared: Arc::clone(&self.shared),
            copy: Mutex::new(None),
            waits: Arc::clone(&self.waits),
        }
    }

    fn snapshot(&self, key: u32) -> (u64, RefreshId, RefreshId, bool) {
        let now = self.record.peek(key);
        (now.generation, now.refresh, now.access, now.present)
    }
}

impl SessionLogoutStoreEnvironment for ContractMockEnv<LogoutMock> {
    async fn mark_remains(&self, store: &LogoutMock, key: &u32) -> Result<bool, EnvironmentFailed> {
        Ok(store.record.peek(*key).mark.is_some())
    }
}

fn environment(design: Design, waits: &Arc<AtomicUsize>) -> ContractMockEnv<LogoutMock> {
    let waits = Arc::clone(waits);
    ContractMockEnv::new(move |a, b| LogoutMock::new(design, a, b, Arc::clone(&waits)))
}

fn logout_of(design: Design, waits: &Arc<AtomicUsize>) -> SessionTokenStoreReport {
    logout_report(
        "mock",
        &environment(design, waits),
        &poll_advance,
        POLL_BOUND,
        false,
    )
}

fn failures(report: &SessionTokenStoreReport) -> Vec<(&'static str, &'static str)> {
    report
        .outcomes()
        .iter()
        .filter_map(|&(name, v)| match v {
            Verdict::Failed(reason) => Some((name, reason)),
            _ => None,
        })
        .collect()
}

/// 失敗させる入口（`session_logout_store`）も、契約どおりの形では戻る。
#[test]
fn the_asserting_entry_returns_for_a_correct_store() {
    let waits = Arc::default();
    crate::suite::session_logout_store(
        "mock",
        &environment(Design::Keeps, &waits),
        poll_advance,
        POLL_BOUND,
    );
}

#[test]
fn logout_stores_that_meet_the_contract_pass() {
    use Design::{
        AppliesThenFailsOnConflict, CasRetry, Erases, FailsOnConflict, Keeps, NothingWhenRevoked,
        RowLock,
    };
    let designs = [
        Keeps,
        Erases,
        NothingWhenRevoked,
        CasRetry,
        RowLock,
        FailsOnConflict,
        AppliesThenFailsOnConflict,
    ];
    let got = in_parallel(&designs, |&design| {
        let waits = Arc::default();
        let report = logout_of(design, &waits);
        (
            failures(&report),
            report.executed(),
            report.unconfirmed(),
            report.to_string(),
            waits.load(Ordering::SeqCst),
        )
    });
    for (design, (failed, executed, unconfirmed, text, waits)) in designs.iter().zip(got) {
        assert_eq!(failed, [], "{design:?}");
        assert_eq!((executed, unconfirmed), (12, 0), "{design:?}");
        // 重ねる 4 件は、どの組も 1 回目の poll で止められている（重ならずに合格したのではない）。
        let never: Vec<_> = text
            .lines()
            .filter(|l| l.contains("never paused"))
            .collect();
        assert_eq!(never.len(), 4, "{design:?}: {text}");
        assert!(never.iter().all(|l| l.contains(": 0 of ")), "{text}");
        assert_eq!(waits > 0, *design == RowLock, "{design:?}");
    }
}

/// 壊した形は、29 件（今の入口）を全部通り、ログアウトの 12 件で落ちる。
#[test]
fn control_broken_logouts_pass_the_store_cases_and_fail_the_logout_cases() {
    let forms = expected();
    let got = in_parallel(&forms, |&(design, _)| {
        let waits = Arc::default();
        let store = main_report(&environment(design, &waits), &[]);
        (
            failures(&store),
            store.executed(),
            failures(&logout_of(design, &waits)),
        )
    });
    for ((design, expected), (store_failed, store_executed, failed)) in forms.iter().zip(got) {
        assert_eq!((store_failed, store_executed), (vec![], 29), "{design:?}");
        assert_eq!(&failed, expected, "{design:?}");
    }
}

const PLAIN: &str = "logout returns refresh";
const MARK: &str = "logout with mark";
const NEWEST: &str = "logout sees the newest refresh";
const REPEAT: &str = "repeated logout";
const AFTER: &str = "logout after revocation";
const ABSENT: &str = "logout absent key";
const PER_KEY: &str = "logout per key";
const HELD: &str = "logout while held";
const AT_LOGOUT: &str = "overlap logout";
const AT_START: &str = "overlap begin with logout";
const AT_SAVE: &str = "overlap store with logout";
const AT_FREE: &str = "overlap release with logout";

const NOT_ATOMIC: &str = "overlapping calls with a logout did not behave as atomic steps";
const NOT_ADVANCED: &str = "a logout did not advance the generation";
const MARK_LEFT: &str = "a logout left the send mark";
const NOT_MARKED: &str = "a logout of a marked record did not return the stored refresh";
const NOT_NEWEST: &str = "a logout did not return the refresh stored by another instance";
const TOOK_OTHER: &str = "a logout of one key took the refresh of another";
const HELD_VALUE: &str = "a logout while held did not return the stored refresh";
const FAILED: &str = "a logout failed";
const HELD_FAILED: &str = "a logout failed while the exclusion was held";
const HELD_WAITED: &str = "a logout did not complete while the exclusion was held";
const NOT_OWN: &str = "a logout did not return the refresh of its own key";
const CREATED: &str = "a logout created a record";
const NOT_STORED: &str = "a logout did not return the stored refresh";
const NOT_REVOKED: &str = "a logout did not revoke the record";
const MADE_VALID: &str = "a logout made a revoked record valid";
const HOLDER_STORED: &str = "the holder stored after a logout";
const ABSENT_VALUE: &str = "a logout of a key never written returned a refresh";
const REWROTE: &str = "a logout of a revoked record rewrote its values";
const NOT_HELD: &str = "a logout of a revoked record returned a refresh it did not hold";
const HALF: &str = "a record was revoked without advancing the generation around a failed call";
const BACKWARDS: &str = "a generation went backwards around a failed call";
const HALF_MARK: &str = "a revoked record kept the send mark after a failed call";
const IMPOSSIBLE: &str = "a logout or the record held a refresh it could not hold";
const RETRY: &str = "a logout after a failed call did not return the stored refresh";
const CAME_BACK: &str = "a logged out record came back after a failed call";

type Expected = (Design, Vec<(&'static str, &'static str)>);

/// 壊した形ごとの、落ちるケースと理由。
fn expected() -> Vec<Expected> {
    use Design::*;
    vec![
        (RevokesThenReads, vec![(AT_LOGOUT, NOT_ATOMIC)]),
        (ReadsThenRevokes, vec![(AT_LOGOUT, NOT_ATOMIC)]),
        (
            KeepsGeneration,
            vec![
                (PLAIN, NOT_ADVANCED),
                (MARK, MARK_LEFT),
                (NEWEST, NOT_ADVANCED),
            ],
        ),
        (KeepsMark, vec![(MARK, MARK_LEFT)]),
        (
            NothingWhenMarked,
            vec![
                (MARK, NOT_MARKED),
                (NEWEST, NOT_NEWEST),
                (PER_KEY, TOOK_OTHER),
                (HELD, HELD_VALUE),
            ],
        ),
        (
            FailsWhenMarked,
            vec![
                (MARK, FAILED),
                (NEWEST, FAILED),
                (PER_KEY, FAILED),
                (HELD, HELD_FAILED),
                (AT_LOGOUT, FAILED),
                (AT_START, FAILED),
                (AT_SAVE, FAILED),
            ],
        ),
        (WaitsForExclusion, vec![(HELD, HELD_WAITED)]),
        (FailsWhileHeld, vec![(HELD, HELD_FAILED)]),
        (
            NothingWhenMoved,
            vec![
                (NEWEST, NOT_NEWEST),
                (PER_KEY, NOT_OWN),
                (AT_LOGOUT, NOT_ATOMIC),
                (AT_START, NOT_ATOMIC),
                (AT_SAVE, NOT_ATOMIC),
                (AT_FREE, NOT_ATOMIC),
            ],
        ),
        (
            ReturnsOwnCopy,
            vec![
                (NEWEST, NOT_NEWEST),
                (PER_KEY, NOT_OWN),
                (HELD, HELD_VALUE),
                (AT_LOGOUT, NOT_ATOMIC),
                (AT_START, NOT_ATOMIC),
                (AT_SAVE, NOT_ATOMIC),
                (AT_FREE, NOT_ATOMIC),
            ],
        ),
        (FailsForAbsent, vec![(ABSENT, FAILED)]),
        (CreatesAbsent, vec![(ABSENT, CREATED)]),
        (
            AlwaysNothing,
            vec![
                (PLAIN, NOT_STORED),
                (MARK, NOT_MARKED),
                (NEWEST, NOT_NEWEST),
                (REPEAT, NOT_STORED),
                (PER_KEY, NOT_OWN),
                (HELD, HELD_VALUE),
            ],
        ),
        (
            DoesNotRevoke,
            vec![
                (PLAIN, NOT_REVOKED),
                (MARK, MARK_LEFT),
                (NEWEST, NOT_REVOKED),
                (REPEAT, MADE_VALID),
                (PER_KEY, NOT_REVOKED),
                (HELD, HOLDER_STORED),
            ],
        ),
        (IgnoresKey, vec![(ABSENT, ABSENT_VALUE), (PER_KEY, NOT_OWN)]),
        (
            ErasesAgainWithoutAdvancing,
            vec![(REPEAT, REWROTE), (AFTER, REWROTE)],
        ),
        (
            ReturnsOtherWhenRevoked,
            vec![(REPEAT, NOT_HELD), (AFTER, NOT_HELD)],
        ),
        (AdvancesLater, vec![(AT_LOGOUT, NOT_ATOMIC)]),
        (ClearsMarkLater, vec![(AT_LOGOUT, NOT_ATOMIC)]),
        (MarksThenFailsOnConflict, vec![(AT_LOGOUT, HALF)]),
        (
            OwnFlagIgnored,
            vec![
                (PLAIN, NOT_REVOKED),
                (MARK, NOT_REVOKED),
                (NEWEST, NOT_REVOKED),
                (REPEAT, MADE_VALID),
                (PER_KEY, NOT_REVOKED),
                (HELD, NOT_REVOKED),
            ],
        ),
        (BeginChecksLogoutEarly, vec![(AT_START, NOT_ATOMIC)]),
        (StoreChecksLogoutEarly, vec![(AT_SAVE, NOT_ATOMIC)]),
        (NothingOnConflict, vec![(AT_LOGOUT, NOT_ATOMIC)]),
        (RewindsThenFailsOnConflict, vec![(AT_LOGOUT, BACKWARDS)]),
        (KeepsMarkThenFailsOnConflict, vec![(AT_LOGOUT, HALF_MARK)]),
        (WritesThenFailsOnConflict, vec![(AT_LOGOUT, IMPOSSIBLE)]),
        (PoisonsThenFailsOnConflict, vec![(AT_LOGOUT, RETRY)]),
        (StoreRevivesThenFails, vec![(AT_SAVE, CAME_BACK)]),
    ]
}
