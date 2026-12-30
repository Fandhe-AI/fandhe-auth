//! ログアウトの 15 件の対照と模擬（TASK-325。#8248）。29 件は `revoke_session` を呼ばないので、壊した形が
//! 29 件を通ることと 15 件で落ちることを見る。模擬の合格は確定の根拠にしない（ACPT-7）。

use std::collections::{BTreeMap, BTreeSet};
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
    ABSENT_KEY, ContractMockEnv, EnvironmentFailed, Expiry, KEY, Probe, SECOND_KEY,
    SessionTokenStoreReport, TimePassage, Verdict, in_parallel, main_report, yield_once,
};
use crate::contract::session_token_store::harness::ENVIRONMENT;
use crate::contract::session_token_store::{
    POLL_BOUND, SessionLogoutStoreEnvironment, UnconfirmedReason, poll_advance,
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
    /// 世代を読んでから条件つきで書き、変わっていればやり直す。
    CasRetry,
    /// どの操作も、key ごとの行の lock を依頼の間だけ持つ。
    RowLock,
    /// 変わっていれば、何も書かずに `Err`。
    FailsOnConflict,
    /// 変わっていれば、書いてから `Err`。
    AppliesThenFailsOnConflict,
    /// `Err` の保存が、次のログアウトの中で確定する。
    CommitsFailedStoreAtNextLogout,
    /// 進行中なら、何もせず `Err`。
    FailsWhileBusy,
    /// `Err` のログアウトが、後でもう 1 回確定する。
    DuplicatesFailedLogout,
    /// 失効した refresh を別の欄に残し、読み戻しで返す。
    KeepsAside,
    /// 開始の間の `Err` のログアウトが、印を読み戻すときに確定する。
    CommitsAtMarkRead,
    /// ログアウト以外の失効は値を消し、ログアウトは残す。
    ErasesOnOtherRevocation,
    /// 期限が過ぎた値を、次のログアウトで返さずに消す。
    ErasesExpiredAtLogout,
    // ここから壊した形。
    NothingWhenRevoked,
    AppliesThenFailsNothingWhenRevoked,
    AppliesThenFailsErasing,
    FailsThenNothing,
    ErasesOnRepeat,
    KeepsPastExpiry,
    ReturnsOnlyOnceAgain,
    NothingFromOtherInstance,
    ReturnsEarlierGenerationAgain,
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
    WritesStaleGeneration,
    RemovesRow,
    ExpiresRevocation,
    DefersWhileHeld,
    ReturnsEarlyReadAfterFailedStore,
    RevivableAfterFailure,
    SharesOneSlot,
    SharesOneSlotUnderKeyLock,
    DiscardsWhenRevoked,
    ClearsBusySlot,
    SharesGenerationRegister,
    SkipsWhenRelogged,
    ReturnsFirstFailedStore,
    DisturbsOtherKey,
    RolledBackByOtherKey,
    KeepsMarkAfterContention,
    LogoutRollsBackStore,
    RestoresEarlyValue,
    RevokesAndRestoresEarlyValue,
    RevivesRevokedWhenBusy,
    ReturnsUncommittedStore,
    AdvancesWithoutWritingStore,
    ClearsMarkWhenBusy,
    AdvancesAndClearsMarkWhenBusy,
    PoisonsOnOtherKeyConflict,
    WritesEarlyValueAfterRelogin,
    RevokesWithoutFlagOnConflict,
    ReturnsReloginValueAfterStore,
    FailsWithReloginValueAfterStore,
    NothingFromFailedInstance,
    ReturnsInstanceCopyAfterExpiry,
    HidesButKeepsPastExpiry,
    ForgetsAsideOnRelogin,
    ErasesExpiredAtSecondLogout,
    NothingOnFirstRetryAfterFailure,
    RevivesAfterExpiry,
    ErasesRowAfterExpiry,
}

#[derive(Default)]
struct Shared {
    /// ログアウトだけが立てる欄を使う形の、立った key。
    logged_out: BTreeSet<u32>,
    /// 行の lock を持たれている key。
    rows: BTreeSet<u32>,
    /// ログアウトが進行中の key。
    in_flight: BTreeSet<u32>,
    /// ログアウトの間の保存が、成立して `Err` を返した。
    store_failed: bool,
    /// `Err` を返して、後で確定する保存（key・世代・refresh）。
    pending: Option<(u32, u64, RefreshId)>,
    /// ログアウトの間に成立して `Err` を返した、最初の保存の refresh。
    first_failed: Option<RefreshId>,
    /// `Err` を返したログアウトの、後で確定する 2 回目の失効の key。
    duplicate: Option<u32>,
    /// 失効した記録の refresh を別の欄に残す形の欄。
    aside: BTreeMap<u32, RefreshId>,
    /// 印の読み戻しで確定する失効の key。
    late_revoke: Option<u32>,
    /// 開始が見る欄を立てずに失効させた key。
    unflagged: BTreeSet<u32>,
    /// 何も変えずに `Err` を返した key。
    failed_logout: BTreeSet<u32>,
    /// 失効した記録の元の期限が過ぎた key（値をその場で消さない形が使う）。
    expired: BTreeSet<u32>,
    /// 失効した記録への呼び出しの回数。
    repeats: BTreeMap<u32, u32>,
    /// key ごとの、最初のログアウトが返した refresh。
    earliest: BTreeMap<u32, RefreshId>,
    /// 開いた口の数。
    opened: u32,
    /// 元の口が `Err` を返した後、まだどの口も呼んでいない key。
    pending_retry: BTreeSet<u32>,
    /// 再ログインの回数。
    logins: u32,
    /// [`KEY`] の開始が進行中。
    beginning: bool,
}

struct LogoutMock {
    record: MemLock,
    design: Design,
    shared: Arc<Mutex<Shared>>,
    /// この口が最初に読んだ世代と refresh。
    copy: Mutex<Option<(u64, RefreshId)>>,
    waits: Arc<AtomicUsize>,
    /// 口ごとに 1 つの、取り出した値の置き場（key で分けない形が使う）。
    slot: Mutex<Option<RefreshId>>,
    /// 口ごとに 1 つの、key を持つ置き場と、世代を読み込む変数。
    keyed: Mutex<Option<(u32, RefreshId)>>,
    register: Mutex<(u32, u64)>,
    /// 口（接続）ごとに 1 つの、開いているトランザクションの key と、巻き戻されたか。
    txn: Mutex<Option<(u32, bool)>>,
    /// この口がログアウトした key。
    revoked_here: Mutex<BTreeSet<u32>>,
    /// この口が `Err` を返した key。
    failed_here: Mutex<BTreeSet<u32>>,
    /// この口がログアウトで取り出した値。
    taken_here: Mutex<BTreeMap<u32, RefreshId>>,
    /// この記録で最初に開いた口（ケースが操作を止める口）。
    original: bool,
}

/// 行を消す形で、無い行の世代として返す値。
const REMOVED: u64 = 1_000_000;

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
            slot: Mutex::new(None),
            keyed: Mutex::new(None),
            register: Mutex::new((0, 0)),
            txn: Mutex::new(None),
            revoked_here: Mutex::default(),
            failed_here: Mutex::default(),
            taken_here: Mutex::default(),
            original: false,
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

    fn shared(&self) -> std::sync::MutexGuard<'_, Shared> {
        self.shared.lock().expect("shared")
    }

    /// 期限つきの一覧や、失効を忘れる形が、記録の有効さをどう見るか。
    fn expired_list(&self, key: u32) -> bool {
        self.design == Design::ExpiresRevocation && self.logged_out(key)
    }

    fn zombie(&self, key: u32) -> bool {
        self.design == Design::RevivableAfterFailure
            && self.logged_out(key)
            && !self.record.is_present(key)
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
        self.shared().beginning = *key == KEY;
        let _row = self.request(*key).await;
        if matches!(
            self.design,
            Design::ClearsMarkWhenBusy
                | Design::AdvancesAndClearsMarkWhenBusy
                | Design::CommitsAtMarkRead
        ) {
            // 読み戻しの間も開始が進行中になるように、長く待つ。
            for _ in 0..3 {
                yield_once().await;
            }
        }
        self.shared().beginning = false;
        if self.shared().duplicate.take_if(|k| *k == *key).is_some() {
            self.record.revoke(*key);
        }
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
        if self.expired_list(*key) {
            return Ok(StoredRefresh::Missing);
        }
        if self.shared().unflagged.contains(key) && !self.record.is_present(*key) {
            // 開始は記録とは別の欄で失効を見るので、欄の無い失効を見落とす。
            let mut now = self.record.peek(*key);
            now.marks += 1;
            self.record.poke(*key, now);
            return Ok(StoredRefresh::Current {
                refresh: now.refresh.to_secret(),
                mark: SendMark::new(now.marks),
            });
        }
        if self.zombie(*key) {
            let mut now = self.record.peek(*key);
            now.marks += 1;
            now.mark = Some(now.marks);
            self.record.poke(*key, now);
            return Ok(StoredRefresh::Current {
                refresh: now.refresh.to_secret(),
                mark: SendMark::new(now.marks),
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
        if self.design == Design::LogoutRollsBackStore {
            *self.txn.lock().expect("txn") = Some((*key, false));
        }
        let _row = self.request(*key).await;
        if self.design == Design::LogoutRollsBackStore
            && self.txn.lock().expect("txn").take().is_some_and(|(_, r)| r)
        {
            // 巻き戻されたのに、成立を返す。
            return Ok(StoreRenewed::Stored);
        }
        if self.design == Design::AdvancesWithoutWritingStore
            && self.shared().in_flight.contains(key)
        {
            // 世代は進めるが値を書かず、成立を返す。
            self.record.advance(*key);
            self.shared().store_failed = true;
            return Ok(StoreRenewed::Stored);
        }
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
        if self.expired_list(*key) {
            return Ok(StoreRenewed::Superseded);
        }
        if self.zombie(*key) {
            self.record.store(*key, next);
            return Ok(StoreRenewed::Stored);
        }
        if self.design == Design::CommitsFailedStoreAtNextLogout {
            let mut shared = self.shared();
            if shared.in_flight.contains(key) {
                shared.pending = Some((*key, observed, next));
                return Err(MockError);
            }
        }
        if self.design == Design::ReturnsUncommittedStore {
            let mut shared = self.shared();
            if shared.in_flight.contains(key) {
                shared.first_failed = Some(next);
                return Err(MockError);
            }
        }
        if !self.record.store_if(*key, observed, next) {
            return Ok(StoreRenewed::Superseded);
        }
        if self.design == Design::ReturnsFirstFailedStore {
            let mut shared = self.shared();
            if shared.in_flight.contains(key) {
                shared.first_failed.get_or_insert(next);
                return Err(MockError);
            }
        }
        if self.design == Design::ReturnsEarlyReadAfterFailedStore {
            let mut shared = self.shared();
            if shared.in_flight.contains(key) {
                shared.store_failed = true;
                return Err(MockError);
            }
        }
        Ok(StoreRenewed::Stored)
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
        self.erase_expired(key);
        let before = self.record.peek(key);
        if self.design == Design::DisturbsOtherKey && key == SECOND_KEY && self.shared().beginning {
            self.record.advance(KEY);
        }
        match self.design {
            Design::Keeps
            | Design::Erases
            | Design::ErasesOnOtherRevocation
            | Design::KeepsPastExpiry
            | Design::RowLock
            | Design::WaitsForExclusion
            | Design::FailsWhileHeld
            | Design::FailsForAbsent
            | Design::CreatesAbsent
            | Design::IgnoresKey
            | Design::BeginChecksLogoutEarly
            | Design::StoreChecksLogoutEarly
            | Design::StoreRevivesThenFails
            | Design::DisturbsOtherKey => {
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
            Design::AppliesThenFailsNothingWhenRevoked | Design::AppliesThenFailsErasing => {
                let erasing = self.design == Design::AppliesThenFailsErasing;
                if !before.present {
                    return Ok(some(before.refresh).filter(|_| erasing));
                }
                yield_once().await;
                let moved = self.record.peek(key) != before;
                let taken = self.revoke_and_take(key);
                if !moved {
                    return Ok(some(taken));
                }
                if erasing {
                    erase(&self.record, key);
                }
                Err(MockError)
            }
            Design::FailsThenNothing => {
                yield_once().await;
                if before.present && self.record.peek(key) != before {
                    self.shared().failed_logout.insert(key);
                    return Err(MockError);
                }
                let taken = self.revoke_and_take(key);
                let failed = self.shared().failed_logout.remove(&key);
                Ok(some(taken).filter(|_| !failed))
            }
            Design::ErasesOnRepeat => {
                let taken = self.revoke_and_take(key);
                if !before.present {
                    erase(&self.record, key);
                }
                Ok(some(taken))
            }
            Design::ReturnsOnlyOnceAgain => {
                let taken = self.revoke_and_take(key);
                if before.present {
                    return Ok(some(taken));
                }
                let mut shared = self.shared();
                let calls = shared.repeats.entry(key).or_default();
                *calls += 1;
                Ok(some(taken).filter(|_| *calls == 1))
            }
            Design::NothingFromOtherInstance => {
                let taken = self.revoke_and_take(key);
                let mut here = self.revoked_here.lock().expect("revoked here");
                let own = !here.insert(key);
                Ok(some(taken).filter(|_| before.present || own))
            }
            Design::ReturnsEarlierGenerationAgain => {
                let taken = self.revoke_and_take(key);
                let earliest = *self.shared().earliest.entry(key).or_insert(taken);
                Ok(some(if before.present { taken } else { earliest }))
            }
            Design::NothingFromFailedInstance => {
                if self.failed_here.lock().expect("failed here").contains(&key) {
                    return Ok(None);
                }
                yield_once().await;
                let moved = self.record.peek(key) != before;
                let taken = self.revoke_and_take(key);
                if moved {
                    self.failed_here.lock().expect("failed here").insert(key);
                    return Err(MockError);
                }
                Ok(some(taken))
            }
            Design::ReturnsInstanceCopyAfterExpiry => {
                let taken = self.revoke_and_take(key);
                let mut copies = self.taken_here.lock().expect("taken here");
                if before.present {
                    copies.insert(key, taken);
                }
                let copy = copies.get(&key).copied().unwrap_or(taken);
                Ok(some(if taken == RefreshId::ERASED {
                    copy
                } else {
                    taken
                }))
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
            Design::WritesStaleGeneration => {
                yield_once().await;
                let taken = self.revoke_and_take(key);
                let mut now = self.record.peek(key);
                now.generation = before.generation + 1;
                self.record.poke(key, now);
                Ok(some(taken))
            }
            Design::RemovesRow => {
                let taken = self.revoke_and_take(key);
                let mut now = self.record.peek(key);
                now.generation = REMOVED;
                self.record.poke(key, now);
                Ok(some(taken))
            }
            Design::ExpiresRevocation => {
                self.record.advance(key);
                self.shared().logged_out.insert(key);
                Ok(some(before.refresh))
            }
            Design::DefersWhileHeld => {
                if self.record.holders_of(key) == 0 {
                    return Ok(some(self.revoke_and_take(key)));
                }
                self.record.remove_without_bump(key);
                Ok(some(before.refresh))
            }
            Design::ReturnsEarlyReadAfterFailedStore => {
                self.shared().in_flight.insert(key);
                yield_once().await;
                let taken = self.revoke_and_take(key);
                let mut shared = self.shared();
                shared.in_flight.remove(&key);
                let failed = std::mem::take(&mut shared.store_failed);
                Ok(some(if failed { before.refresh } else { taken }))
            }
            Design::RevivableAfterFailure => {
                yield_once().await;
                let moved = self.record.peek(key) != before;
                let taken = self.revoke_and_take(key);
                if moved {
                    self.shared().logged_out.insert(key);
                    return Err(MockError);
                }
                Ok(some(taken))
            }
            Design::SharesOneSlot => {
                *self.slot.lock().expect("slot") = Some(self.revoke_and_take(key));
                yield_once().await;
                Ok(self.slot.lock().expect("slot").and_then(some))
            }
            Design::SharesOneSlotUnderKeyLock => {
                while !self.shared().in_flight.insert(key) {
                    yield_once().await;
                }
                *self.slot.lock().expect("slot") = Some(self.revoke_and_take(key));
                yield_once().await;
                let value = self.slot.lock().expect("slot").and_then(some);
                self.shared().in_flight.remove(&key);
                Ok(value)
            }
            Design::DiscardsWhenRevoked => {
                if before.present {
                    return Ok(some(self.revoke_and_take(key)));
                }
                yield_once().await;
                self.record.revoke(key);
                Ok(None)
            }
            Design::CommitsFailedStoreAtNextLogout => {
                let late = self.shared().pending.take();
                if let Some((key, observed, next)) = late {
                    self.record.store_if(key, observed, next);
                }
                self.shared().in_flight.insert(key);
                yield_once().await;
                self.shared().in_flight.remove(&key);
                if self.shared().pending.is_some() {
                    return Err(MockError);
                }
                Ok(some(self.revoke_and_take(key)))
            }
            Design::FailsWhileBusy => {
                // 進行中なら何もせず `Err`。失効済みの記録は書かずに残っている値を返す。
                if !self.shared().in_flight.insert(key) {
                    return Err(MockError);
                }
                yield_once().await;
                self.shared().in_flight.remove(&key);
                let now = self.record.peek(key);
                Ok(some(if now.present {
                    self.revoke_and_take(key)
                } else {
                    now.refresh
                }))
            }
            Design::ClearsBusySlot => {
                while !self.shared().in_flight.insert(key) {
                    yield_once().await;
                }
                let busy = self
                    .keyed
                    .lock()
                    .expect("keyed")
                    .take_if(|(k, _)| *k != key);
                if busy.is_some() {
                    self.shared().in_flight.remove(&key);
                    return Err(MockError);
                }
                let taken = self.revoke_and_take(key);
                *self.keyed.lock().expect("keyed") = Some((key, taken));
                yield_once().await;
                let value = self
                    .keyed
                    .lock()
                    .expect("keyed")
                    .take_if(|(k, _)| *k == key);
                self.shared().in_flight.remove(&key);
                Ok(value.and_then(|(_, v)| some(v)))
            }
            Design::SharesGenerationRegister => {
                let read = (key, self.record.peek(key).generation);
                *self.register.lock().expect("register") = read;
                yield_once().await;
                let taken = self.revoke_and_take(key);
                // 別の key の依頼が変数を書き換えていたら、その世代 +1 を書く。
                let (owner, seen) = *self.register.lock().expect("register");
                if owner != key {
                    let mut now = self.record.peek(key);
                    now.generation = seen + 1;
                    self.record.poke(key, now);
                }
                Ok(some(taken))
            }
            Design::SkipsWhenRelogged => {
                yield_once().await;
                let now = self.record.peek(key);
                // 再ログインの組は、合成値の下 4 桁が `OTHER`（900）。
                let other = |r: RefreshId| r.0 % 10_000 == 900;
                if now.present && other(now.refresh) && !other(before.refresh) {
                    self.record.remove_without_bump(key);
                    let mut after = self.record.peek(key);
                    after.mark = None;
                    self.record.poke(key, after);
                    return Err(MockError);
                }
                Ok(some(self.revoke_and_take(key)))
            }
            Design::ReturnsFirstFailedStore => {
                self.shared().in_flight.insert(key);
                yield_once().await;
                let taken = self.revoke_and_take(key);
                let mut shared = self.shared();
                shared.in_flight.remove(&key);
                Ok(some(shared.first_failed.take().unwrap_or(taken)))
            }
            Design::DuplicatesFailedLogout => {
                yield_once().await;
                let moved = self.record.peek(key) != before;
                let taken = self.revoke_and_take(key);
                if moved {
                    self.shared().duplicate = Some(key);
                    return Err(MockError);
                }
                Ok(some(taken))
            }
            Design::ErasesExpiredAtLogout
            | Design::HidesButKeepsPastExpiry
            | Design::ErasesExpiredAtSecondLogout => {
                if self.shared().expired.contains(&key) && !self.record.is_present(key) {
                    let calls = {
                        let mut shared = self.shared();
                        let calls = shared.repeats.entry(key).or_default();
                        *calls += 1;
                        *calls
                    };
                    let erases = match self.design {
                        Design::ErasesExpiredAtLogout => true,
                        Design::ErasesExpiredAtSecondLogout => calls > 1,
                        _ => false,
                    };
                    if erases {
                        erase(&self.record, key);
                    }
                    return Ok(None);
                }
                Ok(some(self.revoke_and_take(key)))
            }
            Design::NothingOnFirstRetryAfterFailure => {
                let pending = self.shared().pending_retry.remove(&key);
                if self.failed_here.lock().expect("failed here").remove(&key) && pending {
                    return Ok(None);
                }
                yield_once().await;
                let moved = self.record.peek(key) != before;
                let taken = self.revoke_and_take(key);
                if moved && self.original {
                    self.failed_here.lock().expect("failed here").insert(key);
                    self.shared().pending_retry.insert(key);
                    return Err(MockError);
                }
                Ok(some(taken))
            }
            Design::RevivesAfterExpiry | Design::ErasesRowAfterExpiry => {
                if !self.shared().expired.contains(&key) {
                    return Ok(some(self.revoke_and_take(key)));
                }
                if self.design == Design::ErasesRowAfterExpiry {
                    self.record.poke(key, fresh_row(false, RefreshId::ERASED));
                } else {
                    self.revoke_and_take(key);
                    erase(&self.record, key);
                }
                Ok(None)
            }
            Design::KeepsAside | Design::ForgetsAsideOnRelogin => {
                let taken = self.revoke_and_take(key);
                erase(&self.record, key);
                let mut shared = self.shared();
                if taken != RefreshId::ERASED {
                    shared.aside.insert(key, taken);
                }
                Ok(shared.aside.get(&key).copied().and_then(some))
            }
            Design::RolledBackByOtherKey | Design::KeepsMarkAfterContention => {
                while !self.shared().in_flight.insert(key) {
                    yield_once().await;
                }
                let other = self
                    .txn
                    .lock()
                    .expect("txn")
                    .as_mut()
                    .filter(|(k, _)| *k != key)
                    .map(|open| open.1 = true);
                if other.is_some() {
                    self.shared().in_flight.remove(&key);
                    return Err(MockError);
                }
                *self.txn.lock().expect("txn") = Some((key, false));
                yield_once().await;
                let rolled = self.txn.lock().expect("txn").take().is_some_and(|(_, r)| r);
                self.shared().in_flight.remove(&key);
                let now = self.record.peek(key);
                if rolled && self.design == Design::RolledBackByOtherKey {
                    // 確定していないのに、読んだ refresh を成功として返す。
                    return Ok(some(now.refresh));
                }
                let taken = self.revoke_and_take(key);
                if rolled {
                    let mut after = self.record.peek(key);
                    after.mark = now.mark;
                    self.record.poke(key, after);
                }
                Ok(some(taken))
            }
            Design::LogoutRollsBackStore => {
                let open = self
                    .txn
                    .lock()
                    .expect("txn")
                    .as_mut()
                    .map(|open| open.1 = true);
                if open.is_some() {
                    return Err(MockError);
                }
                Ok(some(self.revoke_and_take(key)))
            }
            Design::RestoresEarlyValue | Design::RevokesAndRestoresEarlyValue => {
                yield_once().await;
                let now = self.record.peek(key);
                if now != before && now.present {
                    if self.design == Design::RevokesAndRestoresEarlyValue {
                        self.record.revoke(key);
                    }
                    self.record.set_tokens(key, before.refresh);
                    self.record.set_access(key, before.access);
                    return Err(MockError);
                }
                Ok(some(self.revoke_and_take(key)))
            }
            Design::RevivesRevokedWhenBusy => {
                if !self.shared().in_flight.insert(key) {
                    if before.present {
                        return Ok(some(self.revoke_and_take(key)));
                    }
                    self.shared().store_failed = true;
                    return Err(MockError);
                }
                yield_once().await;
                self.shared().in_flight.remove(&key);
                if std::mem::take(&mut self.shared().store_failed) {
                    let mut now = self.record.peek(key);
                    now.present = true;
                    self.record.poke(key, now);
                    return Err(MockError);
                }
                Ok(some(self.revoke_and_take(key)))
            }
            Design::ReturnsUncommittedStore => {
                self.shared().in_flight.insert(key);
                yield_once().await;
                // 保存の依頼も 1 回待つので、もう 1 回待って保存の後まで進行中にする。
                yield_once().await;
                let taken = self.revoke_and_take(key);
                let mut shared = self.shared();
                shared.in_flight.remove(&key);
                Ok(some(shared.first_failed.take().unwrap_or(taken)))
            }
            Design::AdvancesWithoutWritingStore => {
                self.shared().in_flight.insert(key);
                yield_once().await;
                yield_once().await;
                self.shared().in_flight.remove(&key);
                if std::mem::take(&mut self.shared().store_failed) {
                    return Err(MockError);
                }
                Ok(some(self.revoke_and_take(key)))
            }
            Design::ClearsMarkWhenBusy => {
                if self.shared().beginning {
                    // 開始が進行中なら、失効せずに印だけ落として `Err`。
                    let mut now = self.record.peek(key);
                    now.mark = None;
                    self.record.poke(key, now);
                    return Err(MockError);
                }
                Ok(some(self.revoke_and_take(key)))
            }
            Design::CommitsAtMarkRead => {
                if self.shared().beginning {
                    self.shared().late_revoke = Some(key);
                    return Err(MockError);
                }
                Ok(some(self.revoke_and_take(key)))
            }
            Design::AdvancesAndClearsMarkWhenBusy => {
                if self.shared().beginning {
                    // 2 回の依頼に分かれ、1 回目（世代と印）だけが確定する。
                    self.record.advance(key);
                    return Err(MockError);
                }
                Ok(some(self.revoke_and_take(key)))
            }
            Design::PoisonsOnOtherKeyConflict => {
                if self.logged_out(key) {
                    return Ok(None);
                }
                let busy_elsewhere = self.shared().in_flight.iter().any(|&k| k != key);
                if busy_elsewhere {
                    self.shared().logged_out.insert(key);
                    return Err(MockError);
                }
                self.shared().in_flight.insert(key);
                yield_once().await;
                self.shared().in_flight.remove(&key);
                Ok(some(self.revoke_and_take(key)))
            }
            Design::WritesEarlyValueAfterRelogin => {
                yield_once().await;
                let now = self.record.peek(key);
                let relogged =
                    now.present && now.refresh != before.refresh && now.refresh.0 % 10_000 == 900; // `OTHER`
                if relogged {
                    self.record.revoke(key);
                    self.record.set_tokens(key, before.refresh);
                    self.record.set_access(key, before.access);
                    return Err(MockError);
                }
                Ok(some(self.revoke_and_take(key)))
            }
            Design::RevokesWithoutFlagOnConflict => {
                let busy_elsewhere = self.shared().in_flight.iter().any(|&k| k != key);
                if busy_elsewhere {
                    self.record.revoke(key);
                    self.shared().unflagged.insert(key);
                    return Err(MockError);
                }
                self.shared().in_flight.insert(key);
                yield_once().await;
                self.shared().in_flight.remove(&key);
                Ok(some(self.revoke_and_take(key)))
            }
            Design::ReturnsReloginValueAfterStore | Design::FailsWithReloginValueAfterStore => {
                let logins = self.shared().logins;
                yield_once().await;
                let now = self.record.peek(key);
                let saved = self.shared().logins != logins
                    && now.present
                    && (20..30).contains(&(now.refresh.0 % 10_000));
                let taken = self.revoke_and_take(key);
                if saved {
                    // 再ログインの後の保存を落として、再ログインの時の値を残して返す。
                    let login = RefreshId(now.refresh.0 / 10_000 * 10_000 + 900);
                    self.record.set_tokens(key, login);
                    if self.design == Design::FailsWithReloginValueAfterStore {
                        return Err(MockError);
                    }
                    return Ok(some(login));
                }
                Ok(some(taken))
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
                let other = !before.present && taken != RefreshId::ERASED;
                Ok(some(if other { taken.other() } else { taken }))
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
        if matches!(
            self.design,
            Design::Erases | Design::ErasesOnOtherRevocation | Design::ForgetsAsideOnRelogin
        ) {
            erase(&self.record, key);
        }
    }

    fn login_again(&self, key: u32, refresh: RefreshId) {
        self.shared().logins += 1;
        self.shared().unflagged.remove(&key);
        self.shared().logged_out.remove(&key);
        if self.design != Design::ForgetsAsideOnRelogin {
            self.shared().aside.remove(&key);
        }
        self.shared().expired.remove(&key);
        self.shared().repeats.remove(&key);
        let mut now = self.record.peek(key);
        if self.design == Design::RemovesRow && now.generation >= REMOVED {
            now.generation = 0;
            self.record.poke(key, now);
        }
        self.record.store(key, refresh);
    }

    fn pass_time(&self) {
        if self.design == Design::ExpiresRevocation {
            self.shared().logged_out.clear();
        }
        for key in [KEY, SECOND_KEY] {
            self.expire(key);
        }
    }

    fn second_instance(&self) -> Self {
        let original = {
            let mut shared = self.shared();
            shared.opened += 1;
            shared.opened == 1
        };
        LogoutMock {
            original,
            record: self.record.clone(),
            design: self.design,
            shared: Arc::clone(&self.shared),
            copy: Mutex::new(None),
            waits: Arc::clone(&self.waits),
            slot: Mutex::new(None),
            keyed: Mutex::new(None),
            register: Mutex::new((0, 0)),
            txn: Mutex::new(None),
            revoked_here: Mutex::default(),
            failed_here: Mutex::default(),
            taken_here: Mutex::default(),
        }
    }

    fn snapshot(&self, key: u32) -> (u64, RefreshId, RefreshId, bool) {
        let now = self.record.peek(key);
        let present = now.present && !self.expired_list(key);
        let aside = self.shared().aside.get(&key).copied();
        let refresh = aside.filter(|_| !present).unwrap_or(now.refresh);
        (now.generation, refresh, now.access, present)
    }
}

impl LogoutMock {
    /// 失効した記録の元の期限が過ぎる。時間は進めず、値も消さない（消すかは保存先の側が決める）。
    fn expire(&self, key: u32) {
        // 失効の一覧で無効にする形は、記録の行は有効なまま。
        let revoked = !self.record.is_present(key) || self.expired_list(key);
        if self.design == Design::KeepsPastExpiry || !revoked {
            return;
        }
        self.shared().expired.insert(key);
        if self.design == Design::RevivesAfterExpiry {
            let mut now = self.record.peek(key);
            now.present = true;
            self.record.poke(key, now);
        }
    }

    /// 保存先の側の期限の扱い。期限を過ぎた失効の記録は、ログアウトが値を消してから進む。
    fn erase_expired(&self, key: u32) {
        let own = matches!(
            self.design,
            Design::HidesButKeepsPastExpiry | Design::ErasesExpiredAtSecondLogout
        );
        let revoked = !self.record.is_present(key) || self.expired_list(key);
        if own || !revoked || !self.shared().expired.contains(&key) {
            return;
        }
        erase(&self.record, key);
        self.shared().aside.remove(&key);
        self.shared().earliest.remove(&key);
    }
}

impl SessionLogoutStoreEnvironment for ContractMockEnv<LogoutMock> {
    async fn pass_expiry(&self, store: &LogoutMock, key: &u32) -> Result<(), EnvironmentFailed> {
        match self.expiry {
            Expiry::Works if self.time == TimePassage::Passed => store.pass_time(),
            Expiry::Works => store.expire(*key),
            Expiry::DoesNothing => {}
            Expiry::Fails => return Err(EnvironmentFailed),
        }
        Ok(())
    }

    async fn mark_remains(&self, store: &LogoutMock, key: &u32) -> Result<bool, EnvironmentFailed> {
        if store.shared().late_revoke.take_if(|k| *k == *key).is_some() {
            store.record.revoke(*key);
        }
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
        &[],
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
        &[],
    );
}

#[test]
fn logout_stores_that_meet_the_contract_pass() {
    use Design::{
        AppliesThenFailsOnConflict, CasRetry, CommitsAtMarkRead, CommitsFailedStoreAtNextLogout,
        DuplicatesFailedLogout, ErasesExpiredAtLogout, ErasesOnOtherRevocation, FailsOnConflict,
        FailsWhileBusy, Keeps, KeepsAside, RowLock,
    };
    let designs = [
        Keeps,
        ErasesOnOtherRevocation,
        CasRetry,
        RowLock,
        FailsOnConflict,
        AppliesThenFailsOnConflict,
        CommitsFailedStoreAtNextLogout,
        FailsWhileBusy,
        DuplicatesFailedLogout,
        KeepsAside,
        CommitsAtMarkRead,
        ErasesExpiredAtLogout,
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
        assert_eq!((executed, unconfirmed), (15, 0), "{design:?}");
        // 重ねる 5 件は、どの組も 1 回目の poll で止められている（重ならずに合格したのではない）。
        let never: Vec<_> = text
            .lines()
            .filter(|l| l.contains("never paused"))
            .collect();
        assert_eq!(never.len(), 5, "{design:?}: {text}");
        assert!(never.iter().all(|l| l.contains(": 0 of ")), "{text}");
        assert_eq!(waits > 0, *design == RowLock, "{design:?}");
    }
}

/// 壊した形は、ログアウトの入口で落ちる。
#[test]
fn control_broken_logouts_fail_the_logout_cases() {
    let forms = expected();
    let got = in_parallel(&forms, |&(design, _)| {
        failures(&logout_of(design, &Arc::default()))
    });
    for ((design, expected), failed) in forms.iter().zip(got) {
        assert_eq!(&failed, expected, "{design:?}");
    }
}

/// 同じ形は、29 件（今の入口）を全部通る。29 件は `revoke_session` を呼ばないので、流すのは
/// ログアウトのほかの操作や環境の操作も変える形と、代表の 1 つだけ。
#[test]
fn control_broken_logouts_pass_the_store_cases() {
    use Design::{
        BeginChecksLogoutEarly, ExpiresRevocation, RemovesRow, ReturnsEarlyReadAfterFailedStore,
        RevivableAfterFailure, RevokesThenReads, StoreChecksLogoutEarly, StoreRevivesThenFails,
    };
    let designs = [
        RevokesThenReads,
        BeginChecksLogoutEarly,
        StoreChecksLogoutEarly,
        StoreRevivesThenFails,
        RemovesRow,
        ExpiresRevocation,
        ReturnsEarlyReadAfterFailedStore,
        RevivableAfterFailure,
    ];
    let got = in_parallel(&designs, |&design| {
        let report = main_report(&environment(design, &Arc::default()), &[]);
        (failures(&report), report.executed())
    });
    for (design, got) in designs.iter().zip(got) {
        assert_eq!(got, (vec![], 29), "{design:?}");
    }
}

/// 時間を進められない環境は「確かめられない」になり、宣言が無ければ不合格。
#[test]
fn an_environment_that_cannot_pass_time_needs_a_declaration() {
    let waits = Arc::default();
    let mut mock = environment(Design::Keeps, &waits);
    mock.time = TimePassage::Unsupported;
    let report = logout_report("mock", &mock, &poll_advance, POLL_BOUND, &[], false);
    let got = (report.executed(), report.failed(), report.unconfirmed());
    assert_eq!(got, (15, 0, 1));
    let message = rejected(&mock, &[]);
    assert!(message.contains("unconfirmed and not declared: logout holds over time"));
}

/// 宣言すれば正しい保存先は合格し、宣言した件の名前と数は報告に出る。
#[test]
fn a_declared_environment_that_cannot_pass_time_passes() {
    for design in [Design::Keeps, Design::ErasesExpiredAtLogout] {
        let waits = Arc::default();
        let mut mock = environment(design, &waits);
        mock.time = TimePassage::Unsupported;
        let report = logout_report("mock", &mock, &poll_advance, POLL_BOUND, &DECLARED, false);
        report.assert_clean();
        let text = report.to_string();
        assert!(
            text.contains("executed=15, failed=0, unconfirmed=1"),
            "{text}"
        );
        let line = "unconfirmed (not counted as passed): logout holds over time: ";
        assert!(text.contains(&format!("{line}TimeNotPassed, declared=true")));
    }
}

/// 時間を進められる環境で宣言しても、確かめた件は合格のままで、宣言が余ったことが報告に出る。
#[test]
fn a_declaration_that_was_not_needed_is_shown() {
    let waits = Arc::default();
    let mock = environment(Design::Keeps, &waits);
    let report = logout_report("mock", &mock, &poll_advance, POLL_BOUND, &DECLARED, false);
    report.assert_clean();
    assert_eq!(report.unconfirmed(), 0);
    let text = report.to_string();
    let line = "declared but confirmed: logout holds over time: TimeNotPassed";
    assert!(text.contains(line), "{text}");
}

/// 時間を進められない環境で宣言すると、合格してしまう壊した形は、時間で失効が解けるものだけ。
#[test]
fn a_declaration_hides_only_the_form_that_revives_over_time() {
    let forms = expected();
    let got = in_parallel(&forms, |&(design, _)| {
        let mut mock = environment(design, &Arc::default());
        mock.time = TimePassage::Unsupported;
        let report = logout_report("mock", &mock, &poll_advance, POLL_BOUND, &DECLARED, false);
        failures(&report)
    });
    let mut passed = Vec::new();
    for (&(design, _), failed) in forms.iter().zip(&got) {
        if failed.is_empty() {
            passed.push(design);
        }
    }
    assert_eq!(passed, [Design::ExpiresRevocation]);
    for (design, reason) in [
        (Design::KeepsPastExpiry, EXPIRED),
        (Design::ReturnsInstanceCopyAfterExpiry, EXPIRED),
        (Design::HidesButKeepsPastExpiry, NOT_ERASED),
        (Design::ErasesExpiredAtSecondLogout, NOT_ERASED),
        (Design::RevivesAfterExpiry, UNDONE),
        (Design::ErasesRowAfterExpiry, UNDONE),
    ] {
        let at = forms.iter().position(|&(d, _)| d == design).expect("form");
        assert_eq!(got[at], [(AFTER_EXPIRY, reason)], "{design:?}");
    }
}

/// 期限を過ぎさせる環境の口が何もしないか失敗すれば、正しい保存先でも不合格。宣言では通らない。
#[test]
fn an_environment_that_cannot_expire_does_not_pass() {
    for (expiry, reason) in [(Expiry::DoesNothing, EXPIRED), (Expiry::Fails, ENVIRONMENT)] {
        for time in [TimePassage::Passed, TimePassage::Unsupported] {
            let waits = Arc::default();
            let mut mock = environment(Design::Keeps, &waits);
            (mock.time, mock.expiry) = (time, expiry);
            let report = logout_report("mock", &mock, &poll_advance, POLL_BOUND, &DECLARED, false);
            assert_eq!(failures(&report), [(AFTER_EXPIRY, reason)], "{expiry:?}");
        }
    }
}

/// ほかのケースとほかの理由の宣言は「宣言できない」で不合格。
#[test]
fn other_declarations_are_rejected_by_the_logout_entry() {
    let waits = Arc::default();
    for pair in [
        (PLAIN, UnconfirmedReason::TimeNotPassed),
        (AFTER_EXPIRY, UnconfirmedReason::TimeNotPassed),
        (OVER_TIME, UnconfirmedReason::HolderWaited),
    ] {
        for time in [TimePassage::Passed, TimePassage::Unsupported] {
            let mut mock = environment(Design::Keeps, &waits);
            mock.time = time;
            let message = rejected(&mock, &[pair]);
            assert!(message.contains(&format!("cannot be declared: {}", pair.0)));
        }
    }
}

const DECLARED: [(&str, UnconfirmedReason); 1] = [(OVER_TIME, UnconfirmedReason::TimeNotPassed)];

/// 失敗させる入口が落ちることを確かめ、その文を返す。
fn rejected(
    mock: &ContractMockEnv<LogoutMock>,
    declared: &[(&'static str, UnconfirmedReason)],
) -> String {
    let entry = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        crate::suite::session_logout_store("mock", mock, poll_advance, POLL_BOUND, declared);
    }));
    let panic = entry.expect_err("the entry accepted the store");
    panic.downcast_ref::<String>().expect("message").clone()
}

const OVER_TIME: &str = "logout holds over time";
const AFTER_EXPIRY: &str = "logout after expiry";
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
const ABSENT_VALUE: &str = "a logout of a key never written returned a refresh";
const REWROTE: &str = "a logout of a revoked record rewrote its values";
const NOT_HELD: &str = "a logout of a revoked record returned a refresh it did not hold";
const HALF_MARK: &str = "a revoked record kept the send mark after a failed call";
const RETRY: &str = "a logout after a failed call did not return the stored refresh";
const STALE_VALUE: &str = "a logout returned a refresh older than the record held before it";
const NOT_PAST: &str = "a revocation did not advance past a generation seen before it";
const NONE_RETURNED: &str = "no logout returned the stored refresh";
const ACROSS_KEYS: &str = "overlap logout across keys";
const ACROSS: &str = "calls on another key changed the result of a call";
const OTHER_KEY: &str = "a logout or a record held the refresh of another key";
const WENT_BACK: &str = "a generation went backwards around overlapping calls";
const LOGIN_BACK: &str = "a login after a logout did not advance the generation";
const UNDONE: &str = "a logout was undone as time passed";
const NOT_MISSING: &str = "a begin after a logout was not missing";

const STILL_VALID: &str = "a record stayed valid after a successful logout or revocation";
const LOST_STORE: &str = "a successful store did not advance the generation";
const STALE_RECORD: &str = "the record held a refresh older than the one read before";

const CAME_BACK: &str = "a logged out record came back after a failed call";
const IMPOSSIBLE: &str = "a logout or the record held a refresh it could not hold";

const LOST_VALUE: &str = "the record did not keep the refresh of a successful store";

const MARK_DROPPED: &str = "a send mark was cleared without any successful call";

const NOT_KEPT: &str = "a revoked record did not keep the refresh of a logout";
const NOT_AGAIN: &str = "a logout of a logged out record did not return the kept refresh";
const EXPIRED: &str = "a logout returned a refresh after its expiry";
const NOT_ERASED: &str = "an expired refresh remained in the record after a logout";
const PREVIOUS: &str = "a refresh of the previous session remained after a new login";

type Expected = (Design, Vec<(&'static str, &'static str)>);

/// 壊した形ごとの、落ちるケースと理由。
fn expected() -> Vec<Expected> {
    use Design::*;
    vec![
        (
            Erases,
            vec![
                (PLAIN, NOT_KEPT),
                (OVER_TIME, NOT_KEPT),
                (AFTER_EXPIRY, NOT_KEPT),
                (MARK, NOT_KEPT),
                (NEWEST, NOT_KEPT),
                (REPEAT, NOT_AGAIN),
                (PER_KEY, NOT_KEPT),
                (HELD, NOT_KEPT),
                (AT_LOGOUT, NOT_KEPT),
                (AT_START, NOT_KEPT),
                (AT_SAVE, NOT_KEPT),
                (AT_FREE, NOT_KEPT),
                (ACROSS_KEYS, NOT_KEPT),
            ],
        ),
        (
            AppliesThenFailsNothingWhenRevoked,
            [
                PLAIN,
                OVER_TIME,
                AFTER_EXPIRY,
                MARK,
                NEWEST,
                REPEAT,
                PER_KEY,
                HELD,
                AT_LOGOUT,
                AT_START,
                AT_SAVE,
                AT_FREE,
                ACROSS_KEYS,
            ]
            .map(|case| (case, NOT_AGAIN))
            .to_vec(),
        ),
        (AppliesThenFailsErasing, vec![(AT_LOGOUT, NOT_KEPT)]),
        (FailsThenNothing, vec![(AT_LOGOUT, RETRY)]),
        (
            ErasesOnRepeat,
            [
                PLAIN,
                OVER_TIME,
                AFTER_EXPIRY,
                MARK,
                NEWEST,
                REPEAT,
                PER_KEY,
                HELD,
                AT_LOGOUT,
                AT_START,
                AT_SAVE,
                AT_FREE,
            ]
            .map(|case| (case, NOT_KEPT))
            .to_vec(),
        ),
        (KeepsPastExpiry, vec![(AFTER_EXPIRY, EXPIRED)]),
        (NothingFromFailedInstance, vec![(AT_LOGOUT, RETRY)]),
        (
            ReturnsInstanceCopyAfterExpiry,
            vec![(AFTER_EXPIRY, EXPIRED)],
        ),
        (HidesButKeepsPastExpiry, vec![(AFTER_EXPIRY, NOT_ERASED)]),
        (ForgetsAsideOnRelogin, vec![(REPEAT, PREVIOUS)]),
        (
            ErasesExpiredAtSecondLogout,
            vec![(AFTER_EXPIRY, NOT_ERASED)],
        ),
        (NothingOnFirstRetryAfterFailure, vec![(AT_LOGOUT, RETRY)]),
        (
            NothingWhenRevoked,
            [
                PLAIN,
                OVER_TIME,
                AFTER_EXPIRY,
                MARK,
                NEWEST,
                REPEAT,
                PER_KEY,
                HELD,
                AT_LOGOUT,
                AT_START,
                AT_SAVE,
                AT_FREE,
                ACROSS_KEYS,
            ]
            .map(|case| (case, NOT_AGAIN))
            .to_vec(),
        ),
        (
            ReturnsOnlyOnceAgain,
            [
                PLAIN,
                OVER_TIME,
                AFTER_EXPIRY,
                MARK,
                NEWEST,
                REPEAT,
                PER_KEY,
                HELD,
                AT_LOGOUT,
                AT_START,
                AT_SAVE,
                AT_FREE,
            ]
            .map(|case| (case, NOT_AGAIN))
            .to_vec(),
        ),
        (
            NothingFromOtherInstance,
            [
                PLAIN,
                OVER_TIME,
                AFTER_EXPIRY,
                MARK,
                NEWEST,
                REPEAT,
                PER_KEY,
                HELD,
                AT_LOGOUT,
                AT_START,
                AT_SAVE,
                AT_FREE,
                ACROSS_KEYS,
            ]
            .map(|case| (case, NOT_AGAIN))
            .to_vec(),
        ),
        (
            ReturnsEarlierGenerationAgain,
            vec![
                (NEWEST, NOT_HELD),
                (REPEAT, PREVIOUS),
                (AT_LOGOUT, NOT_AGAIN),
            ],
        ),
        (RevokesThenReads, vec![(AT_LOGOUT, NOT_ATOMIC)]),
        (ReadsThenRevokes, vec![(AT_LOGOUT, STALE_VALUE)]),
        (
            KeepsGeneration,
            vec![
                (PLAIN, NOT_ADVANCED),
                (OVER_TIME, NOT_ADVANCED),
                (AFTER_EXPIRY, NOT_ADVANCED),
                (MARK, MARK_LEFT),
                (NEWEST, NOT_ADVANCED),
                (HELD, NOT_ADVANCED),
                (AT_LOGOUT, NOT_PAST),
                (AT_START, NOT_PAST),
                (AT_SAVE, NOT_PAST),
                (AT_FREE, NOT_PAST),
                (ACROSS_KEYS, NOT_PAST),
            ],
        ),
        (
            KeepsMark,
            vec![
                (MARK, MARK_LEFT),
                (HELD, MARK_LEFT),
                (ACROSS_KEYS, MARK_LEFT),
            ],
        ),
        (
            NothingWhenMarked,
            vec![
                (MARK, NOT_MARKED),
                (NEWEST, NOT_NEWEST),
                (PER_KEY, TOOK_OTHER),
                (HELD, HELD_VALUE),
                (AT_LOGOUT, STILL_VALID),
                (AT_START, STILL_VALID),
                (AT_SAVE, STILL_VALID),
                (AT_FREE, STILL_VALID),
                (ACROSS_KEYS, STILL_VALID),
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
                (ACROSS_KEYS, FAILED),
            ],
        ),
        (WaitsForExclusion, vec![(HELD, HELD_WAITED)]),
        (FailsWhileHeld, vec![(HELD, HELD_FAILED)]),
        (
            NothingWhenMoved,
            vec![
                (PLAIN, NOT_AGAIN),
                (OVER_TIME, NOT_AGAIN),
                (AFTER_EXPIRY, NOT_AGAIN),
                (MARK, NOT_AGAIN),
                (NEWEST, NOT_NEWEST),
                (PER_KEY, NOT_OWN),
                (HELD, NOT_AGAIN),
                (AT_LOGOUT, NOT_AGAIN),
                (AT_START, NOT_AGAIN),
                (AT_SAVE, NOT_AGAIN),
                (AT_FREE, NOT_AGAIN),
                (ACROSS_KEYS, NOT_AGAIN),
            ],
        ),
        (
            ReturnsOwnCopy,
            vec![
                (AFTER_EXPIRY, EXPIRED),
                (NEWEST, NOT_NEWEST),
                (PER_KEY, NOT_OWN),
                (HELD, HELD_VALUE),
                (AT_LOGOUT, STALE_VALUE),
                (AT_START, STALE_VALUE),
                (AT_SAVE, STALE_VALUE),
                (AT_FREE, STALE_VALUE),
                (ACROSS_KEYS, NOT_AGAIN),
            ],
        ),
        (FailsForAbsent, vec![(ABSENT, FAILED)]),
        (CreatesAbsent, vec![(ABSENT, CREATED)]),
        (
            AlwaysNothing,
            vec![
                (PLAIN, NOT_STORED),
                (OVER_TIME, NOT_STORED),
                (AFTER_EXPIRY, NOT_STORED),
                (MARK, NOT_MARKED),
                (NEWEST, NOT_NEWEST),
                (REPEAT, NOT_STORED),
                (PER_KEY, NOT_OWN),
                (HELD, HELD_VALUE),
                (AT_LOGOUT, NONE_RETURNED),
                (AT_START, NONE_RETURNED),
                (AT_SAVE, NONE_RETURNED),
                (AT_FREE, NONE_RETURNED),
                (ACROSS_KEYS, NONE_RETURNED),
            ],
        ),
        (
            DoesNotRevoke,
            vec![
                (PLAIN, NOT_REVOKED),
                (OVER_TIME, NOT_REVOKED),
                (AFTER_EXPIRY, NOT_REVOKED),
                (MARK, MARK_LEFT),
                (NEWEST, NOT_REVOKED),
                (REPEAT, MADE_VALID),
                (PER_KEY, NOT_REVOKED),
                (HELD, NOT_REVOKED),
                (AT_LOGOUT, STILL_VALID),
                (AT_START, STILL_VALID),
                (AT_SAVE, STILL_VALID),
                (AT_FREE, STILL_VALID),
                (ACROSS_KEYS, STILL_VALID),
            ],
        ),
        (
            IgnoresKey,
            vec![
                (ABSENT, ABSENT_VALUE),
                (PER_KEY, NOT_OWN),
                (ACROSS_KEYS, OTHER_KEY),
            ],
        ),
        (
            ErasesAgainWithoutAdvancing,
            vec![
                (PLAIN, NOT_AGAIN),
                (OVER_TIME, NOT_AGAIN),
                (AFTER_EXPIRY, NOT_AGAIN),
                (MARK, NOT_AGAIN),
                (NEWEST, NOT_AGAIN),
                (REPEAT, NOT_AGAIN),
                (AFTER, REWROTE),
                (PER_KEY, NOT_AGAIN),
                (HELD, NOT_AGAIN),
                (AT_LOGOUT, NOT_AGAIN),
                (AT_START, NOT_AGAIN),
                (AT_SAVE, NOT_AGAIN),
                (AT_FREE, NOT_AGAIN),
                (ACROSS_KEYS, NOT_AGAIN),
            ],
        ),
        (
            ReturnsOtherWhenRevoked,
            vec![
                (PLAIN, NOT_HELD),
                (OVER_TIME, NOT_HELD),
                (AFTER_EXPIRY, NOT_HELD),
                (MARK, NOT_HELD),
                (NEWEST, NOT_HELD),
                (REPEAT, NOT_HELD),
                (AFTER, NOT_HELD),
                (PER_KEY, NOT_HELD),
                (HELD, NOT_HELD),
                (AT_LOGOUT, NOT_AGAIN),
                (AT_START, NOT_AGAIN),
                (AT_SAVE, NOT_AGAIN),
                (AT_FREE, NOT_AGAIN),
                (ACROSS_KEYS, NOT_AGAIN),
            ],
        ),
        (AdvancesLater, vec![(AT_LOGOUT, NOT_ATOMIC)]),
        (ClearsMarkLater, vec![(AT_LOGOUT, NOT_ATOMIC)]),
        (MarksThenFailsOnConflict, vec![(AT_LOGOUT, NOT_PAST)]),
        (
            OwnFlagIgnored,
            vec![
                (PLAIN, NOT_REVOKED),
                (OVER_TIME, NOT_REVOKED),
                (AFTER_EXPIRY, NOT_REVOKED),
                (MARK, NOT_REVOKED),
                (NEWEST, NOT_REVOKED),
                (REPEAT, MADE_VALID),
                (PER_KEY, NOT_REVOKED),
                (HELD, NOT_REVOKED),
                (AT_LOGOUT, STILL_VALID),
                (AT_START, STILL_VALID),
                (AT_SAVE, STILL_VALID),
                (AT_FREE, STILL_VALID),
                (ACROSS_KEYS, STILL_VALID),
            ],
        ),
        (BeginChecksLogoutEarly, vec![(AT_START, NOT_ATOMIC)]),
        (StoreChecksLogoutEarly, vec![(AT_SAVE, STILL_VALID)]),
        (NothingOnConflict, vec![(AT_LOGOUT, STILL_VALID)]),
        (RewindsThenFailsOnConflict, vec![(AT_LOGOUT, WENT_BACK)]),
        (KeepsMarkThenFailsOnConflict, vec![(AT_LOGOUT, HALF_MARK)]),
        (WritesThenFailsOnConflict, vec![(AT_LOGOUT, STALE_RECORD)]),
        (PoisonsThenFailsOnConflict, vec![(AT_LOGOUT, RETRY)]),
        (StoreRevivesThenFails, vec![(AT_SAVE, STILL_VALID)]),
        (WritesStaleGeneration, vec![(AT_LOGOUT, NOT_PAST)]),
        (
            RemovesRow,
            vec![
                (NEWEST, LOGIN_BACK),
                (AT_START, WENT_BACK),
                (AT_SAVE, WENT_BACK),
                (AT_FREE, WENT_BACK),
            ],
        ),
        (
            ExpiresRevocation,
            vec![(OVER_TIME, UNDONE), (AFTER_EXPIRY, UNDONE)],
        ),
        (
            RevivesAfterExpiry,
            vec![(OVER_TIME, UNDONE), (AFTER_EXPIRY, UNDONE)],
        ),
        (ErasesRowAfterExpiry, vec![(AFTER_EXPIRY, UNDONE)]),
        (DefersWhileHeld, vec![(HELD, NOT_ADVANCED)]),
        (
            ReturnsEarlyReadAfterFailedStore,
            vec![(AT_LOGOUT, STALE_VALUE)],
        ),
        (RevivableAfterFailure, vec![(AT_LOGOUT, NOT_MISSING)]),
        (SharesOneSlot, vec![(ACROSS_KEYS, OTHER_KEY)]),
        (SharesOneSlotUnderKeyLock, vec![(ACROSS_KEYS, OTHER_KEY)]),
        (
            DiscardsWhenRevoked,
            [
                PLAIN,
                OVER_TIME,
                AFTER_EXPIRY,
                MARK,
                NEWEST,
                REPEAT,
                PER_KEY,
                HELD,
                AT_LOGOUT,
                AT_START,
                AT_SAVE,
                AT_FREE,
                ACROSS_KEYS,
            ]
            .map(|case| (case, NOT_AGAIN))
            .to_vec(),
        ),
        (ClearsBusySlot, vec![(ACROSS_KEYS, NONE_RETURNED)]),
        (SharesGenerationRegister, vec![(ACROSS_KEYS, WENT_BACK)]),
        (SkipsWhenRelogged, vec![(AT_LOGOUT, NOT_PAST)]),
        (ReturnsFirstFailedStore, vec![(AT_LOGOUT, STALE_VALUE)]),
        (DisturbsOtherKey, vec![(ACROSS_KEYS, ACROSS)]),
        (RolledBackByOtherKey, vec![(ACROSS_KEYS, STILL_VALID)]),
        (KeepsMarkAfterContention, vec![(ACROSS_KEYS, MARK_LEFT)]),
        (
            LogoutRollsBackStore,
            vec![(AT_SAVE, LOST_STORE), (ACROSS_KEYS, LOST_STORE)],
        ),
        (RestoresEarlyValue, vec![(AT_LOGOUT, LOST_VALUE)]),
        (AdvancesWithoutWritingStore, vec![(AT_LOGOUT, LOST_VALUE)]),
        (
            AdvancesAndClearsMarkWhenBusy,
            vec![(AT_START, MARK_DROPPED)],
        ),
        (PoisonsOnOtherKeyConflict, vec![(ACROSS_KEYS, RETRY)]),
        (
            WritesEarlyValueAfterRelogin,
            vec![(AT_LOGOUT, STALE_RECORD)],
        ),
        (
            RevokesWithoutFlagOnConflict,
            vec![(ACROSS_KEYS, NOT_MISSING)],
        ),
        (
            ReturnsReloginValueAfterStore,
            vec![(AT_LOGOUT, STALE_RECORD)],
        ),
        (
            FailsWithReloginValueAfterStore,
            vec![(AT_LOGOUT, STALE_RECORD)],
        ),
        (ClearsMarkWhenBusy, vec![(AT_START, MARK_DROPPED)]),
        (RevivesRevokedWhenBusy, vec![(AT_LOGOUT, CAME_BACK)]),
        (ReturnsUncommittedStore, vec![(AT_LOGOUT, IMPOSSIBLE)]),
        (
            RevokesAndRestoresEarlyValue,
            vec![(AT_LOGOUT, STALE_RECORD)],
        ),
    ]
}
