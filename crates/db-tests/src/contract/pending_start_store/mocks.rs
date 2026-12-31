//! 契約ケースの対照と、ケースに流す模擬（試験専用。壊した実装は公開しない。`D-2026-12-24-8`）。
//! 模擬への合格は確定の根拠にしない（ACPT-7）。

use std::num::NonZeroU32;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::Poll;

use fandhe_auth_client::pending_port::{
    PendingConsume, PendingPeek, PendingPut, PendingStartKey, PendingStartStore,
    PendingStoreFailed, SealedPending,
};
use fandhe_auth_secret::SecretString;

use super::cases::{PASSED_TIME_ONLY, gone, store_cases};
use super::harness::{PendingCase, PendingCx, PendingDrive, PendingSeen};
use super::{EnvironmentFailed, ExpiredRowDeletion, PendingStartStoreEnvironment};
use crate::contract::plugin::inspect::same;
use crate::contract::session_token_store::{POLL_BOUND, UnconfirmedReason, Verdict, poll_advance};
use crate::suite::{PendingStartStoreReport, pending_report};

/// 模擬の時刻。実際の時計は読まない。
const NOW: i64 = 2_000_000_000;

/// わざと入れる欠陥。1 つの模擬につき 1 つだけ。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Flaw {
    None,
    AlwaysNotFound,
    Truncates,
    ReturnsFirstRow,
    NeverMarks,
    UnknownKeyUsed,
    Overwrites,
    PutErasesMark,
    PutWritesThenExists,
    CheckThenInsert,
    ReadThenWrite,
    SamePortCheckThenInsert,
    SamePortReadThenWrite,
    PutReplacesExpired,
    FoldsValueCase,
    FoldsKeyCase,
    MarksPerPort,
    ConsumeReplacesAll,
    KeepsLastFive,
    ConsumeDamagesWhenMany,
    PeekConsumes,
    SecondPeekConsumes,
    InclusiveExpiry,
    IgnoresTime,
    StoreClockOnly,
    AlsoStoreClock,
    HidesExpired,
    NoMarkOnExpired,
    ExpiredNotMarkedBeforeMax,
    UnknownTimeFails,
    UnknownTimeValid,
    UnknownTimeDeletes,
    UnknownTimeDropsRow,
    ExpiredDropsRow,
    PurgeNothing,
    PurgeEverything,
    PurgeStrict,
    PurgeDropsMarks,
    PurgeUnusedOnly,
    PurgeLimited,
}

pub(super) struct PendingMockRow {
    key: SecretString,
    /// `None` は消費済み。
    value: Option<SecretString>,
    expires_at: i64,
    peeks: u32,
}

#[derive(Default)]
pub(super) struct PendingMockRows {
    rows: Vec<PendingMockRow>,
}

impl PendingMockRows {
    fn find(&mut self, key: &SecretString) -> Option<&mut PendingMockRow> {
        self.rows.iter_mut().find(|row| same(&row.key, key))
    }

    /// 鍵の英字の大文字と小文字を同一視して探す（欠陥の模擬）。
    fn find_folded(&mut self, key: &SecretString) -> Option<&mut PendingMockRow> {
        self.rows
            .iter_mut()
            .find(|row| row.key.expose().eq_ignore_ascii_case(key.expose()))
    }
}

/// 模擬の作り。`store_ahead` は保存先の時計の進み、`margin` は自動で消す模擬の見込みの秒数。
#[derive(Clone, Copy)]
pub(super) struct PendingMock {
    flaw: Flaw,
    margin: Option<i64>,
    store_ahead: i64,
    /// 原子的な操作の前後で譲る回数。
    yields: (u8, u8),
}

impl PendingMock {
    /// 欠陥の無い模擬（失敗を起こす模擬の土台）。
    pub(super) fn correct() -> Self {
        PendingMock::with(Flaw::None)
    }

    fn with(flaw: Flaw) -> Self {
        PendingMock {
            flaw,
            margin: None,
            store_ahead: 0,
            yields: (1, 0),
        }
    }

    fn automatic(margin: i64, store_ahead: i64) -> Self {
        PendingMock {
            margin: Some(margin),
            store_ahead,
            ..PendingMock::with(Flaw::None)
        }
    }

    fn store_now(&self) -> i64 {
        NOW + self.store_ahead
    }
}

pub(super) struct PendingMockStore {
    mock: PendingMock,
    records: Arc<Mutex<PendingMockRows>>,
    /// この口だけが持つ鍵の記録（口ごとの欠陥の模擬が使う）。
    used: Mutex<Vec<SecretString>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

async fn yields(times: u8) {
    for _ in 0..times {
        let mut yielded = false;
        std::future::poll_fn(move |cx| {
            if yielded {
                Poll::Ready(())
            } else {
                yielded = true;
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        })
        .await;
    }
}

impl PendingMockStore {
    /// 自動で消す模擬は、どの操作の前にも、時期の来た行を消す。
    fn rows(&self) -> MutexGuard<'_, PendingMockRows> {
        let mut records = lock(&self.records);
        if let Some(margin) = self.mock.margin {
            let now = self.mock.store_now();
            records.rows.retain(|row| now < row.expires_at + margin);
        }
        records
    }

    fn put_now(&self, key: SecretString, value: SecretString, expires_at: i64) -> PendingPut {
        let flaw = self.mock.flaw;
        let value = match flaw {
            Flaw::Truncates => {
                SecretString::new(value.expose().chars().take(255).collect::<String>())
            }
            Flaw::FoldsValueCase => SecretString::new(value.expose().to_ascii_lowercase()),
            _ => value,
        };
        let store_now = self.mock.store_now();
        let mut records = self.rows();
        let existing = if flaw == Flaw::FoldsKeyCase {
            records.find_folded(&key)
        } else {
            records.find(&key)
        };
        if let Some(row) = existing {
            match flaw {
                Flaw::PutReplacesExpired if store_now >= row.expires_at => {
                    row.value = Some(value);
                    row.expires_at = expires_at;
                    return PendingPut::Stored;
                }
                Flaw::Overwrites => {
                    row.value = Some(value);
                    row.expires_at = expires_at;
                    return PendingPut::Stored;
                }
                Flaw::PutErasesMark if row.value.is_none() => row.value = Some(value),
                Flaw::PutWritesThenExists => {
                    row.expires_at = expires_at;
                    if row.value.is_some() {
                        row.value = Some(value);
                    }
                }
                _ => {}
            }
            return PendingPut::AlreadyExists;
        }
        records.rows.push(PendingMockRow {
            key,
            value: Some(value),
            expires_at,
            peeks: 0,
        });
        if flaw == Flaw::KeepsLastFive && records.rows.len() > 5 {
            records.rows.remove(0);
        }
        PendingPut::Stored
    }

    fn peek_now(&self, key: &SecretString) -> PendingPeek {
        let flaw = self.mock.flaw;
        let store_now = self.mock.store_now();
        let mut records = self.rows();
        let first = records.rows.first().and_then(|row| row.value.clone());
        let Some(row) = records.find(key) else {
            return PendingPeek::NotFound;
        };
        if flaw == Flaw::AlwaysNotFound || flaw == Flaw::HidesExpired && store_now >= row.expires_at
        {
            return PendingPeek::NotFound;
        }
        if flaw == Flaw::MarksPerPort && lock(&self.used).iter().any(|used| same(used, key)) {
            return PendingPeek::Consumed;
        }
        let Some(value) = row.value.clone() else {
            return PendingPeek::Consumed;
        };
        row.peeks += 1;
        if flaw == Flaw::PeekConsumes || flaw == Flaw::SecondPeekConsumes && row.peeks == 2 {
            row.value = None;
        }
        let value = match first {
            Some(first) if flaw == Flaw::ReturnsFirstRow => first,
            _ => value,
        };
        PendingPeek::Pending(SealedPending::new(value))
    }

    fn expired(&self, expires_at: i64, now: i64) -> bool {
        let passed = match self.mock.flaw {
            Flaw::InclusiveExpiry => now > expires_at,
            Flaw::IgnoresTime => false,
            Flaw::UnknownTimeValid if now == i64::MAX => false,
            _ => now >= expires_at,
        };
        match self.mock.flaw {
            Flaw::StoreClockOnly => self.mock.store_now() >= expires_at,
            Flaw::AlsoStoreClock => passed || self.mock.store_now() >= expires_at,
            _ => passed,
        }
    }

    fn consume_now(
        &self,
        key: &SecretString,
        now: i64,
    ) -> Result<PendingConsume, PendingStoreFailed> {
        let flaw = self.mock.flaw;
        if flaw == Flaw::UnknownTimeFails && now == i64::MAX {
            return Err(PendingStoreFailed);
        }
        let mut records = self.rows();
        if flaw == Flaw::UnknownTimeDeletes && now == i64::MAX {
            records.rows.retain(|row| same(&row.key, key));
        }
        let first = records.rows.first().and_then(|row| row.value.clone());
        let Some(row) = records.find(key) else {
            return Ok(if flaw == Flaw::UnknownKeyUsed {
                PendingConsume::AlreadyConsumed
            } else {
                PendingConsume::NotFound
            });
        };
        if flaw == Flaw::AlwaysNotFound {
            return Ok(PendingConsume::NotFound);
        }
        if flaw == Flaw::MarksPerPort {
            let mut used = lock(&self.used);
            if used.iter().any(|used| same(used, key)) {
                return Ok(PendingConsume::AlreadyConsumed);
            }
            used.push(key.clone());
        }
        let Some(value) = row.value.clone() else {
            return Ok(PendingConsume::AlreadyConsumed);
        };
        if self.expired(row.expires_at, now) {
            let keeps = flaw == Flaw::NoMarkOnExpired
                || flaw == Flaw::ExpiredNotMarkedBeforeMax && now != i64::MAX;
            if !keeps {
                row.value = None;
            }
            // 使用済みの印を残さず、行ごと消す。
            let drops = flaw == Flaw::UnknownTimeDropsRow && now == i64::MAX
                || flaw == Flaw::ExpiredDropsRow && now != i64::MAX;
            if drops {
                records.rows.retain(|row| !same(&row.key, key));
            }
            return Ok(PendingConsume::Expired);
        }
        if flaw != Flaw::NeverMarks && flaw != Flaw::MarksPerPort {
            row.value = None;
        }
        if flaw == Flaw::ConsumeReplacesAll {
            for row in records.rows.iter_mut().filter(|row| row.value.is_some()) {
                row.value = Some(value.clone());
            }
        }
        let unused = records
            .rows
            .iter()
            .filter(|row| row.value.is_some())
            .count();
        if flaw == Flaw::ConsumeDamagesWhenMany && unused >= 10 {
            for row in records.rows.iter_mut().filter(|row| row.value.is_some()) {
                row.value = Some(value.clone());
            }
        }
        let value = match first {
            Some(first) if flaw == Flaw::ReturnsFirstRow => first,
            _ => value,
        };
        Ok(PendingConsume::Consumed(SealedPending::new(value)))
    }

    fn purge_now(&self, now: i64) -> u64 {
        let flaw = self.mock.flaw;
        let mut removed = 0_u64;
        self.rows().rows.retain(|row| {
            let due = match flaw {
                Flaw::PurgeNothing => false,
                Flaw::PurgeEverything => true,
                Flaw::PurgeStrict => row.expires_at < now,
                Flaw::PurgeDropsMarks => row.expires_at <= now || row.value.is_none(),
                Flaw::PurgeUnusedOnly => row.expires_at <= now && row.value.is_some(),
                Flaw::PurgeLimited => row.expires_at <= now && removed < 100,
                _ => row.expires_at <= now,
            };
            removed += u64::from(due);
            !due
        });
        removed
    }
}

impl PendingStartStore for PendingMockStore {
    async fn put(
        &self,
        key: PendingStartKey,
        sealed: SealedPending,
        expires_at_unix_secs: i64,
    ) -> Result<PendingPut, PendingStoreFailed> {
        let key = key.as_secret().clone();
        let value = sealed.as_secret().clone();
        yields(self.mock.yields.0).await;
        if self.mock.flaw == Flaw::CheckThenInsert {
            if self.rows().find(&key).is_some() {
                return Ok(PendingPut::AlreadyExists);
            }
            yields(1).await;
            let mut records = self.rows();
            records.rows.retain(|row| !same(&row.key, &key));
            records.rows.push(PendingMockRow {
                key,
                value: Some(value),
                expires_at: expires_at_unix_secs,
                peeks: 0,
            });
            return Ok(PendingPut::Stored);
        }
        if self.mock.flaw == Flaw::SamePortCheckThenInsert {
            // 同じ口の中で重なった 2 つ目は、確認の結果を古いまま使う。
            let absent = self.rows().find(&key).is_none();
            let reentered = {
                let mut running = lock(&self.used);
                let reentered = running.iter().any(|one| same(one, &key));
                running.push(key.clone());
                reentered
            };
            yields(1).await;
            lock(&self.used).retain(|one| !same(one, &key));
            if reentered && absent {
                return Ok(PendingPut::Stored);
            }
        }
        let result = self.put_now(key, value, expires_at_unix_secs);
        yields(self.mock.yields.1).await;
        Ok(result)
    }

    async fn peek(&self, key: &PendingStartKey) -> Result<PendingPeek, PendingStoreFailed> {
        yields(self.mock.yields.0).await;
        let result = self.peek_now(key.as_secret());
        yields(self.mock.yields.1).await;
        Ok(result)
    }

    async fn consume_once(
        &self,
        key: &PendingStartKey,
        now_unix_secs: i64,
    ) -> Result<PendingConsume, PendingStoreFailed> {
        yields(self.mock.yields.0).await;
        if self.mock.flaw == Flaw::ReadThenWrite {
            let read = self
                .rows()
                .find(key.as_secret())
                .map(|row| (row.value.clone(), row.expires_at));
            if let Some((Some(value), expires_at)) = read
                && !self.expired(expires_at, now_unix_secs)
            {
                yields(1).await;
                if let Some(row) = self.rows().find(key.as_secret()) {
                    row.value = None;
                }
                return Ok(PendingConsume::Consumed(SealedPending::new(value)));
            }
        }
        if self.mock.flaw == Flaw::SamePortReadThenWrite {
            // 同じ口の中で重なった 2 つ目は、読んだ値をそのまま使う。別の口とは 1 回だけになる。
            let read = self
                .rows()
                .find(key.as_secret())
                .map(|row| (row.value.clone(), row.expires_at));
            if let Some((Some(value), expires_at)) = read
                && !self.expired(expires_at, now_unix_secs)
            {
                let reentered = {
                    let mut used = lock(&self.used);
                    let reentered = used.iter().any(|one| same(one, key.as_secret()));
                    used.push(key.as_secret().clone());
                    reentered
                };
                yields(1).await;
                let took = self
                    .rows()
                    .find(key.as_secret())
                    .and_then(|row| row.value.take());
                return Ok(if took.is_some() || reentered {
                    PendingConsume::Consumed(SealedPending::new(value))
                } else {
                    PendingConsume::AlreadyConsumed
                });
            }
        }
        let result = self.consume_now(key.as_secret(), now_unix_secs);
        yields(self.mock.yields.1).await;
        result
    }

    async fn purge_expired(&self, now_unix_secs: i64) -> Result<u64, PendingStoreFailed> {
        yields(self.mock.yields.0).await;
        Ok(self.purge_now(now_unix_secs))
    }
}

impl PendingStartStoreEnvironment for PendingMock {
    type Records = Arc<Mutex<PendingMockRows>>;
    type Store = PendingMockStore;

    async fn new_records(&self) -> Result<Self::Records, EnvironmentFailed> {
        Ok(Arc::default())
    }

    async fn open(&self, records: &Self::Records) -> Result<PendingMockStore, EnvironmentFailed> {
        Ok(PendingMockStore {
            mock: *self,
            records: Arc::clone(records),
            used: Mutex::default(),
        })
    }

    fn now_unix_secs(&self) -> i64 {
        NOW
    }
}

fn margin(secs: u32) -> ExpiredRowDeletion {
    ExpiredRowDeletion::Automatic {
        skew_margin_secs: NonZeroU32::new(secs).expect("nonzero"),
    }
}

fn report(mock: PendingMock, expired_rows: ExpiredRowDeletion) -> PendingStartStoreReport {
    pending_report(
        "mock",
        &mock,
        &poll_advance,
        POLL_BOUND,
        expired_rows,
        false,
    )
}

fn failing(report: &PendingStartStoreReport) -> Vec<&'static str> {
    report
        .outcomes()
        .iter()
        .filter(|(_, verdict)| *verdict != Verdict::Passed)
        .map(|&(name, _)| name)
        .collect()
}

#[test]
fn correct_stores_pass_every_case() {
    for yields in [(0, 0), (1, 0), (0, 1), (2, 2)] {
        let mock = PendingMock {
            yields,
            ..PendingMock::with(Flaw::None)
        };
        let report = report(mock, ExpiredRowDeletion::PurgeOnly);
        report.assert_clean();
        assert_eq!(report.executed(), 13);
        assert!(!report.accepted_not_found());
    }
    // 見込みの分だけ後に消す。期限が過ぎた直後の行は残る。
    let kept = report(PendingMock::automatic(600, 0), margin(600));
    kept.assert_clean();
    assert_eq!((kept.executed(), kept.unconfirmed()), (13, 0));
    assert!(!kept.accepted_not_found());
}

/// 保存先の時計が見込みの分だけ進み、期限が過ぎた行をすぐ消す。宣言があるので合格し、
/// 見込む分が短いので 1 件は「確かめられない」になる（`D-2026-12-30-13`）。
#[test]
fn a_declared_store_may_have_dropped_an_expired_row() {
    let short = report(PendingMock::automatic(1, 1), margin(1));
    short.assert_clean();
    assert!(short.accepted_not_found());
    assert_eq!(short.unconfirmed(), 1);
    let line = "unconfirmed (not counted as passed): passed time only: SkewMarginTooShort";
    assert!(short.to_string().contains(line));
    assert!(short.to_string().contains("declared margin 1 s"));
    assert!(
        short
            .to_string()
            .contains("accepted NotFound for an expired row")
    );
}

#[test]
fn only_a_margin_shorter_than_ten_seconds_is_unconfirmed() {
    for (secs, unconfirmed) in [(1, 1), (9, 1), (10, 0), (11, 0)] {
        let report = report(PendingMock::automatic(i64::from(secs), 0), margin(secs));
        report.assert_clean();
        assert_eq!(report.unconfirmed(), unconfirmed, "margin {secs}");
    }
}

/// 見込む分 10 秒以上を宣言した保存先が期限の直後に行を消すと、`passed time only` の `NotFound` は不合格。
#[test]
fn not_found_at_a_passed_time_before_the_expiry_is_not_excused() {
    let dropped = report(PendingMock::automatic(1, 1), margin(600));
    assert_eq!(failing(&dropped), [PASSED_TIME_ONLY]);
}

/// 緩める扱いは、宣言していない保存先にも、期限内の行にも漏れない。
#[test]
fn the_declaration_does_not_excuse_other_shapes() {
    // 宣言していない保存先が、期限の過ぎた行を消す。
    let undeclared = report(PendingMock::automatic(1, 1), ExpiredRowDeletion::PurgeOnly);
    assert_eq!(failing(&undeclared), [PASSED_TIME_ONLY, "expired peek"]);
    // 宣言した保存先が、期限内の行を失う。
    for secs in [1, 600] {
        let early = report(
            PendingMock::automatic(i64::from(secs), 3 * 3_600),
            margin(secs),
        );
        assert!(
            failing(&early).contains(&"put and consume"),
            "margin {secs}"
        );
    }
    // 宣言した保存先が、期限の判定を自動の削除だけに任せる（渡された時刻を見ない）。
    for secs in [1, 600] {
        let mock = PendingMock {
            flaw: Flaw::IgnoresTime,
            ..PendingMock::automatic(i64::from(secs), 0)
        };
        let report = report(mock, margin(secs));
        assert!(
            failing(&report).contains(&"expiry boundary"),
            "margin {secs}"
        );
        // 見込みが 1 秒の模擬は期限の過ぎた行を先に消すので、`NotFound` で通る。
        let peek_fails = failing(&report).contains(&"expired peek");
        assert_eq!(peek_fails, secs == 600, "margin {secs}");
    }
    // 宣言した保存先でも、期限を先に置いて渡す時刻だけを進める件の `NotFound` は不合格。
    for (flaw, case) in [
        (Flaw::ExpiredDropsRow, "expired is used"),
        (Flaw::UnknownTimeDropsRow, "unknown time"),
    ] {
        let mock = PendingMock {
            flaw,
            ..PendingMock::automatic(600, 0)
        };
        assert!(
            failing(&report(mock, margin(600))).contains(&case),
            "{flaw:?}"
        );
    }
}

/// 欠陥ごとに、合格しないケースの集合。
const BROKEN: &[(Flaw, &[&str])] = &[
    (
        Flaw::AlwaysNotFound,
        &[
            "put and consume",
            "no overwrite",
            "concurrent put",
            "concurrent consume",
            "other rows",
            "peek is read only",
            "expiry boundary",
            PASSED_TIME_ONLY,
            "expired peek",
            "expired is used",
            "unknown time",
            "purge range",
        ],
    ),
    (Flaw::Truncates, &["put and consume"]),
    (
        Flaw::ReturnsFirstRow,
        &["no overwrite", "other rows", "purge range"],
    ),
    (
        Flaw::NeverMarks,
        &[
            "put and consume",
            "no overwrite",
            "concurrent consume",
            "purge range",
        ],
    ),
    (Flaw::UnknownKeyUsed, &["put and consume"]),
    (
        Flaw::Overwrites,
        &[
            "no overwrite",
            "concurrent put",
            "expired peek",
            "purge range",
        ],
    ),
    (Flaw::PutErasesMark, &["no overwrite"]),
    (
        Flaw::PutWritesThenExists,
        &["no overwrite", "concurrent put", "expired peek"],
    ),
    (Flaw::CheckThenInsert, &["concurrent put"]),
    (Flaw::ReadThenWrite, &["concurrent consume"]),
    (Flaw::SamePortCheckThenInsert, &["concurrent put"]),
    (Flaw::SamePortReadThenWrite, &["concurrent consume"]),
    (Flaw::PutReplacesExpired, &["expired peek"]),
    (
        Flaw::FoldsValueCase,
        &[
            "put and consume",
            "no overwrite",
            "concurrent put",
            "concurrent consume",
            "other rows",
            "peek is read only",
            "expiry boundary",
            "passed time only",
            "expired peek",
            "unknown time",
            "purge range",
        ],
    ),
    (Flaw::FoldsKeyCase, &["put and consume"]),
    (Flaw::MarksPerPort, &["concurrent consume"]),
    (
        Flaw::ConsumeReplacesAll,
        &[
            "put and consume",
            "no overwrite",
            "other rows",
            "purge range",
        ],
    ),
    (
        Flaw::KeepsLastFive,
        &["other rows", "purge range", "purge all"],
    ),
    (Flaw::ConsumeDamagesWhenMany, &["other rows"]),
    (
        Flaw::PeekConsumes,
        &[
            "put and consume",
            "no overwrite",
            "peek is read only",
            "expired peek",
        ],
    ),
    (Flaw::SecondPeekConsumes, &["peek is read only"]),
    (Flaw::InclusiveExpiry, &["expiry boundary"]),
    (
        Flaw::IgnoresTime,
        &[
            "no overwrite",
            "expiry boundary",
            "expired peek",
            "expired is used",
            "unknown time",
        ],
    ),
    (
        Flaw::StoreClockOnly,
        &[
            "no overwrite",
            "expiry boundary",
            PASSED_TIME_ONLY,
            "expired is used",
            "unknown time",
        ],
    ),
    (Flaw::AlsoStoreClock, &[PASSED_TIME_ONLY]),
    (Flaw::HidesExpired, &["expired peek"]),
    (Flaw::NoMarkOnExpired, &["expired is used", "unknown time"]),
    (Flaw::ExpiredNotMarkedBeforeMax, &["expired is used"]),
    (Flaw::UnknownTimeFails, &["unknown time"]),
    (Flaw::UnknownTimeValid, &["unknown time"]),
    (Flaw::UnknownTimeDeletes, &["unknown time"]),
    (Flaw::UnknownTimeDropsRow, &["unknown time"]),
    (Flaw::ExpiredDropsRow, &["expired is used"]),
    (Flaw::PurgeNothing, &["purge range", "purge all"]),
    (Flaw::PurgeEverything, &["other rows", "purge range"]),
    (Flaw::PurgeStrict, &["purge range"]),
    (Flaw::PurgeDropsMarks, &["purge range"]),
    (Flaw::PurgeUnusedOnly, &["purge range"]),
    (Flaw::PurgeLimited, &["purge all"]),
];

#[test]
fn each_broken_store_fails_exactly_its_cases() {
    let mismatches: Vec<_> = BROKEN
        .iter()
        .filter_map(|&(flaw, expected)| {
            let report = report(PendingMock::with(flaw), ExpiredRowDeletion::PurgeOnly);
            let actual = failing(&report);
            (actual != expected).then_some((flaw, actual))
        })
        .collect();
    assert!(mismatches.is_empty(), "{mismatches:#?}");
}

/// 1 件だけで見つける欠陥は、その件の判定を外すと合格に変わる。全ての件に、そういう欠陥がある。
#[test]
fn removing_a_case_lets_its_broken_store_pass() {
    let mut covered = Vec::new();
    for &(flaw, expected) in BROKEN {
        let [only] = expected else { continue };
        let mock = PendingMock::with(flaw);
        let drive = PendingDrive {
            advance: &poll_advance,
            limit: POLL_BOUND,
        };
        let cx = PendingCx::new(&mock, drive, ExpiredRowDeletion::PurgeOnly);
        let mut cases: [(&str, PendingCase<PendingMock>); 13] = store_cases();
        for case in cases.iter_mut().filter(|case| case.0 == *only) {
            case.1 = |_| Ok(());
        }
        let outcomes = super::harness::run(&cases, &cx);
        assert!(
            outcomes.iter().all(|(_, v)| *v == Verdict::Passed),
            "{flaw:?}: {outcomes:?}"
        );
        covered.push(*only);
    }
    for (name, _) in store_cases::<PendingMock>() {
        assert!(covered.contains(&name), "no broken store only for {name}");
    }
}

#[test]
fn a_report_without_a_case_or_with_an_untolerated_unconfirmed_is_a_problem() {
    let slow = pending_report(
        "mock",
        &PendingMock::with(Flaw::None),
        &|_, _| {},
        POLL_BOUND,
        ExpiredRowDeletion::PurgeOnly,
        false,
    );
    assert_eq!(slow.failed(), 13);
    // 宣言が短くなければ、同じ理由の「確かめられない」も認めない。
    let reason = UnconfirmedReason::SkewMarginTooShort;
    let mut report = report(PendingMock::automatic(1, 0), margin(1));
    report.assert_clean();
    for expired_rows in [ExpiredRowDeletion::PurgeOnly, margin(10)] {
        report.set_expired_rows(expired_rows);
        assert!(std::panic::catch_unwind(|| report.assert_clean()).is_err());
    }
    report.set_expired_rows(margin(1));
    report.set_outcomes(vec![("expired peek", Verdict::Unconfirmed(reason))]);
    assert!(std::panic::catch_unwind(|| report.assert_clean()).is_err());
    report.set_outcomes(Vec::new());
    assert!(std::panic::catch_unwind(|| report.assert_clean()).is_err());
}

/// 期限が実際の時刻より前でなければ、宣言した保存先でも `NotFound` を認めない。
#[test]
fn not_found_is_not_excused_before_the_expiry() {
    let mock = PendingMock::automatic(600, 0);
    let drive = PendingDrive {
        advance: &poll_advance,
        limit: POLL_BOUND,
    };
    let cx = PendingCx::new(&mock, drive, margin(600));
    for expires_at in [NOW, NOW + 1] {
        assert!(!gone(&cx, expires_at, PendingSeen::NotFound));
    }
    assert!(!cx.accepted_not_found.get());
    assert!(gone(&cx, NOW - 1, PendingSeen::NotFound));
}
