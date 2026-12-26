//! 更新の入口の保存の口（`SessionTokenStore`）が守る条件の契約ケース（TASK-325 3/8。OCL-56・AUDB-20）。
//! ケース関数は保存の口と読み戻しの口に総称だが、表は模擬の `Subject` に固定していて、差し替わるのは
//! 契約を破る向き（`Fault`）だけ。同時の操作は 1 スレッドで交互に poll するので、譲らない区間の競合は見ない。
//! 模擬への合格は確定の根拠にしない（ACPT-7）。

use std::sync::Mutex;

use super::*;

/// ケースが記録を動かし、読み戻すための試験側の口。
trait RecordProbe {
    fn revoke(&self, key: u32);
    fn login_again(&self, key: u32);
    /// 世代・保存中の refresh の番号・記録の有無。
    fn snapshot(&self, key: u32) -> (u64, u64, bool);
}

/// 契約を破る向き（陰性対照）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fault {
    /// 確認と印の設置の間に譲る。
    SplitBegin,
    ReleaseIgnoringNumber,
    ReleaseIgnoringGeneration,
    StoreIgnoringGeneration,
    /// 排他の解放で印を解く。
    ReleaseOnUnlock,
    /// 記録を読まず、最初に読んだ refresh を返し続ける。
    StaleRefresh,
    /// 保存が不成立のときに印を消す。
    RefusedStoreClearsMark,
}

type Placed = Arc<Mutex<Option<(u64, SendMark)>>>;

/// 排他の保持を前提にせず、`MemLock` をそのまま保存の口にする。
struct Subject {
    lock: MemLock,
    fault: Option<Fault>,
    /// 最後に置いた印（陰性対照だけが使う）。
    placed: Placed,
    /// 記録の最初の refresh（陰性対照だけが使う）。
    initial: RefreshId,
}

impl Subject {
    fn new(fault: Option<Fault>) -> Self {
        let initial = FakeProvider::new().initial();
        Subject {
            lock: MemLock::new(initial),
            fault,
            placed: Arc::default(),
            initial,
        }
    }

    fn placed(&self) -> Option<(u64, SendMark)> {
        *self.placed.lock().expect("placed mark")
    }
}

struct Guard {
    _exclusion: MemGuard,
    unlock_releases: Option<(MemLock, u32, Placed)>,
}

impl Drop for Guard {
    fn drop(&mut self) {
        if let Some((lock, key, placed)) = &self.unlock_releases
            && let Some((generation, mark)) = *placed.lock().expect("placed mark")
        {
            lock.release_mark(*key, generation, mark);
        }
    }
}

impl RecordProbe for Subject {
    fn revoke(&self, key: u32) {
        self.lock.revoke(key);
    }

    fn login_again(&self, key: u32) {
        self.lock.store(key, RefreshId::from_secret(&secret(OTHER)));
    }

    fn snapshot(&self, key: u32) -> (u64, u64, bool) {
        (
            self.lock.generation_of(key),
            self.lock.read(key).number(),
            self.lock.is_present(key),
        )
    }
}

impl SessionLock<u32> for Subject {
    type Guard = Guard;
    type Error = MockError;

    fn generation(&self, key: &u32) -> impl Future<Output = Result<u64, MockError>> {
        self.lock.generation(key)
    }

    async fn acquire(&self, key: &u32) -> Result<(Guard, u64), MockError> {
        let (exclusion, generation) = self.lock.acquire(key).await?;
        let unlock_releases = (self.fault == Some(Fault::ReleaseOnUnlock))
            .then(|| (self.lock.clone(), *key, Arc::clone(&self.placed)));
        let guard = Guard {
            _exclusion: exclusion,
            unlock_releases,
        };
        Ok((guard, generation))
    }
}

impl SessionTokenStore<u32> for Subject {
    async fn begin_refresh(&self, key: &u32, observed: u64) -> Result<StoredRefresh, MockError> {
        let split = self.fault == Some(Fault::SplitBegin);
        let was_marked = split && self.lock.is_marked(*key);
        if split {
            yield_once().await;
        }
        let result = match self.lock.begin_at(*key, observed) {
            StoredRefresh::Unresolved if split && !was_marked => StoredRefresh::Current {
                refresh: self.lock.read(*key).to_secret(),
                mark: SendMark::new(0),
            },
            StoredRefresh::Current { mark, .. } if self.fault == Some(Fault::StaleRefresh) => {
                StoredRefresh::Current {
                    refresh: self.initial.to_secret(),
                    mark,
                }
            }
            other => other,
        };
        if let StoredRefresh::Current { mark, .. } = &result {
            *self.placed.lock().expect("placed mark") = Some((observed, *mark));
        }
        Ok(result)
    }

    async fn release_mark(
        &self,
        key: &u32,
        observed: u64,
        mark: SendMark,
    ) -> Result<(), MockError> {
        let (observed, mark) = match self.fault {
            Some(Fault::ReleaseIgnoringNumber) => {
                (observed, self.placed().map_or(mark, |(_, latest)| latest))
            }
            Some(Fault::ReleaseIgnoringGeneration) => (self.lock.generation_of(*key), mark),
            _ => (observed, mark),
        };
        self.lock.release_mark(*key, observed, mark);
        Ok(())
    }

    async fn store_renewed(
        &self,
        key: &u32,
        observed: u64,
        tokens: &RenewedTokens,
    ) -> Result<StoreRenewed, MockError> {
        let observed = if self.fault == Some(Fault::StoreIgnoringGeneration) {
            self.lock.generation_of(*key)
        } else {
            observed
        };
        let next = RefreshId::from_secret(tokens.refresh_token());
        Ok(if self.lock.store_if(*key, observed, next) {
            StoreRenewed::Stored
        } else {
            if self.fault == Some(Fault::RefusedStoreClearsMark)
                && let Some((generation, mark)) = self.placed()
            {
                self.lock.release_mark(*key, generation, mark);
            }
            StoreRenewed::Superseded
        })
    }
}

/// 不合格の理由は固定の文言で、refresh の値を含めない。
type Outcome = Result<(), &'static str>;

fn ensure(ok: bool, reason: &'static str) -> Outcome {
    if ok { Ok(()) } else { Err(reason) }
}

fn renewed(number: u64) -> RenewedTokens {
    RenewedTokens::new(secret(number + ACCESS_OFFSET), secret(number))
}

fn begin<S: SessionTokenStore<u32>>(
    store: &S,
    observed: u64,
) -> Result<StoredRefresh, &'static str> {
    block_on(store.begin_refresh(&KEY, observed)).map_err(|_| "begin failed")
}

/// 印が置けることを確かめ、返った refresh の番号と印の番号を返す。
fn current<S: SessionTokenStore<u32>>(
    store: &S,
    observed: u64,
) -> Result<(u64, SendMark), &'static str> {
    match begin(store, observed)? {
        StoredRefresh::Current { refresh, mark } => {
            Ok((RefreshId::from_secret(&refresh).number(), mark))
        }
        _ => Err("a mark was not placed"),
    }
}

/// 印が置けることを確かめ、その番号を返す。
fn mark<S: SessionTokenStore<u32>>(store: &S, observed: u64) -> Result<SendMark, &'static str> {
    current(store, observed).map(|(_, mark)| mark)
}

fn unresolved<S: SessionTokenStore<u32>>(store: &S, observed: u64) -> Outcome {
    ensure(
        matches!(begin(store, observed)?, StoredRefresh::Unresolved),
        "the mark did not stay",
    )
}

fn release<S: SessionTokenStore<u32>>(store: &S, observed: u64, mark: SendMark) -> Outcome {
    block_on(store.release_mark(&KEY, observed, mark)).map_err(|_| "release failed")
}

fn save<S: SessionTokenStore<u32>>(
    store: &S,
    observed: u64,
    number: u64,
) -> Result<StoreRenewed, &'static str> {
    block_on(store.store_renewed(&KEY, observed, &renewed(number))).map_err(|_| "store failed")
}

fn lock_once<S: SessionLock<u32>>(store: &S) -> Result<(S::Guard, u64), &'static str> {
    block_on(store.acquire(&KEY)).map_err(|_| "acquire failed")
}

fn generation<S: SessionLock<u32>>(store: &S) -> Result<u64, &'static str> {
    block_on(store.generation(&KEY)).map_err(|_| "generation failed")
}

fn only_one_begin_wins<S: SessionTokenStore<u32> + RecordProbe>(store: &S) -> Outcome {
    let observed = generation(store)?;
    let got = block_on(join_all(
        (0..8)
            .map(|_| -> Pin<Box<dyn Future<Output = _> + '_>> {
                Box::pin(store.begin_refresh(&KEY, observed))
            })
            .collect(),
    ));
    let current = got
        .iter()
        .filter(|r| matches!(r, Ok(StoredRefresh::Current { .. })))
        .count();
    let waiting = got
        .iter()
        .filter(|r| matches!(r, Ok(StoredRefresh::Unresolved)))
        .count();
    ensure(
        (current, waiting) == (1, got.len() - 1),
        "concurrent begins did not yield exactly one mark",
    )
}

fn begin_judges_in_order<S: SessionTokenStore<u32> + RecordProbe>(store: &S) -> Outcome {
    mark(store, 0)?;
    ensure(
        matches!(begin(store, 1)?, StoredRefresh::Superseded),
        "another generation was not superseded",
    )?;
    unresolved(store, 0)?;
    store.revoke(KEY);
    let revoked = generation(store)?;
    for observed in [0, revoked] {
        ensure(
            matches!(begin(store, observed)?, StoredRefresh::Missing),
            "a revoked record was not missing",
        )?;
    }
    Ok(())
}

/// 古い（消費済みの）refresh を返すと、再提示で系列が失効する（AUDB-19）。
fn begin_returns_the_stored_refresh<S>(store: &S) -> Outcome
where
    S: SessionTokenStore<u32> + RecordProbe,
{
    let (first, _) = current(store, 0)?;
    ensure(
        first == store.snapshot(KEY).1,
        "begin returned another refresh",
    )?;
    ensure(
        save(store, 0, 10)? == StoreRenewed::Stored,
        "store was not accepted",
    )?;
    let (after_store, _) = current(store, generation(store)?)?;
    ensure(
        after_store == 10 && store.snapshot(KEY).1 == 10,
        "begin after a store returned another refresh",
    )?;
    store.revoke(KEY);
    store.login_again(KEY);
    let (after_login, _) = current(store, generation(store)?)?;
    ensure(
        after_login == OTHER && store.snapshot(KEY).1 == OTHER,
        "begin after a new login returned another refresh",
    )
}

fn release_needs_generation_and_number<S>(store: &S) -> Outcome
where
    S: SessionTokenStore<u32> + RecordProbe,
{
    let placed = mark(store, 0)?;
    let before = store.snapshot(KEY);
    release(store, 1, placed)?;
    unresolved(store, 0)?;
    release(store, 0, SendMark::new(placed.number() + 1))?;
    unresolved(store, 0)?;
    release(store, 0, placed)?;
    ensure(store.snapshot(KEY) == before, "release changed the record")?;
    mark(store, 0).map(|_| ())
}

fn mark_numbers_are_not_reused<S: SessionTokenStore<u32> + RecordProbe>(store: &S) -> Outcome {
    let mut seen = vec![mark(store, 0)?];
    release(store, 0, seen[0])?;
    seen.push(mark(store, 0)?);
    // 二重の解放は後の印を消さない。
    release(store, 0, seen[0])?;
    unresolved(store, 0)?;
    ensure(
        save(store, 0, 10)? == StoreRenewed::Stored,
        "store was not accepted",
    )?;
    seen.push(mark(store, generation(store)?)?);
    store.revoke(KEY);
    store.login_again(KEY);
    let current = generation(store)?;
    seen.push(mark(store, current)?);
    for (i, earlier) in seen.iter().enumerate() {
        ensure(!seen[i + 1..].contains(earlier), "a mark number was reused")?;
    }
    release(store, current, seen[0])?;
    unresolved(store, current)
}

fn only_one_store_wins<S: SessionTokenStore<u32> + RecordProbe>(store: &S) -> Outcome {
    mark(store, 0)?;
    ensure(
        save(store, 0, 10)? == StoreRenewed::Stored,
        "store was not accepted",
    )?;
    ensure(
        save(store, 0, 10)? == StoreRenewed::Superseded,
        "a repeated store was accepted",
    )?;
    ensure(
        store.snapshot(KEY) == (1, 10, true),
        "the record did not advance once",
    )?;
    mark(store, 1)?;
    // 古い世代の遅れた保存は、進行中の送信の印を消さない。
    ensure(
        save(store, 0, 10)? == StoreRenewed::Superseded,
        "a late store was accepted",
    )?;
    unresolved(store, 1)?;
    let tokens = renewed(11);
    let got = block_on(join_all(
        (0..2)
            .map(|_| -> Pin<Box<dyn Future<Output = _> + '_>> {
                Box::pin(store.store_renewed(&KEY, 1, &tokens))
            })
            .collect(),
    ));
    let stored = got
        .iter()
        .filter(|r| matches!(r, Ok(StoreRenewed::Stored)))
        .count();
    ensure(stored == 1, "concurrent stores were not accepted once")?;
    ensure(
        store.snapshot(KEY) == (2, 11, true),
        "the record did not advance once",
    )?;
    mark(store, 2).map(|_| ())
}

fn a_refused_store_writes_nothing<S: SessionTokenStore<u32> + RecordProbe>(store: &S) -> Outcome {
    mark(store, 0)?;
    let before = store.snapshot(KEY);
    ensure(
        save(store, 1, 10)? == StoreRenewed::Superseded,
        "another generation was accepted",
    )?;
    ensure(store.snapshot(KEY) == before, "a refused store wrote")?;
    unresolved(store, 0)?;
    store.revoke(KEY);
    let revoked = store.snapshot(KEY);
    for observed in [0, revoked.0] {
        ensure(
            save(store, observed, 10)? == StoreRenewed::Superseded,
            "a revoked record was accepted",
        )?;
    }
    ensure(
        !revoked.2 && store.snapshot(KEY) == revoked,
        "a revoked record was changed",
    )
}

fn generations_are_visible_before_unlock<S>(store: &S) -> Outcome
where
    S: SessionTokenStore<u32> + RecordProbe,
{
    let (guard, held) = lock_once(store)?;
    mark(store, held)?;
    ensure(
        save(store, held, 10)? == StoreRenewed::Stored,
        "store was not accepted",
    )?;
    let after_store = generation(store)?;
    ensure(after_store > held, "the new generation was not visible")?;
    drop(guard);
    ensure(
        lock_once(store)?.1 == after_store,
        "acquire saw another generation",
    )?;
    store.revoke(KEY);
    let after_revoke = generation(store)?;
    ensure(after_revoke > after_store, "revocation did not advance")?;
    store.login_again(KEY);
    ensure(
        generation(store)? > after_revoke,
        "a new login did not advance",
    )
}

fn marks_outlive_the_exclusion<S: SessionTokenStore<u32> + RecordProbe>(store: &S) -> Outcome {
    let (guard, held) = lock_once(store)?;
    mark(store, held)?;
    drop(guard);
    for _ in 0..3 {
        let (guard, held) = lock_once(store)?;
        unresolved(store, held)?;
        drop(guard);
    }
    unresolved(store, held)
}

const CASES: usize = 9;

type Case = fn(&Subject) -> Outcome;

fn cases() -> [(&'static str, Case); CASES] {
    [
        ("begin is unique", only_one_begin_wins),
        ("begin judges in order", begin_judges_in_order),
        (
            "begin returns the stored refresh",
            begin_returns_the_stored_refresh,
        ),
        (
            "release is conditional",
            release_needs_generation_and_number,
        ),
        ("mark numbers are unique", mark_numbers_are_not_reused),
        ("store is unique", only_one_store_wins),
        (
            "refused store writes nothing",
            a_refused_store_writes_nothing,
        ),
        (
            "generation is visible",
            generations_are_visible_before_unlock,
        ),
        ("marks persist", marks_outlive_the_exclusion),
    ]
}

/// ケースごとに新しい記録で全件を流し、不合格のケース名を返す。
fn failed_cases(fault: Option<Fault>) -> Vec<&'static str> {
    let mut run = 0;
    let mut failed = Vec::new();
    for (name, case) in cases() {
        run += 1;
        if let Err(reason) = case(&Subject::new(fault)) {
            eprintln!("{fault:?}: {name}: {reason}");
            failed.push(name);
        }
    }
    assert_eq!(run, CASES);
    failed
}

#[test]
fn the_mock_store_meets_the_contract() {
    assert_eq!(failed_cases(None), Vec::<&str>::new());
}

#[test]
fn control_the_contract_cases_catch_broken_stores() {
    for (fault, expected) in [
        (Fault::SplitBegin, &["begin is unique"][..]),
        (Fault::ReleaseIgnoringNumber, &["mark numbers are unique"]),
        (
            Fault::ReleaseIgnoringGeneration,
            &["release is conditional"],
        ),
        (
            Fault::StoreIgnoringGeneration,
            &["store is unique", "refused store writes nothing"],
        ),
        (Fault::ReleaseOnUnlock, &["marks persist"]),
        (Fault::StaleRefresh, &["begin returns the stored refresh"]),
        (
            Fault::RefusedStoreClearsMark,
            &["store is unique", "refused store writes nothing"],
        ),
    ] {
        let failed = failed_cases(Some(fault));
        assert!(
            expected.iter().all(|name| failed.contains(name)),
            "{fault:?}: {failed:?}"
        );
    }
}
