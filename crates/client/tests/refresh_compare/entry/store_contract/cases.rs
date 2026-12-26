//! 契約ケースの本体（TASK-325 3/8。OCL-56・AUDB-20）。保存の口と読み戻しの口に総称。
//! 不合格の理由は検査の行ごとに変え、どの行で落ちたかを対照表が見分ける。

use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};

use super::super::*;

/// ケースが記録を動かし、読み戻すための試験側の口。
pub(super) trait RecordProbe {
    fn revoke(&self, key: u32);
    /// refresh を `OTHER` に書き換えて記録を有効にする（世代は進み、印は消える）。
    fn login_again(&self, key: u32);
    /// 記録が持ちうるどの期限よりも長く時間を進める。何もしない実装では、時間のケースは何も見ない。
    fn pass_time(&self);
    /// 同じ共有の記録を指す、別のインスタンスの口。プロセス内の状態（接続の束・写し・lock の表）は
    /// 共有せずに作る。共有する複製を返すと、インスタンス間の共有のケースは何も見ない。
    fn second_instance(&self) -> Self;
    /// 別の新しい記録を持つ同じ実装の口。その記録は有効で印が無い（総当たりが組ごとに使う）。
    fn fresh(&self) -> Self;
    /// 世代・保存中の refresh の番号・記録の有無。
    fn snapshot(&self, key: u32) -> (u64, u64, bool);
}

/// 別のセッションの key。`KEY` への操作の影響を受けないことを見る。
pub(super) const SECOND_KEY: u32 = 2;
/// 一度も記録を作っていない key。
pub(super) const ABSENT_KEY: u32 = 3;
/// 排他が保持されている間、2 つ目の取得が待ち続けることを見る poll の回数。
const HELD_POLLS: usize = 16;
/// 完了しないと判断するまでの poll の回数。
pub(super) const POLL_LIMIT: usize = 1_000;

/// 前の手順が成り立たないときの理由。それ自体を見る行は別の文言にする。
pub(super) const NOT_MARKED: &str = "setup: a mark was not placed";
pub(super) const NOT_STORED: &str = "setup: a store was not accepted";

/// 不合格の理由は固定の文言で、refresh の値を含めない。
pub(super) type Outcome = Result<(), &'static str>;

pub(super) fn ensure(ok: bool, reason: &'static str) -> Outcome {
    if ok { Ok(()) } else { Err(reason) }
}

fn renewed(number: u64) -> RenewedTokens {
    RenewedTokens::new(secret(number + ACCESS_OFFSET), secret(number))
}

/// `polls` 回までに完了すれば結果を返す。
pub(super) fn poll_up_to<F: Future>(mut fut: Pin<&mut F>, polls: usize) -> Option<F::Output> {
    let mut cx = Context::from_waker(Waker::noop());
    (0..polls).find_map(|_| match fut.as_mut().poll(&mut cx) {
        Poll::Ready(output) => Some(output),
        Poll::Pending => None,
    })
}

fn begin<S: SessionTokenStore<u32>>(
    store: &S,
    key: u32,
    observed: u64,
) -> Result<StoredRefresh, &'static str> {
    block_on(store.begin_refresh(&key, observed)).map_err(|_| "begin failed")
}

/// 印が置けることを確かめ、返った refresh の番号と印の番号を返す。
fn current<S: SessionTokenStore<u32>>(
    store: &S,
    key: u32,
    observed: u64,
    reason: &'static str,
) -> Result<(u64, SendMark), &'static str> {
    match begin(store, key, observed)? {
        StoredRefresh::Current { refresh, mark } => {
            Ok((RefreshId::from_secret(&refresh).number(), mark))
        }
        _ => Err(reason),
    }
}

/// 印が置けることを確かめ、その番号を返す。
pub(super) fn mark<S: SessionTokenStore<u32>>(
    store: &S,
    key: u32,
    observed: u64,
    reason: &'static str,
) -> Result<SendMark, &'static str> {
    current(store, key, observed, reason).map(|(_, mark)| mark)
}

fn unresolved<S: SessionTokenStore<u32>>(
    store: &S,
    key: u32,
    observed: u64,
    reason: &'static str,
) -> Outcome {
    let stayed = matches!(begin(store, key, observed)?, StoredRefresh::Unresolved);
    ensure(stayed, reason)
}

fn release<S: SessionTokenStore<u32>>(
    store: &S,
    key: u32,
    observed: u64,
    mark: SendMark,
) -> Outcome {
    block_on(store.release_mark(&key, observed, mark)).map_err(|_| "release failed")
}

pub(super) fn save<S: SessionTokenStore<u32>>(
    store: &S,
    key: u32,
    observed: u64,
    number: u64,
) -> Result<StoreRenewed, &'static str> {
    block_on(store.store_renewed(&key, observed, &renewed(number))).map_err(|_| "store failed")
}

pub(super) fn stored<S: SessionTokenStore<u32>>(
    store: &S,
    key: u32,
    observed: u64,
    number: u64,
) -> Outcome {
    ensure(
        save(store, key, observed, number)? == StoreRenewed::Stored,
        NOT_STORED,
    )
}

fn refused<S: SessionTokenStore<u32>>(store: &S, observed: u64, reason: &'static str) -> Outcome {
    ensure(
        save(store, KEY, observed, 10)? == StoreRenewed::Superseded,
        reason,
    )
}

pub(super) fn lock_once<S: SessionLock<u32>>(
    store: &S,
    key: u32,
    reason: &'static str,
) -> Result<(S::Guard, u64), &'static str> {
    poll_up_to(std::pin::pin!(store.acquire(&key)), POLL_LIMIT)
        .ok_or(reason)?
        .map_err(|_| "acquire failed")
}

fn generation<S: SessionLock<u32>>(store: &S, key: u32) -> Result<u64, &'static str> {
    block_on(store.generation(&key)).map_err(|_| "generation failed")
}

/// 保持中の 2 つ目の取得は待ち、解放の後に、その時点の世代で完了する。
pub(super) fn exclusion_is_held_until_the_drop<S>(store: &S) -> Outcome
where
    S: SessionTokenStore<u32> + RecordProbe,
{
    let (guard, held) = lock_once(store, KEY, "setup: acquire did not complete")?;
    let mut second = std::pin::pin!(store.acquire(&KEY));
    ensure(
        poll_up_to(second.as_mut(), HELD_POLLS).is_none(),
        "a second acquire completed while the exclusion was held",
    )?;
    mark(store, KEY, held, NOT_MARKED)?;
    stored(store, KEY, held, 10)?;
    drop(guard);
    let (_guard, seen) = poll_up_to(second, POLL_LIMIT)
        .ok_or("the waiting acquire did not complete after the drop")?
        .map_err(|_| "acquire failed")?;
    ensure(
        seen == store.snapshot(KEY).0,
        "the waiting acquire returned the generation from before the wait",
    )
}

pub(super) fn only_one_begin_wins<S: SessionTokenStore<u32> + RecordProbe>(store: &S) -> Outcome {
    let observed = generation(store, KEY)?;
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

pub(super) fn begin_judges_in_order<S: SessionTokenStore<u32> + RecordProbe>(store: &S) -> Outcome {
    mark(store, KEY, 0, NOT_MARKED)?;
    ensure(
        matches!(begin(store, KEY, 1)?, StoredRefresh::Superseded),
        "another generation was not superseded",
    )?;
    unresolved(store, KEY, 0, "a superseded begin cleared the mark")?;
    store.revoke(KEY);
    let revoked = generation(store, KEY)?;
    ensure(
        matches!(begin(store, KEY, 0)?, StoredRefresh::Missing),
        "a revoked record was not missing for the old generation",
    )?;
    ensure(
        matches!(begin(store, KEY, revoked)?, StoredRefresh::Missing),
        "a revoked record was not missing for its own generation",
    )
}

/// 古い（消費済みの）refresh を返すと、再提示で系列が失効する（AUDB-19）。
pub(super) fn begin_returns_the_stored_refresh<S>(store: &S) -> Outcome
where
    S: SessionTokenStore<u32> + RecordProbe,
{
    let (first, _) = current(store, KEY, 0, NOT_MARKED)?;
    ensure(
        first == store.snapshot(KEY).1,
        "begin returned another refresh",
    )?;
    stored(store, KEY, 0, 10)?;
    ensure(
        store.snapshot(KEY).1 == 10,
        "the store did not write the new refresh",
    )?;
    let now = generation(store, KEY)?;
    let (after_store, _) = current(store, KEY, now, "no mark could be placed after a store")?;
    ensure(
        after_store == 10,
        "begin after a store returned another refresh",
    )?;
    store.revoke(KEY);
    store.login_again(KEY);
    ensure(
        store.snapshot(KEY).1 == OTHER,
        "the new login did not write its refresh",
    )?;
    let now = generation(store, KEY)?;
    let (after_login, _) = current(store, KEY, now, "no mark could be placed after a login")?;
    ensure(
        after_login == OTHER,
        "begin after a new login returned another refresh",
    )
}

pub(super) fn release_needs_generation_and_number<S>(store: &S) -> Outcome
where
    S: SessionTokenStore<u32> + RecordProbe,
{
    let placed = mark(store, KEY, 0, NOT_MARKED)?;
    let before = store.snapshot(KEY);
    release(store, KEY, 1, placed)?;
    unresolved(
        store,
        KEY,
        0,
        "a release for another generation cleared the mark",
    )?;
    release(store, KEY, 0, SendMark::new(placed.number() + 1))?;
    unresolved(
        store,
        KEY,
        0,
        "a release with another number cleared the mark",
    )?;
    release(store, KEY, 0, placed)?;
    ensure(
        store.snapshot(KEY) == before,
        "a release changed the record",
    )?;
    mark(
        store,
        KEY,
        0,
        "a matching release did not clear the mark for the next begin",
    )
    .map(|_| ())
}

pub(super) fn mark_numbers_are_not_reused<S>(store: &S) -> Outcome
where
    S: SessionTokenStore<u32> + RecordProbe,
{
    let mut seen = vec![mark(store, KEY, 0, NOT_MARKED)?];
    release(store, KEY, 0, seen[0])?;
    seen.push(mark(
        store,
        KEY,
        0,
        "no mark could be placed after a release",
    )?);
    // 二重の解放は後の印を消さない。
    release(store, KEY, 0, seen[0])?;
    unresolved(store, KEY, 0, "a repeated release cleared a later mark")?;
    stored(store, KEY, 0, 10)?;
    let now = generation(store, KEY)?;
    seen.push(mark(store, KEY, now, "a store left the mark in place")?);
    store.revoke(KEY);
    store.login_again(KEY);
    let now = generation(store, KEY)?;
    seen.push(mark(store, KEY, now, "a new login left the mark in place")?);
    for (i, earlier) in seen.iter().enumerate() {
        ensure(!seen[i + 1..].contains(earlier), "a mark number was reused")?;
    }
    release(store, KEY, now, seen[0])?;
    unresolved(
        store,
        KEY,
        now,
        "an old number cleared the mark of a later generation",
    )
}

pub(super) fn only_one_store_wins<S: SessionTokenStore<u32> + RecordProbe>(store: &S) -> Outcome {
    mark(store, KEY, 0, NOT_MARKED)?;
    stored(store, KEY, 0, 10)?;
    refused(store, 0, "a repeated store was accepted")?;
    ensure(
        store.snapshot(KEY) == (1, 10, true),
        "repeated stores did not advance the record once",
    )?;
    mark(store, KEY, 1, "the store did not clear the mark")?;
    // 古い世代の遅れた保存は、進行中の送信の印を消さない。
    refused(store, 0, "a late store was accepted")?;
    unresolved(store, KEY, 1, "a late store cleared the mark")?;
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
        "concurrent stores did not advance the record once",
    )?;
    mark(store, KEY, 2, "concurrent stores left a mark in place").map(|_| ())
}

pub(super) fn a_refused_store_writes_nothing<S>(store: &S) -> Outcome
where
    S: SessionTokenStore<u32> + RecordProbe,
{
    mark(store, KEY, 0, NOT_MARKED)?;
    let before = store.snapshot(KEY);
    refused(store, 1, "another generation was accepted")?;
    ensure(store.snapshot(KEY) == before, "a refused store wrote")?;
    unresolved(store, KEY, 0, "a refused store cleared the mark")?;
    store.revoke(KEY);
    let revoked = store.snapshot(KEY);
    ensure(!revoked.2, "the revocation was not recorded")?;
    refused(
        store,
        0,
        "a store for the old generation of a revoked record was accepted",
    )?;
    refused(
        store,
        revoked.0,
        "a store for the generation of a revoked record was accepted",
    )?;
    ensure(
        store.snapshot(KEY) == revoked,
        "a refused store changed a revoked record",
    )
}

pub(super) fn generations_are_visible_before_unlock<S>(store: &S) -> Outcome
where
    S: SessionTokenStore<u32> + RecordProbe,
{
    let (guard, held) = lock_once(store, KEY, "setup: acquire did not complete")?;
    mark(store, KEY, held, NOT_MARKED)?;
    stored(store, KEY, held, 10)?;
    let after_store = generation(store, KEY)?;
    ensure(after_store > held, "the new generation was not visible")?;
    drop(guard);
    let (_guard, seen) = lock_once(store, KEY, "acquire did not complete after the drop")?;
    ensure(seen == after_store, "acquire saw another generation")?;
    store.revoke(KEY);
    let after_revoke = generation(store, KEY)?;
    ensure(after_revoke > after_store, "revocation did not advance")?;
    store.login_again(KEY);
    ensure(
        generation(store, KEY)? > after_revoke,
        "a new login did not advance",
    )
}

pub(super) fn marks_outlive_the_exclusion<S>(store: &S) -> Outcome
where
    S: SessionTokenStore<u32> + RecordProbe,
{
    let (guard, held) = lock_once(store, KEY, "setup: acquire did not complete")?;
    mark(store, KEY, held, NOT_MARKED)?;
    drop(guard);
    for _ in 0..3 {
        let (guard, held) = lock_once(store, KEY, "the exclusion could not be taken again")?;
        unresolved(
            store,
            KEY,
            held,
            "taking the exclusion again cleared the mark",
        )?;
        drop(guard);
    }
    unresolved(store, KEY, held, "the mark did not outlive the exclusion")
}

/// 両方の key を同じ世代にし、別の refresh を持たせてから見る。
pub(super) fn begin_is_per_key<S: SessionTokenStore<u32> + RecordProbe>(store: &S) -> Outcome {
    // 印を置かずに保存する（印を置くと、key を無視する開始がここで落ち、下の行を見ない）。
    stored(store, KEY, 0, 10)?;
    stored(store, SECOND_KEY, 0, 20)?;
    let (refresh, _) = current(store, SECOND_KEY, 1, NOT_MARKED)?;
    ensure(refresh == 20, "begin returned the refresh of another key")?;
    mark(store, KEY, 1, "begin placed a mark on another key").map(|_| ())
}

/// 印の番号は key ごとなので、両方の key で世代と番号が同じになりうる。
pub(super) fn release_is_per_key<S: SessionTokenStore<u32> + RecordProbe>(store: &S) -> Outcome {
    mark(store, KEY, 0, NOT_MARKED)?;
    let second = mark(store, SECOND_KEY, 0, NOT_MARKED)?;
    release(store, SECOND_KEY, 0, second)?;
    unresolved(store, KEY, 0, "a release cleared the mark of another key")?;
    mark(
        store,
        SECOND_KEY,
        0,
        "a release did not clear the mark of its own key",
    )
    .map(|_| ())
}

pub(super) fn store_is_per_key<S: SessionTokenStore<u32> + RecordProbe>(store: &S) -> Outcome {
    mark(store, KEY, 0, NOT_MARKED)?;
    mark(store, SECOND_KEY, 0, NOT_MARKED)?;
    let before = store.snapshot(KEY);
    stored(store, SECOND_KEY, 0, 20)?;
    ensure(
        store.snapshot(KEY) == before,
        "a store changed the record of another key",
    )?;
    unresolved(store, KEY, 0, "a store cleared the mark of another key")?;
    ensure(
        store.snapshot(SECOND_KEY) == (1, 20, true),
        "a store did not write the record of its own key",
    )
}

pub(super) fn generation_is_per_key<S: SessionTokenStore<u32> + RecordProbe>(store: &S) -> Outcome {
    mark(store, SECOND_KEY, 0, NOT_MARKED)?;
    stored(store, SECOND_KEY, 0, 20)?;
    let expected = store.snapshot(SECOND_KEY).0;
    ensure(
        expected != store.snapshot(KEY).0,
        "setup: the generations of the two keys are equal",
    )?;
    ensure(
        generation(store, SECOND_KEY)? == expected,
        "the generation of another key was read",
    )?;
    let (_guard, seen) = lock_once(store, SECOND_KEY, "setup: acquire did not complete")?;
    ensure(
        seen == expected,
        "acquire returned the generation of another key",
    )
}

/// 印は時間の経過で解けない（共有キャッシュの期限つきの印を落とす）。
pub(super) fn marks_outlive_time<S>(store: &S) -> Outcome
where
    S: SessionTokenStore<u32> + RecordProbe,
{
    mark(store, KEY, 0, NOT_MARKED)?;
    store.pass_time();
    unresolved(store, KEY, 0, "the passage of time cleared the mark")
}

pub(super) fn the_exclusion_is_shared_between_instances<S>(store: &S) -> Outcome
where
    S: SessionTokenStore<u32> + RecordProbe,
{
    let other = store.second_instance();
    let (guard, held) = lock_once(store, KEY, "setup: acquire did not complete")?;
    let mut second = std::pin::pin!(other.acquire(&KEY));
    ensure(
        poll_up_to(second.as_mut(), HELD_POLLS).is_none(),
        "two instances held the exclusion at once",
    )?;
    mark(store, KEY, held, NOT_MARKED)?;
    stored(store, KEY, held, 10)?;
    drop(guard);
    let (_guard, seen) = poll_up_to(second, POLL_LIMIT)
        .ok_or("another instance could not take the released exclusion")?
        .map_err(|_| "acquire failed")?;
    ensure(
        seen == store.snapshot(KEY).0,
        "another instance took the exclusion with an old generation",
    )
}

pub(super) fn marks_are_shared_between_instances<S>(store: &S) -> Outcome
where
    S: SessionTokenStore<u32> + RecordProbe,
{
    let other = store.second_instance();
    mark(store, KEY, 0, NOT_MARKED)?;
    unresolved(&other, KEY, 0, "another instance did not see the mark")
}

pub(super) fn generations_are_shared_between_instances<S>(store: &S) -> Outcome
where
    S: SessionTokenStore<u32> + RecordProbe,
{
    let other = store.second_instance();
    stored(store, KEY, 0, 10)?;
    ensure(
        generation(&other, KEY)? == store.snapshot(KEY).0,
        "another instance did not see the new generation",
    )
}

pub(super) fn a_key_never_written_has_no_record<S>(store: &S) -> Outcome
where
    S: SessionTokenStore<u32> + RecordProbe,
{
    ensure(
        matches!(begin(store, ABSENT_KEY, 0)?, StoredRefresh::Missing),
        "a key that never existed was not missing",
    )?;
    ensure(
        save(store, ABSENT_KEY, 0, 10)? == StoreRenewed::Superseded,
        "a store for a key that never existed was accepted",
    )?;
    ensure(
        matches!(begin(store, ABSENT_KEY, 0)?, StoredRefresh::Missing),
        "a refused store created a record",
    )
}

pub(super) fn unwinding_releases_the_exclusion<S>(store: &S) -> Outcome
where
    S: SessionTokenStore<u32> + RecordProbe,
{
    let (guard, held) = lock_once(store, KEY, "setup: acquire did not complete")?;
    mark(store, KEY, held, NOT_MARKED)?;
    // `resume_unwind` は panic の hook を呼ばずに巻き戻す。
    let unwound = catch_unwind(AssertUnwindSafe(move || {
        let _held = guard;
        resume_unwind(Box::new(()));
    }));
    ensure(unwound.is_err(), "setup: nothing was unwound")?;
    let (_guard, after) = lock_once(store, KEY, "unwinding did not release the exclusion")?;
    ensure(after == held, "unwinding changed the generation")?;
    unresolved(
        store,
        KEY,
        held,
        "unwinding removed the mark placed before it",
    )
}
