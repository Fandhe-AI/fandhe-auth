//! ログアウトの保存の口（`SessionLogoutStore`）を、開始・保存・解放・失効・再ログインと重ねて見るケース
//! （TASK-325。OCL-56・AUDB-20。#8248。名前は仮称）。流す入口は [`crate::suite::session_logout_store`]。
//!
//! 期待は `session_logout` の型の doc と、そこが継ぐ `SessionTokenStore`・`SessionLock` の doc の条件だけ。
//! 重ねるケースは、操作 X を 1〜8 回の poll で止めて列 Y を流し、「X を Y のどこか 1 点で止めずに実行する」
//! 順の結果との一致で決める。`Err` を返した呼び出しを含む組は順の結果と照らさず、後の記録だけを見る。
//! ログアウトで失効させた記録は refresh を期限まで残し、もう一度のログアウトはそれを返す（`Err` の後は
//! `D-2026-12-30-3` の (3)(a)。最初の呼び出しが何も変えずに失敗した後も返すのは利用者の決定 `D-2026-12-30-7` の (3)(j)。
//! 成功の後も求めるのは Claude の読み）。ログアウト以外の経路で失効させた記録には求めない。
//! 残した値は、期限の後のログアウトと、同じ key の再ログインで消す（`D-2026-12-30-7` の (3)(i)）。
//! `Err` の後の遅れた確定は、保存の分を遅れた確定の入口（#8240）が見る。ログアウトの遅れた確定は限界
//! （`D-2026-12-30-7` の (3)(k)）、開始・解放の遅れた確定も限界（`D-2026-12-30-7` の (3)(l)）。組込み先がコードで確かめる。
//! 時間を進められない環境は、「時間がたっても、ログアウトした記録が有効に戻らない」の 1 件だけを
//! 「確かめられない」と宣言できる（`D-2026-12-30-2` の (3)(h)。#8262）。期限の後を見る 1 件は
//! [`SessionLogoutStoreEnvironment::pass_expiry`]（既定は `pass_time`）を使い、宣言できない。

use std::future::Future;
use std::pin::Pin;

use fandhe_auth_client::refresh_coalesce::session_logout::SessionLogoutStore;
use fandhe_auth_client::refresh_coalesce::session_refresh::{
    SendMark, SessionTokenStore, StoreRenewed, StoredRefresh,
};
use fandhe_auth_client::refresh_coalesce::shared::SessionLock;

use super::cases::NOT_MARKED;
use super::harness::{
    Case, Cx, ENVIRONMENT, FIRST, HELD_TIMES, NOT_ACQUIRED, OTHER, Outcome, Port, SLOW, Seen, Stop,
    Unpaused, ensure,
};
use super::interleave::{beside, pause, report_first};
use super::{EnvironmentFailed, KeySlot, SessionTokenStoreEnvironment, TimePassage};

use KeySlot::{Absent, First, Second};

/// ログアウトの契約ケースを流すための環境。[`SessionTokenStoreEnvironment`] の条件に加えて、口が
/// [`SessionLogoutStore`] を実装する。試験の依存でだけ実装し、本番の型に実装しない。
///
/// 呼び直しで返すために refresh を別の欄に残す作りは、[`SessionTokenStoreEnvironment::read_back`] が
/// その残した値も refresh として返す（返さないと、失効した記録に残していないと読んで落ちる）。期限が
/// 過ぎていても、消していなければ返す。`login_again` は、本番の再ログインと同じ消去をする。
/// [`SessionTokenStoreEnvironment::pass_time`] は、失効した記録の元の期限も過ぎさせる。
/// 進めるのは時間だけで、環境が残した refresh を消さない（消すのは保存先の側）。
pub trait SessionLogoutStoreEnvironment: SessionTokenStoreEnvironment {
    /// `key` の記録に、今の記録に効く送信前の印が残っているかを読む。排他を取らずに読む。
    ///
    /// 失効した記録の印は口の戻り値からは見えないので、保存先を直接読む。印に世代などを持たせて
    /// 効かなくする作りは、効かない印を「無い」と返す。記録が無ければ偽。
    /// 印のある有効な記録には `true` を返す。
    fn mark_remains(
        &self,
        store: &Self::Store,
        key: &Self::Key,
    ) -> impl Future<Output = Result<bool, EnvironmentFailed>>;

    /// `key` の記録の元の期限が過ぎた状態にする（名前は仮称。期限だけを過ぎさせる形は Claude の案で、
    /// 人の確認待ち）。戻った後のログアウトは、残した refresh を返さず、残さないことを見る。
    ///
    /// 上書きしなければ [`SessionTokenStoreEnvironment::pass_time`] で時間を進める。時間を進められない
    /// 環境は上書きしないと不合格になる（[`TimePassage::Unsupported`] は [`EnvironmentFailed`] になり、
    /// 「確かめられない」にはならず、宣言もできない）。
    ///
    /// - 上書きするときは、記録の期限の欄を過去に書き換えて実装してよい。
    /// - 変えるのは期限だけ。残した refresh を消さず、失効・世代・印も変えず、定期の片付けも流さない。
    ///   環境が値を消すと、期限の後も返す・持ち続ける保存先が合格し、このケースは何も確かめない。
    /// - ケースは、呼ぶ前に開いた口を呼んだ後も使う。期限の写しを口の中に持つ保存先は、記録の
    ///   書き換えだけでは写しに届かないので、時間を進めるか、写しにも届く形で実装する。
    /// - 何もせずに `Ok` を返すと、正しい保存先は期限の内の値を返すので、「期限の後に返した」として
    ///   不合格になる（空振りで合格はしない）。
    fn pass_expiry(
        &self,
        store: &Self::Store,
        key: &Self::Key,
    ) -> impl Future<Output = Result<(), EnvironmentFailed>> {
        // 時間を進める形は、key を使わない。
        let _ = key;
        async move {
            match self.pass_time(store).await? {
                TimePassage::Passed => Ok(()),
                TimePassage::Unsupported => Err(EnvironmentFailed),
            }
        }
    }
}

const LOGOUT_FAILED: &str = "a logout failed";
const UNKNOWN_LOGOUT: &str = "a logout returned a refresh that the case never wrote";
const NOT_STORED_VALUE: &str = "a logout did not return the stored refresh";
const NOT_REVOKED: &str = "a logout did not revoke the record";
const NOT_ADVANCED: &str = "a logout did not advance the generation";
const MARK_LEFT: &str = "a logout left the send mark";
const HELD: &str = "a logout did not complete while the exclusion was held";
const NOT_ATOMIC: &str = "overlapping calls with a logout did not behave as atomic steps";
const REUSED: &str = "a mark number was reused across overlapping calls";
const BACKWARDS: &str = "a generation went backwards around a failed call";
const CAME_BACK: &str = "a logged out record came back after a failed call";
const HALF: &str = "a record was revoked without advancing the generation around a failed call";
const HALF_MARK: &str = "a revoked record kept the send mark after a failed call";
const IMPOSSIBLE: &str = "a logout or the record held a refresh it could not hold";
const NOT_ERASED: &str = "an expired refresh remained in the record after a logout";
const PREVIOUS: &str = "a refresh of the previous session remained after a new login";
const RETRY: &str = "a logout after a failed call did not return the stored refresh";
const LOCKED_GENERATION: &str = "acquire after a logout returned another generation";
const UNDONE: &str = "a logout was undone as time passed";
const WENT_BACK: &str = "a generation went backwards around overlapping calls";
const NOT_PAST: &str = "a revocation did not advance past a generation seen before it";
const STALE_VALUE: &str = "a logout returned a refresh older than the record held before it";
const NONE_RETURNED: &str = "no logout returned the stored refresh";
const OTHER_KEY: &str = "a logout or a record held the refresh of another key";
const ACROSS: &str = "calls on another key changed the result of a call";
const STILL_VALID: &str = "a record stayed valid after a successful logout or revocation";
const LOST_STORE: &str = "a successful store did not advance the generation";
const STALE_RECORD: &str = "the record held a refresh older than the one read before";
const MARK_DROPPED: &str = "a send mark was cleared without any successful call";
const LOST_VALUE: &str = "the record did not keep the refresh of a successful store";
const UNCONFIRMED_REVOKED: &str = "a revoked record could not be confirmed after a failed call";
const NOT_KEPT: &str = "a revoked record did not keep the refresh of a logout";
const NOT_AGAIN: &str = "a logout of a logged out record did not return the kept refresh";
const EXPIRED: &str = "a logout returned a refresh after its expiry";

/// ログアウトで失効させた記録は、失効の直前の refresh を残す（`D-2026-12-30-3` の (3)(a)）。
fn kept(record: Seen, number: u64) -> Outcome {
    ensure(record.refresh == Some(number), NOT_KEPT)
}

/// ログアウトの口の契約ケース。
pub(crate) fn logout_cases<E>() -> [(&'static str, Case<E>); 15]
where
    E: SessionLogoutStoreEnvironment,
    E::Store: SessionLogoutStore<E::Key>,
{
    [
        ("logout returns refresh", returns_the_stored_refresh),
        ("logout holds over time", holds_over_time),
        ("logout after expiry", returns_nothing_after_expiry),
        ("logout with mark", clears_the_mark),
        ("logout sees the newest refresh", sees_the_newest_refresh),
        ("repeated logout", repeated_logout),
        ("logout after revocation", after_a_revocation),
        ("logout absent key", an_absent_key),
        ("logout per key", is_per_key),
        ("logout while held", ignores_the_exclusion),
        ("overlap logout", overlapping_logout),
        ("overlap begin with logout", overlapping_begin),
        ("overlap store with logout", overlapping_store),
        ("overlap release with logout", overlapping_release),
        ("overlap logout across keys", overlapping_across_keys),
    ]
}

/// ログアウトを 1 回呼び、返った refresh を番号にする。
fn logout<E>(port: &Port<'_, E>, slot: KeySlot) -> Result<Option<u64>, &'static str>
where
    E: SessionLogoutStoreEnvironment,
    E::Store: SessionLogoutStore<E::Key>,
{
    let returned = port
        .drive()
        .run(port.store.revoke_session(port.key(slot)), 1)
        .ok_or(SLOW)?
        .map_err(|_| LOGOUT_FAILED)?;
    returned
        .map(|value| port.values().number(&value).ok_or(UNKNOWN_LOGOUT))
        .transpose()
}

fn mark_remains<E: SessionLogoutStoreEnvironment>(
    port: &Port<'_, E>,
    slot: KeySlot,
) -> Result<bool, &'static str> {
    let cx = port.records.cx;
    cx.call(cx.env.mark_remains(&port.store, port.key(slot)))
}

/// 失効した記録は、どの世代でも開始も保存も受けず、呼んでも変わらない。
fn stays_revoked<E: SessionTokenStoreEnvironment>(
    port: &Port<'_, E>,
    slot: KeySlot,
    old: u64,
    late_commits: bool,
) -> Outcome {
    let revoked = port.snapshot(slot)?;
    for observed in [old, revoked.generation] {
        ensure(
            matches!(port.begin(slot, observed)?, StoredRefresh::Missing),
            "a begin after a logout was not missing",
        )?;
        ensure(
            port.save(slot, observed, 10)? == StoreRenewed::Superseded,
            "a store after a logout was accepted",
        )?;
    }
    let after = port.snapshot(slot)?;
    let late = late_commits
        && !after.present
        && after.generation >= revoked.generation
        && after.kept_or_erased(&revoked);
    ensure(
        after == revoked || late,
        "a call after a logout changed the record",
    )
}

/// ログアウトの直後の条件を確かめてから `then` を流す。`then` は、元の口、別の口、始まりの世代、
/// ログアウトの後の記録を受ける。時間と期限のケースは、同じ呼び出しの並びの後を見る。
fn after_a_logout<E>(
    cx: &Cx<'_, E>,
    then: impl FnOnce(&Port<'_, E>, &Port<'_, E>, u64, Seen) -> Outcome,
) -> Outcome
where
    E: SessionLogoutStoreEnvironment,
    E::Store: SessionLogoutStore<E::Key>,
{
    let records = cx.fresh()?;
    let store = records.open()?;
    let other = records.open()?;
    let base = store.generation(First)?;
    ensure(logout(&store, First)? == Some(FIRST), NOT_STORED_VALUE)?;
    let record = store.snapshot(First)?;
    ensure(!record.present, NOT_REVOKED)?;
    ensure(record.generation > base, NOT_ADVANCED)?;
    kept(record, FIRST)?;
    ensure(
        other.generation(First)? == record.generation,
        "another instance did not see the generation of a logout",
    )?;
    acquires_at(&other, record.generation)?;
    stays_revoked(&other, First, base, false)?;
    returns_again(&store, &other, First)?;
    then(&store, &other, base, record)
}

fn returns_the_stored_refresh<E>(cx: &Cx<'_, E>) -> Outcome
where
    E: SessionLogoutStoreEnvironment,
    E::Store: SessionLogoutStore<E::Key>,
{
    after_a_logout(cx, |_, _, _, _| Ok(()))
}

/// 時間がたっても、ログアウトした記録は有効に戻らない。時間を進められない環境は「確かめられない」になり、
/// このケースだけは宣言できる（`D-2026-12-30-2` の (3)(h)）。
fn holds_over_time<E>(cx: &Cx<'_, E>) -> Outcome
where
    E: SessionLogoutStoreEnvironment,
    E::Store: SessionLogoutStore<E::Key>,
{
    after_a_logout(cx, |store, other, base, record| {
        other.pass_time()?;
        let later = store.snapshot(First)?;
        ensure(
            !later.present && later.generation >= record.generation,
            UNDONE,
        )?;
        stays_revoked(other, First, base, false)
    })
}

/// 記録の元の期限を過ぎた後は、どの口にも返さない。返さないだけでなく、最初の呼び出しの直後から記録に
/// 残さない。期限は [`SessionLogoutStoreEnvironment::pass_expiry`] で過ぎさせる（既定は `pass_time`）。
fn returns_nothing_after_expiry<E>(cx: &Cx<'_, E>) -> Outcome
where
    E: SessionLogoutStoreEnvironment,
    E::Store: SessionLogoutStore<E::Key>,
{
    after_a_logout(cx, |store, other, base, record| {
        // 期限が過ぎても、ログアウトしても、失効のままで世代は戻らない。
        let still_revoked = || {
            let now = store.snapshot(First)?;
            ensure(!now.present && now.generation >= record.generation, UNDONE)
        };
        pass_expiry(other, First)?;
        still_revoked()?;
        for port in [other, store] {
            ensure(logout(port, First)?.is_none(), EXPIRED)?;
            ensure(store.snapshot(First)?.refresh.is_none(), NOT_ERASED)?;
            still_revoked()?;
        }
        stays_revoked(other, First, base, false)
    })
}

fn pass_expiry<E: SessionLogoutStoreEnvironment>(
    port: &Port<'_, E>,
    slot: KeySlot,
) -> Result<(), &'static str> {
    let cx = port.records.cx;
    cx.call(cx.env.pass_expiry(&port.store, port.key(slot)))
}

/// 再ログインした記録をログアウト以外で失効させた後、前のセッションの値は返らず、残っていない。
fn forgets_the_previous_session<E>(store: &Port<'_, E>, other: &Port<'_, E>) -> Outcome
where
    E: SessionLogoutStoreEnvironment,
    E::Store: SessionLogoutStore<E::Key>,
{
    other.login_again(First)?;
    other.revoke(First)?;
    for port in [store, other] {
        ensure(matches!(logout(port, First)?, None | Some(OTHER)), PREVIOUS)?;
        let record = port.snapshot(First)?;
        ensure(!record.present, NOT_REVOKED)?;
        ensure(matches!(record.refresh, None | Some(OTHER)), PREVIOUS)?;
    }
    Ok(())
}

/// 排他を取ったときに返る世代も、読み戻しの世代と同じ。
fn acquires_at<E: SessionTokenStoreEnvironment>(port: &Port<'_, E>, generation: u64) -> Outcome {
    let (_guard, seen) = port.lock_once(First, "acquire did not complete after a logout")?;
    ensure(seen == generation, LOCKED_GENERATION)
}

fn clears_the_mark<E>(cx: &Cx<'_, E>) -> Outcome
where
    E: SessionLogoutStoreEnvironment,
    E::Store: SessionLogoutStore<E::Key>,
{
    let records = cx.fresh()?;
    let store = records.open()?;
    let other = records.open()?;
    let base = store.generation(First)?;
    store.mark(First, base, NOT_MARKED)?;
    ensure(
        mark_remains(&other, First)?,
        "setup: the environment did not report a placed mark",
    )?;
    ensure(
        logout(&other, First)? == Some(FIRST),
        "a logout of a marked record did not return the stored refresh",
    )?;
    ensure(!mark_remains(&store, First)?, MARK_LEFT)?;
    let record = store.snapshot(First)?;
    ensure(!record.present, NOT_REVOKED)?;
    ensure(record.generation > base, NOT_ADVANCED)?;
    kept(record, FIRST)?;
    stays_revoked(&store, First, base, false)?;
    returns_again(&store, &other, First)
}

/// 別の口が保存・解放・再ログインした後のログアウトは、その時点の refresh を返す。
fn sees_the_newest_refresh<E>(cx: &Cx<'_, E>) -> Outcome
where
    E: SessionLogoutStoreEnvironment,
    E::Store: SessionLogoutStore<E::Key>,
{
    let records = cx.fresh()?;
    let store = records.open()?;
    let other = records.open()?;
    let base = store.generation(First)?;
    store.snapshot(First)?;
    other.mark(First, base, NOT_MARKED)?;
    other.stored(First, base, 10)?;
    let now = other.generation(First)?;
    let placed = other.mark(First, now, NOT_MARKED)?;
    other.release(First, now, placed)?;
    // 次の送信の途中（印がある）。
    let old = other.mark(First, now, NOT_MARKED)?;
    ensure(
        logout(&store, First)? == Some(10),
        "a logout did not return the refresh stored by another instance",
    )?;
    let revoked = store.snapshot(First)?;
    ensure(!revoked.present, NOT_REVOKED)?;
    ensure(revoked.generation > now, NOT_ADVANCED)?;
    kept(revoked, 10)?;
    returns_again(&store, &other, First)?;
    other.login_again(First)?;
    let again = other.generation(First)?;
    ensure(
        again > revoked.generation,
        "a login after a logout did not advance the generation",
    )?;
    ensure(
        store.save(First, now, 11)? == StoreRenewed::Superseded,
        "a store from before a logout was accepted after a new login",
    )?;
    let new = other.mark(First, again, "no mark could be placed after a new login")?;
    ensure(new != old, "a mark number was reused after a logout")?;
    store.stale_release(First, now, old)?;
    store.stale_release(First, again, old)?;
    store.unresolved(
        First,
        again,
        "a release from before a logout cleared a later mark",
    )?;
    ensure(
        logout(&store, First)? == Some(OTHER),
        "a logout after a new login did not return the new refresh",
    )?;
    let record = store.snapshot(First)?;
    ensure(!record.present, NOT_REVOKED)?;
    ensure(record.generation > again, NOT_ADVANCED)?;
    kept(record, OTHER)?;
    returns_again(&store, &other, First)
}

/// ログアウトが失効させた記録は、もう一度のログアウトが残した値を返す。別の口と元の口で呼ぶ。
/// 保存先は最初の応答が届いたかを知らないので、成功した後の呼び出しにも求める（決定の文からの
/// Claude の読み）。
fn returns_again<E>(store: &Port<'_, E>, other: &Port<'_, E>, slot: KeySlot) -> Outcome
where
    E: SessionLogoutStoreEnvironment,
    E::Store: SessionLogoutStore<E::Key>,
{
    logs_out_the_revoked(store, other, slot, true)?;
    logs_out_the_revoked(store, store, slot, true)
}

/// 失効済みの記録へのログアウト。記録は戻らない。`by_logout`（ログアウトが失効させた記録）なら残した
/// 値を返し、ほかの経路の失効なら残っていた値か無し。
fn logs_out_the_revoked<E>(
    store: &Port<'_, E>,
    other: &Port<'_, E>,
    slot: KeySlot,
    by_logout: bool,
) -> Outcome
where
    E: SessionLogoutStoreEnvironment,
    E::Store: SessionLogoutStore<E::Key>,
{
    let before = store.snapshot(slot)?;
    let returned = logout(other, slot)?;
    ensure(
        returned.is_none() || returned == before.refresh,
        "a logout of a revoked record returned a refresh it did not hold",
    )?;
    ensure(
        !by_logout || returned.is_some() && returned == before.refresh,
        NOT_AGAIN,
    )?;
    let after = store.snapshot(slot)?;
    ensure(!after.present, "a logout made a revoked record valid")?;
    ensure(
        after.generation >= before.generation,
        "a logout of a revoked record took the generation back",
    )?;
    ensure(
        after.kept_or_erased(&before)
            && (after.refresh == before.refresh || after.generation > before.generation),
        "a logout of a revoked record rewrote its values",
    )?;
    ensure(!by_logout || after.refresh == before.refresh, NOT_KEPT)?;
    stays_revoked(store, slot, before.generation, false)
}

fn repeated_logout<E>(cx: &Cx<'_, E>) -> Outcome
where
    E: SessionLogoutStoreEnvironment,
    E::Store: SessionLogoutStore<E::Key>,
{
    let records = cx.fresh()?;
    let store = records.open()?;
    let other = records.open()?;
    ensure(logout(&store, First)? == Some(FIRST), NOT_STORED_VALUE)?;
    returns_again(&store, &other, First)?;
    forgets_the_previous_session(&store, &other)
}

fn after_a_revocation<E>(cx: &Cx<'_, E>) -> Outcome
where
    E: SessionLogoutStoreEnvironment,
    E::Store: SessionLogoutStore<E::Key>,
{
    let records = cx.fresh()?;
    let store = records.open()?;
    let other = records.open()?;
    store.revoke(First)?;
    logs_out_the_revoked(&store, &other, First, false)
}

fn an_absent_key<E>(cx: &Cx<'_, E>) -> Outcome
where
    E: SessionLogoutStoreEnvironment,
    E::Store: SessionLogoutStore<E::Key>,
{
    let records = cx.fresh()?;
    let store = records.open()?;
    ensure(
        logout(&store, Absent)?.is_none(),
        "a logout of a key never written returned a refresh",
    )?;
    ensure(
        matches!(store.begin(Absent, 0)?, StoredRefresh::Missing),
        "a logout created a record",
    )?;
    ensure(
        store.save(Absent, 0, 10)? == StoreRenewed::Superseded,
        "a store was accepted after a logout of a key never written",
    )?;
    let after = store.snapshot(Absent)?;
    ensure(
        !after.present && after.refresh.is_none() && after.access.is_none(),
        "a logout wrote to a key never written",
    )
}

fn is_per_key<E>(cx: &Cx<'_, E>) -> Outcome
where
    E: SessionLogoutStoreEnvironment,
    E::Store: SessionLogoutStore<E::Key>,
{
    let records = cx.fresh()?;
    let store = records.open()?;
    let base = store.generation(First)?;
    let other = store.generation(Second)?;
    store.stored(Second, other, 20)?;
    store.mark(First, base, NOT_MARKED)?;
    let before = store.snapshot(First)?;
    ensure(
        logout(&store, Second)? == Some(20),
        "a logout did not return the refresh of its own key",
    )?;
    ensure(
        store.snapshot(First)? == before && mark_remains(&store, First)?,
        "a logout changed the record of another key",
    )?;
    let second = store.snapshot(Second)?;
    ensure(!second.present, NOT_REVOKED)?;
    kept(second, 20)?;
    ensure(
        logout(&store, First)? == Some(FIRST),
        "a logout of one key took the refresh of another",
    )?;
    kept(store.snapshot(First)?, FIRST)?;
    let other_port = records.open()?;
    returns_again(&store, &other_port, Second)?;
    returns_again(&store, &other_port, First)
}

/// 排他の保持者（別の口と同じ口）を待たずにログアウトでき、保持者の後の保存は成立しない。
fn ignores_the_exclusion<E>(cx: &Cx<'_, E>) -> Outcome
where
    E: SessionLogoutStoreEnvironment,
    E::Store: SessionLogoutStore<E::Key>,
{
    for own in [false, true] {
        let records = cx.fresh()?;
        let store = records.open()?;
        let other = records.open()?;
        // 応答が遅いだけの口を、待つ口と取り違えないように先に確かめる。
        other.generation(Second)?;
        let (guard, held) = store.lock_once(First, NOT_ACQUIRED)?;
        store.mark(First, held, NOT_MARKED)?;
        let port = if own { &store } else { &other };
        let returned = port
            .drive()
            .run(port.store.revoke_session(port.key(First)), HELD_TIMES)
            .ok_or(HELD)?
            .map_err(|_| "a logout failed while the exclusion was held")?;
        ensure(
            returned.is_some_and(|value| port.values().number(&value) == Some(FIRST)),
            "a logout while held did not return the stored refresh",
        )?;
        // 排他を持ったままの時点で、失効の全部が効いている。
        let record = store.snapshot(First)?;
        ensure(!record.present, NOT_REVOKED)?;
        ensure(record.generation > held, NOT_ADVANCED)?;
        ensure(!mark_remains(&store, First)?, MARK_LEFT)?;
        kept(record, FIRST)?;
        ensure(
            store.save(First, held, 10)? == StoreRenewed::Superseded,
            "the holder stored after a logout",
        )?;
        stays_revoked(&store, First, held, false)?;
        drop(guard);
        let after = store.snapshot(First)?;
        ensure(
            !after.present && after.generation >= record.generation,
            NOT_REVOKED,
        )?;
        acquires_at(&store, after.generation)?;
        returns_again(&store, &other, First)?;
    }
    Ok(())
}

// ここから重ねるケース。

/// 重ねる前の記録の状態。
#[derive(Clone, Copy, Debug)]
enum Start {
    Unmarked,
    Marked,
    Revoked,
}

/// X を止めるまでの poll の回数の最大。
const PAUSE_POLLS: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    Begin,
    Store,
    Release,
    Logout,
    Login,
    Revoke,
}

/// 2 手までつなぐ操作。失効（環境の操作）は 1 手だけで重ねる。
const CHAINED: [Op; 5] = [Op::Begin, Op::Store, Op::Release, Op::Logout, Op::Login];

/// 呼び出し。`observed` はその key の始まりの世代との差、`number` は保存する番号。
#[derive(Clone, Copy, Debug)]
struct Call {
    op: Op,
    slot: KeySlot,
    observed: u64,
    number: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Res {
    Current(Option<u64>),
    Missing,
    Superseded,
    Unresolved,
    Stored,
    Refused,
    Done,
    NoMark,
    LoggedOut(Option<u64>),
    Failed,
}

/// 呼び出しの結果と、開始が置いた印。
type Sent = Result<(Res, Option<SendMark>), &'static str>;

/// 解放に渡す世代と印。
type Placed = Option<(u64, SendMark)>;

async fn perform<E>(port: &Port<'_, E>, base: u64, call: Call, placed: Placed) -> Sent
where
    E: SessionLogoutStoreEnvironment,
    E::Store: SessionLogoutStore<E::Key>,
{
    let (store, key) = (&port.store, port.key(call.slot));
    let env = port.records.cx.env;
    let observed = base.saturating_add(call.observed);
    let mut mark_placed = None;
    let result = match call.op {
        Op::Begin => match store.begin_refresh(key, observed).await {
            Ok(StoredRefresh::Current { refresh, mark }) => {
                mark_placed = Some(mark);
                Res::Current(port.values().number(&refresh))
            }
            Ok(StoredRefresh::Missing) => Res::Missing,
            Ok(StoredRefresh::Superseded) => Res::Superseded,
            Ok(StoredRefresh::Unresolved) => Res::Unresolved,
            _ => Res::Failed,
        },
        Op::Store => {
            let tokens = port.values().renewed(call.number);
            match store.store_renewed(key, observed, &tokens).await {
                Ok(StoreRenewed::Stored) => Res::Stored,
                Ok(StoreRenewed::Superseded) => Res::Refused,
                _ => Res::Failed,
            }
        }
        Op::Release => match placed {
            Some((at, mark)) => {
                let at = base.saturating_add(at);
                match store.release_mark(key, at, mark).await {
                    Ok(()) => Res::Done,
                    Err(_) => Res::Failed,
                }
            }
            None => Res::NoMark,
        },
        Op::Logout => match store.revoke_session(key).await {
            Ok(Some(value)) => {
                Res::LoggedOut(Some(port.values().number(&value).ok_or(UNKNOWN_LOGOUT)?))
            }
            Ok(None) => Res::LoggedOut(None),
            Err(_) => Res::Failed,
        },
        Op::Revoke => {
            let revoked = env.revoke(store, key).await;
            revoked.map_err(|EnvironmentFailed| ENVIRONMENT)?;
            Res::Done
        }
        Op::Login => {
            let tokens = port.values().renewed(OTHER);
            let logged_in = env.login_again(store, key, &tokens).await;
            logged_in.map_err(|EnvironmentFailed| ENVIRONMENT)?;
            Res::Done
        }
    };
    Ok((result, mark_placed))
}

/// 1 回の実行で持ち回る値。
struct Run {
    base: u64,
    /// [`KeySlot::Second`] の始まりの世代。
    second: u64,
    /// 準備と列の開始が返した印と、そのとき渡した世代。列の解放は直近のものを渡す。
    marks: Vec<(u64, SendMark)>,
    /// 止める操作が返した印。列の解放には渡さない（止めている間は受け取っていない）。
    x_mark: Option<SendMark>,
}

impl Run {
    /// 始まりの記録。印ありは元の口で印を置き（更新の途中）、失効済みは環境の失効を呼ぶ。
    fn prepare<E: SessionTokenStoreEnvironment>(
        port: &Port<'_, E>,
        start: Start,
    ) -> Result<Run, &'static str> {
        let base = port.generation(First)?;
        let second = port.generation(Second)?;
        let mut marks = Vec::new();
        match start {
            Start::Unmarked => {}
            Start::Marked => marks.push((0, port.mark(First, base, NOT_MARKED)?)),
            Start::Revoked => port.revoke(First)?,
        }
        Ok(Run {
            base,
            second,
            marks,
            x_mark: None,
        })
    }

    fn base_of(&self, slot: KeySlot) -> u64 {
        if slot == Second {
            self.second
        } else {
            self.base
        }
    }

    fn take(&mut self, call: Call, sent: (Res, Option<SendMark>)) -> Res {
        let (result, mark) = sent;
        self.marks.extend(mark.map(|mark| (call.observed, mark)));
        result
    }

    fn apply<E>(&mut self, port: &Port<'_, E>, call: Call) -> Result<Res, &'static str>
    where
        E: SessionLogoutStoreEnvironment,
        E::Store: SessionLogoutStore<E::Key>,
    {
        let placed = self.marks.last().copied();
        let sent = port
            .drive()
            .run(perform(port, self.base_of(call.slot), call, placed), 1)
            .ok_or(SLOW)??;
        Ok(self.take(call, sent))
    }

    /// 止める操作を呼び、結果を取り込む。
    fn take_x(&mut self, sent: (Res, Option<SendMark>)) -> Res {
        let (result, mark) = sent;
        self.x_mark = mark;
        result
    }

    fn apply_x<E>(&mut self, port: &Port<'_, E>, call: Call) -> Result<Res, &'static str>
    where
        E: SessionLogoutStoreEnvironment,
        E::Store: SessionLogoutStore<E::Key>,
    {
        let placed = self.marks.last().copied();
        let sent = port
            .drive()
            .run(perform(port, self.base, call, placed), 1)
            .ok_or(SLOW)??;
        Ok(self.take_x(sent))
    }

    fn reused(&self) -> bool {
        let all: Vec<SendMark> = self
            .marks
            .iter()
            .map(|&(_, mark)| mark)
            .chain(self.x_mark)
            .collect();
        all.iter()
            .enumerate()
            .any(|(at, mark)| all[at + 1..].contains(mark))
    }
}

/// 呼び出しの結果と、終わった後の記録。
#[derive(Debug, PartialEq, Eq)]
struct History {
    x: Res,
    y: Vec<Res>,
    /// 世代は進んだかだけを持つ（ログアウト・失効・再ログインが何進めるかは決まっていない）。
    record: Seen,
    marked: bool,
    next: Res,
    /// 最後に呼び直したログアウトが返した番号。
    recall: Option<u64>,
}

fn history<E>(
    ports: [&Port<'_, E>; 2],
    run: &mut Run,
    x: Res,
    y: Vec<Res>,
) -> Result<History, &'static str>
where
    E: SessionLogoutStoreEnvironment,
    E::Store: SessionLogoutStore<E::Key>,
{
    let [store, other] = ports;
    let mut record = store.snapshot(First)?;
    record.generation = store.since(record.generation, run.base)?;
    let observed = record.generation;
    record.generation = observed.min(1);
    let marked = mark_remains(store, First)?;
    let call = Call {
        op: Op::Begin,
        slot: First,
        observed,
        number: 0,
    };
    let next = run.apply(store, call)?;
    let recall = logout(other, First)?;
    Ok(History {
        x,
        y,
        record,
        marked,
        next,
        recall,
    })
}

/// 始まりの記録を作る。別の key の組は、2 つの key の世代に差が付くように、[`KeySlot::First`] を
/// 失効と再ログインで 2 回進めてから始める（値は再ログインの組になる）。
fn prepare<E: SessionTokenStoreEnvironment>(
    port: &Port<'_, E>,
    start: Start,
    across: bool,
) -> Result<Run, &'static str> {
    if across {
        for _ in 0..2 {
            port.revoke(First)?;
            port.login_again(First)?;
        }
    }
    Run::prepare(port, start)
}

/// X を元の口で `point` 番目の手順の直前（`point` が列の長さなら後）に、止めずに実行する。
fn in_order<E>(
    root: &Cx<'_, E>,
    start: Start,
    x: Call,
    y: &[Call],
    point: usize,
    port: usize,
    across: bool,
) -> Result<(History, Seen), &'static str>
where
    E: SessionLogoutStoreEnvironment,
    E::Store: SessionLogoutStore<E::Key>,
{
    let records = root.fresh()?;
    let store = records.open()?;
    let other = records.open()?;
    let ports = [&store, &other];
    let mut run = prepare(&store, start, across)?;
    let mut x_result = Res::Failed;
    let mut results = Vec::with_capacity(y.len());
    for step in 0..=y.len() {
        if step == point {
            x_result = run.apply_x(&store, x)?;
        }
        if let Some(&call) = y.get(step) {
            results.push(run.apply(ports[port], call)?);
        }
    }
    let second = second_record(&store, &run)?;
    Ok((history(ports, &mut run, x_result, results)?, second))
}

/// [`KeySlot::Second`] の記録。世代は進んだかだけを持つ。
fn second_record<E: SessionTokenStoreEnvironment>(
    port: &Port<'_, E>,
    run: &Run,
) -> Result<Seen, &'static str> {
    let mut record = port.snapshot(Second)?;
    record.generation = port.since(record.generation, run.second)?.min(1);
    Ok(record)
}

/// ログアウト以外の経路（環境の失効）で失効していうる。始まりの失効は、再ログインで上書きされる。
fn revoked_by_env(started_revoked: bool, calls: &[(Call, Res)]) -> bool {
    let called = |op| calls.iter().any(|(call, _)| call.op == op);
    called(Op::Revoke) || started_revoked && !called(Op::Login)
}

/// `Err` を返した呼び出しを含む組の後の記録。効いたかどうかは問わず、半端な効きと値の食い違いを見る。
/// `floor` は実行の間に読んだ最大の世代。
fn after_a_failure<E>(
    ports: [&Port<'_, E>; 2],
    port: usize,
    start: Start,
    (base, first): (u64, Option<u64>),
    calls: &[(Call, Res)],
    floor: u64,
) -> Result<(), &'static str>
where
    E: SessionLogoutStoreEnvironment,
    E::Store: SessionLogoutStore<E::Key>,
{
    let [store, _] = ports;
    let mut floor = floor;
    for port in ports {
        let read = port.generation(First)?;
        let record = port.snapshot(First)?;
        if read < floor || record.generation < read {
            return Err(BACKWARDS);
        }
        floor = record.generation;
    }
    let record = store.snapshot(First)?;
    let marked = matches!(start, Start::Marked);
    keeps_the_mark(store, First, marked, (base, first), calls, record)?;
    let logged_in = calls.iter().any(|(call, _)| call.op == Op::Login);
    let revoked = matches!(start, Start::Revoked)
        || calls.iter().any(|(call, result)| {
            matches!(result, Res::LoggedOut(_)) || call.op == Op::Revoke && *result == Res::Done
        });
    if revoked && !logged_in && record.present {
        return Err(CAME_BACK);
    }
    if !record.present && record.generation == base {
        return Err(HALF);
    }
    if !record.present && mark_remains(store, First)? {
        return Err(HALF_MARK);
    }
    let mut possible = vec![FIRST];
    for (call, result) in calls {
        match call.op {
            Op::Store if matches!(result, Res::Stored | Res::Failed) => possible.push(call.number),
            Op::Login => possible.push(OTHER),
            _ => {}
        }
    }
    let could = |number: Option<u64>| number.is_none_or(|n| possible.contains(&n));
    if !could(record.refresh) {
        return Err(IMPOSSIBLE);
    }
    for (_, result) in calls {
        let Res::LoggedOut(Some(number)) = *result else {
            continue;
        };
        // 再ログインが無ければ、失効した記録に残る値は失効の直前の値のまま。
        let differs = !logged_in && record.refresh.is_some_and(|kept| kept != number);
        if !could(Some(number)) || differs {
            return Err(IMPOSSIBLE);
        }
    }
    let by_env = revoked_by_env(matches!(start, Start::Revoked), calls);
    retries(ports, port, First, (base, by_env), calls, record)
}

/// 印ありから始まり、記録が有効で、世代が始まりのままか、再ログインが無く refresh が始まりの値 `first` の
/// ままなら、印を消す呼び出しは確定していない（保存は毎回違う値を書く）。印は残り、どの開始も refresh を
/// 返さない。印は別の依頼で読むので、無ければ記録を読み直し、変わっていないときだけ落とす。
fn keeps_the_mark<E>(
    store: &Port<'_, E>,
    slot: KeySlot,
    marked: bool,
    (base, first): (u64, Option<u64>),
    calls: &[(Call, Res)],
    record: Seen,
) -> Result<(), &'static str>
where
    E: SessionLogoutStoreEnvironment,
    E::Store: SessionLogoutStore<E::Key>,
{
    // `Err` の解放は確定したかが分からないので、解いたかもしれないと扱う。
    let released = calls
        .iter()
        .any(|(call, result)| call.op == Op::Release && matches!(result, Res::Done | Res::Failed));
    let logged_in = calls.iter().any(|(call, _)| call.op == Op::Login);
    let unchanged = record.generation == base || !logged_in && record.refresh == first;
    if !marked || released || !record.present || !unchanged {
        return Ok(());
    }
    let sent = calls
        .iter()
        .any(|(_, result)| matches!(result, Res::Current(_)));
    if sent {
        return Err(MARK_DROPPED);
    }
    if !mark_remains(store, slot)? {
        let again = store.snapshot(slot)?;
        if again.present && again.generation == record.generation && again.refresh == record.refresh
        {
            return Err(MARK_DROPPED);
        }
    }
    Ok(())
}

/// 記録を呼び直しで失効させ、返る値を確かめる。`record` は呼び直しの前の記録。`by_env` でなければ、
/// 最初の呼び出しが失効させていても何も変えていなくても、呼び直しは refresh を返す。列を流した口
/// （`port`）から先に呼び、止めた呼び出しの口（元の口）が最初に呼び直す組も作る。
fn retries<E>(
    ports: [&Port<'_, E>; 2],
    port: usize,
    slot: KeySlot,
    (base, by_env): (u64, bool),
    calls: &[(Call, Res)],
    record: Seen,
) -> Result<(), &'static str>
where
    E: SessionLogoutStoreEnvironment,
    E::Store: SessionLogoutStore<E::Key>,
{
    let [store, other] = ports;
    if !record.present {
        refuses_the_revoked(store, slot, base, logout_failed(calls))?;
    }
    let (near, far) = if port == 0 {
        (store, other)
    } else {
        (other, store)
    };
    let retried = logout(near, slot)?;
    let after = store.snapshot(slot)?;
    if after.present {
        return Err(if retried == record.refresh {
            NOT_REVOKED
        } else {
            RETRY
        });
    }
    if !by_env && retried.is_none() {
        return Err(RETRY);
    }
    if !by_env && after.refresh.is_none() {
        return Err(NOT_KEPT);
    }
    // 読み戻しと呼び直しの間に、`Err` の呼び出しが確定することがある。食い違ったら読み直して比べる。
    // 確定できたのは、読み戻した世代以上を渡した保存だけ（保存は世代が一致するときだけ書く）。
    let late = retried.is_some_and(|number| {
        calls.iter().any(|(call, result)| {
            call.op == Op::Store
                && *result == Res::Failed
                && call.number == number
                && base + call.observed >= record.generation
        })
    });
    let fits = retried == record.refresh
        || !record.present && retried.is_none()
        || retried.is_some() && retried == after.refresh
        || late;
    if !fits {
        return Err(RETRY);
    }
    // もう一方の口の呼び直しも、同じ値を返す。
    if !by_env && logout(far, slot)? != after.refresh {
        return Err(RETRY);
    }
    refuses_the_revoked(store, slot, base, logout_failed(calls))
}

fn logout_failed(calls: &[(Call, Res)]) -> bool {
    calls
        .iter()
        .any(|(call, result)| call.op == Op::Logout && *result == Res::Failed)
}

fn refuses_the_revoked<E: SessionTokenStoreEnvironment>(
    port: &Port<'_, E>,
    slot: KeySlot,
    old: u64,
    late_commits: bool,
) -> Result<(), &'static str> {
    match stays_revoked(port, slot, old, late_commits) {
        Ok(()) => Ok(()),
        Err(Stop::Failed(reason)) => Err(reason),
        Err(Stop::Unconfirmed(_)) => Err(UNCONFIRMED_REVOKED),
    }
}

/// `Err` の有無によらず、key ごとに見る条件。`calls` はその key の呼び出し（別の key の組でなければ、
/// 先頭が止めた X、続きが列）、`base` はその key の始まりの世代、`record` は終わった後の記録
/// （世代は読んだ値のまま）。
fn check_observed(
    calls: &[(Call, Res)],
    base: u64,
    observed: KeyReads,
    (record, started_revoked): (Seen, bool),
) -> Result<(), &'static str> {
    if record.generation < observed.seen {
        return Err(WENT_BACK);
    }
    // 成功を返した呼び出しの効果は、`Err` の呼び出しがあっても残る。
    let logged_in = calls.iter().any(|(c, _)| c.op == Op::Login);
    let revoked = calls.iter().any(|(call, result)| {
        matches!(result, Res::LoggedOut(_)) || call.op == Op::Revoke && *result == Res::Done
    });
    if revoked && !logged_in && record.present {
        return Err(STILL_VALID);
    }
    // 成立した保存は、世代を 1 進める。
    let stored = calls
        .iter()
        .filter(|(call, result)| call.op == Op::Store && *result == Res::Stored);
    if record.generation < stored.fold(base, |generation, _| generation.saturating_add(1)) {
        return Err(LOST_STORE);
    }
    // 有効なままで、成否の分からない保存が無ければ、残るのは最後に成立した保存の値。
    let unknown = calls
        .iter()
        .any(|(call, result)| call.op == Op::Store && *result == Res::Failed);
    let last = calls
        .iter()
        .filter(|(call, result)| call.op == Op::Store && *result == Res::Stored)
        .max_by_key(|(call, _)| call.observed);
    if record.present
        && !logged_in
        && !unknown
        && last.is_some_and(|(call, _)| record.refresh != Some(call.number))
    {
        return Err(LOST_VALUE);
    }
    // 再ログインの値を許すのは、再ログインの後の有効な記録を読めていないときだけ。読めていれば、その
    // 値か後の保存の値になる。
    let relogin = |kept: Option<u64>| logged_in && !observed.relogin_read && kept == Some(OTHER);
    let Some(valid) = observed.valid else {
        // 始まりから失効している記録に残る値は、始まりの値か再ログインの値か「なし」。
        let kept = record.refresh;
        if kept.is_some() && kept != observed.start && !relogin(kept) {
            return Err(STALE_RECORD);
        }
        return Ok(());
    };
    if !record.present && record.generation <= valid.generation {
        return Err(NOT_PAST);
    }
    // 読んだ後に確定しうる保存の番号。保存は世代が一致するときだけ書いて世代を進めるので、読んだ
    // 世代より前を渡した保存は、読んだ後には書けない。
    let later: Vec<u64> = calls
        .iter()
        .filter(|(call, result)| {
            call.op == Op::Store
                && matches!(result, Res::Stored | Res::Failed)
                && base + call.observed >= valid.generation
        })
        .map(|(call, _)| call.number)
        .collect();
    // 記録に残る値は、読んだ値か、読んだ後に確定しうる保存か再ログインの値。失効した記録は「なし」でもよい。
    let kept = record.refresh;
    let possible = kept == valid.refresh
        || kept.is_some_and(|number| later.contains(&number))
        || !record.present && kept.is_none()
        || relogin(kept);
    // 有効なまま世代が同じなら、何も書かれていない。
    let untouched = record.present && record.generation == valid.generation;
    if !possible || untouched && kept != valid.refresh {
        return Err(STALE_RECORD);
    }
    // 再ログインがあると、有効な記録を読んだ時点より前にログアウトが効きうるので、返る値は見ない。
    let mut succeeded = false;
    let mut returned = false;
    for (_, result) in calls {
        let Res::LoggedOut(value) = *result else {
            continue;
        };
        succeeded = true;
        let Some(number) = value else { continue };
        returned = true;
        // 再ログインの後の有効な記録を読めていれば、その値でない再ログインの値は返らない。
        let stale_login = observed.relogin_read && number == OTHER;
        if (!logged_in || stale_login) && valid.refresh != Some(number) && !later.contains(&number)
        {
            return Err(STALE_VALUE);
        }
    }
    let revoked_elsewhere = calls.iter().any(|(c, _)| c.op == Op::Revoke);
    // 再ログインがあっても、終わりに失効していれば、有効な記録をどれかのログアウトが失効させている。
    if succeeded
        && !returned
        && !logout_failed(calls)
        && !revoked_elsewhere
        && !(logged_in && record.present)
    {
        return Err(NONE_RETURNED);
    }
    // ログアウトが失効させた記録は、`Err` の有無によらず refresh を残す。
    let by_env = revoked_by_env(started_revoked, calls);
    if !record.present && !by_env && record.refresh.is_none() {
        return Err(NOT_KEPT);
    }
    // 環境の失効が無ければ、記録は有効かログアウトが残した値を持つので、どのログアウトも refresh を返す。
    let env_touched = started_revoked || calls.iter().any(|(c, _)| c.op == Op::Revoke);
    let nothing = calls.iter().any(|(_, r)| *r == Res::LoggedOut(None));
    if !env_touched && nothing {
        return Err(NOT_AGAIN);
    }
    Ok(())
}

/// 止める操作の呼び出し。始まりの世代を渡し、保存は番号 10 を書く。
fn paused_call(op: Op) -> Call {
    Call {
        op,
        slot: First,
        observed: 0,
        number: 10,
    }
}

/// 止めた呼び出しを置いたまま進めた列の結果。
struct Overlapped {
    x: Res,
    calls: Vec<Call>,
    results: Vec<Res>,
    /// X を先に終えた手の位置。
    waited: Option<usize>,
    /// X が、止めた直後の読み戻しの間に終わった（重なっていない）。
    early: bool,
    /// [`KeySlot::First`] と [`KeySlot::Second`] の読み戻し。
    observed: [KeyReads; 2],
}

/// 1 つの key の、始まりと実行の間に読んだ記録。
#[derive(Clone, Copy)]
struct KeyReads {
    /// 読んだ最大の世代。
    seen: u64,
    /// 最後に読めた有効な記録。
    valid: Option<Seen>,
    /// 始まりの記録の refresh。
    start: Option<u64>,
    /// 再ログインを呼んだ後か、その後に有効な記録を読めたか。
    login_sent: bool,
    relogin_read: bool,
}

impl KeyReads {
    fn note(&mut self, record: Seen) {
        self.seen = self.seen.max(record.generation);
        if record.present {
            self.valid = Some(record);
            self.relogin_read |= self.login_sent;
        }
    }
}

/// 止めた X を置いたまま、`slot` の記録を `at` の口の後で読んで数える。
fn read_record<E>(
    root: &Cx<'_, E>,
    at: &Port<'_, E>,
    slot: KeySlot,
    paused: Pin<&mut dyn Future<Output = Sent>>,
    x_sent: &mut Option<Sent>,
    observed: &mut [KeyReads; 2],
) -> Result<(), &'static str>
where
    E: SessionLogoutStoreEnvironment,
    E::Store: SessionLogoutStore<E::Key>,
{
    let read = root.env.read_back(&at.store, at.key(slot));
    let read = beside(root.drive, paused, x_sent, read)?;
    let record = at.seen(read.map_err(|EnvironmentFailed| ENVIRONMENT)?)?;
    observed[usize::from(slot == Second)].note(record);
    Ok(())
}

/// X を元の口で `polls` 回 poll して止め、`steps` を `port` の口で流してから X を終える。X が先に
/// 終われば `None`。
fn drive_overlap<E>(
    root: &Cx<'_, E>,
    ports: [&Port<'_, E>; 2],
    run: &mut Run,
    x: Call,
    polls: usize,
    steps: &[(Op, KeySlot)],
    port: usize,
) -> Result<Option<Overlapped>, &'static str>
where
    E: SessionLogoutStoreEnvironment,
    E::Store: SessionLogoutStore<E::Key>,
{
    let drive = root.drive;
    let [store, _] = ports;
    let at = ports[port];
    let base = run.base;
    let held = run.marks.last().copied();
    // 始まりの記録も数える（X が、最初の読み戻しより前に失効させることがある）。
    let mut reads = [First, Second].map(|slot| KeyReads {
        seen: run.base_of(slot),
        valid: None,
        start: None,
        login_sent: false,
        relogin_read: false,
    });
    let second = steps.iter().any(|&(_, slot)| slot == Second);
    for (read, slot) in reads.iter_mut().zip([First, Second]) {
        if slot == First || second {
            let record = store.snapshot(slot)?;
            read.start = record.refresh;
            read.note(record);
        }
    }
    let mut paused: Pin<Box<dyn Future<Output = Sent> + '_>> =
        Box::pin(perform(store, base, x, held));
    if pause(drive, paused.as_mut(), polls).is_some() {
        return Ok(None);
    }
    let mut x_sent = None;
    let mut waited = None;
    let mut calls = Vec::with_capacity(steps.len());
    let mut results = Vec::with_capacity(steps.len());
    read_record(root, at, First, paused.as_mut(), &mut x_sent, &mut reads)?;
    let early = x_sent.is_some();
    for (step, &(op, slot)) in steps.iter().enumerate() {
        let finished = x_sent.is_some();
        let observed = if matches!(op, Op::Begin | Op::Store) {
            let read = at.store.generation(at.key(slot));
            let read = beside(drive, paused.as_mut(), &mut x_sent, read)?;
            let read = read.map_err(|_| "generation failed")?;
            let key = &mut reads[usize::from(slot == Second)];
            key.seen = key.seen.max(read);
            at.since(read, run.base_of(slot))?
        } else {
            0
        };
        let call = Call {
            op,
            slot,
            observed,
            number: 20 + step as u64,
        };
        let placed = run.marks.last().copied();
        let sent = perform(at, run.base_of(slot), call, placed);
        let sent = beside(drive, paused.as_mut(), &mut x_sent, sent)??;
        results.push(run.take(call, sent));
        calls.push(call);
        reads[usize::from(slot == Second)].login_sent |= op == Op::Login;
        // 書き込みうる操作の後は、止めた X を終える前に記録を読んでおく。
        if !matches!(op, Op::Begin | Op::Release) {
            read_record(root, at, First, paused.as_mut(), &mut x_sent, &mut reads)?;
            if second {
                read_record(root, at, Second, paused.as_mut(), &mut x_sent, &mut reads)?;
            }
        }
        if !finished && x_sent.is_some() {
            waited = Some(step);
        }
    }
    let sent = match x_sent {
        Some(sent) => sent,
        None => drive.run(paused, 1).ok_or(SLOW)?,
    };
    Ok(Some(Overlapped {
        x: run.take_x(sent?),
        calls,
        results,
        waited,
        early,
        observed: reads,
    }))
}

/// X を止めた 1 回の実行が、列と重なったか。
#[derive(Clone, Copy, PartialEq, Eq)]
enum PauseReach {
    /// X が `polls` 回より前に終わった。
    Ended,
    /// X が、止めた直後の読み戻しの間に終わった。
    Early,
    Overlapped,
}

/// 1 組を流す。`port` は列 Y の口。
fn one_overlap<E>(
    root: &Cx<'_, E>,
    start: Start,
    x: Op,
    polls: usize,
    ops: &[Op],
    port: usize,
) -> Result<PauseReach, &'static str>
where
    E: SessionLogoutStoreEnvironment,
    E::Store: SessionLogoutStore<E::Key>,
{
    let records = root.fresh()?;
    let store = records.open()?;
    let other = records.open()?;
    let ports = [&store, &other];
    let mut run = prepare(&store, start, false)?;
    let x = paused_call(x);
    let steps: Vec<_> = ops.iter().map(|&op| (op, First)).collect();
    let Some(got) = drive_overlap(root, ports, &mut run, x, polls, &steps, port)? else {
        return Ok(PauseReach::Ended);
    };
    let reach = if got.early {
        PauseReach::Early
    } else {
        PauseReach::Overlapped
    };
    if run.reused() {
        return Err(REUSED);
    }
    let failed = got.x == Res::Failed || got.results.contains(&Res::Failed);
    let all: Vec<_> = std::iter::once((x, got.x.clone()))
        .chain(got.calls.iter().copied().zip(got.results.iter().cloned()))
        .collect();
    let [first, _] = got.observed;
    let record = store.snapshot(First)?;
    let revoked = matches!(start, Start::Revoked);
    check_observed(&all, run.base, first, (record, revoked))?;
    for port in ports {
        if port.generation(First)? < record.generation {
            return Err(WENT_BACK);
        }
    }
    if failed {
        let began = (run.base, got.observed[0].start);
        after_a_failure(ports, port, start, began, &all, first.seen)?;
        return Ok(reach);
    }
    let seen = history(ports, &mut run, got.x, got.results)?;
    if run.reused() {
        return Err(REUSED);
    }
    recalls_kept(revoked_by_env(revoked, &all), &seen)?;
    // 重なっていなければ、X が先の順だけ。
    let points = match got.waited {
        _ if got.early => 0,
        Some(step) => step + 1,
        None => got.calls.len(),
    };
    for point in 0..=points {
        if in_order(root, start, x, &got.calls, point, port, false)?.0 == seen {
            return Ok(reach);
        }
    }
    Err(NOT_ATOMIC)
}

/// 別の key の操作を重ねる 1 組。key が違えば互いに影響しないので、「X の後に列」の順の結果と照らす。
fn one_across<E>(
    root: &Cx<'_, E>,
    start: Start,
    x: Op,
    polls: usize,
    ops: &[Op],
    port: usize,
) -> Result<PauseReach, &'static str>
where
    E: SessionLogoutStoreEnvironment,
    E::Store: SessionLogoutStore<E::Key>,
{
    let records = root.fresh()?;
    let store = records.open()?;
    let other = records.open()?;
    let ports = [&store, &other];
    let mut run = prepare(&store, start, true)?;
    let x = paused_call(x);
    let steps: Vec<_> = ops.iter().map(|&op| (op, Second)).collect();
    let Some(got) = drive_overlap(root, ports, &mut run, x, polls, &steps, port)? else {
        return Ok(PauseReach::Ended);
    };
    let reach = if got.early {
        PauseReach::Early
    } else {
        PauseReach::Overlapped
    };
    let second = second_record(&store, &run)?;
    let own_first = |number: Option<u64>| number.is_none_or(|n| n == OTHER || n == x.number);
    let own_second = |number: Option<u64>| {
        number
            .is_none_or(|n| n == super::harness::SECOND || got.calls.iter().any(|c| c.number == n))
    };
    let x_value = match got.x {
        Res::LoggedOut(value) => value,
        _ => None,
    };
    let second_values = got.results.iter().filter_map(|result| match *result {
        Res::LoggedOut(value) => value,
        _ => None,
    });
    if !own_first(x_value)
        || !own_first(store.snapshot(First)?.refresh)
        || !own_second(second.refresh)
        || second_values.into_iter().any(|n| !own_second(Some(n)))
    {
        return Err(OTHER_KEY);
    }
    let calls_of = [
        vec![(x, got.x.clone())],
        got.calls
            .iter()
            .copied()
            .zip(got.results.iter().cloned())
            .collect(),
    ];
    let failed = got.x == Res::Failed || got.results.contains(&Res::Failed);
    for ((slot, calls), observed) in [First, Second].into_iter().zip(&calls_of).zip(got.observed) {
        let record = store.snapshot(slot)?;
        let revoked = matches!(start, Start::Revoked) && slot == First;
        check_observed(calls, run.base_of(slot), observed, (record, revoked))?;
        if !record.present && mark_remains(&store, slot)? {
            return Err(MARK_LEFT);
        }
        // 始まりの印は First だけに立てる。
        let marked = matches!(start, Start::Marked) && slot == First;
        let began = (run.base_of(slot), observed.start);
        keeps_the_mark(&store, slot, marked, began, calls, record)?;
        for port in ports {
            if port.generation(slot)? < record.generation {
                return Err(WENT_BACK);
            }
        }
        // `Err` があると順の結果と照らさないので、key ごとに呼び直して失効を確かめる。
        if failed {
            let by_env = revoked_by_env(revoked, calls);
            retries(
                ports,
                port,
                slot,
                (run.base_of(slot), by_env),
                calls,
                record,
            )?;
        }
    }
    if failed {
        return Ok(reach);
    }
    let seen = history(ports, &mut run, got.x, got.results)?;
    let by_env = revoked_by_env(matches!(start, Start::Revoked), &calls_of[0]);
    recalls_kept(by_env, &seen)?;
    // もう 1 つの key も、順の結果との一致とは別に、呼び直しが残した値を返すことを見る。
    let again = logout(&other, Second)?;
    let kept = second.refresh;
    let expected = in_order(root, start, x, &got.calls, 0, port, true)?;
    ensure_eq(&expected, &(seen, second))?;
    if again.is_none() || again != kept {
        return Err(NOT_AGAIN);
    }
    Ok(reach)
}

/// 順の結果の後の呼び直し。環境の失効が無ければ、記録の値を返す。
fn recalls_kept(by_env: bool, seen: &History) -> Result<(), &'static str> {
    if !by_env && (seen.recall.is_none() || seen.recall != seen.record.refresh) {
        return Err(NOT_AGAIN);
    }
    Ok(())
}

fn ensure_eq(expected: &(History, Seen), got: &(History, Seen)) -> Result<(), &'static str> {
    if expected == got { Ok(()) } else { Err(ACROSS) }
}

/// 止める操作 `x` に重ねる列。X がログアウトでなければ、ログアウトを含む列だけ。
fn sequences(x: Op) -> Vec<Vec<Op>> {
    let mut all: Vec<Vec<Op>> = CHAINED.iter().map(|&op| vec![op]).collect();
    for first in CHAINED {
        all.extend(CHAINED.iter().map(|&second| vec![first, second]));
    }
    if x == Op::Logout {
        all.push(vec![Op::Revoke]);
    } else {
        all.retain(|ops| ops.contains(&Op::Logout));
    }
    all
}

type OneOverlap<E> =
    fn(&Cx<'_, E>, Start, Op, usize, &[Op], usize) -> Result<PauseReach, &'static str>;

/// `lists` の列と `starts` の始まりと 2 つの口の全部の組を、X を止める回数を変えて流す。
fn every_overlap<E: SessionTokenStoreEnvironment>(
    cx: &Cx<'_, E>,
    one: OneOverlap<E>,
    unpaused: &mut Unpaused,
    x: Op,
    starts: &[Start],
    lists: &[Vec<Op>],
) -> Result<(), &'static str> {
    for ops in lists {
        for &start in starts {
            // 別の口と元の口。
            for port in [1, 0] {
                unpaused.total += 1;
                let mut overlapped = false;
                for polls in 1..=PAUSE_POLLS {
                    let reach = one(cx, start, x, polls, ops, port).inspect_err(|_| {
                        report_first(format_args!(
                            "{x:?} from {start:?}, {polls} polls, {ops:?} on {port}"
                        ));
                    })?;
                    match reach {
                        PauseReach::Ended => break,
                        PauseReach::Early => {}
                        PauseReach::Overlapped => overlapped = true,
                    }
                }
                unpaused.never += usize::from(!overlapped);
            }
        }
    }
    Ok(())
}

fn overlapped<E>(cx: &Cx<'_, E>, case: &'static str, x: Op, starts: &[Start]) -> Outcome
where
    E: SessionLogoutStoreEnvironment,
    E::Store: SessionLogoutStore<E::Key>,
{
    let mut unpaused = Unpaused {
        case,
        never: 0,
        total: 0,
    };
    every_overlap(cx, one_overlap, &mut unpaused, x, starts, &sequences(x))?;
    cx.unpaused.borrow_mut().push(unpaused);
    Ok(())
}

fn overlapping_across_keys<E>(cx: &Cx<'_, E>) -> Outcome
where
    E: SessionLogoutStoreEnvironment,
    E::Store: SessionLogoutStore<E::Key>,
{
    let mut unpaused = Unpaused {
        case: "overlap logout across keys",
        never: 0,
        total: 0,
    };
    let with_logout = [
        vec![Op::Logout],
        vec![Op::Store, Op::Logout],
        vec![Op::Logout, Op::Store],
    ];
    let mut for_logout = with_logout.to_vec();
    for_logout.push(vec![Op::Store]);
    for (x, starts, lists) in [
        (
            Op::Logout,
            &[Start::Unmarked, Start::Marked][..],
            &for_logout[..],
        ),
        (
            Op::Begin,
            &[Start::Unmarked, Start::Marked][..],
            &with_logout[..],
        ),
        (
            Op::Store,
            &[Start::Unmarked, Start::Marked][..],
            &with_logout[..],
        ),
        (Op::Release, &[Start::Marked][..], &with_logout[..]),
    ] {
        every_overlap(cx, one_across, &mut unpaused, x, starts, lists)?;
    }
    cx.unpaused.borrow_mut().push(unpaused);
    Ok(())
}

fn overlapping_logout<E>(cx: &Cx<'_, E>) -> Outcome
where
    E: SessionLogoutStoreEnvironment,
    E::Store: SessionLogoutStore<E::Key>,
{
    let starts = [Start::Unmarked, Start::Marked, Start::Revoked];
    overlapped(cx, "overlap logout", Op::Logout, &starts)
}

fn overlapping_begin<E>(cx: &Cx<'_, E>) -> Outcome
where
    E: SessionLogoutStoreEnvironment,
    E::Store: SessionLogoutStore<E::Key>,
{
    let starts = [Start::Unmarked, Start::Marked];
    overlapped(cx, "overlap begin with logout", Op::Begin, &starts)
}

fn overlapping_store<E>(cx: &Cx<'_, E>) -> Outcome
where
    E: SessionLogoutStoreEnvironment,
    E::Store: SessionLogoutStore<E::Key>,
{
    let starts = [Start::Unmarked, Start::Marked];
    overlapped(cx, "overlap store with logout", Op::Store, &starts)
}

fn overlapping_release<E>(cx: &Cx<'_, E>) -> Outcome
where
    E: SessionLogoutStoreEnvironment,
    E::Store: SessionLogoutStore<E::Key>,
{
    overlapped(
        cx,
        "overlap release with logout",
        Op::Release,
        &[Start::Marked],
    )
}
