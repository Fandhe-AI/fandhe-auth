//! 失敗を返した保存が、後から遅れて確定する場面のケース（#8240。OCL-56・AUDB-20）。
//! 流す入口は [`crate::suite::session_late_commit_store`]。失敗と遅れを起こせる組込み先だけが使う
//! 任意の入口で、起こせない組込み先はコードで確かめる（`docs/records/t325-store-usage.md` の 11 章）。
//! 型・口・ケースの名前と合否の形は仮称と Claude の案。
//!
//! どのケースも、印を置いてから保存を失敗させ、書き込みを止めておいたまま間の操作を流し、止めた
//! 書き込みを通して記録を見る。失敗を起こせたことを確かめられない組は「確かめられない」にする。
//! 世代は、下がっていないこと、`late store alone` で書いたときに失敗の前より大きいこと、次の操作に
//! 使うことを見る（進む数は見ない。値も印も変えず世代だけを余分に進める形は見ないと決めた）。

use std::future::Future;

use fandhe_auth_client::refresh_coalesce::session_refresh::{
    SessionTokenStore, StoreRenewed, StoredRefresh,
};

use super::harness::{Case, Cx, OTHER, Outcome, Port, SLOW, Seen, Stop, ensure};
use super::{EnvironmentFailed, KeySlot, SessionTokenStoreEnvironment, UnconfirmedReason};

/// 遅れて確定させる操作。ログアウト側を足すときは、列挙子を増やす。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LateOperation {
    /// [`SessionTokenStore::store_renewed`]。
    StoreRenewed,
}

/// [`SessionLateCommitEnvironment::commit_held`] の結果。
/// non_exhaustive を付けない理由: 組込み先が作る値で、本体は 2 つを取り違えずに扱う。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LateCommit {
    /// 止めていた書き込みを保存先へ送り、保存先の処理が終わった。書けたか、条件に合わず書かなかった
    /// かは問わない。
    Sent,
    /// 止めている書き込みが無い。
    NothingHeld,
}

/// 保存の失敗と遅れを起こせる環境。試験の依存でだけ実装し、本番の保存の口には足さない。
///
/// 守る条件（型では保証できない）:
/// - [`fail_next`](Self::fail_next) の後の、その口の次の 1 回の操作は `Err` を返し、その書き込みは
///   保存先に届く前で止める。保存先の行の lock やトランザクションを持ったまま止めない（間に流す
///   保存・失効・再ログインが待たされ、不合格になる）。
/// - 契約テストは、[`fail_next`](Self::fail_next)・その次の失敗させる保存・
///   [`commit_held`](Self::commit_held) に同じ `key` を渡す。仕掛けは口全体の次の 1 回でも、`key` ごとでも
///   よい。止めた書き込みは、保存のときの `key` に送る。
/// - 止めるのは、本番と同じ保存の文（同じ条件）である。試験用に作った別の文を送ると、何も確かめない。
/// - [`commit_held`](Self::commit_held) は、止めた書き込みを実際に送り、保存先の処理が終わってから
///   [`LateCommit::Sent`] を返す。送らずに `Sent` を返すと、ケースは合格して何も確かめない。
///   本体はこの嘘を合否で見つけられない。報告の `late write observed` の行は、`late store alone` で
///   止めた書き込みが値を変えた数で、`0 of 1` なら、後から何も書かない保存先か、書き込みを送って
///   いない環境かを疑う。`1 of 1` でも、ほかの 4 件で送ったことは示さない。
/// - 知らない [`LateOperation`] は何も仕掛けない。
pub trait SessionLateCommitEnvironment: SessionTokenStoreEnvironment {
    /// `store` の口の、次の `operation` 1 回を「書き込みを止めて `Err`」にする。
    fn fail_next(
        &self,
        store: &Self::Store,
        key: &Self::Key,
        operation: LateOperation,
    ) -> impl Future<Output = Result<(), EnvironmentFailed>>;

    /// `key` の止めた書き込みを通す。
    fn commit_held(
        &self,
        store: &Self::Store,
        key: &Self::Key,
    ) -> impl Future<Output = Result<LateCommit, EnvironmentFailed>>;
}

/// 失敗させる保存の組の番号。
const FAILED: u64 = 10;
/// その後に成立させる別の保存の組の番号。
const NEWER: u64 = 11;
const SLOT: KeySlot = KeySlot::First;

const ALONE: &str = "a late commit left a record that is neither the old nor the new pair";
const MARK_LOST: &str = "a late commit that wrote nothing cleared the send mark";
const SAME_GENERATION: &str = "a late commit wrote the new pair without advancing the generation";
const MARK_KEPT: &str = "a late commit wrote the new pair and left no usable record to send from";
const FAILED_CLEARED_MARK: &str = "a failed store cleared the send mark";
const OTHER_KEY: &str = "a failed store or a late commit changed another key";
const REPLAYED: &str = "the same save was not refused after the late commit wrote";
const RETRIED: &str = "a late commit changed the record or the mark after the retried save";
const OVERWROTE: &str = "a late commit changed the record or the mark after a later save";
const REVIVED: &str = "a late commit changed a revoked record";
const LOGIN: &str = "a late commit changed the record or the mark after a new login";

const NOT_INDUCED: Stop = Stop::Unconfirmed(UnconfirmedReason::FailureNotInduced);
const NOT_HELD: Stop = Stop::Unconfirmed(UnconfirmedReason::LateCommitNotHeld);

fn commit<E: SessionLateCommitEnvironment>(port: &Port<'_, E>) -> Result<LateCommit, &'static str> {
    let cx = port.records.cx;
    cx.call(cx.env.commit_held(&port.store, port.key(SLOT)))
}

/// 失敗させる前に控えた記録。
struct Setup {
    /// 失敗させる key の、印を置いた後の記録。
    before: Seen,
    /// 印を置いた別の key の記録。
    second: Seen,
    /// 記録の無い key の読み戻し。
    absent: Seen,
}

/// 別の key の記録と印が変わらず、記録の無い key に記録ができていないこと。
fn others_untouched<E: SessionLateCommitEnvironment>(port: &Port<'_, E>, setup: &Setup) -> Outcome {
    ensure(port.snapshot(KeySlot::Second)? == setup.second, OTHER_KEY)?;
    let absent = port.snapshot(KeySlot::Absent)?;
    ensure(same_record(absent, setup.absent), OTHER_KEY)?;
    port.unresolved(KeySlot::Second, setup.second.generation, OTHER_KEY)
}

/// 印を置き、[`FAILED`] の組の保存を失敗させて、書き込みを止める。
fn hold_failed_save<E: SessionLateCommitEnvironment>(port: &Port<'_, E>) -> Result<Setup, Stop> {
    // 何も仕掛けていないのに「送った」と返す口は、後の答えも当てにしない。
    if commit(port)? != LateCommit::NothingHeld {
        return Err(NOT_INDUCED);
    }
    let other = port.generation(KeySlot::Second)?;
    port.mark(KeySlot::Second, other, "setup: no mark was placed")?;
    let observed = port.generation(SLOT)?;
    port.mark(SLOT, observed, "setup: no mark was placed")?;
    let setup = Setup {
        before: port.snapshot(SLOT)?,
        second: port.snapshot(KeySlot::Second)?,
        absent: port.snapshot(KeySlot::Absent)?,
    };
    let cx = port.records.cx;
    let arm = cx
        .env
        .fail_next(&port.store, port.key(SLOT), LateOperation::StoreRenewed);
    cx.call(arm)?;
    let tokens = port.values().renewed(FAILED);
    let save = port.store.store_renewed(port.key(SLOT), observed, &tokens);
    if port.drive().run(save, 1).ok_or(SLOW)?.is_ok() {
        return Err(NOT_INDUCED);
    }
    if !same_record(port.snapshot(SLOT)?, setup.before) {
        return Err(NOT_HELD);
    }
    // 失敗を返した時点で世代が戻っていないこと。通す前後の確かめは、失敗の後の世代が基準になる。
    let generation = port.generation(SLOT)?;
    port.since(generation, setup.before.generation)?;
    port.unresolved(SLOT, generation, FAILED_CLEARED_MARK)?;
    others_untouched(port, &setup)?;
    Ok(setup)
}

/// 止めた書き込みを通し、読み戻す。世代が下がるか、別の key が変われば不合格。
fn committed<E: SessionLateCommitEnvironment>(
    port: &Port<'_, E>,
    setup: &Setup,
) -> Result<Seen, Stop> {
    let base = port.generation(SLOT)?;
    if commit(port)? != LateCommit::Sent {
        return Err(NOT_HELD);
    }
    let after = port.snapshot(SLOT)?;
    port.since(after.generation, base)?;
    others_untouched(port, setup)?;
    Ok(after)
}

/// 世代を除いて同じ記録か。
fn same_record(a: Seen, b: Seen) -> bool {
    (a.refresh, a.access, a.present) == (b.refresh, b.access, b.present)
}

/// 失敗させた保存と同じ引数でもう 1 回保存する。成立せず、記録が変わらないこと。`Err` は許す
/// （`Err` のときは、世代だけが進む形を見ない）。
fn refused_again<E: SessionLateCommitEnvironment>(
    port: &Port<'_, E>,
    observed: u64,
    reason: &'static str,
) -> Outcome {
    let record = port.snapshot(SLOT)?;
    let tokens = port.values().renewed(FAILED);
    let save = port.store.store_renewed(port.key(SLOT), observed, &tokens);
    let result = port.drive().run(save, 1).ok_or(SLOW)?;
    let after = port.snapshot(SLOT)?;
    match result {
        Ok(StoreRenewed::Superseded) => ensure(after == record, reason),
        Err(_) => ensure(same_record(after, record), reason),
        _ => Err(Stop::Failed(reason)),
    }
}

/// 間の保存か再ログインで `number` の組になった後に印を置き、遅れた確定がどちらも変えないことを
/// 見る。続けて、失敗の前の世代の開始と保存が、今も通らないことを見る。
fn keeps_newer<E: SessionLateCommitEnvironment>(
    port: &Port<'_, E>,
    setup: &Setup,
    number: u64,
    reason: &'static str,
) -> Outcome {
    let generation = port.generation(SLOT)?;
    port.mark(SLOT, generation, reason)?;
    let after = committed(port, setup)?;
    ensure(
        same_record(after, Seen::valid(after.generation, number)),
        reason,
    )?;
    port.unresolved(SLOT, port.generation(SLOT)?, reason)?;
    let old = setup.before.generation;
    let start = port.begin(SLOT, old)?;
    ensure(matches!(start, StoredRefresh::Superseded), reason)?;
    refused_again(port, old, reason)?;
    port.unresolved(SLOT, port.generation(SLOT)?, reason)
}

/// 間に何も無い。書いても書かなくてもよいが、中途の記録にしない。書かなければ印が残り、書けば
/// 世代が進んで印が解ける（進む数は見ない）。
fn alone<E: SessionLateCommitEnvironment>(cx: &Cx<'_, E>) -> Outcome {
    let records = cx.fresh()?;
    let port = records.open()?;
    let setup = hold_failed_save(&port)?;
    let before = setup.before;
    let after = committed(&port, &setup)?;
    let unchanged = same_record(after, before);
    let (changed, total) = cx.late_writes.get();
    cx.late_writes
        .set((changed + usize::from(!unchanged), total + 1));
    let current = port.generation(SLOT)?;
    if unchanged {
        return port.unresolved(SLOT, current, MARK_LOST);
    }
    ensure(
        same_record(after, Seen::valid(after.generation, FAILED)),
        ALONE,
    )?;
    ensure(after.generation > before.generation, SAME_GENERATION)?;
    let (refresh, _) = port.current(SLOT, current, MARK_KEPT)?;
    ensure(refresh == Some(FAILED), MARK_KEPT)?;
    refused_again(&port, before.generation, REPLAYED)?;
    port.unresolved(SLOT, port.generation(SLOT)?, REPLAYED)
}

/// 同じ引数の呼び直しが成立した後。2 回目の書き込みにならない。
fn after_retry<E: SessionLateCommitEnvironment>(cx: &Cx<'_, E>) -> Outcome {
    let records = cx.fresh()?;
    let port = records.open()?;
    let setup = hold_failed_save(&port)?;
    port.stored(SLOT, port.generation(SLOT)?, FAILED)?;
    keeps_newer(&port, &setup, FAILED, RETRIED)
}

/// 別の口の、後の保存の後。
fn after_newer<E: SessionLateCommitEnvironment>(cx: &Cx<'_, E>) -> Outcome {
    let records = cx.fresh()?;
    let port = records.open()?;
    let other = records.open()?;
    let setup = hold_failed_save(&port)?;
    let saved = other.save(SLOT, other.generation(SLOT)?, NEWER)?;
    ensure(saved == StoreRenewed::Stored, super::cases::NOT_STORED)?;
    keeps_newer(&port, &setup, NEWER, OVERWROTE)
}

/// 失効（ログアウト）の後。
fn after_revoke<E: SessionLateCommitEnvironment>(cx: &Cx<'_, E>) -> Outcome {
    let records = cx.fresh()?;
    let port = records.open()?;
    let other = records.open()?;
    let setup = hold_failed_save(&port)?;
    other.revoke(SLOT)?;
    let revoked = other.snapshot(SLOT)?;
    let after = committed(&port, &setup)?;
    let kept = |now: Option<u64>, then: Option<u64>| now.is_none() || now == then;
    ensure(
        !after.present
            && kept(after.refresh, revoked.refresh)
            && kept(after.access, revoked.access),
        REVIVED,
    )?;
    // 読み戻しに出ない形で戻っていないか。失敗の時点の世代と、今の世代で見る。拒んだ後の保存が
    // 値だけを書くことや記録・世代を戻すことがあるので、保存のたびに世代まで比べる。
    for generation in [setup.before.generation, port.generation(SLOT)?] {
        let start = port.begin(SLOT, generation)?;
        ensure(matches!(start, StoredRefresh::Missing), REVIVED)?;
        let record = port.snapshot(SLOT)?;
        ensure(
            port.save(SLOT, generation, NEWER)? != StoreRenewed::Stored,
            REVIVED,
        )?;
        let saved = port.snapshot(SLOT)?;
        ensure(!saved.present && saved == record, REVIVED)?;
    }
    let last = port.begin(SLOT, port.generation(SLOT)?)?;
    ensure(matches!(last, StoredRefresh::Missing), REVIVED)
}

/// 再ログインの後。
fn after_login<E: SessionLateCommitEnvironment>(cx: &Cx<'_, E>) -> Outcome {
    let records = cx.fresh()?;
    let port = records.open()?;
    let other = records.open()?;
    let setup = hold_failed_save(&port)?;
    other.login_again(SLOT)?;
    keeps_newer(&port, &setup, OTHER, LOGIN)
}

/// 遅れた確定のケース。
pub(crate) fn late_cases<E: SessionLateCommitEnvironment>() -> [(&'static str, Case<E>); 5] {
    [
        ("late store alone", alone),
        ("late store after retry", after_retry),
        ("late store after newer store", after_newer),
        ("late store after revoke", after_revoke),
        ("late store after login", after_login),
    ]
}
