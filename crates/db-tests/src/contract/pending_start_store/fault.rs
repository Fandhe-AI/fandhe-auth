//! 成否が分からない消費の 5 件（任意の入口。`D-2026-12-30-3` の (3)(e)・`D-2026-12-30-11` の (3)(b)・#8097）。
//! 流す入口は [`crate::suite::pending_start_store_faults`]。失敗を起こせる組込み先だけが使い、
//! 流さなくても 13 件の合否は変わらない。型・口・ケースの名前は仮称。
//!
//! どの件も、起こした失敗は口の戻り値と別の口の読み戻しで確かめる。起きていなければ不合格にする
//! （「確かめられない」と宣言は無い）。値は比べず、返った結果の種類だけを見る。

use std::future::Future;

use fandhe_auth_client::pending_port::PendingStartStore;

use super::harness::{
    PendingAnswer, PendingCase, PendingCx, PendingOutcome, PendingPort, SyntheticRow, ensure,
};
use super::{EnvironmentFailed, PendingStartStoreEnvironment};
use crate::contract::session_token_store::LateCommit;

/// 起こす失敗。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PendingFault {
    /// 使用済みの記録が確定する前に失敗させる。記録は変えない。
    BeforeCommit,
    /// 確定させてから、その返事だけを失わせる。
    AfterCommit,
    /// 更新を保存先に届く前で止め、呼び出しは先に失敗させる。
    HeldCommit,
    /// 保存先に届かなくする。
    Disconnected,
}

/// 保存の失敗を起こせる環境。試験の依存でだけ実装し、本番の保存の口には足さない。
///
/// 守る条件（型では保証できない）:
/// - [`fail_next`](Self::fail_next) は、渡した口の次の 1 回だけに掛ける。[`PendingFault::Disconnected`] は次の
///   `consume_once` か `peek`、ほかは次の `consume_once`。別の口と、その次の呼び出しには掛けない。
///   口が呼び出しの中で自動でやり直すなら、その呼び出しが終わるまで全部の送信に掛ける（[`PendingFault::HeldCommit`] は
///   全部を止め、`commit_held` で全部を送る）。[`PendingFault::AfterCommit`] だけは、最初に確定した 1 回でよい。
///   送信 1 回だけを失敗させると、やり直しで正しく成功した口も不合格になる。
/// - 失敗した口は、以後 `Err` を返し続けてもよい（正常な別の口が消費済みと答える）。[`commit_held`](Self::commit_held)
///   は、そうなった口を渡されても通せるようにする。
/// - 失敗は、本番の口が失敗を扱う所より内側で起こす。口の外で結果を差し替えるだけだと、口の中の扱いを
///   確かめたことにならない（契約テストでは分からない）。
/// - [`PendingFault::HeldCommit`] は、行の lock やトランザクションを持ったまま止めない。
/// - [`commit_held`](Self::commit_held) は、止めた更新（本番と同じ文・同じ条件）を実際に送り、保存先の処理が
///   終わってから [`LateCommit::Sent`] を返す。送らずに `Sent` を返すと合格して何も確かめない。報告の
///   `late write observed` が `false` なら、後から書かない保存先か、送っていない環境かを疑う。
/// - 知らない [`PendingFault`] は何も仕掛けない。
pub trait PendingStartFaultEnvironment: PendingStartStoreEnvironment {
    /// `store` の口の次の 1 回を、`fault` の形で失敗させる。
    fn fail_next(
        &self,
        store: &Self::Store,
        fault: PendingFault,
    ) -> impl Future<Output = Result<(), EnvironmentFailed>>;

    /// 止めた更新を通す。無ければ [`LateCommit::NothingHeld`]。
    fn commit_held(
        &self,
        store: &Self::Store,
    ) -> impl Future<Output = Result<LateCommit, EnvironmentFailed>>;
}

const HOUR: i64 = 3_600;

const RETURNED_BEFORE_COMMIT: &str =
    "consume_once did not fail although the change could not be committed";
const LOST_BEFORE_COMMIT: &str = "a failure before the commit did not leave the value unused";
const NOT_ONCE_AFTER: &str = "the value could not be consumed exactly once after the failure";
const RETURNED_AFTER_LOSS: &str = "consume_once returned a result other than a failure or AlreadyConsumed although the reply was lost";
const NOT_USED_AFTER_LOSS: &str = "the record was not used after a commit whose reply was lost";
const RETURNED_WHILE_HELD: &str = "consume_once did not fail although its write was held";
const HELD_REACHED: &str = "the held write had already changed the record";
const HELD_BEFORE: &str = "a held write was reported before any failure was injected";
const NOT_SENT: &str = "no held write was sent";
const HELD_LEFT: &str = "a held write was still reported after it was sent";
const TWICE: &str = "the value was returned again after the late commit";
const AFTER_ALONE: &str = "the record was inconsistent after the late commit";
const DISCONNECTED_CONSUME: &str =
    "consume_once did not fail although the store could not be reached";
const DISCONNECTED_PEEK: &str = "peek did not fail although the store could not be reached";
const DISCONNECT_CHANGED: &str = "a call that could not reach the store changed the record";

/// 失敗を仕掛ける口と、仕掛けない別の口。
struct Pair<'a, S> {
    faulty: PendingPort<'a, S>,
    other: PendingPort<'a, S>,
    expires_at: i64,
}

impl<S: PendingStartStore> Pair<'_, S> {
    /// 期限内の、未使用の行を 1 つ作る。
    fn row(&self) -> Result<SyntheticRow, super::harness::PendingStop> {
        let entry = SyntheticRow::new();
        self.other.stored(&entry, self.expires_at)?;
        Ok(entry)
    }

    fn now(&self) -> i64 {
        self.expires_at - 1
    }

    fn consume(&self, entry: &SyntheticRow) -> Result<PendingAnswer, &'static str> {
        self.other.answer_consume(entry, self.now())
    }

    fn faulty_consume(&self, entry: &SyntheticRow) -> Result<PendingAnswer, &'static str> {
        self.faulty.answer_consume(entry, self.now())
    }

    /// 正常な別の口は消費済みと答える。失敗を仕掛けた口は、消費済みか `Err` でよい（同じ口の復旧は、
    /// 口の契約 `pending_port` に無いので求めない）。値と「見つからない」は返さない。
    fn used(&self, entry: &SyntheticRow, reason: &'static str) -> PendingOutcome {
        let refused = |answer| matches!(answer, PendingAnswer::Used | PendingAnswer::Failure);
        ensure(
            self.consume(entry)? == PendingAnswer::Used
                && refused(self.faulty_consume(entry)?)
                && self.other.answer_peek(entry)? == PendingAnswer::Used
                && refused(self.faulty.answer_peek(entry)?),
            reason,
        )
    }
}

fn pair<'a, E: PendingStartFaultEnvironment>(
    cx: &'a PendingCx<'_, E>,
) -> Result<Pair<'a, E::Store>, &'static str> {
    let [faulty, other] = cx.open_two()?;
    let expires_at = cx.env.now_unix_secs().saturating_add(HOUR);
    Ok(Pair {
        faulty,
        other,
        expires_at,
    })
}

fn arm<E: PendingStartFaultEnvironment>(
    cx: &PendingCx<'_, E>,
    pair: &Pair<'_, E::Store>,
    fault: PendingFault,
) -> Result<(), &'static str> {
    cx.call_env(cx.env.fail_next(pair.faulty.store(), fault))
}

fn commit<E: PendingStartFaultEnvironment>(
    cx: &PendingCx<'_, E>,
    pair: &Pair<'_, E::Store>,
) -> Result<LateCommit, &'static str> {
    cx.call_env(cx.env.commit_held(pair.faulty.store()))
}

fn fail_before_commit<E: PendingStartFaultEnvironment>(cx: &PendingCx<'_, E>) -> PendingOutcome {
    let pair = pair(cx)?;
    let entry = pair.row()?;
    arm(cx, &pair, PendingFault::BeforeCommit)?;
    ensure(
        pair.faulty_consume(&entry)? == PendingAnswer::Failure,
        RETURNED_BEFORE_COMMIT,
    )?;
    ensure(
        pair.other.answer_peek(&entry)? == PendingAnswer::Value,
        LOST_BEFORE_COMMIT,
    )?;
    ensure(
        pair.consume(&entry)? == PendingAnswer::Value,
        NOT_ONCE_AFTER,
    )?;
    pair.used(&entry, NOT_ONCE_AFTER)
}

fn reply_lost<E: PendingStartFaultEnvironment>(cx: &PendingCx<'_, E>) -> PendingOutcome {
    let pair = pair(cx)?;
    let entry = pair.row()?;
    arm(cx, &pair, PendingFault::AfterCommit)?;
    ensure(
        matches!(
            pair.faulty_consume(&entry)?,
            PendingAnswer::Failure | PendingAnswer::Used
        ),
        RETURNED_AFTER_LOSS,
    )?;
    pair.used(&entry, NOT_USED_AFTER_LOSS)
}

/// 失敗させて書き込みを止めた行を 1 つ作る。行はまだ未使用でなければならない。
fn held<E: PendingStartFaultEnvironment>(
    cx: &PendingCx<'_, E>,
    pair: &Pair<'_, E::Store>,
) -> Result<SyntheticRow, super::harness::PendingStop> {
    let entry = pair.row()?;
    arm(cx, pair, PendingFault::HeldCommit)?;
    ensure(
        pair.faulty_consume(&entry)? == PendingAnswer::Failure,
        RETURNED_WHILE_HELD,
    )?;
    ensure(
        pair.other.answer_peek(&entry)? == PendingAnswer::Value,
        HELD_REACHED,
    )?;
    Ok(entry)
}

fn late_commit<E: PendingStartFaultEnvironment>(cx: &PendingCx<'_, E>) -> PendingOutcome {
    let pair = pair(cx)?;
    // 何も仕掛けていないのに「送った」と返す環境は、後の答えも当てにしない。
    ensure(commit(cx, &pair)? == LateCommit::NothingHeld, HELD_BEFORE)?;

    // 通す前に別の呼び出しが値を受け取る。通した後に、値がもう一度返らない。
    let entry = held(cx, &pair)?;
    ensure(
        pair.consume(&entry)? == PendingAnswer::Value,
        NOT_ONCE_AFTER,
    )?;
    ensure(commit(cx, &pair)? == LateCommit::Sent, NOT_SENT)?;
    ensure(commit(cx, &pair)? == LateCommit::NothingHeld, HELD_LEFT)?;
    pair.used(&entry, TWICE)?;

    // 止めた書き込みだけを通す。書いたかは合否にせず、報告に出す。
    // 一度失敗させた口は使えなくてよいので、新しい口で始める。
    let pair = self::pair(cx)?;
    let alone = held(cx, &pair)?;
    ensure(commit(cx, &pair)? == LateCommit::Sent, NOT_SENT)?;
    match pair.other.answer_peek(&alone)? {
        PendingAnswer::Used => cx.late_write_observed.set(true),
        PendingAnswer::Value => {
            ensure(pair.consume(&alone)? == PendingAnswer::Value, AFTER_ALONE)?;
        }
        _ => ensure(false, AFTER_ALONE)?,
    }
    pair.used(&alone, AFTER_ALONE)
}

fn disconnected_consume<E: PendingStartFaultEnvironment>(cx: &PendingCx<'_, E>) -> PendingOutcome {
    let pair = pair(cx)?;
    let entry = pair.row()?;
    arm(cx, &pair, PendingFault::Disconnected)?;
    ensure(
        pair.faulty_consume(&entry)? == PendingAnswer::Failure,
        DISCONNECTED_CONSUME,
    )?;
    ensure(
        pair.other.answer_peek(&entry)? == PendingAnswer::Value
            && pair.consume(&entry)? == PendingAnswer::Value,
        DISCONNECT_CHANGED,
    )?;
    pair.used(&entry, DISCONNECT_CHANGED)
}

fn disconnected_peek<E: PendingStartFaultEnvironment>(cx: &PendingCx<'_, E>) -> PendingOutcome {
    let pair = pair(cx)?;
    let entry = pair.row()?;
    arm(cx, &pair, PendingFault::Disconnected)?;
    ensure(
        pair.faulty.answer_peek(&entry)? == PendingAnswer::Failure,
        DISCONNECTED_PEEK,
    )?;
    ensure(
        pair.other.answer_peek(&entry)? == PendingAnswer::Value,
        DISCONNECT_CHANGED,
    )
}

pub(crate) fn fault_cases<E: PendingStartFaultEnvironment>() -> [(&'static str, PendingCase<E>); 5]
{
    [
        ("fail before commit", fail_before_commit),
        ("reply lost", reply_lost),
        ("late commit", late_commit),
        ("disconnected consume", disconnected_consume),
        ("disconnected peek", disconnected_peek),
    ]
}
