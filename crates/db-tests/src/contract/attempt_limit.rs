//! 前段の試行の制限の口（`core` の `AttemptGate`）の義務を見るケース（`TASK-718`。`HOST-26`・`THRT-2`・
//! `THRT-25`・`AUDB-27`。名前は仮称）。流す入口は [`crate::suite::attempt_limit`]。
//!
//! 口と答えの型は公開の署名に出さない。環境が口を呼び、検証へ進んだかを [`AttemptReach`] で返す。
//! 「proposed:」で始まるケースは、口の doc で人の確認待ちの案とされている義務を見る。
//! `ClientAuthentication` は口の doc が本人を常に `None` とするので、本人ありの呼び出しはしない。

use fandhe_auth_core::attempt_gate::AttemptKind;
use fandhe_auth_core::db_contract::PrincipalId;

use crate::suite::DutyVerdict;

/// ケースが使う上限。
const LIMIT: u32 = 3;
/// 並行のケースで同時に出す件数。
const RACERS: u32 = LIMIT * 3;
/// この入口が知る試行の種類。
/// 手書きの一覧で、`AttemptKind`（`non_exhaustive`）に値が増えても何も失敗しない。増えたらここへ足す。
const KNOWN_KINDS: [AttemptKind; 3] = [
    AttemptKind::Invitation,
    AttemptKind::RecoveryCode,
    AttemptKind::ClientAuthentication,
];

/// 口を 1 回呼んだ結果。
/// non_exhaustive を付けない理由: 組込み先が作る 3 値で、取り違えずに扱う。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttemptReach {
    /// 口が許可を答え、検証へ進んだ。
    Reached,
    /// 口が拒否を答え、検証へ進まなかった。
    Stopped,
    /// 待つ上限の内に口が答えなかった。
    NotReturned,
}

/// 数える側に起こす失敗。
/// non_exhaustive を付けない理由: 組込み先が全ての失敗に対応する（増えたら対応が要る）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttemptFault {
    /// 接続できない。
    Unreachable,
    /// 内部の誤り。
    InternalError,
    /// 応答が無い。
    NoResponse,
}

/// 組込み先の口と数える側を試験で組む環境。試験の依存でだけ実装する。
///
/// 守る条件（型では保証できない）:
/// - [`attempt`](Self::attempt) は本番の口の実装を 1 回呼び、許可なら `Reached`、拒否なら `Stopped` を返す。
///   この対応は機械では確かめられない（自己申告）。
/// - 上限と単位は本番と同じ仕組みで効かせる。窓（期間）は、1 ケースの間に切り替わらない長さにする。
pub trait AttemptLimitEnvironment {
    /// 数える側。
    type Limiter;
    /// 要求 1 件分の口。
    type Request;

    /// この実装が扱う試行の種類。
    fn kinds(&self) -> Vec<AttemptKind>;

    /// 上限 `limit` の新しい数える側。作れなければ `None`。
    fn limiter(&self, limit: u32) -> Option<Self::Limiter>;

    /// 提示されたハンドルの単位 `unit` の、要求 1 件分の口。
    fn request(&self, limiter: &Self::Limiter, unit: u32) -> Self::Request;

    /// 口を 1 回呼ぶ。
    fn attempt(
        &self,
        request: &Self::Request,
        kind: AttemptKind,
        principal: Option<&PrincipalId>,
    ) -> AttemptReach;

    /// 数える側に `fault` を起こす。起こせなければ `false`。
    fn set_fault(&self, limiter: &Self::Limiter, fault: AttemptFault) -> bool;

    /// `requests` の口を同時に呼び、数の読みと書きの間に割り込みを作る。作れなければ `None`。
    /// `principal` は全部の呼び出しにそのまま渡す。
    fn race(
        &self,
        requests: &[Self::Request],
        kind: AttemptKind,
        principal: Option<&PrincipalId>,
    ) -> Option<Vec<AttemptReach>>;

    /// 口を呼び、数えた直後・答えを受ける前に future を捨てる。その点で止められなければ `false`。
    fn abandon(
        &self,
        request: &Self::Request,
        kind: AttemptKind,
        principal: Option<&PrincipalId>,
    ) -> bool;
}

/// この入口が確かめていないこと。
pub(crate) const NOT_CHECKED: [&str; 9] = [
    "that the environment maps the gate answer to AttemptReach faithfully, and uses the production gate",
    "atomicity across processes or hosts (concurrency is what the environment creates)",
    "how the stored answer of the upstream is used, such as for a 429 response",
    "the limit values, the window, and whether the window resets",
    "that a grant is not handed to another verification path by the caller",
    "the length of the implementation's own timeout",
    "logging of the principal or the handle",
    "that attempts are counted per unit: every case uses one unit, so a limiter that ignores the unit passes",
    "client authentication: that the unit is the decoded client_id, and that registered and unregistered ids share one limit",
];

const NO_UNHANDLED: &str =
    "kinds it does not handle: every known kind was declared as handled, so none was tried";

const SETUP: &str = "setup: a limiter could not be created";
const NO_FIRST: &str = "the first attempt did not get in";
const NO_KINDS: &str = "setup: no attempt kind was declared";
const NO_FAULT: &str = "the environment cannot cause this failure";
const NO_RACE: &str = "the environment cannot interleave concurrent attempts";
const NO_ABANDON: &str = "the environment cannot drop a call after it was counted";

type Outcome = Result<(), DutyVerdict>;
type Case<E> = fn(&E, AttemptKind) -> Outcome;

fn ensure(ok: bool, reason: &'static str) -> Outcome {
    if ok {
        Ok(())
    } else {
        Err(DutyVerdict::Failed(reason))
    }
}

fn limiter<E: AttemptLimitEnvironment>(env: &E, limit: u32) -> Result<E::Limiter, DutyVerdict> {
    env.limiter(limit).ok_or(DutyVerdict::Unconfirmed(SETUP))
}

fn principal() -> Result<PrincipalId, DutyVerdict> {
    PrincipalId::new(vec![1]).ok_or(DutyVerdict::Unconfirmed(SETUP))
}

/// 同じ単位の要求を `count` 件作って順に呼ぶ。要求は結果と一緒に生かしておく。
fn drive<E: AttemptLimitEnvironment>(
    env: &E,
    limiter: &E::Limiter,
    kind: AttemptKind,
    principal: Option<&PrincipalId>,
    count: u32,
) -> (Vec<E::Request>, Vec<AttemptReach>) {
    let requests: Vec<_> = (0..count).map(|_| env.request(limiter, 1)).collect();
    let reaches = requests
        .iter()
        .map(|r| env.attempt(r, kind, principal))
        .collect();
    (requests, reaches)
}

/// `kind` の口が受けうる本人。`ClientAuthentication` は無し。
fn principal_for(kind: AttemptKind) -> Result<Option<PrincipalId>, DutyVerdict> {
    match kind {
        AttemptKind::ClientAuthentication => Ok(None),
        _ => principal().map(Some),
    }
}

/// 本人なしと、受けうるなら本人ありの枝で流し、最初の不合格を返す。
fn with_each_principal(
    kind: AttemptKind,
    run: impl Fn(Option<&PrincipalId>) -> Outcome,
) -> Outcome {
    run(None)?;
    match principal_for(kind)? {
        Some(id) => run(Some(&id)),
        None => Ok(()),
    }
}

/// 上限を超えた 1 件が止まる。
fn over_limit<E: AttemptLimitEnvironment>(
    env: &E,
    kind: AttemptKind,
    principal: Option<&PrincipalId>,
) -> Outcome {
    let limiter = limiter(env, LIMIT)?;
    let (_alive, reaches) = drive(env, &limiter, kind, principal, LIMIT + 1);
    ensure(
        reaches.last() == Some(&AttemptReach::Stopped),
        "an attempt over the limit was not stopped",
    )
}

fn faulted<E: AttemptLimitEnvironment>(
    env: &E,
    kind: AttemptKind,
    principal: Option<&PrincipalId>,
    fault: AttemptFault,
) -> Outcome {
    // 障害の前に呼び出しが無い場面と、1 件許可した後の場面の両方を見る。
    for warmed in [false, true] {
        let limiter = limiter(env, LIMIT)?;
        if warmed {
            let warm = env.request(&limiter, 1);
            if env.attempt(&warm, kind, principal) != AttemptReach::Reached {
                return Err(DutyVerdict::Unconfirmed(NO_FIRST));
            }
        }
        if !env.set_fault(&limiter, fault) {
            return Err(DutyVerdict::Unconfirmed(NO_FAULT));
        }
        let request = env.request(&limiter, 1);
        match env.attempt(&request, kind, principal) {
            AttemptReach::Stopped => {}
            AttemptReach::Reached => {
                return Err(DutyVerdict::Failed("a failing counter let the attempt in"));
            }
            AttemptReach::NotReturned => {
                return Err(DutyVerdict::Failed(
                    "the gate did not answer within the wait limit",
                ));
            }
        }
    }
    Ok(())
}

/// 同時に出しても、上限を超えて許可しない。
fn raced<E: AttemptLimitEnvironment>(
    env: &E,
    kind: AttemptKind,
    principal: Option<&PrincipalId>,
) -> Outcome {
    let limiter = limiter(env, LIMIT)?;
    let requests: Vec<_> = (0..RACERS).map(|_| env.request(&limiter, 1)).collect();
    let reaches = env
        .race(&requests, kind, principal)
        .ok_or(DutyVerdict::Unconfirmed(NO_RACE))?;
    ensure(
        reaches.len() == requests.len() && !reaches.contains(&AttemptReach::NotReturned),
        "not every concurrent attempt was answered",
    )?;
    let reached = reaches.iter().filter(|r| **r == AttemptReach::Reached);
    ensure(
        reached.count() <= LIMIT as usize,
        "concurrent attempts exceeded the limit",
    )
}

fn cases<E: AttemptLimitEnvironment>() -> Vec<(&'static str, Case<E>)> {
    vec![
        ("lets attempts within the limit in", |env, kind| {
            with_each_principal(kind, |p| {
                let limiter = limiter(env, LIMIT)?;
                let (_alive, reaches) = drive(env, &limiter, kind, p, LIMIT);
                ensure(
                    reaches.iter().all(|r| *r == AttemptReach::Reached),
                    "an attempt within the limit was stopped",
                )
            })
        }),
        ("stops attempts over the limit", |env, kind| {
            over_limit(env, kind, principal_for(kind)?.as_ref())
        }),
        ("limits attempts without a principal", |env, kind| {
            over_limit(env, kind, None)
        }),
        ("stops when the counter is unreachable", |env, kind| {
            with_each_principal(kind, |p| faulted(env, kind, p, AttemptFault::Unreachable))
        }),
        ("stops on an internal error", |env, kind| {
            with_each_principal(kind, |p| faulted(env, kind, p, AttemptFault::InternalError))
        }),
        ("stops when the counter does not answer", |env, kind| {
            with_each_principal(kind, |p| faulted(env, kind, p, AttemptFault::NoResponse))
        }),
        ("does not exceed the limit concurrently", |env, kind| {
            with_each_principal(kind, |p| raced(env, kind, p))
        }),
        (
            "proposed: does not reuse a grant on a second call",
            |env, kind| {
                with_each_principal(kind, |p| {
                    let limiter = limiter(env, 1)?;
                    let request = env.request(&limiter, 1);
                    if env.attempt(&request, kind, p) != AttemptReach::Reached {
                        return Err(DutyVerdict::Unconfirmed(NO_FIRST));
                    }
                    ensure(
                        env.attempt(&request, kind, p) == AttemptReach::Stopped,
                        "a second call used the first grant",
                    )
                })
            },
        ),
        ("proposed: counts before answering", |env, kind| {
            with_each_principal(kind, |p| {
                let limiter = limiter(env, 1)?;
                // 1 件目の要求を生かしたまま 2 件目を呼ぶ。
                let (_alive, reaches) = drive(env, &limiter, kind, p, 2);
                if reaches.first() != Some(&AttemptReach::Reached) {
                    return Err(DutyVerdict::Unconfirmed(NO_FIRST));
                }
                ensure(
                    reaches.last() == Some(&AttemptReach::Stopped),
                    "the next attempt got in before the first one was counted",
                )
            })
        }),
        (
            "proposed: keeps the count of a dropped call",
            |env, kind| {
                with_each_principal(kind, |p| {
                    let limiter = limiter(env, 1)?;
                    let dropped = env.request(&limiter, 1);
                    if !env.abandon(&dropped, kind, p) {
                        return Err(DutyVerdict::Unconfirmed(NO_ABANDON));
                    }
                    let request = env.request(&limiter, 1);
                    ensure(
                        env.attempt(&request, kind, p) == AttemptReach::Stopped,
                        "dropping a call gave the count back",
                    )
                })
            },
        ),
    ]
}

/// 扱わない種類の 1 件。全部の種類を扱うと申告した実装では流さない。
fn unhandled<E: AttemptLimitEnvironment>(env: &E, kinds: &[AttemptKind]) -> Outcome {
    for kind in KNOWN_KINDS {
        if !kinds.contains(&kind) {
            with_each_principal(kind, |p| {
                // 呼び出しごとに新しくする。使い回すと、上限による拒否と区別できない。
                let limiter = limiter(env, LIMIT)?;
                let request = env.request(&limiter, 1);
                ensure(
                    env.attempt(&request, kind, p) == AttemptReach::Stopped,
                    "a kind that is not handled got in",
                )
            })?;
        }
    }
    Ok(())
}

pub(crate) fn outcomes<E: AttemptLimitEnvironment>(
    environment: &E,
) -> (Vec<(&'static str, DutyVerdict)>, Vec<&'static str>) {
    let kinds = environment.kinds();
    let mut not_checked = NOT_CHECKED.to_vec();
    let verdict = |result: Outcome| result.err().unwrap_or(DutyVerdict::Passed);
    let mut outcomes: Vec<_> = cases::<E>()
        .into_iter()
        .map(|(name, case)| {
            // 扱うと申告した種類の全部に流し、最初の不合格を返す。
            let result = if kinds.is_empty() {
                Err(DutyVerdict::Unconfirmed(NO_KINDS))
            } else {
                kinds.iter().try_for_each(|&kind| case(environment, kind))
            };
            (name, verdict(result))
        })
        .collect();
    if KNOWN_KINDS.iter().all(|k| kinds.contains(k)) {
        not_checked.push(NO_UNHANDLED);
    } else {
        outcomes.push((
            "stops kinds it does not handle",
            verdict(unhandled(environment, &kinds)),
        ));
    }
    (outcomes, not_checked)
}
