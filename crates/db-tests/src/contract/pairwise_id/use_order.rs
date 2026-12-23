//! (c) 保存と使用の間・後で失敗しても、使った組の行が残り値が変わらないこと（TASK-707 5/8。AUDB-72）。
//!
//! - 値を使う処理（発行・組の一覧の通知）は試験の中の台帳で代える。実際の発行・通知との結線は `TASK-708`。
//! - 保存だけが残る状態は許す。使った値に保存の行が無い状態を許さない。

use super::{
    NOW, PairwiseIdReadBack, PairwiseKey, PairwiseTarget, count, expect_stored, number, obtain,
    race,
};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{ObtainOutcome, PairwiseIdStore};

/// 組の一覧の通知が持つ `client_id`。
const CLIENTS: [&str; 3] = ["client-a", "client-b", "client-c"];
/// 通知の流れで、途中の失敗までに保存する組の数。
const SAVED_BEFORE_MID: usize = 2;

/// 失敗を注入する位置。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FailAt {
    /// 一覧の途中まで保存した時点。
    MidList,
    /// 全部を保存した後、使う前。
    BeforeUse,
    /// 使った後。
    AfterUse,
}

/// (c) のケース表。
pub fn use_order_cases<S: PairwiseIdStore + PairwiseIdReadBack>() -> Vec<Case<S>> {
    vec![Case {
        id: "AUDB-72/saved-before-use",
        run: saved_before_use::<S>,
    }]
}

fn saved_before_use<S: PairwiseIdStore + PairwiseIdReadBack>(store: &S) -> CaseFuture<'_> {
    Box::pin(saved_before_use_run(store))
}

/// 呼び出し元 1 回ぶん。全ての組を保存してから使う。戻り値は注入した失敗で止まったか。
///
/// `n` は一覧の組の番号。`saved` は組ごとの先に保存された値。あれば `AlreadyStored` でその値が返ることを求める。
async fn flow<S: PairwiseIdStore + PairwiseIdReadBack>(
    store: &S,
    keys: &[PairwiseKey],
    n: u64,
    saved: &mut [Option<String>],
    attempt: usize,
    fail: Option<FailAt>,
    ledger: &mut Vec<(usize, String)>,
) -> Result<bool, String> {
    let mut values = Vec::with_capacity(keys.len());
    for (i, key) in keys.iter().enumerate() {
        if fail == Some(FailAt::MidList) && i == SAVED_BEFORE_MID {
            return Ok(true);
        }
        // 別の組に同じ値を渡さない（値の一意を保つ実装も合格する）。
        let candidate = race::candidate_of(n, attempt, i);
        let (value, outcome) = obtain(store, key, candidate.clone(), NOW)
            .await
            .map_err(|_| format!("pair {i}: obtain failed"))?;
        let want = match &saved[i] {
            Some(first) => (first, ObtainOutcome::AlreadyStored),
            None => (&candidate, ObtainOutcome::Inserted),
        };
        if (&value, outcome) != want {
            return Err(format!("pair {i}: not the first stored value"));
        }
        saved[i] = Some(value.clone());
        values.push(value);
    }
    if fail == Some(FailAt::BeforeUse) {
        return Ok(true);
    }
    for (i, (key, value)) in keys.iter().zip(values).enumerate() {
        // 使う直前に、別の接続から行が見える（先に commit 済み）。
        if count(store, key).await != Ok(1) {
            return Err(format!("pair {i}: not committed before use"));
        }
        ledger.push((i, value));
    }
    Ok(fail == Some(FailAt::AfterUse))
}

/// 失敗する 1 回と、別の候補でのやり直し。戻り値は台帳の件数。
async fn trial<S: PairwiseIdStore + PairwiseIdReadBack>(
    store: &S,
    keys: Vec<PairwiseKey>,
    n: u64,
    fail: FailAt,
    at: &str,
) -> Result<usize, String> {
    let mut saved = vec![None; keys.len()];
    let mut ledger = Vec::new();
    let stopped = flow(store, &keys, n, &mut saved, 0, Some(fail), &mut ledger)
        .await
        .map_err(|e| format!("{at}: {e}"))?;
    if !stopped {
        return Err(format!("{at}: failure was not injected"));
    }
    flow(store, &keys, n, &mut saved, 1, None, &mut ledger)
        .await
        .map_err(|e| format!("{at} retry: {e}"))?;
    for (n, (i, value)) in ledger.iter().enumerate() {
        expect_stored(store, &keys[*i], value, &format!("{at} used {n}")).await?;
    }
    Ok(ledger.len())
}

async fn saved_before_use_run<S: PairwiseIdStore + PairwiseIdReadBack>(
    store: &S,
) -> Result<(), String> {
    // 発行: 4 種の対象の 1 組。台帳の件数は、使う前の失敗でやり直しの 1、使った後の失敗で 2。
    let mut used = 0;
    for target in PairwiseTarget::ALL {
        for (p, fail) in [FailAt::BeforeUse, FailAt::AfterUse]
            .into_iter()
            .enumerate()
        {
            let n = number(4, target, p);
            let keys = vec![target.key(n)];
            let at = format!("issue {} {fail:?}", target.label());
            used += trial(store, keys, n, fail, &at).await?;
        }
    }
    if used != 12 {
        return Err(format!("issue: used={used} (want 12)"));
    }

    // 組の一覧の通知: 1 つの系譜 × 複数の client_id。系譜は 2 種。
    let mut used = 0;
    for target in [
        PairwiseTarget::SidSession,
        PairwiseTarget::SidAgentRegistration,
    ] {
        let fails = [FailAt::MidList, FailAt::BeforeUse, FailAt::AfterUse];
        for (p, fail) in fails.into_iter().enumerate() {
            let n = number(5, target, p);
            let keys = CLIENTS.iter().map(|c| target.sid_key_of(n, c)).collect();
            let at = format!("notify {} {fail:?}", target.label());
            used += trial(store, keys, n, fail, &at).await?;
        }
    }
    if used != 24 {
        return Err(format!("notify: used={used} (want 24)"));
    }
    Ok(())
}
