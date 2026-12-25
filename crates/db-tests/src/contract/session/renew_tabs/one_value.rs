//! 競合の後に有効なセッション値がちょうど 1 つで、行が 1 件のままであることの判定（SESS-16。TASK-221 2/4）。
//!
//! 数えるのは各試行の両タブの完了の後で、競合の途中の一瞬の状態は測らない。
//! 遷移先は [`race_tabs_send_invalid_to_sign_in`](super::race_tabs_send_invalid_to_sign_in) が見る。
//! `auth_time` はここでは判定せず、[`race_tabs_keep_confirmed_auth_time`](super::race_tabs_keep_confirmed_auth_time) が見る。
//! 成功が 1 つである根拠は `renew_session_value` の契約（同じ旧い値の 2 回目は拒否）。
//! 合格は `SESS-16` の確定にならない（ACPT-7）。失敗の理由は試行の番号・段の名前・件数だけ（SECR-23〜27）。

use super::super::SessionValueHashSource;
use super::super::renew::{SessionStateReadBack, states};
use super::{TabDelay, TabJitter, TabOutcome, TabRace, TabRaceConfig, prepare, race_prepared};
use fandhe_auth_core::db_contract::{PresentedSession, PrincipalId, SessionStore};

/// 既定以上の回数だけ競合を流し、全ての回で有効な値が 1 つ・行が 1 件のままかを判定する。
///
/// - 前提: 同じ保存先では 1 回だけ呼ぶ（試行番号が本人・系譜の ID になる）。
/// - 戻り値: 合格なら全試行の記録。
/// - エラー: 回数が既定未満（保存先に触れない）、準備・読み出しの失敗、成否不明、最初の不合格。
pub async fn race_tabs_keep_one_value<S, D>(
    store: &S,
    delay: &D,
    config: TabRaceConfig,
) -> Result<Vec<TabRace>, String>
where
    S: SessionStore + SessionValueHashSource + SessionStateReadBack,
    D: TabDelay,
{
    // 回数の不足を合格と読ませない（AUDB-6）。
    if !config.is_contract_scale() {
        return Err("tab race: too few trials".to_owned());
    }
    let mut races = Vec::new();
    for trial in 0..config.trials() {
        let (race, _) = judge_trial(store, delay, trial).await?;
        races.push(race);
    }
    Ok(races)
}

/// 1 試行分の判定。合格なら記録と、競合の後の行の `auth_time` を返す。
pub(super) async fn judge_trial<S, D>(
    store: &S,
    delay: &D,
    trial: u32,
) -> Result<(TabRace, Option<i64>), String>
where
    S: SessionStore + SessionValueHashSource + SessionStateReadBack,
    D: TabDelay,
{
    let fail = |stage: String| format!("trial {trial}: {stage}");
    let prepared = prepare(store, trial).await?;
    // 件数だけでは行の作り直しを見逃すので、競合の前の行も取る。
    let before = states(store, &prepared.principal).await.map_err(fail)?;
    let [before] = before.as_slice() else {
        return Err(fail(format!("setup rows={}", before.len())));
    };
    let race = race_prepared(store, delay, trial, TabJitter::for_trial(trial), prepared).await?;
    let [first, second] = race.attempts();
    if [first, second]
        .iter()
        .any(|a| a.outcome() == TabOutcome::Failed)
    {
        return Err(fail("indeterminate outcome".to_owned()));
    }

    let now_ms = first.at_ms().max(second.at_ms());
    let old = is_valid(store, race.old_value(), race.principal(), now_ms)
        .await
        .map_err(fail)?;
    let first_new = is_valid(store, first.new_value(), race.principal(), now_ms)
        .await
        .map_err(fail)?;
    let second_new = is_valid(store, second.new_value(), race.principal(), now_ms)
        .await
        .map_err(fail)?;
    let valid = [old, first_new, second_new].iter().filter(|v| **v).count();
    if valid != 1 {
        return Err(fail(format!("valid values={valid}")));
    }

    let after = states(store, race.principal()).await.map_err(fail)?;
    let [after] = after.as_slice() else {
        return Err(fail(format!("rows={}", after.len())));
    };
    if !before.same_except_auth_time(after) {
        return Err(fail("row differs".to_owned()));
    }

    // 両方拒否は旧い値が 1 つ残るので、数だけでは空の合格になる。
    let renewed = [first, second]
        .iter()
        .filter(|a| a.outcome() == TabOutcome::Renewed)
        .count();
    if renewed != 1 {
        return Err(fail(format!("renewed={renewed}")));
    }
    let winner_is_valid = if first.outcome() == TabOutcome::Renewed {
        first_new
    } else {
        second_new
    };
    if !winner_is_valid {
        return Err(fail("valid value is not the renewed one".to_owned()));
    }
    let auth_time_ms = after.auth_time_ms();
    Ok((race, auth_time_ms))
}

/// 提示値がこの本人の有効な値か。読めない・別の本人は 0 件と読まず誤りにする（AUDB-28）。
pub(super) async fn is_valid<S: SessionStore>(
    store: &S,
    value: &PresentedSession,
    principal: &PrincipalId,
    now_ms: i64,
) -> Result<bool, String> {
    match store.authenticate_session(value, now_ms).await {
        Ok(Some(a)) if a.principal() == principal => Ok(true),
        Ok(Some(_)) => Err("value of another principal".to_owned()),
        Ok(None) => Ok(false),
        Err(_) => Err("value unreadable".to_owned()),
    }
}
