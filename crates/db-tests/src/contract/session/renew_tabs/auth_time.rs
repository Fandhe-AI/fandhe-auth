//! 競合の後の `auth_time` が、確定した再認証の時刻であることの判定（SESS-16。TASK-221 3/4）。
//!
//! 有効な値と行が 1 つのままの判定（2/4）を 1 試行ごとに通してから、`auth_time` を比べる。
//! 「後に確定した再認証」は入れ替えが成功した側と読む。拒否された側は確定していないとする。
//! この読みは利用者の判断待ちで、`renew_session_value` の契約（同じ旧い値の 2 回目は拒否）の範囲にとどまる。
//! 合格は `SESS-16` の確定にならない（ACPT-7）。失敗の理由は試行の番号と段の名前だけ（SECR-23〜27）。
//! 名前は仮称で人の確認待ち。

use super::super::SessionValueHashSource;
use super::super::renew::SessionStateReadBack;
use super::one_value::judge_trial;
use super::{TabDelay, TabOutcome, TabRace, TabRaceConfig};
use fandhe_auth_core::db_contract::SessionStore;

/// 既定以上の回数だけ競合を流し、全ての回で `auth_time` が成功した側の時刻かを判定する。
///
/// - 前提: 同じ保存先では、この関数・[`race_tabs_keep_one_value`](super::race_tabs_keep_one_value)・
///   [`race_tabs_send_invalid_to_sign_in`](super::race_tabs_send_invalid_to_sign_in) のどれか 1 つを
///   1 回だけ呼ぶ（試行番号が本人・系譜の ID になる）。
/// - 戻り値: 合格なら全試行の記録。
/// - エラー: 回数が既定未満（保存先に触れない）、2/4 の判定の不合格、`auth_time` の不一致。
pub async fn race_tabs_keep_confirmed_auth_time<S, D>(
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
        races.push(judge_confirmed(store, delay, trial).await?);
    }
    Ok(races)
}

/// 1 試行分の判定（2/4 の判定と `auth_time`）。合格なら記録を返す。
pub(super) async fn judge_confirmed<S, D>(
    store: &S,
    delay: &D,
    trial: u32,
) -> Result<TabRace, String>
where
    S: SessionStore + SessionValueHashSource + SessionStateReadBack,
    D: TabDelay,
{
    let (race, auth_time_ms) = judge_trial(store, delay, trial).await?;
    // 遅れの大小では DB 上の順が決まらないので、戻り値で勝者を決める。
    let confirmed = race
        .attempts()
        .iter()
        .find(|a| a.outcome() == TabOutcome::Renewed);
    // 勝者なしと `auth_time` なしを一致と読まない。
    let want = confirmed.map(|a| a.at_ms());
    if want.is_none() || want != auth_time_ms {
        return Err(format!("trial {trial}: auth_time differs"));
    }
    Ok(race)
}
