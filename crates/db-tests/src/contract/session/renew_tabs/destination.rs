//! 競合の後に、無効な値を持つタブがログインの画面へ送られることの判定（SESS-16。TASK-221 4/4）。
//!
//! `auth_time` までの判定（3/4）を 1 試行ごとに通してから、両タブがそれぞれ持つ値でもう一度要求する。
//! 成功したタブは新しい値、拒否されたタブは旧い値を持つ。拒否された側の新しい値はタブに渡らない。
//! 見るのは本体の判定の意味（[`AccessDecision`]）までで、応答と画面の実行は組込み先が行う。
//! 合格は `SESS-16` の確定にならない（ACPT-7）。失敗の理由は試行の番号と段の名前だけ（SECR-23〜27）。
//! 名前は仮称で人の確認待ち。

use super::super::SessionValueHashSource;
use super::super::renew::SessionStateReadBack;
use super::auth_time::judge_confirmed;
use super::one_value::is_valid;
use super::{TabDelay, TabOutcome, TabRace, TabRaceConfig};
use fandhe_auth_core::db_contract::{PresentedSession, PrincipalId, SessionStore};
use fandhe_auth_core::screen_access::{AccessDecision, Screen, SessionState};

/// 既定以上の回数だけ競合を流し、全ての回で無効な値のタブがログインの誘導へ送られるかを判定する。
///
/// - 前提: 同じ保存先では、この関数・[`race_tabs_keep_one_value`](super::race_tabs_keep_one_value)・
///   [`race_tabs_keep_confirmed_auth_time`](super::race_tabs_keep_confirmed_auth_time) のどれか 1 つを 1 回だけ呼ぶ。
/// - 戻り値: 合格なら全試行の記録。成功したタブは全画面で描画に進むことも見る。
/// - エラー: 回数が既定未満（保存先に触れない）、3/4 の判定の不合格、遷移先の不一致、保存先の誤り。
pub async fn race_tabs_send_invalid_to_sign_in<S, D>(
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
        let race = judge_confirmed(store, delay, trial).await?;
        judge_destinations(store, &race)
            .await
            .map_err(|stage| format!("trial {trial}: {stage}"))?;
        races.push(race);
    }
    Ok(races)
}

/// 両タブの次の要求の遷移先を、全画面で判定する。
async fn judge_destinations<S: SessionStore>(store: &S, race: &TabRace) -> Result<(), String> {
    let [first, second] = race.attempts();
    let now_ms = first.at_ms().max(second.at_ms());
    for attempt in [first, second] {
        let (value, want, stage) = if attempt.outcome() == TabOutcome::Renewed {
            (
                attempt.new_value(),
                AccessDecision::Render,
                "renewed tab not rendered",
            )
        } else {
            (
                race.old_value(),
                AccessDecision::RedirectToLogin,
                "rejected tab not sent to login",
            )
        };
        let state = session_state(store, value, race.principal(), now_ms).await?;
        if Screen::ALL
            .iter()
            .any(|screen| screen.access_rule().decide(state) != want)
        {
            return Err(stage.to_owned());
        }
    }
    Ok(())
}

/// 試験の接着部: 認証できない値は失効の状態に写す（正式な形は `TASK-217` で決める）。
/// 保存先の誤りは状態に丸めない（AVLB-22・AUDB-28）。
async fn session_state<S: SessionStore>(
    store: &S,
    value: &PresentedSession,
    principal: &PrincipalId,
    now_ms: i64,
) -> Result<SessionState, String> {
    Ok(if is_valid(store, value, principal, now_ms).await? {
        SessionState::Valid
    } else {
        SessionState::Revoked
    })
}
