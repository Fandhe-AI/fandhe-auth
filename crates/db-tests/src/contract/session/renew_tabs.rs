//! 2 つのタブが同時に再認証を完了する場合を流す枠（SESS-16。TASK-221 1/4）。
//!
//! 同じ旧い値を提示する 2 本の `renew_session_value` を、タブごとに 0〜5 ms 遅らせて並行に出し、
//! 戻り値をタブごとに記録する。合否は [`race_tabs_keep_one_value`]、`auth_time` も見る
//! [`race_tabs_keep_confirmed_auth_time`]、遷移先も見る [`race_tabs_send_invalid_to_sign_in`] が付ける。
//! 枠が動いたことは `SESS-16` の充足の根拠にならない（AUDB-6・ACPT-7）。
//! 実ブラウザのタブは Cookie を共有するが、この枠は両タブが旧い値を送った場合だけを模す。
//! ランタイムを持たないため、待ち方は呼び出し側が [`TabDelay`] で渡す。
//! 失敗の理由は試行の番号と段の名前だけで、提示値・ハッシュ・ID を出さない（SECR-23〜27）。
//! 名前・置き場は仮称で人の確認待ち。

mod auth_time;
mod destination;
mod one_value;

pub use auth_time::race_tabs_keep_confirmed_auth_time;
pub use destination::race_tabs_send_invalid_to_sign_in;
pub use one_value::race_tabs_keep_one_value;

use super::SessionValueHashSource;
use super::assign_standard_scope;
use super::authenticate::presented;
use crate::contract::join_all;
use fandhe_auth_core::db_contract::{
    ChangeKind, PresentedSession, PrincipalId, Recorded, SessionLineageId, SessionRecord,
    SessionRenewal, SessionStore, SessionValueHash, StoreError,
};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::time::{Duration, Instant};

/// 繰り返しの回数の既定（SESS-16）。
pub const DEFAULT_TAB_TRIALS: u32 = 20;
/// タブごとの遅れの上限（ms。SESS-16）。
pub const MAX_TAB_JITTER_MS: u8 = 5;

// 時刻は試験の値で、要件の値ではない。時計から業務の時刻を読まない（AUDB-16）。
const CREATED: i64 = 1_000;
const RENEW_BASE: i64 = CREATED + 1_800_000;
const EXPIRES: i64 = CREATED + 3_600_000;
const TAG: u8 = 0xEA;

/// 模すタブ。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReauthTab {
    /// 1 つ目のタブ（先に poll する）。
    First,
    /// 2 つ目のタブ。
    Second,
}

/// タブごとの送り出しの遅れ（ms）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TabJitter {
    first_ms: u8,
    second_ms: u8,
}

impl TabJitter {
    /// どちらかが [`MAX_TAB_JITTER_MS`] を超えれば `None`。
    pub const fn new(first_ms: u8, second_ms: u8) -> Option<Self> {
        if first_ms > MAX_TAB_JITTER_MS || second_ms > MAX_TAB_JITTER_MS {
            None
        } else {
            Some(Self {
                first_ms,
                second_ms,
            })
        }
    }

    /// 試行番号に対応する決定的な組（乱数を使わず再現できる）。
    /// 36 回で全ての組を 1 回ずつ通り、最初の 20 回で両タブとも 0〜5 の全ての値が出る。
    pub fn for_trial(trial: u32) -> Self {
        // k は 36 未満なので、商と余りはどちらも 0〜5。
        let k = u8::try_from((trial % 36) * 11 % 36).unwrap_or(0);
        Self {
            first_ms: k / 6,
            second_ms: k % 6,
        }
    }

    /// タブの遅れ（ms）。
    pub const fn delay_ms(&self, tab: ReauthTab) -> u8 {
        match tab {
            ReauthTab::First => self.first_ms,
            ReauthTab::Second => self.second_ms,
        }
    }
}

/// 送り出しを遅らせる待つ口。既定の実装は置かない（HOST-23）。
pub trait TabDelay: Send + Sync {
    /// `delay` 以上、スレッドを止めずに待つ（止めると 2 つのタブが直列になる）。
    fn wait(&self, delay: Duration) -> impl Future<Output = ()> + Send;
}

/// 実行の設定。呼び出し元が値で渡し、環境変数・ファイルは読まない（DPOL-32）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TabRaceConfig {
    trials: u32,
}

impl TabRaceConfig {
    /// 試行回数は [`DEFAULT_TAB_TRIALS`]。
    pub const fn new() -> Self {
        Self {
            trials: DEFAULT_TAB_TRIALS,
        }
    }

    /// 試行回数を替える。0 は `None`（0 件の実行を合格と読まない。AUDB-6）。
    pub fn with_trials(self, trials: u32) -> Option<Self> {
        (trials > 0).then_some(Self { trials })
    }

    /// 試行回数。
    pub const fn trials(&self) -> u32 {
        self.trials
    }

    /// 既定以上の試行回数か。未満の結果は `SESS-16` の判定に使わない。
    pub const fn is_contract_scale(&self) -> bool {
        self.trials >= DEFAULT_TAB_TRIALS
    }
}

impl Default for TabRaceConfig {
    fn default() -> Self {
        Self::new()
    }
}

/// 1 つのタブの戻り値の区分。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TabOutcome {
    /// 入れ替えが成功した。
    Renewed,
    /// 拒否された。
    Rejected,
    /// それ以外（再試行可・成否不明を含む）。成功とも拒否とも読まない（AUDB-28・AUDB-30）。
    Failed,
}

/// 1 つのタブの試行の記録。`Debug` は固定の文字列（SECR-10・SECR-11）。
pub struct TabAttempt {
    tab: ReauthTab,
    delay_ms: u8,
    at_ms: i64,
    outcome: TabOutcome,
    new_value: PresentedSession,
}

impl TabAttempt {
    /// どのタブか。
    pub const fn tab(&self) -> ReauthTab {
        self.tab
    }
    /// 掛けた遅れ（ms）。
    pub const fn delay_ms(&self) -> u8 {
        self.delay_ms
    }
    /// このタブが渡した再認証の時刻（タブごとに違う値）。
    pub const fn at_ms(&self) -> i64 {
        self.at_ms
    }
    /// 戻り値の区分。
    pub const fn outcome(&self) -> TabOutcome {
        self.outcome
    }
    /// このタブが入れ替え先に指定した値。
    pub const fn new_value(&self) -> &PresentedSession {
        &self.new_value
    }
}

impl fmt::Debug for TabAttempt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TabAttempt(<redacted>)")
    }
}

/// 1 試行の記録。タブごとに持ち、合算しない。`Debug` は固定の文字列（SECR-10・SECR-11）。
pub struct TabRace {
    trial: u32,
    principal: PrincipalId,
    old_value: PresentedSession,
    attempts: [TabAttempt; 2],
}

impl TabRace {
    /// 試行番号。
    pub const fn trial(&self) -> u32 {
        self.trial
    }
    /// この試行の本人。
    pub const fn principal(&self) -> &PrincipalId {
        &self.principal
    }
    /// 両タブが提示した旧い値。
    pub const fn old_value(&self) -> &PresentedSession {
        &self.old_value
    }
    /// 1 つ目、2 つ目の順の記録。
    pub const fn attempts(&self) -> &[TabAttempt; 2] {
        &self.attempts
    }
}

impl fmt::Debug for TabRace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TabRace(<redacted>)")
    }
}

/// 戻り値と、指定した遅れが効いたか。
type Sent = (Result<(), StoreError>, bool);
type Sending<'a> = Pin<Box<dyn Future<Output = Sent> + Send + 'a>>;

/// 1 つのタブの送り出し。遅れが 0 なら待つ口を呼ばずに送る。
async fn send_tab<S: SessionStore, D: TabDelay>(
    store: &S,
    delay: &D,
    old: &PresentedSession,
    hash: SessionValueHash,
    delay_ms: u8,
    at_ms: i64,
) -> Sent {
    let mut applied = true;
    if delay_ms > 0 {
        let want = Duration::from_millis(u64::from(delay_ms));
        // `Instant` は遅れが効いたかの確認だけに使う。
        let started = Instant::now();
        delay.wait(want).await;
        applied = started.elapsed() >= want;
    }
    let renewal = SessionRenewal::new(hash, at_ms);
    let result = store
        .renew_session_value(old, Recorded::new(renewal, ChangeKind::Reauthentication))
        .await;
    (result, applied)
}

fn outcome_of(result: &Result<(), StoreError>) -> TabOutcome {
    match result {
        Ok(()) => TabOutcome::Renewed,
        Err(StoreError::Rejected(_)) => TabOutcome::Rejected,
        Err(_) => TabOutcome::Failed,
    }
}

/// 試行番号を含む ID のバイト列。
fn id_bytes(trial: u32) -> Vec<u8> {
    let mut v = vec![TAG];
    v.extend_from_slice(&trial.to_be_bytes());
    v
}

/// 1 試行の準備で置いた本人と値。
struct Prepared {
    principal: PrincipalId,
    old_value: PresentedSession,
    new_values: [PresentedSession; 2],
}

/// 試行 1 回分。ログインの行を 1 件置き、同じ旧い値の入れ替えを 2 つのタブから並行に出す。
///
/// - 前提: 同じ保存先では試行番号ごとに 1 回だけ呼ぶ（本人 ID・系譜 ID が重ならないようにする）。
/// - 戻り値: タブごとの記録。成功の件数などは判定しない。
/// - エラー: 準備の失敗、または指定した遅れが効かなかったとき。
pub async fn race_tabs_once<S, D>(
    store: &S,
    delay: &D,
    trial: u32,
    jitter: TabJitter,
) -> Result<TabRace, String>
where
    S: SessionStore + SessionValueHashSource,
    D: TabDelay,
{
    let prepared = prepare(store, trial).await?;
    race_prepared(store, delay, trial, jitter, prepared).await
}

/// ログインの行を 1 件置いて、通常のスコープを付ける。
async fn prepare<S>(store: &S, trial: u32) -> Result<Prepared, String>
where
    S: SessionStore + SessionValueHashSource,
{
    let fail = |stage: &str| format!("trial {trial}: {stage}");
    let n = usize::try_from(trial).map_err(|_| fail("trial out of range"))?;
    // 提示値は実行時に作る（SECR-26・SECR-27）。
    let value = |sub: u8| presented(TAG, n, sub).ok_or_else(|| fail("presented"));
    let (old_value, first_value, second_value) = (value(0)?, value(1)?, value(2)?);
    let principal = PrincipalId::new(id_bytes(trial)).ok_or_else(|| fail("principal"))?;
    let record = SessionRecord::at_login(
        SessionLineageId::new(id_bytes(trial)).ok_or_else(|| fail("lineage"))?,
        principal.clone(),
        store.session_value_hash(&old_value),
        CREATED,
        EXPIRES,
        crate::contract::SEED_IDLE_TIMEOUT,
        CREATED,
    )
    .map_err(|_| fail("record"))?;
    store
        .insert_session(Recorded::new(record, ChangeKind::Issuance))
        .await
        .map_err(|_| fail("insert not ok"))?;
    assign_standard_scope(store, &old_value, CREATED)
        .await
        .map_err(|e| fail(&e))?;
    Ok(Prepared {
        principal,
        old_value,
        new_values: [first_value, second_value],
    })
}

/// 準備した旧い値の入れ替えを 2 つのタブから並行に出して記録する。
async fn race_prepared<S, D>(
    store: &S,
    delay: &D,
    trial: u32,
    jitter: TabJitter,
    prepared: Prepared,
) -> Result<TabRace, String>
where
    S: SessionStore + SessionValueHashSource,
    D: TabDelay,
{
    let fail = |stage: &str| format!("trial {trial}: {stage}");
    let Prepared {
        principal,
        old_value,
        new_values: [first_value, second_value],
    } = prepared;
    let first_delay = jitter.delay_ms(ReauthTab::First);
    let second_delay = jitter.delay_ms(ReauthTab::Second);
    // 同じ遅れでも 2 つのタブの時刻が違うようにする。
    let first_at = RENEW_BASE + i64::from(first_delay) * 10;
    let second_at = RENEW_BASE + i64::from(second_delay) * 10 + 1;
    let futures: Vec<Sending<'_>> = vec![
        Box::pin(send_tab(
            store,
            delay,
            &old_value,
            store.session_value_hash(&first_value),
            first_delay,
            first_at,
        )),
        Box::pin(send_tab(
            store,
            delay,
            &old_value,
            store.session_value_hash(&second_value),
            second_delay,
            second_at,
        )),
    ];
    let sent = join_all(futures).await;
    let [(first, first_applied), (second, second_applied)] = sent.as_slice() else {
        return Err(fail("missing results"));
    };
    if !(*first_applied && *second_applied) {
        return Err(fail("delay not applied"));
    }
    let attempts = [
        TabAttempt {
            tab: ReauthTab::First,
            delay_ms: first_delay,
            at_ms: first_at,
            outcome: outcome_of(first),
            new_value: first_value,
        },
        TabAttempt {
            tab: ReauthTab::Second,
            delay_ms: second_delay,
            at_ms: second_at,
            outcome: outcome_of(second),
            new_value: second_value,
        },
    ];
    Ok(TabRace {
        trial,
        principal,
        old_value,
        attempts,
    })
}

/// 設定の回数だけ、[`TabJitter::for_trial`] の遅れで順に流す。失敗は最初の 1 件で止め、合格に数えない。
pub async fn race_tabs_all<S, D>(
    store: &S,
    delay: &D,
    config: TabRaceConfig,
) -> Result<Vec<TabRace>, String>
where
    S: SessionStore + SessionValueHashSource,
    D: TabDelay,
{
    let mut races = Vec::new();
    for trial in 0..config.trials() {
        races.push(race_tabs_once(store, delay, trial, TabJitter::for_trial(trial)).await?);
    }
    Ok(races)
}
