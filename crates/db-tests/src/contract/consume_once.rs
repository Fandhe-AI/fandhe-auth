//! 一度だけ消費できる契約を、複数のプロセス × 複数の接続から同時に呼ぶ試験の枠（AUDB-15・ADB-7。TASK-593 1/8）。
//!
//! - 「成功がちょうど 1 件」の判定は [`judge_exactly_one`]（2/8）。プロセスの中のロックだけで守る形（M7-1）の検知は、adapter-pg の複数プロセスの試験が本命で、`tests/mutation/consume_once_m7_1.rs` はモデル〔モック〕。
//! - 本物の別プロセスは実装側の試験が起動し、件数だけを返す。同じプロセスの別のインスタンスで代える流しは
//!   [`race_consume_once`]（PoC-15 の代え方）。
//! - 規模は試験の値で要件の値ではない（AUDB-23）。結果は件数だけで、ID・秘密値を持たない（SECR-23〜27）。
//! - 枠が動いたことは AUDB-15 の充足・確定の根拠にしない（AUDB-6・ACPT-7）。

use super::{StoreFuture, join_all};
use fandhe_auth_core::db_contract::{
    AuthCodeGrantId, RefreshRotationOutcome, Rejection, StoreError,
};
use std::future::Future;
use std::pin::Pin;

/// 同時に呼ぶプロセスの数（試験の値）。
pub const PROCESSES: usize = 2;
/// 1 プロセスあたりの接続の数（試験の値）。
pub const CONNECTIONS_PER_PROCESS: usize = 32;

/// 一度だけ消費できる契約の対象（AUDB-15 の 6 つ）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConsumeOnceTarget {
    /// WebAuthn の state の消費（`WebauthnStateStore::consume_webauthn_state`）。
    State,
    /// 認可コードの交換（`AuthCodeStore::exchange_auth_code`）。
    AuthCode,
    /// 復旧コードの消費（`RecoveryCodeStore::consume_recovery_code`）。
    RecoveryCode,
    /// デバイスコードの交換（`DeviceRequestStore::exchange_device_request`）。
    DeviceCode,
    /// 招待の消費（`InvitationStore`。作られた本人の数は実装側の試験が読み戻す）。
    Invitation,
    /// refresh の回転（`TokenStore::rotate_refresh`）。
    Refresh,
}

impl ConsumeOnceTarget {
    /// 対象の全て（AUDB-15 の列挙）。
    pub const ALL: [Self; 6] = [
        Self::State,
        Self::AuthCode,
        Self::RecoveryCode,
        Self::DeviceCode,
        Self::Invitation,
        Self::Refresh,
    ];

    /// 短い ASCII の名前。
    pub const fn label(self) -> &'static str {
        match self {
            Self::State => "state",
            Self::AuthCode => "auth-code",
            Self::RecoveryCode => "recovery-code",
            Self::DeviceCode => "device-code",
            Self::Invitation => "invitation",
            Self::Refresh => "refresh",
        }
    }

    /// [`Self::label`] の逆。
    pub fn from_label(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|t| t.label() == s)
    }

    /// ケースの ID（`ADB-7/<名前>`）。
    pub const fn case_id(self) -> &'static str {
        match self {
            Self::State => "ADB-7/state",
            Self::AuthCode => "ADB-7/auth-code",
            Self::RecoveryCode => "ADB-7/recovery-code",
            Self::DeviceCode => "ADB-7/device-code",
            Self::Invitation => "ADB-7/invitation",
            Self::Refresh => "ADB-7/refresh",
        }
    }
}

/// 1 回の呼び出しの結果の分類。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsumeAttempt {
    /// 消費に成功した。
    Succeeded,
    /// 消費済みとして拒否された。
    AlreadyConsumed,
    /// 別の理由で拒否された。refresh の再利用（`ReuseDetected`）もここに数える（契約が拒否として返す形。AUDB-18）。
    Rejected,
    /// 再試行・成否不明・分類外。成功と読まない（AUDB-5・AUDB-28）。
    Failed,
}

impl ConsumeAttempt {
    /// 契約の戻り値から分類する。
    pub fn classify(r: &Result<(), StoreError>) -> Self {
        match r {
            Ok(()) => Self::Succeeded,
            Err(StoreError::Rejected(Rejection::AlreadyConsumed)) => Self::AlreadyConsumed,
            Err(StoreError::Rejected(_)) => Self::Rejected,
            Err(_) => Self::Failed,
        }
    }
}

/// state の消費の戻り値から分類する。`Ok(None)`（保存されていない）は成功と読まない。
pub fn classify_state<T>(r: &Result<Option<T>, StoreError>) -> ConsumeAttempt {
    match r {
        Ok(Some(_)) => ConsumeAttempt::Succeeded,
        Ok(None) => ConsumeAttempt::Failed,
        Err(StoreError::Rejected(Rejection::AlreadyConsumed)) => ConsumeAttempt::AlreadyConsumed,
        Err(StoreError::Rejected(_)) => ConsumeAttempt::Rejected,
        Err(_) => ConsumeAttempt::Failed,
    }
}

/// 認可コードの交換の戻り値から分類する。期待した付与以外が返ったら成功と読まない。
pub fn classify_auth_code(
    r: &Result<AuthCodeGrantId, StoreError>,
    expected: &AuthCodeGrantId,
) -> ConsumeAttempt {
    match r {
        Ok(g) if g == expected => ConsumeAttempt::Succeeded,
        Ok(_) => ConsumeAttempt::Failed,
        Err(StoreError::Rejected(Rejection::AlreadyConsumed)) => ConsumeAttempt::AlreadyConsumed,
        Err(StoreError::Rejected(_)) => ConsumeAttempt::Rejected,
        Err(_) => ConsumeAttempt::Failed,
    }
}

/// refresh の回転の戻り値から分類する。`ReuseDetected` は拒否に数える。
/// 消費済みの提示は `Err` ではなく `ReuseDetected` で返るのが契約で、`Err(Rejected(_))` は分類外（`Failed`）。
pub fn classify_refresh(r: &Result<RefreshRotationOutcome, StoreError>) -> ConsumeAttempt {
    match r {
        Ok(RefreshRotationOutcome::Rotated) => ConsumeAttempt::Succeeded,
        Ok(RefreshRotationOutcome::ReuseDetected) => ConsumeAttempt::Rejected,
        _ => ConsumeAttempt::Failed,
    }
}

/// 同時呼び出しの結果の件数（別プロセスの結果は [`Self::merge`] で足す）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConsumeOnceTally {
    calls: Vec<usize>,
    succeeded: usize,
    already_consumed: usize,
    rejected: usize,
    failed: usize,
}

impl ConsumeOnceTally {
    /// 件数から作る。`calls` はプロセスごとの呼び出しの数。
    pub fn from_counts(
        calls: Vec<usize>,
        succeeded: usize,
        already_consumed: usize,
        rejected: usize,
        failed: usize,
    ) -> Self {
        Self {
            calls,
            succeeded,
            already_consumed,
            rejected,
            failed,
        }
    }

    /// 1 プロセスぶんの件数から作る（別プロセスの行の取り込み用）。
    ///
    /// `proc_no >= PROCESSES` のときは確保せず、`failed` に 1 件足した空の集計を返す（合格と読ませない。AUDB-6）。
    pub fn for_process(
        proc_no: usize,
        calls: usize,
        succeeded: usize,
        already_consumed: usize,
        rejected: usize,
        failed: usize,
    ) -> Self {
        // 範囲外の番号は確保せず、失敗に計上する（合格と読ませない。AUDB-6）。
        if proc_no >= PROCESSES {
            return Self::from_counts(Vec::new(), 0, 0, 0, failed.saturating_add(1));
        }
        let mut v = vec![0; proc_no + 1];
        v[proc_no] = calls;
        Self::from_counts(v, succeeded, already_consumed, rejected, failed)
    }

    fn record(&mut self, proc_no: usize, a: ConsumeAttempt) {
        if proc_no >= PROCESSES {
            self.failed += 1;
            return;
        }
        if self.calls.len() <= proc_no {
            self.calls.resize(proc_no + 1, 0);
        }
        self.calls[proc_no] += 1;
        match a {
            ConsumeAttempt::Succeeded => self.succeeded += 1,
            ConsumeAttempt::AlreadyConsumed => self.already_consumed += 1,
            ConsumeAttempt::Rejected => self.rejected += 1,
            ConsumeAttempt::Failed => self.failed += 1,
        }
    }

    /// 別の集計を足す。
    pub fn merge(&mut self, other: &Self) {
        if self.calls.len() < other.calls.len() {
            self.calls.resize(other.calls.len(), 0);
        }
        for (i, n) in other.calls.iter().enumerate() {
            self.calls[i] += n;
        }
        self.succeeded += other.succeeded;
        self.already_consumed += other.already_consumed;
        self.rejected += other.rejected;
        self.failed += other.failed;
    }

    /// プロセスごとの呼び出しの数。
    pub fn calls_per_process(&self) -> &[usize] {
        &self.calls
    }
    /// 呼び出しの合計。
    pub fn calls(&self) -> usize {
        self.calls.iter().sum()
    }
    /// 成功の件数。
    pub fn succeeded(&self) -> usize {
        self.succeeded
    }
    /// 消費済みの拒否の件数。
    pub fn already_consumed(&self) -> usize {
        self.already_consumed
    }
    /// そのほかの拒否の件数。
    pub fn rejected(&self) -> usize {
        self.rejected
    }
    /// 失敗の件数。
    pub fn failed(&self) -> usize {
        self.failed
    }

    /// `processes` 個の全てが `per_process` 回ずつ呼んだか。片方が参加しなかった実行を合格と読ませない（AUDB-6）。
    pub fn every_process_called(&self, processes: usize, per_process: usize) -> bool {
        processes > 0
            && per_process > 0
            && self.calls.len() == processes
            && self.calls.iter().all(|&n| n == per_process)
    }
}

type AttemptFuture<'a> = Pin<Box<dyn Future<Output = (usize, ConsumeAttempt)> + Send + 'a>>;

/// 分類済みの結果を返す呼び出しの future。
pub type AttemptOp<'a> = Pin<Box<dyn Future<Output = ConsumeAttempt> + Send + 'a>>;

/// 全てのプロセス × 接続の呼び出しを同時に poll し、プロセスごとに数える。
///
/// `op(store, proc_no, conn_no)` が 1 回の消費の呼び出しを返す。プロセスの数か `per_process` が 0 のときは
/// 空の集計を合格にせず、`failed` に 1 件数える（AUDB-6）。`processes` が `PROCESSES` 個を超えるときも実行せず、同じく
/// `failed` に 1 件数える。本物の接続の並行は実装側の接続プールが担う。
pub async fn race_consume_once<S: Sync>(
    processes: &[&S],
    per_process: usize,
    op: impl for<'a> Fn(&'a S, usize, usize) -> StoreFuture<'a>,
) -> ConsumeOnceTally {
    race_consume_attempts(processes, per_process, |s, p, c| {
        let fut = op(s, p, c);
        Box::pin(async move { ConsumeAttempt::classify(&fut.await) })
    })
    .await
}

/// [`race_consume_once`] の、呼び出し側が分類まで済ませる版（戻り値が `()` でない契約用）。
pub async fn race_consume_attempts<S: Sync>(
    processes: &[&S],
    per_process: usize,
    op: impl for<'a> Fn(&'a S, usize, usize) -> AttemptOp<'a>,
) -> ConsumeOnceTally {
    let mut tally = ConsumeOnceTally::default();
    if processes.is_empty() || processes.len() > PROCESSES || per_process == 0 {
        tally.failed = 1;
        return tally;
    }
    let mut futs: Vec<AttemptFuture<'_>> = Vec::with_capacity(processes.len() * per_process);
    for (p, store) in processes.iter().enumerate() {
        for c in 0..per_process {
            let fut = op(store, p, c);
            futs.push(Box::pin(async move { (p, fut.await) }));
        }
    }
    for (p, a) in join_all(futs).await {
        tally.record(p, a);
    }
    tally
}

/// 「成功がちょうど 1 件」の判定（AUDB-15。ADB-7）。合格なら `Ok`、不合格は件数だけの文言（SECR-23〜27）。
///
/// 全プロセス × 全接続が呼んだこと・成功 1・`failed` 0（成否不明は成功の数を言えなくする。AUDB-28）・
/// 負けた側が対象ごとの分類にそろうこと（refresh は `ReuseDetected` = `rejected`、ほかは `already_consumed`）を全部満たす。
/// 0 件・欠けた参加を合格にしない（AUDB-6）。合格は AUDB-15 の確定にも組込み先の合格にも数えない（ACPT-7）。
pub fn judge_exactly_one(target: ConsumeOnceTarget, t: &ConsumeOnceTally) -> Result<(), String> {
    let name = target.label();
    if !t.every_process_called(PROCESSES, CONNECTIONS_PER_PROCESS) {
        return Err(format!(
            "{name}: not every process called (per_process={:?})",
            t.calls_per_process()
        ));
    }
    if t.succeeded() != 1 {
        return Err(format!("{name}: succeeded={} (want 1)", t.succeeded()));
    }
    if t.failed() != 0 {
        return Err(format!("{name}: failed={} (want 0)", t.failed()));
    }
    let losers = t.calls() - 1;
    let (want_already, want_rejected) = match target {
        ConsumeOnceTarget::Refresh => (0, losers),
        _ => (losers, 0),
    };
    if t.already_consumed() != want_already || t.rejected() != want_rejected {
        return Err(format!(
            "{name}: losers already={} rejected={} (want {want_already}/{want_rejected})",
            t.already_consumed(),
            t.rejected()
        ));
    }
    Ok(())
}
