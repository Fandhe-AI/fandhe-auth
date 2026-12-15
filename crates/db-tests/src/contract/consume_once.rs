//! 一度だけ消費できる契約を、複数のプロセス × 複数の接続から同時に呼ぶ試験の枠（AUDB-15・ADB-7。TASK-593 1/8）。
//!
//! - 枠だけを持つ。「成功がちょうど 1 件」の判定は 2/8、プロセスの中のロックだけで守る形（M7-1）の検知は 3/8 が足す。
//! - 本物の別プロセスは実装側の試験が起動し、件数だけを返す。同じプロセスの別のインスタンスで代える流しは
//!   [`race_consume_once`]（PoC-15 の代え方）。
//! - 規模は試験の値で要件の値ではない（AUDB-23）。結果は件数だけで、ID・秘密値を持たない（SECR-23〜27）。
//! - 枠が動いたことは AUDB-15 の充足・確定の根拠にしない（AUDB-6・ACPT-7）。

use super::{StoreFuture, join_all};
use fandhe_auth_core::db_contract::{Rejection, StoreError};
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
    /// 招待の消費（`InvitationStore`。作られた本人の数は 2/8 で読み戻す）。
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
    /// 別の理由で拒否された。refresh の再利用もここに数える（2/8 で分け方を決める）。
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
    let mut tally = ConsumeOnceTally::default();
    if processes.is_empty() || processes.len() > PROCESSES || per_process == 0 {
        tally.failed = 1;
        return tally;
    }
    let mut futs: Vec<AttemptFuture<'_>> = Vec::with_capacity(processes.len() * per_process);
    for (p, store) in processes.iter().enumerate() {
        for c in 0..per_process {
            let fut = op(store, p, c);
            futs.push(Box::pin(async move {
                (p, ConsumeAttempt::classify(&fut.await))
            }));
        }
    }
    for (p, a) in join_all(futs).await {
        tally.record(p, a);
    }
    tally
}
