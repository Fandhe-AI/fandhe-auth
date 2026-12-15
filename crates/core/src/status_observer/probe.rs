//! 写しを作る `probe` と、写しだけを読む `observe` の実装（`RVPG-62`・`AVLB-39`。TASK-786 3/10）。
//!
//! 役割: `probe` が状態の口（`StatusSource`）を呼んで写しを作る唯一の経路で、`observe` は写しだけを読む。
//! 本体は周期・タイマー・スレッド・ランタイムを持たず、組込み先が自分の周期で 1 回ずつ `probe().await` を呼ぶ（`DPOL-1`）。
//!
//! 契約: 失敗は `Result` で返さず写しの `DbState`・`Unknown` に出す。前の写しの値を持ち越さない。
//!
//! 同時実行: `probe` は同時に 1 つだけ実行し、実行中の呼び出しは何もせず `Skipped` を返す（`RVPG-62` の (2)）。
//!
//! 古さ: 写しの古さが有効期間を超えたら 3 欄を不明にする（`RVPG-62` (4)）。時刻は `Clock` だけから得る。
//!
//! 作らないもの: 世代と版の形は未決で、人が決める（TODO(#5685)）。
//!
//! 状態: 名前・形は仮称で人の確認待ち。`probe` は具象の型の固有のメソッドで、trait には置かない（dyn 互換を保つため）。

use std::sync::RwLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use super::timing::StatusTiming;
use super::{
    AppliedVersion, AuthStatus, AuthStatusObserver, DbState, InstanceId, IssuanceHalt,
    PendingNotices, RevocationGeneration, RevocationState, SnapshotAge, StatusSnapshot,
};
use crate::ports::{Clock, Rng, RngError};

/// 状態の口の失敗の種別。欄・文字列・原因を持たない（`SECR-23`）。期限は組込み先が持ち、超えたら `Timeout`。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub(crate) enum StatusSourceError {
    Error,
    Timeout,
}

/// 写しの材料を読む口。実装は組込み先（形・名前・`NoticeOutbox` との共用は未決。1/10 の 5 章 3）。
/// 既定の実装つきのメソッドを置かない（`HOST-23`）。
pub(crate) trait StatusSource: Send + Sync {
    /// DB に届くかの確認。
    fn check_db(&self) -> impl Future<Output = Result<(), StatusSourceError>> + Send;

    /// 未配送の失効通知の件数。
    fn count_pending_notices(&self) -> impl Future<Output = Result<u64, StatusSourceError>> + Send;

    /// 失効の世代と最後に反映した版。
    fn read_revocation_state(
        &self,
    ) -> impl Future<Output = Result<(RevocationGeneration, AppliedVersion), StatusSourceError>> + Send;
}

/// `probe` で写しを作り `observe` で読む観測器。写しを書く経路は `probe` だけ。
pub(crate) struct SnapshotObserver<S, C> {
    source: S,
    clock: C,
    instance_id: InstanceId,
    // TODO(#5685): 停止の状態の書き手は未決。今は作るときに受けた値を返すだけ。
    halt: IssuanceHalt,
    // 検査済みの設定から受ける（`timing.rs`。`RVPG-62` (5)）。
    max_age: Duration,
    snapshot: RwLock<Option<StatusSnapshot>>,
    probing: AtomicBool,
}

/// `probe` の結果。実行したか、実行中の別の呼び出しがあって飛ばしたか。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub(crate) enum ProbeOutcome {
    Ran,
    Skipped,
}

/// 実行中の旗を `Drop` で戻す。future の取り消しや状態の口の panic でも解放される。
struct ProbeGuard<'a>(&'a AtomicBool);

impl Drop for ProbeGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl<S: StatusSource, C: Clock> SnapshotObserver<S, C> {
    /// インスタンス ID を `rng` で採る。失敗時は値を作らずそのまま返す（`HOST-2`）。
    ///
    /// `timing` は検査を通した周期と有効期間で、既定値を持たず必ず受ける（`RVPG-62` (5)）。
    ///
    /// # Errors
    ///
    /// `rng` の失敗をそのまま返す。
    pub(crate) fn new(
        source: S,
        clock: C,
        rng: &dyn Rng,
        halt: IssuanceHalt,
        timing: StatusTiming,
    ) -> Result<Self, RngError> {
        Ok(Self {
            source,
            clock,
            instance_id: InstanceId::generate(rng)?,
            halt,
            max_age: timing.max_age(),
            snapshot: RwLock::new(None),
            probing: AtomicBool::new(false),
        })
    }

    /// 1 回呼ぶと 1 回確認して写しを置き換える。呼ぶ周期は組込み先が持つ。
    ///
    /// 作った時刻は開始時点に寄せる（古さが大きく出る安全側）。DB が `Ok` でなければ件数と失効の状態は読まず不明にする。
    ///
    /// 同時に実行されるのは 1 つだけ。実行中に呼ぶと状態の口にも時計にも触れず `Skipped` を返す。
    /// future を落としても状態の口が panic しても、旗は戻る（`RVPG-62`）。
    pub(crate) async fn probe(&self) -> ProbeOutcome {
        if self
            .probing
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            return ProbeOutcome::Skipped;
        }
        let _guard = ProbeGuard(&self.probing);
        let created_at_ms = self.clock.now();
        let db_state = match self.source.check_db().await {
            Ok(()) => DbState::Ok,
            Err(StatusSourceError::Timeout) => DbState::Timeout,
            Err(_) => DbState::Error,
        };
        let (pending, revocation) = if db_state == DbState::Ok {
            let pending = match self.source.count_pending_notices().await {
                Ok(n) => PendingNotices::Count(n),
                Err(_) => PendingNotices::Unknown,
            };
            let revocation = match self.source.read_revocation_state().await {
                Ok((generation, last_applied_version)) => RevocationState::Known {
                    generation,
                    last_applied_version,
                },
                Err(_) => RevocationState::Unknown,
            };
            (pending, revocation)
        } else {
            (PendingNotices::Unknown, RevocationState::Unknown)
        };
        let snapshot = StatusSnapshot::new(db_state, pending, revocation, created_at_ms);
        // ロックは全ての `.await` の後に取り、代入だけして離す。
        *self
            .snapshot
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(snapshot);
        ProbeOutcome::Ran
    }
}

#[cfg(test)]
impl<S, C> SnapshotObserver<S, C> {
    /// 試験から写しのロックを毒化させるための口。
    pub(super) fn snapshot_lock(&self) -> &RwLock<Option<StatusSnapshot>> {
        &self.snapshot
    }

    pub(super) fn source(&self) -> &S {
        &self.source
    }
}

impl<S: StatusSource, C: Clock> AuthStatusObserver for SnapshotObserver<S, C> {
    /// 古さが有効期間を超えたら 3 欄を不明にする。内側とちょうどは写しの値を返す（`RVPG-62` (4)）。
    ///
    /// 時計が写しの時刻より前を指すとき（`Clock` の契約違反）は古さを計れないので、同じく不明にする。
    /// 有効期間の 1 ms 未満の端数は切り捨てる（厳しい側）。状態の口は呼ばない。
    fn observe(&self) -> AuthStatus {
        let snapshot = *self
            .snapshot
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(snapshot) = snapshot else {
            return AuthStatus::before_first_probe(self.instance_id, self.halt.clone());
        };
        // 写しを読んだ後に時刻を読む（先に読むと間に書かれた写しより前の時刻になりうる）。
        // i128 の厳密な差分にする（飽和させず、負は try_from の Err で不明に落ちる）。
        let elapsed = i128::from(self.clock.now()) - i128::from(snapshot.created_at_ms());
        let (age, stale) = match u64::try_from(elapsed) {
            Ok(ms) => (
                SnapshotAge::Millis(ms),
                u128::from(ms) > self.max_age.as_millis(),
            ),
            Err(_) => (SnapshotAge::Indeterminate, true),
        };
        let (db_state, pending, revocation) = if stale {
            (
                DbState::Unknown,
                PendingNotices::Unknown,
                RevocationState::Unknown,
            )
        } else {
            (
                snapshot.db_state(),
                snapshot.pending(),
                snapshot.revocation(),
            )
        };
        AuthStatus::new(
            db_state,
            pending,
            revocation,
            age,
            self.halt.clone(),
            self.instance_id,
        )
    }
}
