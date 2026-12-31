//! 状態の観測の型と `observe` の trait（`RVPG-62`・`AVLB-39`。TASK-786 2/10）。
//!
//! 役割: 写しだけを読む `observe` の口と、返す値の型を持つ。値は列挙・整数・不透明な ID だけで、
//! 秘密・配備の情報・本人の識別情報を持たない（`RVPG-62` (7)・`AVLB-39` (2)・`SECR-23`）。
//!
//! 契約: `observe` は保存のポートを呼ばず引数にも取らない。失敗を返さず、panic で失敗を表さない。
//! 呼ぶ頻度と並行を制約しない（`RVPG-62`・`HOST-25`）。
//!
//! `probe` と写しを持つ観測器は `probe.rs`（3/10）。
//!
//! 周期と有効期間の検査は `timing.rs`（7/10）。
//!
//! 発行の停止の開始・終了のイベントの欄は `HaltEventDetail`（8/10）。送出と再送は `probe.rs`。
//!
//! 作らないもの: 停止の判定と、誰が停止の状態を書くかの結線（1/10 の 5 章 5。未決）。契約テストと代替アダプターは `contract_tests`・`fake`（9/10）、使い方の文書は 10/10。
//! 世代と版の中身の形は未決で、人が決める。既定の実装つきのメソッドを置かない（`HOST-23`）。
//!
//! 状態: module 名・型の名前・置き場は仮称・提案で、人の確認待ち。公開は `InstanceId` と `HaltEventDetail`（読み取りは 2 つ）だけで、
//! ほかは crate 内にとどめる（`pub(crate)`）。
//! この型があることは `RVPG-62`・`AVLB-39` を満たしたことを意味しない（CG-2・`ACPT-7`）。
//! TODO(#5685): 置き場・公開・`Clock` の受け方の人の確認（`docs/records/task-786-status-observer.md` の 1/10 の 5 章）。

use core::fmt;

use crate::auth_event_sink::AuthEvent;
use crate::ports::{Rng, RngError};

/// DB の状態（`RVPG-62` (3)）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub(crate) enum DbState {
    Ok,
    Error,
    Timeout,
    /// まだ確認していない、または古くて不明。
    Unknown,
}

/// 未配送の失効通知の件数。不明を 0 と区別する（`RVPG-62` (3)）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub(crate) enum PendingNotices {
    Count(u64),
    Unknown,
}

/// 失効の世代。中身の形は未決で人が決める（仮の `u64`。TODO(#5685)）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RevocationGeneration(u64);

impl RevocationGeneration {
    pub(crate) const fn new(value: u64) -> Self {
        Self(value)
    }
}

/// 最後に反映した版。中身の形は未決で人が決める（仮の `u64`。TODO(#5685)）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AppliedVersion(u64);

impl AppliedVersion {
    pub(crate) const fn new(value: u64) -> Self {
        Self(value)
    }
}

/// 失効の状態（世代と最後に反映した版。`RVPG-62` (3)(6)）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub(crate) enum RevocationState {
    Known {
        generation: RevocationGeneration,
        last_applied_version: AppliedVersion,
    },
    Unknown,
}

/// メモリ上の写し。作るのは `probe`（3/10）だけ（`RVPG-62` の前提）。全欄を書かせるので `Default` を置かない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub(crate) struct StatusSnapshot {
    db_state: DbState,
    pending: PendingNotices,
    revocation: RevocationState,
    created_at_ms: i64,
}

impl StatusSnapshot {
    /// `created_at_ms` は `Clock` の UTC ミリ秒（`AUDB-36`）。
    pub(crate) const fn new(
        db_state: DbState,
        pending: PendingNotices,
        revocation: RevocationState,
        created_at_ms: i64,
    ) -> Self {
        Self {
            db_state,
            pending,
            revocation,
            created_at_ms,
        }
    }

    pub(crate) const fn db_state(&self) -> DbState {
        self.db_state
    }

    pub(crate) const fn pending(&self) -> PendingNotices {
        self.pending
    }

    pub(crate) const fn revocation(&self) -> RevocationState {
        self.revocation
    }

    pub(crate) const fn created_at_ms(&self) -> i64 {
        self.created_at_ms
    }
}

/// 写しの古さ。有効期間を超えた写しは古さと一緒に不明の欄を返す（`RVPG-62` (4)）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub(crate) enum SnapshotAge {
    Millis(u64),
    /// `probe` が一度も写しを作っていない。
    NoSnapshot,
    /// 時計が写しの作成時刻より前で、古さを計れない（`Clock` の契約違反）。0 とは読まない。
    Indeterminate,
}

/// 発行の停止の理由（`AVLB-39` (2)・`ORST-17`・`AVLB-16`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub(crate) enum HaltReason {
    GenerationMismatch,
    /// `db_unreadable`。
    GenerationUnreadable,
    /// `ext_unreachable`。
    ExternalStoreUnreachable,
    /// `ledger_ahead`。
    LedgerAhead,
    /// `ledger_id_mismatch`。台帳の ID が登録した ID と違う（`D-2026-12-30-6` の (3)(e)）。
    LedgerIdMismatch,
    /// `ledger_id_unregistered`。台帳の ID が DB に登録されていない。
    LedgerIdUnregistered,
}

/// 止めた操作の種別（`AVLB-15`〜`AVLB-18`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub(crate) enum HaltedOperation {
    Login,
    AuthorizationCodeExchange,
    Refresh,
    DeviceApproval,
    SessionAuthentication,
    TokenVerification,
    Introspection,
}

/// 止めた操作の集合。空でなく、重複せず、整列済み。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HaltedOperations(Vec<HaltedOperation>);

impl HaltedOperations {
    /// 整列と重複除去をする。空なら `None`（停止中に止めた操作が無い値を作らない）。
    pub(crate) fn new(mut operations: Vec<HaltedOperation>) -> Option<Self> {
        operations.sort_unstable();
        operations.dedup();
        if operations.is_empty() {
            None
        } else {
            Some(Self(operations))
        }
    }

    pub(crate) fn as_slice(&self) -> &[HaltedOperation] {
        &self.0
    }
}

/// 発行の停止の状態（`AVLB-39` (1)）。誰が書くかは未決（1/10 の 5 章 5）。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub(crate) enum IssuanceHalt {
    Running,
    Halted {
        started_at_ms: i64,
        reason: HaltReason,
        operations: HaltedOperations,
    },
}

/// インスタンス ID。起動のたびに `Rng` から採る 128 ビット（`AVLB-39` (2)）。配備の情報を含まない。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct InstanceId([u8; 16]);

impl InstanceId {
    /// 16 バイトを `rng` で埋める。失敗時は値を作らずそのまま返す（`HOST-2`）。
    ///
    /// # Errors
    ///
    /// `rng` の失敗をそのまま返す。
    pub(crate) fn generate(rng: &dyn Rng) -> Result<Self, RngError> {
        let mut bytes = [0u8; 16];
        rng.fill(&mut bytes)?;
        Ok(Self(bytes))
    }
}

/// 小文字の 16 進 32 文字。
impl fmt::Display for InstanceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

/// 発行の停止の開始・終了のイベントの欄（`AVLB-39` (2)・`HOST-13`）。外の crate からは作れない。
///
/// 持つのは（インスタンス ID・連番）と時刻・理由・止めた操作で、秘密・本人の識別情報・任意の文字列を持たない（`SECR-23`）。
/// 受け手は（インスタンス ID・連番）で重複を除く。連番はインスタンスごとに単調で、再送でも同じ値。
/// `at_ms` は、開始では開始の時刻、終了では終了の時刻。公開する読み取りは重複除去に要る 2 つだけで、残りは人が決める。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HaltEventDetail {
    instance_id: InstanceId,
    sequence: u64,
    at_ms: i64,
    reason: HaltReason,
    operations: HaltedOperations,
}

impl HaltEventDetail {
    pub(crate) const fn new(
        instance_id: InstanceId,
        sequence: u64,
        at_ms: i64,
        reason: HaltReason,
        operations: HaltedOperations,
    ) -> Self {
        Self {
            instance_id,
            sequence,
            at_ms,
            reason,
            operations,
        }
    }

    /// イベントを出した観測器のインスタンス ID。
    #[must_use]
    pub const fn instance_id(&self) -> InstanceId {
        self.instance_id
    }

    /// インスタンスごとに単調な連番。再送でも同じ値。
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    pub(crate) const fn at_ms(&self) -> i64 {
        self.at_ms
    }

    pub(crate) const fn reason(&self) -> HaltReason {
        self.reason
    }

    pub(crate) const fn operations(&self) -> &HaltedOperations {
        &self.operations
    }

    /// 試験用の値。
    #[cfg(test)]
    pub(crate) fn sample() -> Self {
        let operations = HaltedOperations::new(vec![HaltedOperation::Login])
            .expect("one operation is not empty");
        Self::new(
            InstanceId([0xab; 16]),
            1,
            1_000,
            HaltReason::GenerationMismatch,
            operations,
        )
    }
}

/// 送出の待ち行列の 1 件の種別。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HaltEventKind {
    Started,
    Ended,
}

/// 送出の待ち行列の 1 件。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HaltEvent {
    pub(crate) kind: HaltEventKind,
    pub(crate) detail: HaltEventDetail,
}

impl HaltEvent {
    pub(crate) fn to_auth_event(&self) -> AuthEvent {
        let detail = self.detail.clone();
        match self.kind {
            HaltEventKind::Started => AuthEvent::IssuanceHaltStarted { detail },
            HaltEventKind::Ended => AuthEvent::IssuanceHaltEnded { detail },
        }
    }
}

/// `observe` の返り値。失敗しない構造体で `Result` で包まない（`RVPG-62` (6)・`AVLB-39` (1)）。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub(crate) struct AuthStatus {
    db_state: DbState,
    pending: PendingNotices,
    revocation: RevocationState,
    age: SnapshotAge,
    halt: IssuanceHalt,
    instance_id: InstanceId,
}

impl AuthStatus {
    pub(crate) const fn new(
        db_state: DbState,
        pending: PendingNotices,
        revocation: RevocationState,
        age: SnapshotAge,
        halt: IssuanceHalt,
        instance_id: InstanceId,
    ) -> Self {
        Self {
            db_state,
            pending,
            revocation,
            age,
            halt,
            instance_id,
        }
    }

    /// 初回の `probe` の前の値。DB の状態・件数・失効の状態は不明で、写しは無い。
    pub(crate) const fn before_first_probe(instance_id: InstanceId, halt: IssuanceHalt) -> Self {
        Self::new(
            DbState::Unknown,
            PendingNotices::Unknown,
            RevocationState::Unknown,
            SnapshotAge::NoSnapshot,
            halt,
            instance_id,
        )
    }

    pub(crate) const fn db_state(&self) -> DbState {
        self.db_state
    }

    pub(crate) const fn pending(&self) -> PendingNotices {
        self.pending
    }

    pub(crate) const fn revocation(&self) -> RevocationState {
        self.revocation
    }

    pub(crate) const fn age(&self) -> SnapshotAge {
        self.age
    }

    pub(crate) const fn halt(&self) -> &IssuanceHalt {
        &self.halt
    }

    pub(crate) const fn instance_id(&self) -> InstanceId {
        self.instance_id
    }
}

/// 状態の観測の口（`RVPG-62` (1)(6)(7)）。
///
/// 実装は写しだけを読み、保存のポートを呼ばない。引数に保存のポート・`Clock`・`Rng` を取らず、
/// 失敗を返さない。ロックの毒化でも値を返す。時刻は実装が内部に持つ `Clock` から得る想定（提案。1/10 の 5 章 2 は未決）。
/// 呼ぶ頻度と並行を制約しない（`HOST-25`）。
///
/// `probe`（写しを作る唯一の経路）は dyn 互換を保つため trait に置かず、具象の型 `SnapshotObserver`（`probe.rs`）の固有のメソッドにする。
pub(crate) trait AuthStatusObserver: Send + Sync {
    fn observe(&self) -> AuthStatus;
}

mod probe;
pub(crate) mod timing;

#[cfg(test)]
mod contract_tests;
#[cfg(test)]
mod fake;
#[cfg(test)]
mod halt_event_tests;
#[cfg(test)]
mod observe_tests;
#[cfg(test)]
mod probe_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod timing_tests;
