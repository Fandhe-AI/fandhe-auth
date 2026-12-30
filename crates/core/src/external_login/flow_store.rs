//! 進行中の状態の保存と一度だけの消費の契約（仮称。TASK-729 5/10。`PLG-3`・`PLG-4`・`PLG-5`・`AUDB-2`・`AUDB-73`）。
//!
//! 役割: 開始で作った [`FlowState`] を丸ごと暗号化して `state` から作る鍵で保存し（[`store_flow_state`]）、完了では 1 回だけ
//! 取り出して [`RestoredFlow`] に戻す（[`consume_flow_state`]）。同じ `state` の 2 回目は拒否し、期限は渡された時刻だけで判定する
//! （`now < expires_at` のときだけ有効）。
//!
//! 境界: 鍵（鍵なし SHA-256。`SECR-34`）は組込み先が [`StateKeyPort`] で作る（`DPOL-47`）。保存の実装は組込み先で、
//! 判定と消費済みの印を 1 つの条件付きの更新で行う（`AUDB-2`）。本体は I/O・時刻・ログを持たない（`DPOL-1`）。
//!
//! 順序: [`store_flow_state`] は秘密の確かめの印が要る。[`FlowStateStore::put`] は crate 内から直接呼べ、型では縛れない
//! （本番の呼び出し元が 1 か所であることは `start_tests` の字句の走査で確かめる。契約の形は `TASK-793`）。
//! 限界:
//! - 実装が原子的であることは型では縛れず、契約テストに頼る。この module があることは `PLG-3` を満たしたことを意味しない（`ACPT-7`）。
//! - DB の復元などで使用済みの流れが戻ることは、本体では防げない。復元の後に無効にし直す作業（`ORST-23`・`TASK-566`、#3219）が
//!   受ける（`D-2026-12-30-9` の (3)(b)）。
//!
//! 名前・形は仮称で crate の外に出さない。置き場・公開の範囲・誤りの型は人の判断待ち（`TASK-793` の記録の 5 章）。

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the entry points are unpublished until publication (TODO(TASK-726): #8216, #8217); no production caller"
    )
)]

use core::fmt;
use std::future::Future;

use fandhe_auth_secret::SecretString;

use super::complete_error::CompleteRejectReason;
use super::connection_secrets::BeginSecretsVerified;
use super::flow_seal::{FlowCipherPort, StoredFlow, open_flow_state, seal_flow_state};
use super::{BeginError, BeginRejectReason, CompleteError, RestoredFlow};

/// 保存の鍵。組込み先の口だけが作る。空は作れない。`Debug` は固定の文字列（`SECR-11`）。
/// `Display`・`PartialEq`・`Hash`・`Default` は実装しない（`SECR-12`・`SECR-16`）。
#[derive(Clone)]
pub(crate) struct StateKey {
    value: SecretString,
}

impl StateKey {
    /// 口の実装が作る。空なら `None`。
    pub(crate) fn new(value: SecretString) -> Option<Self> {
        (!value.expose().is_empty()).then_some(Self { value })
    }

    /// 保存の実装が行を引くために読む。
    pub(crate) fn expose(&self) -> &str {
        self.value.expose()
    }
}

impl fmt::Debug for StateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StateKey(<redacted>)")
    }
}

/// 鍵の口の失敗。理由も値も運ばない（`SECR-23`〜`SECR-27`）。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct StateKeyPortFailed;

impl fmt::Debug for StateKeyPortFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StateKeyPortFailed")
    }
}

/// 組込み先が実装する口。既定の実装は置かない（`HOST-23`）。
/// - 前提: `derive` は `state` から不可逆な鍵を作り（`SECR-34`・`AUDB-73`）、同じ入力には必ず同じ鍵を返す。
/// - 戻り値: 値・鍵をログに出さない（`SECR-23`）。失敗は `Err` で返す。
pub(crate) trait StateKeyPort: Send + Sync {
    /// `state` から保存の鍵を作る。
    fn derive(&self, state: &SecretString) -> Result<StateKey, StateKeyPortFailed>;
}

/// 保存の結果。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum PutOutcome {
    /// 保存した。
    Stored,
    /// 同じ鍵が既にある。上書きしない（消費済みを未消費に戻さないため）。
    AlreadyExists,
}

impl fmt::Debug for PutOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PutOutcome")
    }
}

/// 消費の結果（`PLG-3`）。
pub(crate) enum ConsumeOutcome {
    /// この呼び出しが消費した。期限内。
    Consumed(StoredFlow),
    /// 既に消費されている。
    AlreadyConsumed,
    /// 期限切れ。値は返さず、中身を消して消費済みにする（`D-2026-12-30-9` の (3)(d)）。
    Expired,
    /// 保存されていない。
    NotFound,
}

impl fmt::Debug for ConsumeOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ConsumeOutcome")
    }
}

/// 保存の失敗。契約の結果としての拒否は含めない（`AUDB-5`）。原因を運ばない。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum FlowStoreError {
    /// 再試行してよい失敗。
    Retryable,
    /// 成否が不明な失敗。成功と読まない（`AUDB-28`）。
    Unknown,
}

impl fmt::Debug for FlowStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FlowStoreError")
    }
}

/// 進行中の状態の保存先（組込み先が実装する。仮称。形の確定は `TASK-793`。`AUDB-73`）。
/// - 操作は `put` と `consume_once` の 2 つ。消費の結果は 4 区分（`PLG-3`）。
/// - `put`: 既存の鍵を上書きしない。値をログに出さない。
/// - 受けるのは暗号文と期限だけ。中身を読まず、そのまま出し入れする（`D-2026-12-29-1` の (3)(m)）。
/// - `consume_once`: 期限と未消費の判定を含む 1 つの条件付きの更新で行う（`AUDB-2`）。消費後は中身を残さず、
///   消費済みの印だけを残す。期限切れも同じ更新で中身を消して消費済みにし、値は返さず `Expired` を返す。
///   期限は引数の `now_ms` だけで判定し、時計を読まない（`AUDB-16`）。
/// - 限界: 原子性は型では縛れず、契約テストに頼る。失敗（`Unknown` を含む）を成功と読まない（`AUDB-28`）。
///   契約ケース `AUDB-73/expired-erases-content` が見るのは、期限切れの後の消費が消費済みになることまでで、
///   保存先の中身が消えたことは見ていない。
pub(crate) trait FlowStateStore: Send + Sync {
    /// 開始で作った状態の暗号文を保存する。
    fn put(
        &self,
        key: &StateKey,
        flow: StoredFlow,
    ) -> impl Future<Output = Result<PutOutcome, FlowStoreError>> + Send;

    /// 未消費なら消費済みにし、`now_ms < expires_at_ms` のときだけ中身を返す。
    fn consume_once(
        &self,
        key: &StateKey,
        now_ms: i64,
    ) -> impl Future<Output = Result<ConsumeOutcome, FlowStoreError>> + Send;
}

/// 秘密を確かめた開始の結果の状態を保存する。`Ok` を得るまで IdP へリダイレクトしない（保存できない流れを始めない）。
/// 状態は丸ごと暗号化して渡す。
/// 既存の鍵・口の失敗・暗号化の失敗・保存の失敗は全て `StateStoreUnavailable`（fail-closed）。
pub(crate) async fn store_flow_state(
    verified: &BeginSecretsVerified<'_>,
    keys: &dyn StateKeyPort,
    cipher: &dyn FlowCipherPort,
    store: &impl FlowStateStore,
) -> Result<(), BeginError> {
    let outcome = verified.outcome();
    let fail = || BeginError {
        reason: BeginRejectReason::StateStoreUnavailable,
    };
    let key = keys.derive(&outcome.state.value).map_err(|_| fail())?;
    let flow = seal_flow_state(&key, &outcome.flow_state, cipher).map_err(|_| fail())?;
    match store.put(&key, flow).await {
        Ok(PutOutcome::Stored) => Ok(()),
        Ok(PutOutcome::AlreadyExists) | Err(_) => Err(fail()),
    }
}

/// 提示された `state` で保存済みの状態を 1 回だけ取り出し、復号して照らす（`PLG-3`・`AUDB-73`）。
/// 消費が先で、結び付けの照合と Plugin の検証は後。後段で失敗しても消費は戻らない。
/// 未登録・消費済み・期限切れ・失敗は `CompleteError`（外向きは 1 種類。`PLG-32`）。失敗は再試行しない（`AUDB-28`）。
pub(crate) async fn consume_flow_state(
    presented: &SecretString,
    now_ms: i64,
    keys: &dyn StateKeyPort,
    cipher: &dyn FlowCipherPort,
    store: &impl FlowStateStore,
) -> Result<RestoredFlow, CompleteError> {
    let reject = |r| CompleteError::new(r);
    if presented.expose().is_empty() {
        return Err(reject(CompleteRejectReason::StateMissing));
    }
    let unavailable = || reject(CompleteRejectReason::DependencyUnavailable);
    let key = keys.derive(presented).map_err(|_| unavailable())?;
    match store.consume_once(&key, now_ms).await {
        // 期限を見ない実装に備え、本体でも確かめ直す（PLG-4）。
        // 消費は戻さないので、復号や照合に失敗した流れは再試行できない。
        Ok(ConsumeOutcome::Consumed(flow)) if now_ms < flow.expires_at_ms() => {
            open_flow_state(&key, &flow, cipher)
        }
        Ok(ConsumeOutcome::Consumed(_) | ConsumeOutcome::Expired) => {
            Err(reject(CompleteRejectReason::StateExpired))
        }
        Ok(ConsumeOutcome::AlreadyConsumed) => Err(reject(CompleteRejectReason::StateConsumed)),
        Ok(ConsumeOutcome::NotFound) => Err(reject(CompleteRejectReason::StateMissing)),
        Err(_) => Err(unavailable()),
    }
}
