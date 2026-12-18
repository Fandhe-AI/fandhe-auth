//! state を一度だけ消費し期限を判定する処理（TASK-190 3/8。`PKEY-10`・`PKEY-11`・`AUDB-9`）。名前・形は仮称で人の確認待ち（ACPT-7）。
//!
//! 種類・本人の照合は行わず、読み戻した値をそのまま返す（login/finish の種類の照合は `login`、本人とほかの finish は後の段。TASK-190 4/8）。返った本人を照合しないまま受理に使わない。
//! 失敗は全て値を返さない（fail-closed）。消費は 1 回だけ呼び、再試行しない（`AUDB-5`・`AUDB-28`・`AUDB-30`）。

use super::{StateId, payload, payload::DecodedState};
use crate::db_contract::{Rejection, StoreError, WebauthnStateStore};

/// state 不正の内訳。内部の分類で、外へそのまま出さない（`THRT-25`。外へ返すコードは後の段）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StateInvalidReason {
    /// 保存されていない、または ID の形が正規でない。
    NotFound,
    /// 消費済み（`PKEY-10`）。
    AlreadyConsumed,
    /// 期限切れ（`PKEY-11`）。
    Expired,
}

/// 消費の失敗の種別。値（ID・本体・本人）を運ばず、`Display` は持たない（SECR-23）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConsumeStateError {
    /// state 不正（`PKEY-10`・`PKEY-11`）。
    StateInvalid(StateInvalidReason),
    /// 保存の契約の誤り（成否不明の `Unknown` を含む。成功と読まない。`AUDB-28`）。
    Store(StoreError),
    /// 起きない想定の内部の不整合（返った ID の不一致・本体の読み戻しの失敗）。
    Internal,
}

/// 文字列の `state_id` を解析してから消費する。解析できなければ store を呼ばず `NotFound` にする（`THRT-25`）。
///
/// # Errors
///
/// [`consume_state`] と同じ。
pub(crate) async fn consume_state_text<S: WebauthnStateStore + ?Sized>(
    store: &S,
    text: &str,
    now_ms: i64,
) -> Result<DecodedState, ConsumeStateError> {
    let id = StateId::parse(text).ok_or(ConsumeStateError::StateInvalid(
        StateInvalidReason::NotFound,
    ))?;
    consume_state(store, &id, now_ms).await
}

/// state を一度だけ消費し、種類・本人・本体を返す。時刻は `now_ms` で受け、時計を読まない（`AUDB-16`）。
///
/// 有効なのは `now_ms < expires_at_ms` のときだけ。store が期限切れを返しても core が確かめ直して拒否する（`PKEY-11`）。
///
/// # Errors
///
/// [`ConsumeStateError`] の各種別。どれも値を返さない。
pub(crate) async fn consume_state<S: WebauthnStateStore + ?Sized>(
    store: &S,
    id: &StateId,
    now_ms: i64,
) -> Result<DecodedState, ConsumeStateError> {
    use ConsumeStateError::{Internal, StateInvalid, Store};
    let store_id = super::store_id_from_text(id.expose()).ok_or(Internal)?;
    let state = match store.consume_webauthn_state(&store_id, now_ms).await {
        Ok(Some(state)) => state,
        Ok(None) => return Err(StateInvalid(StateInvalidReason::NotFound)),
        Err(StoreError::Rejected(Rejection::AlreadyConsumed)) => {
            return Err(StateInvalid(StateInvalidReason::AlreadyConsumed));
        }
        Err(StoreError::Rejected(Rejection::Expired)) => {
            return Err(StateInvalid(StateInvalidReason::Expired));
        }
        Err(e) => return Err(Store(e)),
    };
    if state.id() != &store_id {
        return Err(Internal);
    }
    if now_ms >= state.expires_at_ms() {
        return Err(StateInvalid(StateInvalidReason::Expired));
    }
    payload::decode(state.payload()).ok_or(Internal)
}
