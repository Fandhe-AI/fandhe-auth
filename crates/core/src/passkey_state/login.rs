//! login/finish の入口で state の種類を照合する処理（TASK-190 追記 1/2。`PKEY-14`・`PKEY-10`・`PKEY-11`・`PKEY-33`・`PKEY-36`）。
//!
//! 認証（Login）の state だけを受理する。外へは `fold()` で `login_failed` の 1 種類に畳み、理由は内部の列挙子で区別する
//! （`D-2026-12-11-1` の (3)(問2)）。名前・形は仮称で人の確認待ち（ACPT-7）。
//! 拒否（`Rejected`）を試験の中の模型の応答に写すと 1 種類になることは `login_response_tests` で見る（`THRT-25`。実物の応答は見ていない）。
//! 範囲外: 本人の照合・ほかの finish・外へのコードの名前と状態コード（`finish`・`finish_count_tests`・`D-2026-12-11-1` の (5)(a)）。

use super::{
    ChallengeKind,
    consume::{ConsumeStateError, consume_state_text},
    payload::DecodedState,
};
use crate::db_contract::{StoreError, WebauthnStateStore};
use crate::uniform_failure::LoginFailureReason;

/// 入口の失敗の種別。値（ID・本体・本人）を運ばず、`Display` は持たない（SECR-23）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LoginStateError {
    /// 拒否。外へは `fold()` で 1 種類に畳む。
    Rejected(LoginFailureReason),
    /// 保存の契約の誤り（`Unknown` を含む。成功と読まない。`AUDB-28`）。拒否の理由に畳まない。
    Store(StoreError),
    /// 起きない想定の内部の不整合。
    Internal,
}

/// state を一度だけ消費し、Login の state だけを返す。種類違いも消費済みになり、再送は拒否される（`PKEY-10`）。
/// 時刻は `now_ms` で受ける（`AUDB-16`）。
///
/// # Errors
///
/// [`LoginStateError`] の各種別。どれも値を返さない。
pub(crate) async fn consume_login_state<S: WebauthnStateStore + ?Sized>(
    store: &S,
    text: &str,
    now_ms: i64,
) -> Result<DecodedState, LoginStateError> {
    let decoded = match consume_state_text(store, text, now_ms).await {
        Ok(d) => d,
        Err(ConsumeStateError::StateInvalid(_)) => {
            return Err(LoginStateError::Rejected(
                LoginFailureReason::CeremonyStateInvalid,
            ));
        }
        Err(ConsumeStateError::Store(e)) => return Err(LoginStateError::Store(e)),
        Err(ConsumeStateError::Internal) => return Err(LoginStateError::Internal),
    };
    match decoded.binding().kind() {
        ChallengeKind::Login => Ok(decoded),
        ChallengeKind::Register | ChallengeKind::Reauth | ChallengeKind::AddPasskey => Err(
            LoginStateError::Rejected(LoginFailureReason::StateKindMismatch),
        ),
    }
}
