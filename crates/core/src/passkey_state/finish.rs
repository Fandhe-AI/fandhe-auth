//! register・reauth・passkeys/add の finish の入口で state を消費し、種類と本人を照合する処理（TASK-190 4/8。`PKEY-14`・`PKEY-10`・`PKEY-11`）。
//!
//! 照合の順は「消費 → 期限・消費済み → 種類 → 本人」で固定する。拒否でも state は消費済みになり、再送は拒否される（`PKEY-10`）。
//! 別の本人が他人の state を消費しうるが、推測できない `state_id` を知っている場合に限る。
//! 理由は内部の列挙子で区別するだけで、外へ返すコードは未決のため作らない（`D-2026-12-19-2` の (5)(d)）。
//! 監査の語は #7042 で決定（種類の違いは `state_kind`、別の本人は `state_mismatch`）。監査へ渡す口はまだ無い。
//! 名前・形は仮称で人の確認待ち（ACPT-7）。login/finish は `login` が受け持つ。

use super::{
    ChallengeKind, StateBinding, StateId,
    consume::{ConsumeStateError, consume_state},
    payload::DecodedState,
};
use crate::db_contract::{PrincipalId, StoreError, WebauthnStateStore};

/// 呼び出し側が期待する finish の種類。本人は呼び出し元の認証セッションの本人で、state・クライアントからは取らない（`PKEY-14`・`SESS-15`）。
#[derive(Debug, Clone, Copy)]
pub(crate) enum FinishExpectation<'a> {
    /// 登録。
    Register,
    /// 再認証（セッションの本人）。
    Reauth(&'a PrincipalId),
    /// 追加登録（セッションの本人）。
    AddPasskey(&'a PrincipalId),
}

impl FinishExpectation<'_> {
    fn kind(&self) -> ChallengeKind {
        match self {
            Self::Register => ChallengeKind::Register,
            Self::Reauth(_) => ChallengeKind::Reauth,
            Self::AddPasskey(_) => ChallengeKind::AddPasskey,
        }
    }

    fn principal(&self) -> Option<&PrincipalId> {
        match self {
            Self::Register => None,
            Self::Reauth(p) | Self::AddPasskey(p) => Some(p),
        }
    }
}

/// 拒否の内部の理由。値を運ばず、`Display` は持たない（SECR-23）。外へは出さない（`THRT-25`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FinishStateRejection {
    /// 未保存・消費済み・期限切れ・形の不正（`PKEY-10`・`PKEY-11`）。
    InvalidState,
    /// 種類の取り違え（`state_kind`）。
    KindMismatch,
    /// state を作った本人と呼び出したセッションの本人が違う（`state_mismatch`）。
    PrincipalMismatch,
}

/// 入口の失敗の種別。値を運ばず、`Display` は持たない（SECR-23）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FinishStateError {
    /// 拒否。
    Rejected(FinishStateRejection),
    /// 保存の契約の誤り（`Unknown` を含む。成功と読まない。`AUDB-28`）。拒否に畳まない。
    Store(StoreError),
    /// 起きない想定の内部の不整合。
    Internal,
}

/// 種類と本人の照合を通った state。照合していない値を受理に使わせないための型。`Debug` は値を出さない。
pub(crate) struct CheckedFinishState(DecodedState);

impl CheckedFinishState {
    /// 種類と本人。
    pub(crate) fn binding(&self) -> &StateBinding {
        self.0.binding()
    }

    /// 不透明な本体。
    pub(crate) fn body(&self) -> &fandhe_auth_secret::SecretString {
        self.0.body()
    }
}

impl std::fmt::Debug for CheckedFinishState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CheckedFinishState(..)")
    }
}

/// 文字列の `state_id` を解析してから [`consume_finish_state_id`] を呼ぶ。解析できなければ store を呼ばない。
///
/// # Errors
///
/// [`consume_finish_state_id`] と同じ。
pub(crate) async fn consume_finish_state<S: WebauthnStateStore + ?Sized>(
    store: &S,
    text: &str,
    expected: FinishExpectation<'_>,
    now_ms: i64,
) -> Result<CheckedFinishState, FinishStateError> {
    let id = StateId::parse(text).ok_or(FinishStateError::Rejected(
        FinishStateRejection::InvalidState,
    ))?;
    consume_finish_state_id(store, &id, expected, now_ms).await
}

/// state を一度だけ消費し、期待した種類・本人のときだけ返す。時刻は `now_ms` で受ける（`AUDB-16`）。
///
/// # Errors
///
/// [`FinishStateError`] の各種別。どれも値を返さない。
pub(crate) async fn consume_finish_state_id<S: WebauthnStateStore + ?Sized>(
    store: &S,
    id: &StateId,
    expected: FinishExpectation<'_>,
    now_ms: i64,
) -> Result<CheckedFinishState, FinishStateError> {
    let decoded = match consume_state(store, id, now_ms).await {
        Ok(d) => d,
        Err(ConsumeStateError::StateInvalid(_)) => {
            return Err(FinishStateError::Rejected(
                FinishStateRejection::InvalidState,
            ));
        }
        Err(ConsumeStateError::Store(e)) => return Err(FinishStateError::Store(e)),
        Err(ConsumeStateError::Internal) => return Err(FinishStateError::Internal),
    };
    if decoded.binding().kind() != expected.kind() {
        return Err(FinishStateError::Rejected(
            FinishStateRejection::KindMismatch,
        ));
    }
    // 種類が一致した後は、本人を持つ種類なら両側とも本人を持つ。持たなければ fail-closed。
    match (expected.principal(), decoded.binding().principal()) {
        (None, None) => {}
        (Some(want), Some(got)) if want == got => {}
        (Some(_), Some(_)) => {
            return Err(FinishStateError::Rejected(
                FinishStateRejection::PrincipalMismatch,
            ));
        }
        (None, Some(_)) | (Some(_), None) => return Err(FinishStateError::Internal),
    }
    Ok(CheckedFinishState(decoded))
}
