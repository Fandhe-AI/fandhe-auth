//! 開始の成功応答の 5 項目（`DGRT-1`・`DGRT-2`。TASK-411 4/8）。
//!
//! 名前・置き場は仮称で人の確認待ち（ACPT-7・`LIB-15`）。本体は名前と値の対までを返し、
//! JSON の文字列化・状態コード・`no-store` は組込み先が行う（`LIB-1`）。
//! 期限・間隔・URI・コードの値は引数で受け、本番の値はここに置かない（`TASK-417` ほかの担当）。

use std::fmt;
use std::num::NonZeroU64;

use fandhe_auth_secret::SecretString;

use super::StartScoped;

/// 成功応答の項目名（RFC 8628 3.2 の順）。コード入力を飛ばす完全形の URI の項目は入れない（DGRT-2）。
pub(crate) const START_SUCCESS_MEMBERS: [&str; 5] = [
    "device_code",
    "user_code",
    "verification_uri",
    "expires_in",
    "interval",
];

/// 項目の値。種類で JSON の文字列か数値かを組込み先が決める。
pub(crate) enum StartSuccessValue<'a> {
    /// 秘密値。取り出しは `expose()` だけ（SECR-16）。
    Secret(&'a SecretString),
    Text(&'a str),
    /// 秒。
    Seconds(u64),
}

// `Secret` の中身を出さない固定の文字列（SECR-11）。
impl fmt::Debug for StartSuccessValue<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StartSuccessValue").finish_non_exhaustive()
    }
}

/// 開始の成功応答。5 項目の欠けは 0 件（DGRT-1）。
///
/// `&StartScoped`（入口・クライアント・scope の検査を通った要求。DGRT-30〜32）からしか作れない
/// （〔提案〕。人の確認待ち）。`Clone`・`PartialEq`・`Display`・`Serialize` は実装しない（SECR-12・SECR-17）。
pub(crate) struct StartSuccess {
    device_code: SecretString,
    user_code: SecretString,
    verification_uri: String,
    expires_in: NonZeroU64,
    interval: NonZeroU64,
}

impl StartSuccess {
    /// 5 項目から作る。コード・URI のどれかが空、または URI がクエリ（`?`）・フラグメント（`#`）を
    /// 含むなら `None`（fail-closed。コードを URL に載せない。SECR-25・DGRT-2）。0 の秒数は型で作れない。
    /// 期限・間隔の下限・上限はここで見ない（`TASK-417`）。
    #[must_use]
    pub(crate) fn new(
        _scoped: &StartScoped<'_>,
        device_code: SecretString,
        user_code: SecretString,
        verification_uri: String,
        expires_in_secs: NonZeroU64,
        interval_secs: NonZeroU64,
    ) -> Option<Self> {
        if device_code.expose().is_empty()
            || user_code.expose().is_empty()
            || verification_uri.is_empty()
            || verification_uri.contains(['?', '#'])
        {
            return None;
        }
        Some(Self {
            device_code,
            user_code,
            verification_uri,
            expires_in: expires_in_secs,
            interval: interval_secs,
        })
    }

    /// `START_SUCCESS_MEMBERS` と同じ順の名前と値。取り出しの経路はこれだけ。
    #[must_use]
    pub(crate) fn members(&self) -> [(&'static str, StartSuccessValue<'_>); 5] {
        [
            (
                START_SUCCESS_MEMBERS[0],
                StartSuccessValue::Secret(&self.device_code),
            ),
            (
                START_SUCCESS_MEMBERS[1],
                StartSuccessValue::Secret(&self.user_code),
            ),
            (
                START_SUCCESS_MEMBERS[2],
                StartSuccessValue::Text(&self.verification_uri),
            ),
            (
                START_SUCCESS_MEMBERS[3],
                StartSuccessValue::Seconds(self.expires_in.get()),
            ),
            (
                START_SUCCESS_MEMBERS[4],
                StartSuccessValue::Seconds(self.interval.get()),
            ),
        ]
    }
}

// コードの値を出さない固定の文字列（SECR-11）。
impl fmt::Debug for StartSuccess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StartSuccess").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests;
