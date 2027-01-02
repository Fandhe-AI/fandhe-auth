//! 開始の成功応答の 5 項目（`DGRT-1`・`DGRT-2`。TASK-411 4/8）。
//!
//! 名前・置き場は仮称で人の確認待ち（ACPT-7・`LIB-15`）。本体は名前と値の対までを返し、
//! JSON の文字列化・状態コード・ヘッダの出力は組込み先が行う（`LIB-1`）。
//! 付けるヘッダの要求値（`Cache-Control: no-store`。`DGRT-22`。検討中。TASK-411 5/8）は `StartSuccess::headers()` が持つ。
//! 期限・間隔・URI・コードの値は引数で受け、本番の値はここに置かない（`TASK-417` ほかの担当）。

use std::fmt;
use std::num::NonZeroU64;

use fandhe_auth_secret::SecretString;

use super::StartScoped;
use super::verification_uri::verification_uri;
use crate::issuer::Issuer;

/// 成功応答の項目名（RFC 8628 3.2 の順）。コード入力を飛ばす完全形の URI の項目は入れない（DGRT-2）。
pub(crate) const START_SUCCESS_MEMBERS: [&str; 5] = [
    "device_code",
    "user_code",
    "verification_uri",
    "expires_in",
    "interval",
];

/// 成功応答に付けるヘッダ（DGRT-22）。device_code は bearer の秘密なので中間のキャッシュに残さない。
/// 名前・値は固定の語だけで、外からの文字列を入れる口と、緩める指令は置かない。
pub(crate) const START_SUCCESS_CACHE_CONTROL: (&str, &str) = ("Cache-Control", "no-store");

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
    /// 5 項目から作る。`_scoped` は検査を通った要求の証拠で、値は読まない（検査済みの要求からしか
    /// 作れないようにする型の鍵。DGRT-30〜32）。`verification_uri` は検査済みの発行者から
    /// `<issuer>/device` に組み立て（DGRT-1。任意の URI は受けない）、組み立てた値も `https` の許可リスト・
    /// クエリ／フラグメント／空白／制御文字なしで再検査する。コードが空、または再検査に通らなければ
    /// `None`（fail-closed。コードを URL に載せない。SECR-25・DGRT-2）。0 の秒数は型で作れない。
    /// 期限・間隔の下限・上限はここで見ない（`TASK-417` ほか。組込み先への要求値）。
    #[must_use]
    pub(crate) fn new(
        _scoped: &StartScoped<'_>,
        device_code: SecretString,
        user_code: SecretString,
        issuer: &Issuer,
        expires_in_secs: NonZeroU64,
        interval_secs: NonZeroU64,
    ) -> Option<Self> {
        let verification_uri = verification_uri(issuer);
        if device_code.expose().is_empty()
            || user_code.expose().is_empty()
            || !is_plain_https_uri(&verification_uri)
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

    /// 成功応答に付けるヘッダ（DGRT-22）。固定の定数 `START_SUCCESS_CACHE_CONTROL`（no-store）だけを返し、本文の値には依らない。出力は組込み先が行う（LIB-1）。
    #[must_use]
    pub(crate) fn headers(&self) -> [(&'static str, &'static str); 1] {
        [START_SUCCESS_CACHE_CONTROL]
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

// https の許可リスト。`javascript:`・`data:`・`http:` と、コードを載せうるクエリ・フラグメントを通さない。
fn is_plain_https_uri(uri: &str) -> bool {
    match uri.strip_prefix("https://") {
        Some(rest) => {
            !rest.is_empty()
                && !rest.contains(['?', '#'])
                && !rest.chars().any(|c| c.is_whitespace() || c.is_control())
        }
        None => false,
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
