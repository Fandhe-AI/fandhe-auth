//! Logout Token 1 件を受け口へ送る要求の形と、成功とみなす応答（`RVPG-10`。TASK-379 の 7/8）。
//!
//! 通信はせず、宛先の URL も受け取らない。送出の実行は組込み先（`D-2026-12-19-4`）。
//! 宛先の検査は呼び出し元の義務（`TASK-389`・#2407）。
//! 204 を成功に含めるかは未決（`D-2026-12-19-4` の (5)(e)）で、今の行のとおり 200 だけを成功とする。
//! この部品があっても `RVPG-10` を満たしたことにはならない（ACPT-7）。
//! 置き場と名前は提案で、人の確認待ち（`LIB-15`）。

use std::fmt;

use fandhe_auth_secret::SecretString;

/// 送出 1 件の要求の形。ヘッダを足す口は持たない。
#[derive(Debug)]
pub(crate) struct LogoutDelivery {
    body: SecretString,
}

/// 要求の形を作れなかった。理由の細目も値も運ばない（AGCR-27・SECR-23）。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct LogoutDeliveryError;

impl fmt::Debug for LogoutDeliveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LogoutDeliveryError")
    }
}

impl LogoutDelivery {
    pub(crate) const METHOD: &'static str = "POST";
    pub(crate) const CONTENT_TYPE: &'static str = "application/x-www-form-urlencoded";

    /// 本文を `logout_token` の 1 項目だけにする。
    /// - エラー: 空と、英数字（ASCII）・`-`・`_`・`.` 以外を含む値は拒否する。
    /// - 理由: この文字だけなら `%XX` の符号化は要らず、`&`・`=` で項目が増えない。
    pub(crate) fn new(token: &SecretString) -> Result<Self, LogoutDeliveryError> {
        let token = token.expose();
        let allowed = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.');
        if token.is_empty() || !token.bytes().all(allowed) {
            return Err(LogoutDeliveryError);
        }
        Ok(Self {
            body: SecretString::new(format!("logout_token={token}")),
        })
    }

    /// 要求の本文。トークンを含むので、送信の直前だけで取り出す（SECR-23）。
    pub(crate) fn body(&self) -> &SecretString {
        &self.body
    }
}

/// 受け口の応答の番号が成功か。成否だけを返し、再送の可否は表さない。
/// - 前提: 応答を受け取れたときだけ呼ぶ。通信の失敗は番号を作って渡さない。
pub(crate) fn is_delivered(status: u16) -> bool {
    status == 200
}

#[cfg(test)]
mod tests;
