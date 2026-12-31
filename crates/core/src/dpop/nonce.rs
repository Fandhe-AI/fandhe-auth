//! DPoP の nonce の作成と検証（AGCR-25。名前は仮称・提案で、人の確認待ち）。
//!
//! 役割: `client_id` と時刻の区切りの HMAC を `NonceMacPort` に頼み、状態を持たずに nonce を作り、今と 1 つ前の
//! 区切りの値を受け付ける。時刻は値で受ける（DPOL-1・DPOL-3）。
//! 境界: proof の `nonce` クレームの取り出しと応答への結線は持たない（#1302）。構成の選びは `docs/records/task-429-dpop-nonce.md`。
//! この部品があることは AGCR-25 を満たしたことを意味しない（ACPT-7）。

use core::fmt;

use subtle::ConstantTimeEq;

use super::base64url;
use super::nonce_mac::NonceMacPort;

/// 時刻の区切りの長さ（AGCR-25・D-2026-10-17-49 の初期値）。引数や設定で変える口は置かない。
pub(crate) const NONCE_STEP_MS: i64 = 60_000;

/// 用途の語。ほかの HMAC の入力と混ざらないよう分ける（〔提案〕）。
const NONCE_PURPOSE: &[u8] = b"fandhe-auth/dpop-nonce/v1";

/// 失敗の種別。値も原因も運ばない（AGCR-27）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NonceError {
    /// `client_id` が空か長すぎる。口は呼ばない。
    InvalidInput,
    /// 口が計算できない。拒否に倒す。
    Unavailable,
}

/// 提示された nonce の判定。
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NonceVerdict {
    Accepted,
    Rejected,
}

/// 発行する nonce。応答でクライアントに渡す値（秘密値の型で包まない扱いは人の確認待ち）。`Debug` は固定の文字列。
pub(crate) struct IssuedDpopNonce(String);

impl IssuedDpopNonce {
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for IssuedDpopNonce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IssuedDpopNonce(..)")
    }
}

/// 今と 1 つ前の区切りの MAC の入力。
pub(crate) struct NonceRequest {
    current: Vec<u8>,
    previous: Vec<u8>,
}

impl NonceRequest {
    /// `client_id` は呼ぶ側が検証済みの登録の値を渡す。proof から取った値は渡さない。
    pub(crate) fn new(client_id: &str, now_ms: i64) -> Result<Self, NonceError> {
        if client_id.is_empty() {
            return Err(NonceError::InvalidInput);
        }
        // 除算の後なので 1 を引いてもあふれない。
        let step = now_ms.div_euclid(NONCE_STEP_MS);
        Ok(Self {
            current: mac_input(client_id, step)?,
            previous: mac_input(client_id, step - 1)?,
        })
    }

    /// 今の区切りの nonce を作る。
    pub(crate) async fn issue<N: NonceMacPort>(
        &self,
        port: &N,
    ) -> Result<IssuedDpopNonce, NonceError> {
        encoded_mac(port, &self.current).await.map(IssuedDpopNonce)
    }

    /// 今の区切りと比べ、違うときだけ 1 つ前と比べる。計算できなければ `Err` で、受け付けない。
    pub(crate) async fn verify_nonce<N: NonceMacPort>(
        &self,
        port: &N,
        presented: &str,
    ) -> Result<NonceVerdict, NonceError> {
        for input in [&self.current, &self.previous] {
            let expected = encoded_mac(port, input).await?;
            if bool::from(expected.as_bytes().ct_eq(presented.as_bytes())) {
                return Ok(NonceVerdict::Accepted);
            }
        }
        Ok(NonceVerdict::Rejected)
    }
}

/// 用途の語・`client_id`・区切りの番号を、それぞれ `u32` の長さを前に付けて連結する。
fn mac_input(client_id: &str, step: i64) -> Result<Vec<u8>, NonceError> {
    let step = step.to_be_bytes();
    let mut out = Vec::new();
    for part in [NONCE_PURPOSE, client_id.as_bytes(), &step] {
        let len = u32::try_from(part.len()).map_err(|_| NonceError::InvalidInput)?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(part);
    }
    Ok(out)
}

async fn encoded_mac<N: NonceMacPort>(port: &N, input: &[u8]) -> Result<String, NonceError> {
    let mac = port
        .mac_sha256(input)
        .await
        .map_err(|_| NonceError::Unavailable)?;
    Ok(base64url::encode(&mac))
}
