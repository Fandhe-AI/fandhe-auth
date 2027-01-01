//! DPoP の nonce の作成と検証（AGCR-25。名前は仮称・提案で、人の確認待ち）。
//!
//! 役割: `client_id` と時刻の区切りの HMAC を `NonceMacPort` に頼み、状態を持たずに nonce を作り、今と 1 つ前の
//! 区切りの値を受け付ける。時刻は値で受ける（DPOL-1・DPOL-3）。
//! 境界: proof の `nonce` クレームの取り出しと応答への結線は持たない（#1302）。構成の選びは `docs/records/task-429-dpop-nonce.md`。
//! この部品があることは AGCR-25 を満たしたことを意味しない（ACPT-7）。

use core::fmt;

use fandhe_auth_secret::SecretString;
use subtle::ConstantTimeEq;

use super::base64url;
use super::limits::NonceStep;
use super::nonce_mac::NonceMacPort;

/// 用途の語。ほかの HMAC の入力と混ざらないよう分ける（〔提案〕）。
const NONCE_PURPOSE: &[u8] = b"fandhe-auth/dpop-nonce/v1";

/// 失敗の種別。値も原因も運ばない（AGCR-27）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NonceError {
    /// `client_id` が空か MAC の入力の長さの欄（`u32`）に収まらない、または前の区切りの番号が表せない。口は呼ばない。
    InvalidInput,
    /// 口が計算できない。拒否に倒す。
    Unavailable,
    /// 提示された値が、今と 1 つ前のどちらの区切りの値とも違う。拒否。
    Mismatch,
}

/// 発行する nonce。`Debug` は固定の文字列。
///
/// 秘密値の型で包む（SECR-10・SECR-16）。秘密値の扱いから外すかは人の判断で、判断が無い間は厳しい側に倒す。
pub(crate) struct IssuedDpopNonce(SecretString);

impl IssuedDpopNonce {
    #[allow(dead_code)] // TODO(#1302): `DPoP-Nonce` の出力で読む。
    pub(crate) fn value(&self) -> &SecretString {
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
    /// `step` は検査済みの区切りの長さ（DPOL-32）。
    pub(crate) fn new(client_id: &str, now_ms: i64, step: NonceStep) -> Result<Self, NonceError> {
        if client_id.is_empty() {
            return Err(NonceError::InvalidInput);
        }
        let current = now_ms.div_euclid(step.as_millis());
        // 区切りが 1 ミリ秒で時刻が最小値のときは前の区切りが無い。拒否に倒す。
        let previous = current.checked_sub(1).ok_or(NonceError::InvalidInput)?;
        Ok(Self {
            current: mac_input(client_id, current)?,
            previous: mac_input(client_id, previous)?,
        })
    }

    /// 今の区切りの nonce を作る。
    pub(crate) async fn issue<N: NonceMacPort>(
        &self,
        port: &N,
    ) -> Result<IssuedDpopNonce, NonceError> {
        encoded_mac(port, &self.current)
            .await
            .map(|v| IssuedDpopNonce(SecretString::new(v)))
    }

    /// 今の区切りと比べ、違うときだけ 1 つ前と比べる。
    /// `Ok` は一致だけで、不一致は `Mismatch`、計算できなければ `Unavailable`。
    pub(crate) async fn verify_nonce<N: NonceMacPort>(
        &self,
        port: &N,
        presented: &str,
    ) -> Result<(), NonceError> {
        for input in [&self.current, &self.previous] {
            let expected = encoded_mac(port, input).await?;
            if bool::from(expected.as_bytes().ct_eq(presented.as_bytes())) {
                return Ok(());
            }
        }
        Err(NonceError::Mismatch)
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
