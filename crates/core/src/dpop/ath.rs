//! D12: `ath` はアクセストークンの SHA-256 の base64url（パディングなし）と完全一致（AGCR-21）。
//!
//! 入力は [`SignedProof`] だけで、署名の検証（D7）より前には呼べない（AGCR-17）。SHA-256 は自作せず
//! 口 [`Sha256Port`] で受ける（DPOL-47・LIB-21）。外す引数・設定・feature は作らない（DPOL-30〜DPOL-32）。
//! 資源（下流）か `/token` かを決めて呼ぶのは検証の入口（TASK-777）で、ここは決めない。
//! 通ったことは proof の受理ではない（ACPT-7）。
//!
//! 空のアクセストークンの拒否は安全側の追加で、人の確認待ち（TASK-431・AGCR-29）。
//! 自前の検査で、人のレビューの対象である（確認済みではない）。

use fandhe_auth_secret::SecretString;

use super::DpopError;
use super::base64url;
use super::signature::SignedProof;
use super::thumbprint::Sha256Port;

/// D12: proof の `ath` が `access_token` の SHA-256 の正準の base64url（43 文字）と一致するかを見る。
///
/// `ath` が無い・文字列でない・空・パディング付き・別の符号化・別のトークンの値は拒否する。
/// 期待値を正準の形で作って文字列として完全一致で比べるので、復号の揺れを通さない。
/// 通常の `==` を使うのは、トークンと `ath` の両方を提示者が持ち、比較の時間差から得る情報が無いため。
/// 拒否は全て [`DpopError::Ath`]（入力の値を運ばない。AGCR-27・SECR-23）。
// TODO(TASK-777): 検証の入口が資源の経路でだけ呼ぶ。
pub(crate) fn check_ath(
    signed: &SignedProof,
    access_token: &SecretString,
    port: &dyn Sha256Port,
) -> Result<(), DpopError> {
    let token = access_token.expose();
    if token.is_empty() {
        return Err(DpopError::Ath);
    }
    let expected = base64url::encode(&port.digest(token.as_bytes()));
    match signed.claims().ath() {
        Some(ath) if ath == expected => Ok(()),
        _ => Err(DpopError::Ath),
    }
}
