//! client secret を使う登録の判定（`SECR-8`・`OCL-18`・`OCL-19`。TASK-507 1/4）。
//!
//! 判定は登録された種別と認証方式だけから導く。secret の値も有無も見ず、`expose` しない。
//! 真になるのは confidential で `client_secret_basic` のときだけ（`private_key_jwt` が第一で、secret は互換のための選択。`OCL-18`）。
//! `client_secret_post` は列挙子に無く、真になる経路は無い（`OCL-19`）。
//! 種別と方式と資格情報の組み合わせの拒否は `credentials`（`OCL-5`）が持つ。

use super::{ClientRegistration, ClientType, TokenEndpointAuthMethod};

/// 登録が client secret を使うか。使わない登録の `client_secret_hash` は空でなければならない（`credentials` が拒否する）。
// 後続の段（TASK-507 2/4 以降）が使うまで本番の呼び出しは無い。
#[cfg_attr(not(test), expect(dead_code))]
pub(crate) fn uses_client_secret(reg: &ClientRegistration) -> bool {
    // 網羅的な match: 列挙子が増えたらビルドが失敗して判定の見直しに気づく。
    match (reg.client_type(), reg.token_endpoint_auth_method()) {
        (ClientType::Confidential, Some(TokenEndpointAuthMethod::ClientSecretBasic)) => true,
        (ClientType::Confidential, Some(TokenEndpointAuthMethod::PrivateKeyJwt)) => false,
        (ClientType::Confidential, None) => false,
        (ClientType::Public, Some(TokenEndpointAuthMethod::ClientSecretBasic)) => false,
        (ClientType::Public, Some(TokenEndpointAuthMethod::PrivateKeyJwt)) => false,
        (ClientType::Public, None) => false,
    }
}

#[cfg(test)]
mod tests;
