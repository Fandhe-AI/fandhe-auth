//! discovery の `token_endpoint_auth_methods_supported` に載せる名前を、登録から導く（`OCL-19`・`OPRV-43`。TASK-305）。
//!
//! 応答の型・経路は持たず、本番の呼び出し元は無い。名前は仮称。

use std::collections::BTreeSet;

use super::client_secret_auth::{PresentedMethod, secret_method_usable};
use super::{ClientRegistration, ClientType, LoadedRegistrations, TokenEndpointAuthMethod};

/// 登録が許す方式の名前の集合。登録の順序・件数・`client_id` は出力に出ない。
///
/// - 認証の判定と結び付くのは secret の方式だけ。自社 RP の secret は載せない（`OCL-29`）。`SecretString` は読まない。
/// - `private_key_jwt` は登録の値から載せる。検証の部品は未実装（#3028）なので、それより先に応答へつながない。
/// - `none` は public の登録があることを表し、認証を通ることを表さない。
/// - 空集合のとき、呼び出し側は項目を省くことも空の配列を返すこともしない（省略は `client_secret_basic` の意味になり、
///   要素 0 個の項目は応答に載せられない。RFC 8414 の 2・3.2）。扱いは応答を組み立てる側（#3654・#3576）で決める。
pub(crate) fn token_endpoint_auth_methods_supported(
    registrations: &LoadedRegistrations,
) -> BTreeSet<&'static str> {
    registrations.iter().flat_map(usable_methods).collect()
}

/// 1 件の登録が許す方式の名前。
fn usable_methods(reg: &ClientRegistration) -> impl Iterator<Item = &'static str> {
    let basic = secret_method_usable(reg, PresentedMethod::Basic).then_some("client_secret_basic");
    let post = secret_method_usable(reg, PresentedMethod::Post).then_some("client_secret_post");
    // 網羅的な match: 種別か方式が増えたらビルドが失敗して判定の見直しに気づく。
    let other = match (reg.client_type(), reg.token_endpoint_auth_method()) {
        (ClientType::Confidential, Some(TokenEndpointAuthMethod::PrivateKeyJwt)) => {
            Some("private_key_jwt")
        }
        // secret の方式は上の判定が決める。
        (ClientType::Confidential, Some(TokenEndpointAuthMethod::ClientSecretBasic)) => None,
        // 自社 RP の public は載せない。
        (ClientType::Public, None) => (!reg.first_party_rp()).then_some("none"),
        // 読み込みが拒否する組み合わせ。何も載せない。
        (ClientType::Confidential, None)
        | (ClientType::Public, Some(TokenEndpointAuthMethod::PrivateKeyJwt))
        | (ClientType::Public, Some(TokenEndpointAuthMethod::ClientSecretBasic)) => None,
    };
    [basic, post, other].into_iter().flatten()
}
