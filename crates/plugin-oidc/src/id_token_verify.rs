//! ID トークンの検証を 1 本につなぐ入口（`PLG-26`。名前・置き場は〔提案〕）。
//!
//! 順序: 接続の照合 → `kid` → 鍵（`jwks` の保持）→ 署名 → `iss` → `aud` → `azp` → 時刻 → `exp` → `iat`/`nbf`。
//! - crate 内だけ。公開すると署名の検証の口も公開になり、検証を外す実装を外から差し込める。
//!   本番の口（#7561）と Plugin の trait（#8216）と完了の公開（#8217）の後に結線する。
//! - 状態を持たない。鍵の保持は呼び出し側から借りる（`PLG-21`）。
//! - 成功は受理ではない。本体の `alg`・`azp` の照合（`TASK-743`）と `nonce` の照合は別の段（`ACPT-7`）。

use fandhe_auth_core::external_login::{ConnectionId, PluginError};

use crate::claims::{
    IssuedAtVerified, verify_id_token_audience, verify_id_token_authorized_party,
    verify_id_token_expiry, verify_id_token_issued_at, verify_id_token_issuer,
};
use crate::id_token::{
    ClockSkewTolerance, ConnectionAlg, ConnectionClientId, ConnectionIssuer, IdToken,
    SignatureInput,
};
use crate::jwks::JwksFetch;
use crate::jwks::cache::ConnectionJwksCache;
use crate::signature::{JwsVerifyPort, requested_kid, verify_id_token_signature};
use crate::token_exchange::ExchangedIdToken;

/// 接続の登録済みの設定から渡す期待値。トークン・discovery・JWKS から作らない。
pub(crate) struct IdTokenExpectation<'a> {
    pub(crate) alg: &'a ConnectionAlg,
    pub(crate) issuer: &'a ConnectionIssuer,
    pub(crate) client_id: &'a ConnectionClientId,
    pub(crate) tolerance: &'a ClockSkewTolerance,
}

/// 接続ごとの値が全て鍵の取得元の接続のものかを見る、入口の照合はここ 1 か所（`PLG-8`・`PLG-21`）。
///
/// `exchanged` は、コード交換を通った場合の、交換した接続の ID。
/// 署名の検証は別に、`alg` の接続と受け取った鍵の接続を照らす（二重の締め）。
fn same_connection(
    expected: &IdTokenExpectation<'_>,
    keys: &ConnectionId,
    exchanged: Option<&ConnectionId>,
) -> Result<(), PluginError> {
    if expected.alg.connection_id() != keys {
        return Err(PluginError::Signature);
    }
    if expected.issuer.connection_id() != keys {
        return Err(PluginError::Issuer);
    }
    if expected.client_id.connection_id() != keys || exchanged.is_some_and(|id| id != keys) {
        return Err(PluginError::Claim);
    }
    Ok(())
}

/// `keys` の接続の ID トークンとして全ての段を通す。
///
/// - 前提: `now_unix_ms` は UTC ミリ秒の非減少の時計（`HOST-1`）で、呼ばれた時点の値を返す。
/// - 取得: 期待値の接続違い・`alg` の不一致・壊れた形は、鍵を取得せずに拒否する。
/// - エラー: 各段の [`PluginError`] をそのまま返す。
pub(crate) async fn verify_id_token<P, F, N>(
    token: &IdToken,
    expected: &IdTokenExpectation<'_>,
    keys: &ConnectionJwksCache,
    port: &P,
    fetcher: &F,
    now_unix_ms: &N,
) -> Result<IssuedAtVerified, PluginError>
where
    P: JwsVerifyPort + Sync + ?Sized,
    F: JwksFetch + ?Sized,
    N: Fn() -> i64 + Sync + ?Sized,
{
    // 別の接続のために外へ取りに行かない（`HOST-8`・`PLG-21`）。
    same_connection(expected, keys.connection_id(), None)?;
    let input = SignatureInput::new(expected.alg, token);
    let kid = requested_kid(&input, port)?;
    let jwks = keys.keys_for(&kid, fetcher, now_unix_ms).await?;
    let verified = verify_id_token_signature(&input, &jwks, port)?;
    // 鍵を持ち続けると保持の期限が効かない。
    drop(jwks);
    let verified = verify_id_token_issuer(verified, expected.issuer)?;
    let verified = verify_id_token_audience(verified, expected.client_id)?;
    let verified = verify_id_token_authorized_party(verified, expected.client_id)?;
    // 取得の後に読む。前に読むと、取得中に期限が切れたトークンを通す。
    let now_ms = now_unix_ms();
    let verified = verify_id_token_expiry(verified, now_ms)?;
    verify_id_token_issued_at(verified, now_ms, expected.tolerance)
}

/// コード交換で得た ID トークンを検証へ渡す唯一の口。戻り値と前提は [`verify_id_token`] と同じ。
///
/// 交換した接続だけが `keys` の接続と違えば、鍵を取得せずに `Claim` で拒否する（`PLG-21`）。
/// `alg`・issuer も違えば、先にその種別（`Signature`・`Issuer`）で拒否する。
pub(crate) async fn verify_exchanged_id_token<P, F, N>(
    exchanged: ExchangedIdToken,
    expected: &IdTokenExpectation<'_>,
    keys: &ConnectionJwksCache,
    port: &P,
    fetcher: &F,
    now_unix_ms: &N,
) -> Result<IssuedAtVerified, PluginError>
where
    P: JwsVerifyPort + Sync + ?Sized,
    F: JwksFetch + ?Sized,
    N: Fn() -> i64 + Sync + ?Sized,
{
    same_connection(
        expected,
        keys.connection_id(),
        Some(exchanged.connection_id()),
    )?;
    verify_id_token(
        exchanged.id_token(),
        expected,
        keys,
        port,
        fetcher,
        now_unix_ms,
    )
    .await
}

#[cfg(test)]
mod tests;
