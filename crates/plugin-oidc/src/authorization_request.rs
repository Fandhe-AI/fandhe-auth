//! 外部 IdP への認可要求の引数の組（`PLG-6`・`PLG-7`・`PLG-39`。名前・置き場は〔提案〕）。
//!
//! - `code_challenge`・`code_challenge_method=S256`・`state`・`nonce` は必ず入る。方式は [`CodeChallenge`] の
//!   S256 だけで、`plain` を受ける引数は無い。
//! - `state`・`nonce` を URL のクエリに載せるのは、範囲を限った例外（利用者の決定。`D-2026-12-24-7`。
//!   `crates/client` の例外を同じ条件で広げた）。対象はこの module が作る認可要求の URL の
//!   `state`・`nonce` だけで、要求ごとに新しく作り、URL は秘密値の型で持ち、ログや `Debug` に出さない。
//!   `code_verifier`・認可コード・トークンは対象外で、この URL に載せない。
//! - `state`・`nonce` が要求ごとに新しい値であることは、今は型で縛れていない（呼び出し側の前提）。core の `nonce` の型が
//!   crate 内限定で、この crate から受けられないため（公開は #7788）。
//! - crate 内だけ。開始の入口への結線は #7788。
//! - #7788 で要求ごとに新しい値であることを型で縛るまで、本番の経路からこの組み立てを使わない。

use core::fmt;

use fandhe_auth_secret::SecretString;

use crate::form::percent_encode_into;
use crate::https_url::is_plain_https_url;
use crate::pkce::CodeChallenge;
use crate::reauth::OidcReauthParams;
use crate::token_exchange::ConnectionTokenClient;

/// 認可要求を組めない入力。値は運ばない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct InvalidAuthorizationRequest;

/// 接続に登録した認可エンドポイント。`Debug` は持たない。
pub(crate) struct AuthorizationEndpoint(String);

impl AuthorizationEndpoint {
    /// クエリ・フラグメント・userinfo・空白・制御文字の無い `https` の URL だけを受ける。
    /// 既存のクエリを許すと、同じ名前の引数（`code_challenge_method=plain` など）が混ざる。
    pub(crate) fn new(url: impl Into<String>) -> Option<Self> {
        let url = url.into();
        is_plain_https_url(&url).then_some(Self(url))
    }
}

/// 認可要求の URL。`state`・`nonce` を含むので秘密値の型で持つ。`Debug` は固定で、`Display`・`Clone` は無い。
pub(crate) struct AuthorizationUrl(SecretString);

impl AuthorizationUrl {
    /// リダイレクトの直前だけで呼び、ログ・記録・誤りに渡さない。
    pub(crate) fn expose(&self) -> &str {
        self.0.expose()
    }
}

impl fmt::Debug for AuthorizationUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuthorizationUrl(<redacted>)")
    }
}

/// 認可要求の引数。`state`・`nonce` は借りたまま持ち、写しを作らない。`Debug` は値を出さない。
pub(crate) struct AuthorizationRequestParams<'a> {
    client: &'a ConnectionTokenClient,
    scope: String,
    state: &'a SecretString,
    nonce: &'a SecretString,
    challenge: &'a CodeChallenge,
    reauth: Vec<(&'static str, String)>,
}

impl<'a> AuthorizationRequestParams<'a> {
    /// `state`・`nonce` は本体がこの要求のために新しく作った値を渡す。値は呼び出し側から受けるため、
    /// 例外の条件「要求ごとに新しく作る」はこの型では縛れない。この条件を満たすかは、値を作って渡す側で照合する
    /// （この module は確かめない）。
    ///
    /// # Errors
    /// 空の `state`・`nonce`、`openid` の無い scope、重複、RFC 6749 の scope-token でない scope は拒否する。
    pub(crate) fn new(
        client: &'a ConnectionTokenClient,
        scopes: &[&str],
        state: &'a SecretString,
        nonce: &'a SecretString,
        challenge: &'a CodeChallenge,
        reauth: &OidcReauthParams,
    ) -> Result<Self, InvalidAuthorizationRequest> {
        // scope-token = 1*( %x21 / %x23-5B / %x5D-7E )（RFC 6749 の 3.3）。
        let is_token = |s: &&str| {
            !s.is_empty()
                && s.bytes()
                    .all(|b| matches!(b, 0x21 | 0x23..=0x5b | 0x5d..=0x7e))
        };
        let duplicated = scopes
            .iter()
            .enumerate()
            .any(|(i, s)| scopes[..i].contains(s));
        if state.expose().is_empty()
            || nonce.expose().is_empty()
            || !scopes.contains(&"openid")
            || !scopes.iter().all(is_token)
            || duplicated
        {
            return Err(InvalidAuthorizationRequest);
        }
        Ok(Self {
            client,
            scope: scopes.join(" "),
            state,
            nonce,
            challenge,
            reauth: reauth.query_pairs(),
        })
    }

    /// 符号化していない名前と値の組。順序は固定。返り値の値は秘密値を含むので、記録に出さない。
    pub(crate) fn pairs(&self) -> Vec<(&'static str, &str)> {
        let mut pairs = vec![
            ("response_type", "code"),
            ("client_id", self.client.client_id()),
            ("redirect_uri", self.client.redirect_uri()),
            ("scope", self.scope.as_str()),
            ("state", self.state.expose()),
            ("nonce", self.nonce.expose()),
        ];
        pairs.extend(self.challenge.query_pairs());
        pairs.extend(self.reauth.iter().map(|(n, v)| (*n, v.as_str())));
        pairs
    }

    /// 引数の組を `endpoint` に付けた URL にする。名前は固定の文字列で、値は全て percent-encode する。
    pub(crate) fn into_url(self, endpoint: &AuthorizationEndpoint) -> AuthorizationUrl {
        let pairs = self.pairs();
        // 先に最大の長さを確保し、再確保で秘密値の写しを残さない。
        let query: usize = pairs.iter().map(|(n, v)| n.len() + v.len() * 3 + 2).sum();
        let mut url = String::with_capacity(endpoint.0.len() + query);
        url.push_str(&endpoint.0);
        for (i, (name, value)) in pairs.into_iter().enumerate() {
            url.push(if i == 0 { '?' } else { '&' });
            url.push_str(name);
            url.push('=');
            percent_encode_into(&mut url, value);
        }
        AuthorizationUrl(SecretString::new(url))
    }
}

impl fmt::Debug for AuthorizationRequestParams<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuthorizationRequestParams(<redacted>)")
    }
}

#[cfg(test)]
mod tests;
