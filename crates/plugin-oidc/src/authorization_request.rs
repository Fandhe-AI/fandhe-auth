//! 外部 IdP への認可要求の引数の組（`PLG-6`・`PLG-7`・`PLG-39`。名前・置き場は〔提案〕）。
//!
//! - `code_challenge`・`code_challenge_method=S256`・`state`・`nonce` は必ず入る。方式は [`CodeChallenge`] の
//!   S256 だけで、`plain` を受ける引数は無い。
//! - 組を URL の文字列にはしない。`state`・`nonce` を URL のクエリに載せる例外は `crates/client` だけが対象で、
//!   この crate に広げる利用者の決定は無い（`docs/records/authz-request-url-state-nonce-exception.md`）。
//! - crate 内だけ。開始の入口は `TASK-714` の後に結線する。

use core::fmt;

use fandhe_auth_secret::SecretString;

use crate::pkce::CodeChallenge;
use crate::reauth::OidcReauthParams;
use crate::token_exchange::ConnectionTokenClient;

/// 認可要求を組めない入力。値は運ばない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct InvalidAuthorizationRequest;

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
    /// `state`・`nonce` は本体がこの要求のために作った値を渡す。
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
}

impl fmt::Debug for AuthorizationRequestParams<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuthorizationRequestParams(<redacted>)")
    }
}

#[cfg(test)]
mod tests;
