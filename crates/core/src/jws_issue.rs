//! JWS compact の組み立て（ヘッダ・ペイロード・署名）の最小の部品（SIGN-1・SIGN-2・SIGN-6・SIGN-8）。
//!
//! 暗号は自作せず（DPOL-4・DPOL-47・LIB-21）、署名は [`crate::es256_sign`]・[`crate::rs256_sign`] の口で受ける。
//! `alg` は鍵の列挙子だけから決め、入力の文字列から導かない（SIGN-6）。出す `alg` は ES256・RS256 の 2 つだけ（SIGN-8）。
//! 範囲外: クレームの中身（TASK-327 ほか）・`kid` の採番（SIGN-27）・JWKS の公開（TASK-356）・`typ` の集計（SIGN-9）・
//! 登録の方式と鍵の取り違えの検査（TASK-347 の 5/8）・本番の口の実装と置き場（DPOL-1・`LIB-15`・`D-2026-12-17-5` の (5)(c) が未決）。
//! TODO(#436): 本番の口の実装と、RS256 の実鍵での検証（TASK-347 の親）。
//! この部品があっても SIGN-1・SIGN-2 を満たしたことにはならない（ACPT-7）。置き場と名前は提案で、人の確認待ち。

use core::fmt;

use fandhe_auth_secret::SecretString;

use crate::db_contract::SigningKeyId;
use crate::dpop::base64url;
use crate::es256_sign::{Es256SignPort, sign_es256};
use crate::rs256_sign::{Rs256SigningKey, sign_rs256};
use crate::signing_alg::SigningAlg;

/// 発行するトークンの種別。`typ` との対応はここだけに置く。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum TokenKind {
    Id,
    Access,
    Logout,
}

impl TokenKind {
    pub(crate) const ALL: [TokenKind; 3] = [TokenKind::Id, TokenKind::Access, TokenKind::Logout];

    /// ヘッダの `typ`（SIGN-9 の値）。
    pub(crate) const fn typ(self) -> &'static str {
        match self {
            TokenKind::Id => "JWT",
            TokenKind::Access => "at+jwt",
            TokenKind::Logout => "logout+jwt",
        }
    }
}

/// 署名に使う鍵。方式は列挙子だけで決まる（SIGN-6）。
pub(crate) enum IssueKey<'a> {
    Es256 {
        kid: &'a SigningKeyId,
        port: &'a dyn Es256SignPort,
    },
    Rs256 {
        kid: &'a SigningKeyId,
        key: &'a Rs256SigningKey<'a>,
    },
}

impl IssueKey<'_> {
    pub(crate) fn alg(&self) -> SigningAlg {
        match self {
            IssueKey::Es256 { .. } => SigningAlg::Es256,
            IssueKey::Rs256 { .. } => SigningAlg::Rs256,
        }
    }

    fn kid(&self) -> &SigningKeyId {
        match self {
            IssueKey::Es256 { kid, .. } | IssueKey::Rs256 { kid, .. } => kid,
        }
    }
}

/// 発行できなかった。理由の細目を運ばない（AGCR-27）。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct JwsIssueError;

impl fmt::Debug for JwsIssueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JwsIssueError")
    }
}

/// ヘッダの JSON にエスケープが要る文字を入れない（注入の防止）。許す集合は提案で、SIGN-27 の採番と合わせて人が確かめる。
fn kid_is_header_safe(kid: &str) -> bool {
    !kid.is_empty()
        && kid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// ヘッダ・ペイロードを組んで署名し、JWS compact を秘密値で返す（SECR-23）。
///
/// `payload` は呼び出し側が作った JSON のバイト列で、ここでは検めない。
/// `kid` が許す文字種の外なら、口を呼ばずに誤りを返す。
pub(crate) fn issue_compact(
    kind: TokenKind,
    key: &IssueKey<'_>,
    payload: &[u8],
) -> Result<SecretString, JwsIssueError> {
    let kid = key.kid().as_str();
    if !kid_is_header_safe(kid) {
        return Err(JwsIssueError);
    }
    let header = format!(
        "{{\"alg\":\"{}\",\"kid\":\"{}\",\"typ\":\"{}\"}}",
        key.alg().header_name(),
        kid,
        kind.typ()
    );
    let head_b64 = base64url::encode(header.as_bytes());
    let payload_b64 = base64url::encode(payload);
    // SECR-22: 署名まで足しても再確保が起きないよう、容量を先に取る。
    // ES256 は 64 バイト、RS256 は最大 512 バイト（4096 bit）の署名が base64url で 3 分の 4 倍になる。
    let mut token = String::with_capacity(head_b64.len() + payload_b64.len() + 2 + 686);
    token.push_str(&head_b64);
    token.push('.');
    token.push_str(&payload_b64);
    let sig = match key {
        IssueKey::Es256 { port, .. } => sign_es256(*port, token.as_bytes())
            .map(|s| SecretString::new(base64url::encode(s.as_bytes())))
            .map_err(|_| JwsIssueError)?,
        IssueKey::Rs256 { key, .. } => sign_rs256(key, token.as_bytes())
            .map(|s| SecretString::new(base64url::encode(s.as_bytes())))
            .map_err(|_| JwsIssueError)?,
    };
    token.push('.');
    token.push_str(sig.expose());
    Ok(SecretString::new(token))
}

#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
mod tests;
