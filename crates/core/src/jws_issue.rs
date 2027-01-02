//! JWS compact の組み立て（ヘッダ・ペイロード・署名）の最小の部品（SIGN-1・SIGN-2・SIGN-6・SIGN-8）。
//!
//! 暗号は自作せず（DPOL-4・DPOL-47・LIB-21）、署名は [`crate::es256_sign`]・[`crate::rs256_sign`] の口で受ける。
//! `alg` は鍵の列挙子だけから決め、入力の文字列から導かない（SIGN-6）。出す `alg` は ES256・RS256 の 2 つだけ（SIGN-8）。
//! 登録の方式と鍵の方式の対応（SIGN-4・SIGN-6。TASK-347 の 5/8）は [`IssueKeys`]・[`issue_for_client`] が持つ。
//! 食い違いは口を呼ぶ前に拒み、1 本の `kid` を 2 方式で使わない。
//! 範囲外: クレームの中身（TASK-327 ほか）・`kid` の採番（SIGN-27）・JWKS の公開（TASK-356）・
//! 本番の口の実装と置き場（DPOL-1・`LIB-15`・`D-2026-12-17-5` の (5)(c) が未決）。
//! `typ` の綴りは [`TokenKind::typ`] の 1 か所だけで、置き場とヘッダの組み立て箇所の数は試験（`typ_single_site_tests`。SIGN-9）が固定する。
//! 発行の出力の `typ` の種別ごとの集計は試験（`typ_tally_tests`。〔モック〕）にある（TASK-351 の 2/6）。
//! 発行したヘッダ `(kid, alg)` と JWKS の照合は試験（`header_jwks_tests`。〔モック〕）にある（6/8）。
//! 許可外の `alg` の件数は試験（`alg_allowlist_tests`。〔モック〕）にある（7/8）。
//! 実署名の ES256・RS256 のトークンを得る試験用の生成器は `issued_tokens`（TASK-371 の 5/8）。
//! RS256 の実鍵での検証は試験 `jws_verify::generated_key_tests` にある（〔モック〕）。
//! TODO(#1192): 本番の口の実装。
//! この部品があっても SIGN-1・SIGN-2・SIGN-4 を満たしたことにはならない（ACPT-7）。置き場と名前は提案で、人の確認待ち。

use core::fmt;

use fandhe_auth_secret::SecretString;

use crate::db_contract::{NewSigningKey, SigningKeyId};
use crate::dpop::base64url;
use crate::es256_sign::{Es256SignPort, sign_es256};
use crate::rs256_sign::{Rs256SigningKey, sign_rs256};
use crate::signing_alg::SigningAlg;

/// 発行するトークンの種別。`typ` との対応はここだけに置く（SIGN-9。RFC 9068 2.1）。
/// 綴りを足す・変えるときは走査の試験（`typ_single_site_tests`）も直す。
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

/// 鍵の方式が合わなかった。理由の細目を運ばない（AGCR-27）。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct KeyAlgMismatch;

impl fmt::Debug for KeyAlgMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyAlgMismatch")
    }
}

impl<'a> IssueKey<'a> {
    /// 登録済みの鍵の方式が ES256 のときだけ作れる（SIGN-4。RFC 8725 3.1）。
    pub(crate) fn es256(
        registered: &'a NewSigningKey,
        port: &'a dyn Es256SignPort,
    ) -> Result<Self, KeyAlgMismatch> {
        match registered.alg() {
            SigningAlg::Es256 => Ok(IssueKey::Es256 {
                kid: registered.kid(),
                port,
            }),
            SigningAlg::Rs256 => Err(KeyAlgMismatch),
        }
    }

    /// 登録済みの鍵の方式が RS256 のときだけ作れる。3072 bit の検査は `Rs256SigningKey` の型が持つ（SIGN-3）。
    pub(crate) fn rs256(
        registered: &'a NewSigningKey,
        key: &'a Rs256SigningKey<'a>,
    ) -> Result<Self, KeyAlgMismatch> {
        match registered.alg() {
            SigningAlg::Rs256 => Ok(IssueKey::Rs256 {
                kid: registered.kid(),
                key,
            }),
            SigningAlg::Es256 => Err(KeyAlgMismatch),
        }
    }
}

/// 方式ごとに今使う鍵を 1 本ずつ持つ。2 本の `kid` は異なる（1 本の鍵は 1 方式だけ。SIGN-4）。
pub(crate) struct IssueKeys<'a> {
    es256: IssueKey<'a>,
    rs256: IssueKey<'a>,
}

impl<'a> IssueKeys<'a> {
    /// 入れ替え・`kid` の共有を拒む。
    pub(crate) fn new(es256: IssueKey<'a>, rs256: IssueKey<'a>) -> Result<Self, KeyAlgMismatch> {
        if es256.alg() != SigningAlg::Es256
            || rs256.alg() != SigningAlg::Rs256
            || es256.kid() == rs256.kid()
        {
            return Err(KeyAlgMismatch);
        }
        Ok(Self { es256, rs256 })
    }

    /// 方式に対応する鍵。wildcard の無い `match` で、方式が増えたらビルドが壊れる（SIGN-8）。
    pub(crate) fn for_alg(&self, alg: SigningAlg) -> &IssueKey<'a> {
        match alg {
            SigningAlg::Es256 => &self.es256,
            SigningAlg::Rs256 => &self.rs256,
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
    // ES256 は 64 バイト、RS256 は 384 バイト（3072 bit）の署名で、base64url は最大 512 文字。
    let mut token = String::with_capacity(head_b64.len() + payload_b64.len() + 2 + 512);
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

/// 鍵の方式が `expected` と違えば、`kid` の検査も口の呼び出しもせず拒む（SIGN-4）。
pub(crate) fn issue_for_alg(
    kind: TokenKind,
    expected: SigningAlg,
    key: &IssueKey<'_>,
    payload: &[u8],
) -> Result<SecretString, JwsIssueError> {
    if key.alg() != expected {
        return Err(JwsIssueError);
    }
    issue_compact(kind, key, payload)
}

/// 登録の方式（`ClientRegistration::id_token_alg()` の値。指定なしは ES256。SIGN-1）で鍵を選んで発行する。
/// 選んだ鍵の方式をもう一度確かめる（多層防御）。方式は文字列から導かない（SIGN-6）。
pub(crate) fn issue_for_client(
    kind: TokenKind,
    registered: Option<SigningAlg>,
    keys: &IssueKeys<'_>,
    payload: &[u8],
) -> Result<SecretString, JwsIssueError> {
    let alg = SigningAlg::for_registration(registered);
    issue_for_alg(kind, alg, keys.for_alg(alg), payload)
}

#[cfg(test)]
mod alg_allowlist_tests;
#[cfg(test)]
mod header_jwks_tests;
#[cfg(test)]
pub(crate) mod issued_tokens;
#[cfg(test)]
mod issued_tokens_tests;
#[cfg(test)]
mod key_binding_tests;
#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod typ_single_site_tests;
#[cfg(test)]
mod typ_tally_tests;
