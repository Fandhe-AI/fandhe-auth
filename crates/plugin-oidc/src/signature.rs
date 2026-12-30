//! ID トークンの署名の検証（`TASK-731` 2/10。名前・置き場・誤りの対応付けは〔提案〕で人の確認待ち）。
//!
//! 根拠: `PLG-8` の (1)(2)(5)(6)・`DPOL-47`・`SECR-11`。暗号の計算は口 [`JwsVerifyPort`] に任せ、この crate では書かない。
//! 口・関数・結果の型は crate 内だけで、検証を外す実装を外から差し込めない。本番の口の実装は置かない
//! （暗号 crate の採否と置き場は未決。`DPOL-10`・`DPOL-11`・`LIB-15`。受け先は #7561）。
//!
//! 方式はトークンの `alg` から選ばない。口の実装が 1 つの方式に固定し、接続の設定の固定値（`SignatureInput::alg`）・
//! 口・ヘッダの三者が完全一致するものだけ受ける。JWK の `alg` は、あれば一致を求める拒否にだけ使う。
//! 本体の `alg` の照合への結線は `TASK-743`（#8217）。この段で `PLG-8` を満たしたとは言わない。
//! 署名が空のトークンは口を呼ばず拒否する。
//! ヘッダの `jku`・`jwk`・`x5u`・`x5c` は読まない。鍵は接続の JWKS から `kid` の完全一致 1 件だけで選ぶ。
//! 署名が合っただけで、トークンの受理ではない（`iss`・`aud`・`exp` などは後段。`ACPT-7`）。

use core::fmt;

use fandhe_auth_core::external_login::{ConnectionId, PluginError};
use fandhe_auth_secret::SecretString;

use crate::id_token::SignatureInput;
use crate::jose::{base64url, json};
use crate::jwks::ConnectionJwks;

/// 口が署名を受け入れなかった印。理由も入力も運ばない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SignatureRejected;

/// 選んだ鍵（JWK）の文字列のメンバーへの読み取り口。`Debug` は値を出さない。
pub(crate) struct SelectedJwk<'a> {
    members: &'a [(String, String)],
}

impl SelectedJwk<'_> {
    /// 文字列のメンバーの値。
    pub(crate) fn member(&self, name: &str) -> Option<&str> {
        self.members
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    /// base64url（正準な形）で符号化されたメンバーの復号結果。
    pub(crate) fn member_bytes(&self, name: &str) -> Option<Vec<u8>> {
        base64url::decode(self.member(name)?.as_bytes())
    }
}

impl fmt::Debug for SelectedJwk<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SelectedJwk(<redacted>)")
    }
}

/// 署名の検証の口。既定の実装つきのメソッドは置かない（`HOST-23`）。
///
/// 実装する側の義務（型では縛れない）:
/// 1. 方式を 1 つに固定する。トークンのヘッダを受け取らず、`alg` で方式を選ばない。
/// 2. 鍵の `kty`・`crv` などが方式に合わなければ拒否する。
/// 3. 鍵・署名の形の異常はすべて拒否し、常に成功を返さない。
/// 4. 署名と暗号は検証済みの既存の crate だけで行い、自作しない（`DPOL-47`・`LIB-21`）。
pub(crate) trait JwsVerifyPort {
    /// 実装が固定している方式の名前（例: `ES256`）。接続の固定値と一致しなければ口は呼ばれない。
    fn alg(&self) -> &'static str;

    /// `signing_input` は受け取ったままの `header.payload` のバイト列。
    fn verify(
        &self,
        key: &SelectedJwk<'_>,
        signing_input: &[u8],
        signature: &[u8],
    ) -> Result<(), SignatureRejected>;
}

/// 署名が合った、という結果だけを表す。作れるのは [`verify_id_token_signature`] の成功だけ。
/// ペイロードは個人情報を含みうるため秘密値の型で持つ。`Clone`・`Default`・`Display` は実装せず、`Debug` は値を出さない。
pub(crate) struct VerifiedSignature {
    connection_id: ConnectionId,
    alg: String,
    payload: SecretString,
}

impl VerifiedSignature {
    /// 検証に使った、固定済みの接続の ID。後段が期待値の接続と突き合わせる（`PLG-9`）。
    pub(crate) fn connection_id(&self) -> &ConnectionId {
        &self.connection_id
    }

    /// 接続の固定値との一致を確かめた、ヘッダの `alg`。本体の照合に渡す観測値（`TASK-743`）。
    pub(crate) fn alg(&self) -> &str {
        &self.alg
    }

    /// 署名が合ったペイロード（UTF-8 の JSON テキスト。形は後段が検証する）。
    pub(crate) fn payload(&self) -> &SecretString {
        &self.payload
    }
}

impl fmt::Debug for VerifiedSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VerifiedSignature(<redacted>)")
    }
}

/// 3 部に分けた compact JWS。各部は空でなく、base64url の文字だけ。
struct Compact<'a> {
    signing_input: &'a str,
    header: &'a str,
    payload: &'a str,
    signature: &'a str,
}

fn split_compact(token: &str) -> Option<Compact<'_>> {
    let mut parts = token.split('.');
    let (header, payload, signature) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() {
        return None;
    }
    let sig_start = token.len() - signature.len();
    Some(Compact {
        signing_input: token.get(..sig_start.checked_sub(1)?)?,
        header,
        payload,
        signature,
    })
}

fn decode_segment(s: &str) -> Option<Vec<u8>> {
    if s.is_empty() {
        return None;
    }
    base64url::decode(s.as_bytes())
}

/// 検査済みのヘッダ（`kid` と、トークンが名乗る `alg`）。
struct Header {
    kid: String,
    alg: String,
}

/// ヘッダを検査して `kid`・`alg` を読む（SIGN-6）。
/// - `crit` があれば拒否する（扱える拡張が無い。RFC 7515 4.1.11）。
/// - `b64` があれば拒否する（`b64: false` の非符号化ペイロード。RFC 7797。`true` の明示も扱わず安全側に倒す）。
/// - `typ` があれば文字列で `JWT`（大文字小文字を区別しない）に限る。
/// - `alg` は文字列で必須。`kid` が無い・文字列でないときも拒否する〔提案。鍵が 1 つでも必須にする安全側の締め〕。
///
/// `alg` は方式を選ぶのに使わず、呼び出し側が接続の固定値と完全一致で照合する（SIGN-6）。
fn parse_header(header: &[u8]) -> Option<Header> {
    let text = core::str::from_utf8(header).ok()?;
    let members = json::top_level_members(text)?;
    if members.iter().any(|m| m.key == "crit" || m.key == "b64") {
        return None;
    }
    if let Some(typ) = members.iter().find(|m| m.key == "typ")
        && !json::decode_string(typ.raw)?.eq_ignore_ascii_case("JWT")
    {
        return None;
    }
    let alg = json::decode_string(members.iter().find(|m| m.key == "alg")?.raw)?;
    let kid = json::decode_string(members.iter().find(|m| m.key == "kid")?.raw)?;
    Some(Header { kid, alg })
}

/// JWKS の 1 件の鍵。文字列のメンバーだけを持つ。
struct Jwk {
    members: Vec<(String, String)>,
    /// `use` が無いか `sig`、かつ `alg` が無いか文字列。
    usable: bool,
}

impl Jwk {
    fn kid(&self) -> Option<&str> {
        self.members
            .iter()
            .find(|(k, _)| k == "kid")
            .map(|(_, v)| v.as_str())
    }
}

/// 取得した本文が、検証で読める形の JWKS かだけを確かめる（形の誤りは `InvalidResponse`）。
pub(crate) fn ensure_key_set(text: &str) -> Result<(), PluginError> {
    key_ids(text).map(drop)
}

/// 検証で読める形の JWKS にある `kid` の一覧（形の誤りは `InvalidResponse`）。`use`・`alg` で使えない鍵も含む。
pub(crate) fn key_ids(text: &str) -> Result<Vec<String>, PluginError> {
    let keys = parse_jwks(text)?;
    Ok(keys
        .iter()
        .filter_map(|k| k.kid().map(str::to_owned))
        .collect())
}

/// [`check_token`] の戻り値。欄を持つ型は作らず、呼び出し側のローカルへ分けて受ける。
type Checked<'a> = (Header, SecretString, &'a str, Vec<u8>);

/// 分割 → 復号 → ヘッダの検査 → ヘッダの `alg` と固定値の一致。返すのはヘッダ・ペイロード・
/// 受け取ったままの `header.payload`・署名で、どれも署名の検証の前の信頼しない値。
///
/// ペイロードは復号の直後に秘密値の型で包み（`SECR-33`）、後の拒否でも drop で消去する
/// （最善努力。`SECR-22`）。
fn check_token<'a>(token: &'a str, fixed_alg: &str) -> Option<Checked<'a>> {
    let parts = split_compact(token)?;
    let header = decode_segment(parts.header)?;
    let payload = SecretString::new(String::from_utf8(decode_segment(parts.payload)?).ok()?);
    let signature = decode_segment(parts.signature)?;
    let header = parse_header(&header)?;
    if header.alg != fixed_alg {
        return None;
    }
    Some((header, payload, parts.signing_input, signature))
}

/// 鍵の取得を起こしてよいトークンなら、その `kid` を返す。それ以外は `Signature`。
///
/// 返る `kid` は未検証の値で、鍵の一覧との完全一致にだけ使う（取得先・ログ・誤りに使わない）。
pub(crate) fn requested_kid<P: JwsVerifyPort + ?Sized>(
    input: &SignatureInput<'_>,
    port: &P,
) -> Result<String, PluginError> {
    let rejected = PluginError::Signature;
    let fixed_alg = input.alg().as_str();
    if fixed_alg != port.alg() {
        return Err(rejected);
    }
    let (header, payload, ..) = check_token(input.token().expose(), fixed_alg).ok_or(rejected)?;
    // この経路はペイロードを使わない。ここで捨てる（秘密値の型の drop が消去する）。
    drop(payload);
    Ok(header.kid)
}

/// 公開鍵の一覧の件数の上限（`D-2026-12-29-1` の (3)(x)）。超えたら一覧ごと拒否する。
const MAX_JWKS_KEYS: usize = 100;

// 本文の大きさの上限は取得の側が見る。件数は使えない鍵も数える。
fn parse_jwks(text: &str) -> Result<Vec<Jwk>, PluginError> {
    let bad = PluginError::InvalidResponse;
    let top = json::top_level_members(text).ok_or(bad)?;
    let keys = top.iter().find(|m| m.key == "keys").ok_or(bad)?;
    let elements = json::array_elements(keys.raw).ok_or(bad)?;
    if elements.is_empty() || elements.len() > MAX_JWKS_KEYS {
        return Err(bad);
    }
    let mut out: Vec<Jwk> = Vec::with_capacity(elements.len());
    for el in elements {
        let members = json::top_level_members(el).ok_or(bad)?;
        let mut strings = Vec::new();
        let mut usable = true;
        for m in &members {
            let value = json::decode_string(m.raw);
            if (m.key == "use" && value.as_deref() != Some("sig"))
                || (m.key == "alg" && value.is_none())
            {
                usable = false;
            }
            if let Some(v) = value {
                strings.push((m.key.clone(), v));
            }
        }
        let jwk = Jwk {
            members: strings,
            usable,
        };
        if let Some(kid) = jwk.kid()
            && out.iter().any(|o| o.kid() == Some(kid))
        {
            return Err(bad);
        }
        out.push(jwk);
    }
    Ok(out)
}

/// `input` の ID トークンの署名を、`jwks`（同じ接続から取得した鍵の集まり）の鍵で `port` に検証させる。
///
/// 順序: 接続の照合 → 固定の `alg` と口の一致 → 分割 → ヘッダ → ヘッダの `alg` の一致 → JWKS → 鍵の選択 →
/// JWK の `alg` の一致 → 口。接続 ID・`alg` が違えば口を呼ばない（`PLG-8` の (3)(4)(6)・`SIGN-6`）。
/// トークン・`kid`・署名の拒否は [`PluginError::Signature`]、JWKS の形の誤りは [`PluginError::InvalidResponse`]
/// （対応付けは〔提案〕。`PLG-31`・`PLG-38`）。誤りは入力の中身を運ばない。
pub(crate) fn verify_id_token_signature<P: JwsVerifyPort + ?Sized>(
    input: &SignatureInput<'_>,
    jwks: &ConnectionJwks,
    port: &P,
) -> Result<VerifiedSignature, PluginError> {
    let rejected = PluginError::Signature;
    if input.connection_id() != jwks.connection_id() {
        return Err(rejected);
    }
    if input.alg().as_str() != port.alg() {
        return Err(rejected);
    }
    let token = input.token().expose();
    let (Header { kid, alg }, payload, signing_input, signature) =
        check_token(token, input.alg().as_str()).ok_or(rejected)?;
    let keys = parse_jwks(jwks.document().as_str())?;
    let mut matches = keys.iter().filter(|k| k.kid() == Some(kid.as_str()));
    let key = matches.next().ok_or(rejected)?;
    if matches.next().is_some() || !key.usable {
        return Err(rejected);
    }
    let selected = SelectedJwk {
        members: &key.members,
    };
    if selected
        .member("alg")
        .is_some_and(|a| a != input.alg().as_str())
    {
        return Err(rejected);
    }
    port.verify(&selected, signing_input.as_bytes(), &signature)
        .map_err(|_| rejected)?;
    Ok(VerifiedSignature {
        connection_id: input.connection_id().clone(),
        alg,
        payload,
    })
}

#[cfg(test)]
mod tests;

// cfg(test) の範囲に限る試験用の入口（本番ビルドには入らない）。
#[cfg(test)]
pub(crate) use tests::{Pair, RingEs256, jwks_of, verified_for_test};
