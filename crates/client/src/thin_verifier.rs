//! RP 向けの自前の薄い検証部の骨格（TASK-672 2/6。`DPOL-21`・`OCL-54`・`OCL-55`）。
//!
//! 署名の検証以外の検査（長さと形・`alg`・`typ`・`kid`・`iss`・`aud`・`exp`・`nbf`・`iat`・種別ごとのクレーム）を持つ。
//! 署名の計算は既存の crate に任せ、ここには口（[`ThinJwsVerifyPort`]）だけを置く（`DPOL-4`・`DPOL-47`）。
//! 段は前の段の成功だけが次の入力型を作れる鎖で、検証を外す設定・feature は置かない（`DPOL-28`）。
//! `REQ-16` の固定した版を補う下流向けの検証部（`SIGN-49`・`SIGN-50`）の骨組みを兼ねる。第一は固定した版で、
//! この検証部はそれに通らない区分を包む・補う場合に限る。
//! 名前はどれも仮称で、crate の外へ出さない。満たしたとは言わない（`ACPT-7`）。

use std::fmt;
use std::time::Duration;

use fandhe_auth_secret::SecretString;

#[cfg(test)]
use crate::url_syntax;

mod claims;
pub(crate) use claims::{ClaimSet, ClaimValue};
pub(crate) mod id_token;
pub(crate) mod jwks_refresh;

#[cfg(test)]
pub(crate) mod tests;

/// Back-Channel Logout のイベントのキー（OpenID Connect Back-Channel Logout 1.0 の 2.4）。
const BACKCHANNEL_LOGOUT_EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";

/// トークンの種別。`typ` と必須・禁止のクレームを固定する（`SIGN-9`・`SIGN-10`・`SIGN-11`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TokenKind {
    Id,
    Access,
    Logout,
}

impl TokenKind {
    pub(crate) fn typ(self) -> &'static str {
        match self {
            TokenKind::Id => "JWT",
            TokenKind::Access => "at+jwt",
            TokenKind::Logout => "logout+jwt",
        }
    }

    /// アクセスは `SIGN-11`。ID・Logout は PoC-5 の形の〔提案〕で、要件の値ではない（人の確認待ち）。
    pub(crate) fn required_claims(self) -> &'static [&'static str] {
        match self {
            TokenKind::Access => &[
                "iss",
                "sub",
                "aud",
                "exp",
                "iat",
                "jti",
                "client_id",
                "scope",
                "sid",
            ],
            TokenKind::Id => &["iss", "sub", "aud", "exp", "iat", "sid"],
            TokenKind::Logout => &["iss", "aud", "exp", "iat", "jti", "events"],
        }
    }

    pub(crate) fn forbidden_claims(self) -> &'static [&'static str] {
        match self {
            TokenKind::Access => &["events", "nonce", "at_hash"],
            TokenKind::Id => &["events", "scope", "client_id", "jti"],
            TokenKind::Logout => &["nonce", "scope", "at_hash", "client_id"],
        }
    }
}

/// ID トークンの `iat` の未来の許容幅の下限。写しの元は core の `DEFAULT_CLOCK_SKEW`。
const MIN_IAT_FUTURE_TOLERANCE: Duration = Duration::from_secs(5);

/// 同じく上限。写しの元は core の `MAX_RP_IAT_FUTURE_TOLERANCE`（client は core に依存できない。`LIB-16`）。
const MAX_IAT_FUTURE_TOLERANCE: Duration = Duration::from_secs(300);

/// ID トークンの `iat` が現在より未来でよい幅（`CLM-20`・`D-2026-12-25-4` の (3)(h)）。既定値は持たない。
/// - 同じ値を、開始の時刻より前に見えるコールバックの許容にも使う（`OCL-49`）
/// - 前提: 発行側の T_skew を長くしたら、この値もそれ以上にする
/// - この crate は発行側の T_skew を知らず、食い違いは起動時に見つからない（正しいトークンを拒む側に倒れる）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct IatFutureTolerance(i64);

impl IatFutureTolerance {
    /// 秒未満は切り捨てる（厳しい側）。
    /// - エラー: 5 秒未満か 300 秒超なら [`PolicyRejected::IatFutureToleranceOutOfRange`]
    pub(crate) fn new(value: Duration) -> Result<Self, PolicyRejected> {
        if !(MIN_IAT_FUTURE_TOLERANCE..=MAX_IAT_FUTURE_TOLERANCE).contains(&value) {
            return Err(PolicyRejected::IatFutureToleranceOutOfRange);
        }
        i64::try_from(value.as_secs())
            .map(Self)
            .map_err(|_| PolicyRejected::IatFutureToleranceOutOfRange)
    }

    pub(crate) fn as_secs(self) -> i64 {
        self.0
    }
}

/// 方針の種別。ID トークンは許容幅なしでは作れない（`OCL-59`・`DPOL-28`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PolicyKind {
    Id(IatFutureTolerance),
    Access,
    Logout,
}

impl PolicyKind {
    pub(crate) fn token_kind(self) -> TokenKind {
        match self {
            PolicyKind::Id(_) => TokenKind::Id,
            PolicyKind::Access => TokenKind::Access,
            PolicyKind::Logout => TokenKind::Logout,
        }
    }
}

/// 許可できる署名方式。非対称の 2 方式だけで、`none`・HS 系は表せない（`SIGN-50`・`OCL-52`）。
/// `FromStr`・`Default` は置かず、discovery・ヘッダ・JWKS から導く経路を持たない（`OCL-54`・`SIGN-6`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AllowedAlg {
    Es256,
    Rs256,
}

impl AllowedAlg {
    /// 名前の完全一致だけで作る。登録の設定の値と、ヘッダの `alg` の解釈の両方に使う。
    pub(crate) fn from_exact_name(name: &str) -> Option<Self> {
        match name {
            "ES256" => Some(AllowedAlg::Es256),
            "RS256" => Some(AllowedAlg::Rs256),
            _ => None,
        }
    }
}

/// 方針の値の不正。値は運ばない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PolicyRejected {
    IssuerNotHttps,
    IssuerNotLocalhost,
    AudienceEmpty,
    NoAllowedAlg,
    MaxLenZero,
    /// 署名の口の方式が登録の方式と違う。
    SignaturePortAlgMismatch,
    /// `iat` の未来の許容幅が 5 秒未満か 300 秒超。
    IatFutureToleranceOutOfRange,
}

/// 期待する `iss`。`https://` で始まり後ろが空でない値だけ（`SIGN-50`）。固定値は置かない（`DPOL-48`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExpectedIssuer(String);

impl ExpectedIssuer {
    pub(crate) fn new(value: impl Into<String>) -> Result<Self, PolicyRejected> {
        let v = value.into();
        match v.strip_prefix("https://") {
            Some(rest) if !rest.is_empty() => Ok(Self(v)),
            _ => Err(PolicyRejected::IssuerNotHttps),
        }
    }

    /// 照合と取得の宛先に使う読み取り。
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }

    /// 開発の構成の入口。発行者の host が localhost のときだけ `http`・`https` を受ける（`OCL-53`・`OPRV-73`）。
    /// 署名・`iss`・`aud` 等の検査は外れない。127.0.0.1・[::1]・localhost でない名前は拒む。
    /// 選択は入口の違いだけで、設定の値・feature からは選べない（`DPOL-32`・`D-2026-12-12-16`）。
    // TODO(TASK-320): 起動の口へ結線するとき `cfg(test)` を外す。`DPOL-32` の許可リストへの掲載は人の記録の後（#3570・TASK-273）。
    #[cfg(test)]
    pub(crate) fn new_development(value: impl Into<String>) -> Result<Self, PolicyRejected> {
        let v = value.into();
        if issuer_host_is_localhost(&v) {
            Ok(Self(v))
        } else {
            Err(PolicyRejected::IssuerNotLocalhost)
        }
    }
}

/// 発行者の URL が、scheme `http`/`https`・userinfo 無し・正しい port の localhost か。
///
/// 写しの元は core の `provider_profile::issuer_host_is_localhost`（`DPOL-32`・`OPRV-73`）。
/// client は core に依存できない（`LIB-16`）。
/// どちらかを変えるときは、もう一方と両方の試験の値も同じ変更でそろえる。
#[cfg(test)]
fn issuer_host_is_localhost(iss: &str) -> bool {
    let Some((scheme, rest)) = iss.split_once("://") else {
        return false;
    };
    if !(scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https")) {
        return false;
    }
    if !iss.bytes().all(url_syntax::char_ok) {
        return false;
    }
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    if !url_syntax::percent_encoding_ok(tail)
        || authority.contains('@')
        || authority.starts_with('[')
    {
        return false;
    }
    let (host, port) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    port.is_none_or(url_syntax::port_ok) && is_localhost_host(host)
}

/// 生の host が localhost か。`localhost` か `.localhost` で終わる完全なラベルで、ASCII のみ。
/// 末尾のドット・IP リテラル・名前の一部の一致は拒む（`OPRV-73`）。
/// 写しの元は core の `provider_profile::is_localhost_host`（ラベルの検査は `url_syntax::host_ok`）。
#[cfg(test)]
fn is_localhost_host(host: &str) -> bool {
    if !url_syntax::host_ok(host) {
        return false;
    }
    let lower = host.to_ascii_lowercase();
    lower == "localhost" || lower.ends_with(".localhost")
}

/// 期待する `aud`。空でない値だけ（`SIGN-50`。値はサービスごと）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExpectedAudience(String);

impl ExpectedAudience {
    pub(crate) fn new(value: impl Into<String>) -> Result<Self, PolicyRejected> {
        let v = value.into();
        if v.is_empty() {
            Err(PolicyRejected::AudienceEmpty)
        } else {
            Ok(Self(v))
        }
    }
}

/// 検証の方針。全ての値を必須の引数で受け、既定値・`Default` は持たない（`OCL-59`）。
/// 欄は非公開で、構造体リテラルでは作れない。PoC の長さの値は要件の値ではないので置かない。
#[derive(Debug, Clone)]
pub(crate) struct VerifierPolicy {
    issuer: ExpectedIssuer,
    audience: ExpectedAudience,
    kind: PolicyKind,
    allowed: Vec<AllowedAlg>,
    max_token_len: usize,
}

impl VerifierPolicy {
    /// `max_token_len` はバイト長の上限。`PolicyKind::Logout` では、最悪の形の N_max 件の組を載せた
    /// `logout_token` の長さ以上を渡す（`SIGN-16` の関連・`RVPG-16`・`OCL-41`）。この関数は下限を強制しない。
    pub(crate) fn new(
        issuer: ExpectedIssuer,
        audience: ExpectedAudience,
        kind: PolicyKind,
        allowed: Vec<AllowedAlg>,
        max_token_len: usize,
    ) -> Result<Self, PolicyRejected> {
        if allowed.is_empty() {
            return Err(PolicyRejected::NoAllowedAlg);
        }
        if max_token_len == 0 {
            return Err(PolicyRejected::MaxLenZero);
        }
        Ok(Self {
            issuer,
            audience,
            kind,
            allowed,
            max_token_len,
        })
    }
}

/// 拒否の理由（`OCL-55`・`SIGN-5`）。区分の名前だけを運び、入力の値は持たない。綴りは〔提案〕。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Rejection {
    TooLong,
    Malformed,
    AlgNotAllowed,
    MissingKid,
    UnknownKid,
    KeyAlgMismatch,
    TypMismatch,
    BadSignature,
    IssMismatch,
    AudMismatch,
    Expired,
    /// `nbf` が未来（`now < nbf`。許容 0。`SIGN-16`）。
    NotYetValid,
    /// ID トークンの `iat` が許容幅を越えて未来（`CLM-20`）。
    IssuedInFuture,
    MissingClaim,
    ForbiddenClaim,
}

impl Rejection {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Rejection::TooLong => "too_long",
            Rejection::Malformed => "malformed",
            Rejection::AlgNotAllowed => "alg_not_allowed",
            Rejection::MissingKid => "missing_kid",
            Rejection::UnknownKid => "unknown_kid",
            Rejection::KeyAlgMismatch => "key_alg_mismatch",
            Rejection::TypMismatch => "typ_mismatch",
            Rejection::BadSignature => "bad_signature",
            Rejection::IssMismatch => "iss_mismatch",
            Rejection::AudMismatch => "aud_mismatch",
            Rejection::Expired => "expired",
            Rejection::NotYetValid => "not_yet_valid",
            Rejection::IssuedInFuture => "issued_in_future",
            Rejection::MissingClaim => "missing_claim",
            Rejection::ForbiddenClaim => "forbidden_claim",
        }
    }
    /// ID トークンの拒否の記録用の綴り（`OCL-55`）。後ろは `as_str` と同じにする（試験で照合する）。
    pub(crate) fn id_token_label(self) -> &'static str {
        macro_rules! prefixed {
            ($suffix:literal) => {
                concat!("id_token", ":", $suffix)
            };
        }
        match self {
            Rejection::TooLong => prefixed!("too_long"),
            Rejection::Malformed => prefixed!("malformed"),
            Rejection::AlgNotAllowed => prefixed!("alg_not_allowed"),
            Rejection::MissingKid => prefixed!("missing_kid"),
            Rejection::UnknownKid => prefixed!("unknown_kid"),
            Rejection::KeyAlgMismatch => prefixed!("key_alg_mismatch"),
            Rejection::TypMismatch => prefixed!("typ_mismatch"),
            Rejection::BadSignature => prefixed!("bad_signature"),
            Rejection::IssMismatch => prefixed!("iss_mismatch"),
            Rejection::AudMismatch => prefixed!("aud_mismatch"),
            Rejection::Expired => prefixed!("expired"),
            Rejection::NotYetValid => prefixed!("not_yet_valid"),
            Rejection::IssuedInFuture => prefixed!("issued_in_future"),
            Rejection::MissingClaim => prefixed!("missing_claim"),
            Rejection::ForbiddenClaim => prefixed!("forbidden_claim"),
        }
    }
}

impl fmt::Display for Rejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 提示されたトークン。秘密値の型で持ち、`Debug` は値を出さない（`SECR-11`・`SECR-12`）。
pub(crate) struct PresentedToken(SecretString);

impl PresentedToken {
    pub(crate) fn new(value: SecretString) -> Self {
        Self(value)
    }
}

impl fmt::Debug for PresentedToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PresentedToken(<redacted>)")
    }
}

/// 段 1 の成功の印。形を通ったトークンを運び、この関数の成功でしか作れない（`DPOL-28`）。
pub(crate) struct ShapeChecked {
    token: PresentedToken,
}

impl fmt::Debug for ShapeChecked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ShapeChecked(<redacted>)")
    }
}

/// 段 1: 長さと形。どの解析よりも先に当てる。解析（base64url・JSON）は行わない。
/// 長さが 0 か上限超過は `too_long`、`.` がちょうど 2 つで 3 部分とも非空でなければ `malformed`。
pub(crate) fn check_shape(
    policy: &VerifierPolicy,
    token: PresentedToken,
) -> Result<ShapeChecked, Rejection> {
    let raw = token.0.expose();
    if raw.is_empty() || raw.len() > policy.max_token_len {
        return Err(Rejection::TooLong);
    }
    let mut parts = raw.split('.');
    let ok = (0..3).all(|_| parts.next().is_some_and(|p| !p.is_empty())) && parts.next().is_none();
    if ok {
        Ok(ShapeChecked { token })
    } else {
        Err(Rejection::Malformed)
    }
}

/// 解析の口が返すヘッダとペイロードの値。署名の対象と署名は含めない。
pub(crate) struct DecodedSegments {
    pub(crate) alg: String,
    pub(crate) typ: Option<String>,
    pub(crate) kid: Option<String>,
    pub(crate) claims: ClaimSet,
}

impl fmt::Debug for DecodedSegments {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DecodedSegments(<redacted>)")
    }
}

/// 解析の失敗。値は運ばない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DecodeFailed;

/// compact JWS のヘッダとペイロードの解析の口。引数は base64url のままの 2 部分。
///
/// 実装の義務（型では保証できない）: パディングなしの base64url を厳格に読む・JSON の重複キーは失敗・
/// `crit`・`jku`・`x5u`・`jwk`・`x5c` があれば失敗（`SIGN-16`）・値を保持も記録もしない。
/// 既定の実装は置かない（`HOST-23`）。
// TODO(TASK-685): 本番の実装の置き場を決めて置く。
pub(crate) trait JwsDecodePort {
    fn decode(
        &self,
        header: &SecretString,
        payload: &SecretString,
    ) -> Result<DecodedSegments, DecodeFailed>;
}

impl ShapeChecked {
    /// 解析して [`DecodedJws`] を作る（本番の作り方はこれだけ）。署名の対象（最後の `.` より前）と
    /// 署名は提示されたトークンから切り出し、口には作らせない。失敗は `malformed`。
    pub(crate) fn decode(self, port: &dyn JwsDecodePort) -> Result<DecodedJws, Rejection> {
        let (signing_input, signature) = self
            .token
            .0
            .expose()
            .rsplit_once('.')
            .ok_or(Rejection::Malformed)?;
        let (header, payload) = signing_input.split_once('.').ok_or(Rejection::Malformed)?;
        let segments = port
            .decode(&SecretString::new(header), &SecretString::new(payload))
            .map_err(|_| Rejection::Malformed)?;
        Ok(DecodedJws {
            alg: segments.alg,
            typ: segments.typ,
            kid: segments.kid,
            claims: segments.claims,
            signing_input: SecretString::new(signing_input),
            signature: SecretString::new(signature),
        })
    }
}

/// 解析済みの JWS の部品。本番では [`ShapeChecked::decode`] だけが作る。
pub(crate) struct DecodedJws {
    alg: String,
    typ: Option<String>,
    kid: Option<String>,
    claims: ClaimSet,
    /// 署名の対象の文字列（`<header>.<payload>` の base64url）。バイト列への戻しは署名の口の実装が行う。
    signing_input: SecretString,
    /// 署名の base64url の文字列。デコードは署名の口の実装が行う。
    signature: SecretString,
}

impl DecodedJws {
    #[cfg(test)]
    pub(crate) fn for_test(
        alg: &str,
        typ: Option<&str>,
        kid: Option<&str>,
        claims: ClaimSet,
        signature: &str,
    ) -> Self {
        Self {
            alg: alg.to_owned(),
            typ: typ.map(str::to_owned),
            kid: kid.map(str::to_owned),
            claims,
            signing_input: SecretString::new("header.payload"),
            signature: SecretString::new(signature),
        }
    }
}

impl fmt::Debug for DecodedJws {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DecodedJws(<redacted>)")
    }
}

/// 段 2 の成功の印。許可された `alg`・一致した `typ`・`kid` を持つ。
pub(crate) struct HeaderChecked {
    /// 検査開始時の方針。最終段まで同じ方針だけを使う（`DPOL-28`・`SIGN-10`）。
    policy: VerifierPolicy,
    alg: AllowedAlg,
    kid: String,
    claims: ClaimSet,
    signing_input: SecretString,
    signature: SecretString,
}

impl fmt::Debug for HeaderChecked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HeaderChecked(<redacted>)")
    }
}

/// 段 2: ヘッダ。`jku`・`jwk`・`x5u`・`x5c` は型に欄が無く、読まない（鍵をトークンから受け取らない）。
pub(crate) fn check_header(
    policy: &VerifierPolicy,
    jws: DecodedJws,
) -> Result<HeaderChecked, Rejection> {
    let alg = AllowedAlg::from_exact_name(&jws.alg)
        .filter(|a| policy.allowed.contains(a))
        .ok_or(Rejection::AlgNotAllowed)?;
    if jws.typ.as_deref() != Some(policy.kind.token_kind().typ()) {
        return Err(Rejection::TypMismatch);
    }
    // 空の `kid` は無いものとして扱う。
    let kid = jws
        .kid
        .filter(|k| !k.is_empty())
        .ok_or(Rejection::MissingKid)?;
    Ok(HeaderChecked {
        policy: policy.clone(),
        alg,
        kid,
        claims: jws.claims,
        signing_input: jws.signing_input,
        signature: jws.signature,
    })
}

/// 型付きの JWK の 1 件。解析済みの値だけを持つ（解析は `TASK-685`）。
#[derive(Clone)]
pub(crate) struct JwkEntry {
    pub(crate) kid: String,
    /// 鍵の `alg`。許可する方式でなければ `None`。
    pub(crate) alg: Option<AllowedAlg>,
    pub(crate) use_sig: bool,
    pub(crate) kty_matches: bool,
}

impl fmt::Debug for JwkEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JwkEntry(<redacted>)")
    }
}

/// 段 3 の成功の印。このヘッダのために選ばれた鍵への借用と、署名の検証に要る材料を持つ。
/// [`select_key`] だけが作る（`DPOL-28`・`SIGN-5`）。`Clone` は無い。
pub(crate) struct KeySelected<'a> {
    policy: VerifierPolicy,
    key: &'a JwkEntry,
    alg: AllowedAlg,
    claims: ClaimSet,
    signing_input: SecretString,
    signature: SecretString,
}

impl fmt::Debug for KeySelected<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeySelected(<redacted>)")
    }
}

/// 段 3: `kid` の完全一致 1 件を選ぶ。同じ `kid` が複数なら `malformed`、該当無し・`use`/`kty` 不適合は
/// `unknown_kid`、鍵の `alg` とヘッダの `alg` が違えば `key_alg_mismatch`（`SIGN-5`）。
// TODO(TASK-672): RSA の鍵長の下限の検査（値は人が決める。鍵の解析も要る）。
pub(crate) fn select_key<'a>(
    header: HeaderChecked,
    keys: &'a [JwkEntry],
) -> Result<KeySelected<'a>, Rejection> {
    let mut hits = keys.iter().filter(|k| k.kid == header.kid);
    let key = hits.next().ok_or(Rejection::UnknownKid)?;
    if hits.next().is_some() {
        return Err(Rejection::Malformed);
    }
    if !key.use_sig || !key.kty_matches {
        return Err(Rejection::UnknownKid);
    }
    if key.alg != Some(header.alg) {
        return Err(Rejection::KeyAlgMismatch);
    }
    Ok(KeySelected {
        policy: header.policy,
        key,
        alg: header.alg,
        claims: header.claims,
        signing_input: header.signing_input,
        signature: header.signature,
    })
}

/// 口が返す拒否。理由の詳細は運ばない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SignatureRejected;

/// 署名の検証の口。計算は既存の crate が行い、この crate では書かない（`DPOL-4`・`DPOL-47`・`LIB-21`）。
///
/// 実装の義務: 方式を [`alg`](Self::alg) に固定する・鍵の形が合わなければ拒否する・常に成功しない。
/// 既定の実装つきのメソッドは置かない（`HOST-23`）。本番の実装はまだ無い。
// TODO(TASK-672): 暗号 crate の採否は人の記録待ち（記録の 6 章 (i)）。決まったら本番の実装を置く。
pub(crate) trait ThinJwsVerifyPort {
    fn alg(&self) -> AllowedAlg;
    fn verify(
        &self,
        key: &JwkEntry,
        signing_input: &SecretString,
        signature: &SecretString,
    ) -> Result<(), SignatureRejected>;
}

/// 段 4 の成功の印。口が受理したときだけ作られ、`Clone`・`Default` は無い。
pub(crate) struct SignatureAccepted {
    policy: VerifierPolicy,
    claims: ClaimSet,
}

impl fmt::Debug for SignatureAccepted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SignatureAccepted(<redacted>)")
    }
}

/// 段 4: 署名。選ばれた鍵（[`KeySelected`]）だけを受ける。口の `alg` がヘッダと違えば口を呼ばず
/// `key_alg_mismatch`、署名が空なら `bad_signature`。
pub(crate) fn verify_signature(
    selected: KeySelected<'_>,
    port: &dyn ThinJwsVerifyPort,
) -> Result<SignatureAccepted, Rejection> {
    if port.alg() != selected.alg {
        return Err(Rejection::KeyAlgMismatch);
    }
    if selected.signature.expose().is_empty() {
        return Err(Rejection::BadSignature);
    }
    port.verify(selected.key, &selected.signing_input, &selected.signature)
        .map_err(|_| Rejection::BadSignature)?;
    Ok(SignatureAccepted {
        policy: selected.policy,
        claims: selected.claims,
    })
}

/// 段 5 の成功の結果。検証の受理であって、セッションの発行ではない（照合は `TASK-320`）。
pub(crate) struct AcceptedClaims {
    claims: ClaimSet,
}

impl AcceptedClaims {
    pub(crate) fn claims(&self) -> &ClaimSet {
        &self.claims
    }
}

impl fmt::Debug for AcceptedClaims {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AcceptedClaims(<redacted>)")
    }
}

/// 段 5: クレーム。方針は段 2 で結び付いたものだけを使う。`now` は UNIX 秒で、時計は直接読まない。`exp <= now` は拒否し許容は置かない（`SIGN-17`）。
/// `nbf` は任意で、あるなら整数の秒に限り `now < nbf` を拒む。許容は置かない（全種別。`SIGN-16`）。
/// ID トークンは、他の `aud` と、`client_id` でない `azp` も拒否する（OIDC Core 3.1.3.7。信頼する追加の `aud` は無い）。
/// ID トークンの `iat` は、現在から方針の許容幅を越えて未来なら拒む（ちょうどは通す。`CLM-20`）。
pub(crate) fn check_claims(
    accepted: SignatureAccepted,
    now: i64,
) -> Result<AcceptedClaims, Rejection> {
    let policy = accepted.policy;
    let claims = accepted.claims;
    let kind = policy.kind.token_kind();
    if kind
        .forbidden_claims()
        .iter()
        .any(|n| claims.get(n).is_some())
    {
        return Err(Rejection::ForbiddenClaim);
    }
    if kind
        .required_claims()
        .iter()
        .any(|n| claims.get(n).is_none())
    {
        return Err(Rejection::MissingClaim);
    }
    match claims.get("iss") {
        Some(ClaimValue::Str(s)) if s.expose() == policy.issuer.0 => {}
        _ => return Err(Rejection::IssMismatch),
    }
    match claims.get("aud") {
        Some(ClaimValue::Str(s)) if s.expose() == policy.audience.0 => {}
        Some(ClaimValue::StrArray(v)) if v.iter().any(|a| a.expose() == policy.audience.0) => {}
        Some(ClaimValue::Str(_) | ClaimValue::StrArray(_)) => return Err(Rejection::AudMismatch),
        _ => return Err(Rejection::Malformed),
    }
    if kind == TokenKind::Id {
        check_sole_audience(&claims, &policy.audience.0)?;
    }
    match claims.get("exp") {
        Some(ClaimValue::Int(exp)) if *exp > now => {}
        Some(ClaimValue::Int(_)) => return Err(Rejection::Expired),
        _ => return Err(Rejection::Malformed),
    }
    match claims.get("nbf") {
        None => {}
        Some(ClaimValue::Int(nbf)) if *nbf <= now => {}
        Some(ClaimValue::Int(_)) => return Err(Rejection::NotYetValid),
        Some(_) => return Err(Rejection::Malformed),
    }
    // `iat` は整数、文字列のクレームは空でない文字列に限る（クレームの形。あるものだけ見る）。
    let Some(ClaimValue::Int(iat)) = claims.get("iat") else {
        return Err(Rejection::Malformed);
    };
    if let PolicyKind::Id(tolerance) = policy.kind
        && iat.saturating_sub(now) > tolerance.0
    {
        return Err(Rejection::IssuedInFuture);
    }
    for name in ["sub", "sid", "jti", "client_id", "scope"] {
        match claims.get(name) {
            Some(ClaimValue::Str(s)) if !s.expose().is_empty() => {}
            Some(_) => return Err(Rejection::Malformed),
            None => {}
        }
    }
    if kind == TokenKind::Logout {
        // Back-Channel Logout 1.0 の 2.4: `sub` か `sid` の少なくとも 1 つが要る。
        if claims.get("sub").is_none() && claims.get("sid").is_none() {
            return Err(Rejection::MissingClaim);
        }
        match claims.get("events") {
            Some(ClaimValue::Object(keys))
                if keys.iter().any(|k| k.expose() == BACKCHANNEL_LOGOUT_EVENT) => {}
            Some(ClaimValue::Object(_)) => return Err(Rejection::MissingClaim),
            _ => return Err(Rejection::Malformed),
        }
    }
    Ok(AcceptedClaims { claims })
}

/// ID トークンの `aud` と `azp`。`aud` に `client_id` が含まれることは呼び出し元が確かめる。
/// - `aud`: `client_id` 以外の要素があれば拒否
/// - `azp`: あれば `client_id` と完全一致。`aud` が複数要素なら必須
fn check_sole_audience(claims: &ClaimSet, client_id: &str) -> Result<(), Rejection> {
    let multiple = match claims.get("aud") {
        Some(ClaimValue::StrArray(v)) => {
            if v.iter().any(|a| a.expose() != client_id) {
                return Err(Rejection::AudMismatch);
            }
            v.len() > 1
        }
        _ => false,
    };
    match claims.get("azp") {
        Some(ClaimValue::Str(s)) if s.expose() == client_id => Ok(()),
        None if !multiple => Ok(()),
        _ => Err(Rejection::AudMismatch),
    }
}
