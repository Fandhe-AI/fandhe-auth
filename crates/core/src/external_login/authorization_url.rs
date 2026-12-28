//! 外部ログインの Plugin が作った認可要求の URL を、本体が照合する（`D-2026-12-27-1` の (3)(g)(c)。`PLG-6`・`PLG-7`）。
//!
//! 役割: [`check_authorization_url`] が、宛先と引数が今回の要求の期待値に合うときだけ [`VerifiedAuthorizationUrl`] を返す。
//! 合わなければ拒否する（fail-closed）。緩める引数・設定・feature は置かない（`PLG-43`・`DPOL-30`〜`DPOL-32`）。
//! URL は `state`・`nonce` を含むので秘密値として扱い、誤り・`Debug` に値を出さない（`D-2026-12-24-7` の (3)(d)・`SECR-11`）。
//!
//! 照合の規則・名前の表・上限の値は利用者の決定（2026-12-28。spec への記録は未了）。名前と口の形は人の確認待ち
//! （`docs/records/` の TASK-739 の URL の照合の記録）。
//! 開始の処理への結線はまだ無い（#7788）。この module があることは `PLG-5`〜`PLG-7` を満たしたことを意味しない（`ACPT-7`）。
//! 秘密値の取り出しは既存の口の直接の呼び出しで、平文を返すこの module の関数も `expose` で始まる名前にする
//! （呼び出しが `SECR-16` の一覧に全部数えられるように）。呼び出しを足す・用途を変えるときは利用者本人の承認を取り直す。

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "crate-private until the begin step wires the plugin authorization URL (#7788); only tests call this yet"
    )
)]

use core::fmt;

use fandhe_auth_secret::SecretString;
use subtle::ConstantTimeEq;

use super::nonce::IssuedNonce;
use super::pkce::{CodeChallenge, check_authorization_pkce};
use super::{BeginOutcome, StateToken};
use crate::url_syntax;

/// URL 全体のバイト数の上限。web サーバーの要求行の既定の上限として一般に使われる 8 KiB に合わせた値。
pub(crate) const MAX_URL_BYTES: usize = 8192;

/// クエリの要素（`&` で区切った数）の上限。標準の認可要求の引数に提供元固有の引数を足しても届かない数。
pub(crate) const MAX_QUERY_PARAMS: usize = 64;

/// あれば拒否する名前。
const REJECTED_NAMES: [&str; 14] = [
    "request",
    "request_uri",
    "code_verifier",
    "client_secret",
    "login_hint",
    "id_token_hint",
    "client_assertion",
    "client_assertion_type",
    "access_token",
    "refresh_token",
    "id_token",
    "code",
    "registration",
    "authorization_details",
];

/// 値を照合する名前。[`REJECTED_NAMES`] と合わせて、紛らわしい名前（[`looks_like`]）を拒否する。
const CHECKED_NAMES: [&str; 8] = [
    "response_type",
    "client_id",
    "redirect_uri",
    "state",
    "nonce",
    "code_challenge",
    "code_challenge_method",
    "response_mode",
];

/// 照合の期待値。欄は非公開で、作るのは [`Self::new`] だけ。秘密値を借りるので `Debug` は持たない。
pub(crate) struct ExpectedAuthorizationRequest<'a> {
    authorization_endpoint: &'a str,
    client_id: &'a str,
    redirect_uri: &'a str,
    state: &'a StateToken,
    /// `Some` は必須で完全一致（OIDC）。`None` は URL にあれば拒否する（OAuth 2.0）。
    nonce: Option<&'a IssuedNonce>,
    code_challenge: &'a CodeChallenge,
}

impl<'a> ExpectedAuthorizationRequest<'a> {
    /// `state`・`nonce`・`code_challenge` は、同じ開始の結果から取る。方式による `nonce` の有無も開始の結果に従う。
    ///
    /// - 前提: 宛先・`client_id`・`redirect_uri` は、`outcome` が固定した接続の登録値。3 つは同じ型で、取り違えは型で止まらない。
    /// - 結線（#7788）では、呼び出し元を `ValidConnection` と `BeginOutcome` から組む 1 箇所に限る。
    ///   `ValidConnection` は今は `redirect_uri`（OIDC は認可の宛先も）を持たないので、値で受ける。
    pub(crate) fn new(
        authorization_endpoint: &'a str,
        client_id: &'a str,
        redirect_uri: &'a str,
        outcome: &'a BeginOutcome,
    ) -> Self {
        Self {
            authorization_endpoint,
            client_id,
            redirect_uri,
            state: outcome.state(),
            nonce: outcome.nonce(),
            code_challenge: outcome.code_challenge(),
        }
    }
}

/// 照合を通った認可要求の URL。作れるのは [`check_authorization_url`] だけ。
/// `Debug` は固定の文字列で、`Clone`・`Display`・`PartialEq`・`Default` は実装しない（`SECR-11`・`SECR-12`）。
pub(crate) struct VerifiedAuthorizationUrl {
    value: SecretString,
}

impl VerifiedAuthorizationUrl {
    /// 秘密値の型のまま取り出す（`D-2026-12-24-7` の (3)(d)）。
    pub(crate) fn into_secret(self) -> SecretString {
        self.value
    }
}

impl fmt::Debug for VerifiedAuthorizationUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VerifiedAuthorizationUrl(<redacted>)")
    }
}

/// 拒否の内部の分類。値を運ばない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AuthorizationUrlRejectReason {
    /// 期待値の側が使えない（登録の宛先の形が悪い・空の値）。
    ExpectationInvalid,
    TooLong,
    TooManyParams,
    /// 使えない文字・フラグメントがある。
    ForbiddenCharacter,
    EndpointMismatch,
    /// `%` の壊れた形・UTF-8 でない・制御文字。
    Malformed,
    /// 名前が空か、使えない文字を含む。
    InvalidName,
    DuplicatedName,
    LookalikeName,
    RejectedName,
    /// 必須の引数の欠け・値の違い。
    ParameterMismatch,
    ResponseModeNotAllowed,
    UnexpectedNonce,
    /// `code_challenge`・`code_challenge_method` の拒否。
    Pkce,
}

/// 照合の拒否。`Display`・`Debug` は理由によらず固定で、値を含めない。`PartialEq` は実装しない。
#[derive(Clone, Copy)]
pub(crate) struct AuthorizationUrlRejected {
    reason: AuthorizationUrlRejectReason,
}

impl AuthorizationUrlRejected {
    pub(crate) fn reason(&self) -> AuthorizationUrlRejectReason {
        self.reason
    }
}

impl fmt::Display for AuthorizationUrlRejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("authorization url rejected")
    }
}

impl fmt::Debug for AuthorizationUrlRejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuthorizationUrlRejected")
    }
}

impl std::error::Error for AuthorizationUrlRejected {}

fn rejected(reason: AuthorizationUrlRejectReason) -> AuthorizationUrlRejected {
    AuthorizationUrlRejected { reason }
}

/// 一定時間の比較（`DPOL-47`。長さの違いは隠さない）。
fn same(a: &str, b: &str) -> bool {
    bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

/// 使える文字だけか。非 ASCII・空白・制御文字・`\` はここで落ちる。
fn chars_ok(s: &str) -> bool {
    s.bytes().all(url_syntax::char_ok)
}

/// クエリ・フラグメント・userinfo の無い `https` の URL の形。userinfo と空のホストは `host_ok`・`port_ok` で落ちる。
/// IPv6 リテラルと末尾のドットのホストは受けない。
fn endpoint_shape_ok(endpoint: &str) -> bool {
    let Some(rest) = endpoint.strip_prefix("https://") else {
        return false;
    };
    let (authority, _) = url_syntax::split_authority(rest);
    chars_ok(endpoint)
        && !endpoint.contains(['?', '#'])
        && url_syntax::percent_encoding_ok(endpoint)
        && url_syntax::split_host_port(authority).is_some_and(|(host, port)| {
            url_syntax::host_ok(host) && port.is_none_or(url_syntax::port_ok)
        })
}

/// クエリの要素。復号した写しは秘密値の型で持ち、破棄のときに消去する（`SECR-22` の最善努力）。
enum Component<'a> {
    Raw(&'a str),
    Decoded(SecretString),
}

impl Component<'_> {
    /// 平文を借りる。用途はこの module の中の照合だけで、誤り・記録へ出さない（`SECR-16`）。
    fn expose(&self) -> &str {
        match self {
            Self::Raw(raw) => raw,
            Self::Decoded(decoded) => decoded.expose(),
        }
    }
}

/// `application/x-www-form-urlencoded` の 1 要素を復号する。復号できない・制御文字を含むなら `None`。
/// 前提: `raw` は [`chars_ok`] を通っている。
fn decode_component(raw: &str) -> Option<Component<'_>> {
    if !raw.contains(['%', '+']) {
        return Some(Component::Raw(raw));
    }
    // 復号で長くならないので、再確保で写しを残さない。
    let mut out = Vec::with_capacity(raw.len());
    let mut bytes = raw.bytes();
    while let Some(b) = bytes.next() {
        match b {
            b'+' => out.push(b' '),
            b'%' => {
                let high = char::from(bytes.next()?).to_digit(16)?;
                let low = char::from(bytes.next()?).to_digit(16)?;
                out.push(u8::try_from(high * 16 + low).ok()?);
            }
            other => out.push(other),
        }
    }
    let decoded = Component::Decoded(SecretString::new(String::from_utf8(out).ok()?));
    (!decoded.expose().chars().any(char::is_control)).then_some(decoded)
}

/// 引数の名前に使える形（空でなく、英数字と `_`・`.`・`-`）。
fn name_ok(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// `name` が `known` そのものではないが、`.`・`-` を `_` にして小文字にすると `known` になる。
fn looks_like(name: &str, known: &str) -> bool {
    let folded = name.bytes().map(|b| match b {
        b'.' | b'-' => b'_',
        other => other.to_ascii_lowercase(),
    });
    name != known && folded.eq(known.bytes())
}

type Params<'a> = Vec<(Component<'a>, Component<'a>)>;

/// クエリを復号済みの名前と値の組にする。`;` と名前の検査（形・重複・紛らわしさ・拒否の表）もここで掛ける。
fn parse_query(query: &str) -> Result<Params<'_>, AuthorizationUrlRejected> {
    use AuthorizationUrlRejectReason as Reason;

    // `;` を区切りと読む受け手があるので、生の形は受けない。
    if query.contains(';') {
        return Err(rejected(Reason::ForbiddenCharacter));
    }
    if query.split('&').nth(MAX_QUERY_PARAMS).is_some() {
        return Err(rejected(Reason::TooManyParams));
    }
    let mut params = Params::new();
    for pair in query.split('&') {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        let (Some(name), Some(value)) = (decode_component(name), decode_component(value)) else {
            return Err(rejected(Reason::Malformed));
        };
        let text = name.expose();
        if !name_ok(text) {
            return Err(rejected(Reason::InvalidName));
        }
        if expose_value(&params, text).is_some() {
            return Err(rejected(Reason::DuplicatedName));
        }
        let mut known = CHECKED_NAMES.iter().chain(REJECTED_NAMES.iter());
        if known.any(|k| looks_like(text, k)) {
            return Err(rejected(Reason::LookalikeName));
        }
        if REJECTED_NAMES.contains(&text) {
            return Err(rejected(Reason::RejectedName));
        }
        params.push((name, value));
    }
    Ok(params)
}

/// 名前に当たる値の平文を借りる。用途は照合だけ（`SECR-16`）。
fn expose_value<'p>(params: &'p Params<'_>, name: &str) -> Option<&'p str> {
    params
        .iter()
        .find(|(n, _)| n.expose() == name)
        .map(|(_, v)| v.expose())
}

/// Plugin が作った認可要求の URL を照合する。通ったときだけ、照合した文字列そのものを包んで返す。
///
/// - 前提: `expected` は、この要求の開始の結果から作ったもの。
/// - 宛先はクエリより前の部分が登録値とバイト列で完全一致。登録値の形も確かめる。
/// - 名前は復号してから比べ、同じ名前は知らない引数でも 2 回目で拒否する。それ以外の知らない引数は通す。`scope` は見ない。
/// - エラー: 理由は crate 内の分類だけで、値を運ばない。
pub(crate) fn check_authorization_url(
    url: &SecretString,
    expected: &ExpectedAuthorizationRequest<'_>,
) -> Result<VerifiedAuthorizationUrl, AuthorizationUrlRejected> {
    use AuthorizationUrlRejectReason as Reason;

    let state = expected.state.expose();
    let nonce = expected.nonce.map(IssuedNonce::expose);
    if !endpoint_shape_ok(expected.authorization_endpoint)
        || expected.client_id.is_empty()
        || expected.redirect_uri.is_empty()
        || std::iter::once(state).chain(nonce).any(str::is_empty)
    {
        return Err(rejected(Reason::ExpectationInvalid));
    }
    let text = url.expose();
    if text.len() > MAX_URL_BYTES {
        return Err(rejected(Reason::TooLong));
    }
    if !chars_ok(text) || text.contains('#') {
        return Err(rejected(Reason::ForbiddenCharacter));
    }
    // 登録値は `?` を含まないので、最初の `?` より前の完全一致だけで形の規則も満たす。
    let (base, query) = text.split_once('?').unwrap_or((text, ""));
    if base.as_bytes() != expected.authorization_endpoint.as_bytes() {
        return Err(rejected(Reason::EndpointMismatch));
    }
    let params = parse_query(query)?;

    for (name, want) in [
        ("response_type", "code"),
        ("client_id", expected.client_id),
        ("redirect_uri", expected.redirect_uri),
        ("state", state),
    ] {
        if !expose_value(&params, name).is_some_and(|got| same(got, want)) {
            return Err(rejected(Reason::ParameterMismatch));
        }
    }
    match nonce {
        Some(want) => {
            if !expose_value(&params, "nonce").is_some_and(|got| same(got, want)) {
                return Err(rejected(Reason::ParameterMismatch));
            }
        }
        None => {
            if expose_value(&params, "nonce").is_some() {
                return Err(rejected(Reason::UnexpectedNonce));
            }
        }
    }
    if expose_value(&params, "response_mode").is_some_and(|m| m != "query" && m != "form_post") {
        return Err(rejected(Reason::ResponseModeNotAllowed));
    }
    // PKCE の照合へは、要る 2 つの名前の組だけを渡す。
    let pairs: Vec<(&str, &str)> = params
        .iter()
        .map(|(n, v)| (n.expose(), v.expose()))
        .filter(|(n, _)| matches!(*n, "code_challenge" | "code_challenge_method"))
        .collect();
    check_authorization_pkce(&pairs, expected.code_challenge)
        .map_err(|_| rejected(Reason::Pkce))?;

    Ok(VerifiedAuthorizationUrl { value: url.clone() })
}
