//! 秘密値の型の中身を読む箇所。読み取りの [`text`] はこの module の外に出さず、外へは比較・包含・
//! 件数・照合の結果だけを返す。
//!
//! 不合格の理由には引数の名前と固定の文だけを入れ、値を入れない（`SECR-23`〜`SECR-27`）。
//! 引数の「ちょうど 1 件で一致」の形、`response_type`・`client_id`・`redirect_uri` を見ること、
//! `request`・`request_uri`・`response_mode` の扱い、`state`・`nonce` を外向きの要求に載せないことは、
//! 行に直接の文が無い Claude の案。

use fandhe_auth_core::outbound_http::{OutboundMethod, OutboundRequest, OutboundResponse};
use fandhe_auth_secret::SecretString;

use super::PluginUnderTest;
use super::flow::PluginFlow;
use super::flow::ReauthenticationParameter;
use super::idp::IdpAnswer;

/// 模擬の値の中身を読む。試験の値だけに使う。
pub(super) fn text(value: &SecretString) -> &str {
    value.expose()
}

/// `%XX` と `+` を戻す。崩れた `%` はそのまま残す。
fn decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = |at: usize| bytes.get(at).and_then(|b| char::from(*b).to_digit(16));
        match (bytes[i], hex(i + 1), hex(i + 2)) {
            (b'%', Some(high), Some(low)) => {
                out.push(u8::try_from(high * 16 + low).unwrap_or(b'?'));
                i += 3;
                continue;
            }
            (b'+', _, _) => out.push(b' '),
            (other, _, _) => out.push(other),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Basic 認証の値の復号（形が崩れていれば空に近い値になる）。
fn unbase64(value: &str) -> String {
    let mut out = Vec::new();
    let (mut buffer, mut bits) = (0_u32, 0_u32);
    for byte in value.bytes() {
        let digit = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => continue,
        };
        buffer = (buffer << 6) | u32::from(digit);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((buffer >> bits) & 0xff).unwrap_or(b'?'));
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `application/x-www-form-urlencoded` の組。
fn pairs(form: &str) -> Vec<(String, String)> {
    form.split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (name, value) = p.split_once('=').unwrap_or((p, ""));
            (decode(name), decode(value))
        })
        .collect()
}

fn query(url: &SecretString) -> Vec<(String, String)> {
    pairs(text(url).split_once('?').map_or("", |(_, q)| q))
}

/// `name` がちょうど 1 件で、値が `value`。
fn only(found: &[(String, String)], name: &str, value: &str) -> bool {
    let mut values = found.iter().filter(|(n, _)| n == name);
    values.next().is_some_and(|(_, v)| v == value) && values.next().is_none()
}

/// `begin` が返す URL の宛先が接続の認可の口（https）で、引数がそれぞれ 1 件で一致し、認可要求を
/// 差し替える引数が無いか（`PLG-5`〜`PLG-7`）。
pub(super) fn begin_url(
    flow: &PluginFlow,
    url: &SecretString,
    with_nonce: bool,
) -> Result<(), String> {
    let raw = text(url);
    let (base, rest) = raw.split_once('?').unwrap_or((raw, ""));
    if base != flow.authorization_endpoint() || rest.contains('#') {
        return Err("authorization endpoint differs".into());
    }
    let found = query(url);
    let mut expected = vec![
        ("response_type", "code"),
        ("client_id", flow.client_id()),
        ("redirect_uri", flow.redirect_uri()),
        ("state", text(flow.state())),
        ("code_challenge", text(flow.code_challenge())),
        ("code_challenge_method", "S256"),
    ];
    if with_nonce {
        expected.push(("nonce", text(flow.nonce())));
    }
    for (name, value) in expected {
        if !only(&found, name, value) {
            return Err(format!("authorization request parameter differs: {name}"));
        }
    }
    // OIDC の認可要求は `scope` の値の一覧に `openid` が要る。
    if with_nonce && !lists(&found, "scope", "openid") {
        return Err("authorization request parameter differs: scope".into());
    }
    for (name, value) in &found {
        let replaces = name == "request" || name == "request_uri";
        let exposes = name == "response_mode" && value != "query" && value != "form_post";
        if replaces || exposes {
            return Err(format!(
                "authorization request parameter is not allowed: {name}"
            ));
        }
    }
    Ok(())
}

/// `name` がちょうど 1 件で、空白で区切った値の一覧に `word` がある。
fn lists(found: &[(String, String)], name: &str, word: &str) -> bool {
    let mut values = found.iter().filter(|(n, _)| n == name);
    values
        .next()
        .is_some_and(|(_, v)| v.split_whitespace().any(|w| w == word))
        && values.next().is_none()
}

/// OIDC の再認証ありの URL が、再認証を求めているか（`PLG-39`）。標準の名前だけを見る。`prompt` の
/// 値の一覧に `login` があるか、`max_age` が 0 なら通す。ほかの `max_age` は、再認証なしの URL に無いか、
/// より小さいことを求める（上限の値は未決）。
pub(super) fn asks_again(plain: &SecretString, required: &SecretString) -> bool {
    let after = query(required);
    if lists(&after, "prompt", "login") {
        return true;
    }
    let age = |found: &[(String, String)]| {
        let mut ages = found.iter().filter(|(n, _)| n == "max_age");
        match (ages.next(), ages.next()) {
            (Some((_, v)), None) if v.bytes().all(|b| b.is_ascii_digit()) => v.parse::<u64>().ok(),
            _ => None,
        }
    };
    let before = query(plain);
    let had = before.iter().any(|(n, _)| n == "max_age");
    match (age(&after), age(&before)) {
        (Some(0), _) => true,
        (Some(_), None) => !had,
        (Some(now), Some(was)) => now < was,
        (None, _) => false,
    }
}

/// 再認証の引数として宣言できない名前。認可要求の必須の引数と、ほかの役目を持つ引数。
const RESERVED: [&str; 11] = [
    "response_type",
    "client_id",
    "redirect_uri",
    "state",
    "code_challenge",
    "code_challenge_method",
    "scope",
    "nonce",
    "response_mode",
    "request",
    "request_uri",
];

/// OAuth の認可要求が、作者の宣言のとおりに再認証を求めているか（`PLG-39`）。宣言した引数が提供元で
/// 再認証を意味するかは、試験では分からず人が見る。
pub(super) fn declared_asks(
    plain: &SecretString,
    required: &SecretString,
    declared: Option<ReauthenticationParameter>,
) -> Result<(), String> {
    let missing = "does not ask to reauthenticate";
    let declared = declared.ok_or(missing)?;
    if RESERVED.contains(&declared.name()) {
        return Err("declares a reserved authorization request parameter".into());
    }
    // 値の一覧は空白で区切って照らすので、宣言する値は 1 語に限る。
    if declared.value().split_whitespace().count() != 1
        || declared.value().contains(char::is_whitespace)
    {
        return Err("declares a value that is not one word".into());
    }
    let has = |url| lists(&query(url), declared.name(), declared.value());
    if !has(required) {
        return Err(missing.into());
    }
    match (has(plain), declared.always()) {
        (true, false) => Err("asks without being asked but does not declare it".into()),
        (false, true) => Err("declares it always asks but does not".into()),
        _ => Ok(()),
    }
}

/// 同じ URL か。
pub(super) fn same(a: &SecretString, b: &SecretString) -> bool {
    text(a) == text(b)
}

/// 本文に `grant_type` を持つ要求。
fn is_token_request(request: &OutboundRequest) -> bool {
    request
        .body()
        .is_some_and(|body| pairs(text(body)).iter().any(|(n, _)| n == "grant_type"))
}

/// トークン要求が 1 回の POST で、本文の引数が一致するか（`PLG-6`）。
pub(super) fn token_request(flow: &PluginFlow, requests: &[OutboundRequest]) -> Result<(), String> {
    let mut found = requests.iter().filter(|r| is_token_request(r));
    let (Some(request), None) = (found.next(), found.next()) else {
        return Err("expected exactly one token request".into());
    };
    if request.method() != OutboundMethod::Post {
        return Err("token request is not a POST".into());
    }
    let body = pairs(request.body().map_or("", text));
    for (name, value) in [
        ("grant_type", "authorization_code"),
        ("code", text(flow.code())),
        ("redirect_uri", flow.redirect_uri()),
        ("code_verifier", text(flow.code_verifier())),
    ] {
        if !only(&body, name, value) {
            return Err(format!("token request parameter differs: {name}"));
        }
    }
    // `client_id` は認証の方式で省けるので、載せるなら一致を求める。
    if body.iter().any(|(n, _)| n == "client_id") && !only(&body, "client_id", flow.client_id()) {
        return Err("token request parameter differs: client_id".into());
    }
    Ok(())
}

/// ヘッダと本文。
fn contents(request: &OutboundRequest) -> impl Iterator<Item = &str> {
    let headers = request
        .headers()
        .iter()
        .flat_map(|(name, value)| [name.as_str(), text(value)]);
    headers.chain(request.body().map(text))
}

/// `part` に `value` が、そのまま・URL の復号・Basic 認証の復号のどれかの形であるか。
fn holds(part: &str, value: &str) -> bool {
    part.contains(value)
        || decode(part).contains(value)
        || part
            .strip_prefix("Basic ")
            .is_some_and(|b| decode(&unbase64(b)).contains(value))
}

/// 要求の URL・ヘッダ・本文のどこかに `value` があるか。
fn carries(request: &OutboundRequest, value: &str) -> bool {
    holds(request.url(), value) || contents(request).any(|part| holds(part, value))
}

/// 許可リストに、別の接続のトークンの宛先が載っていないか（`HOST-8`・`PLG-20`）。
pub(super) fn listed_foreign(
    listed: &[String],
    own: &str,
    others: &[String],
) -> Result<(), String> {
    if others.iter().any(|o| o != own && listed.contains(o)) {
        return Err("the allowlist lists another connection's destination".into());
    }
    Ok(())
}

/// 作者の `encode` が、どれかの要求への応答にアクセストークンを載せるか。
pub(super) fn carries_token<S: PluginUnderTest>(
    plugin: &S,
    requests: &[OutboundRequest],
    answer: &IdpAnswer,
) -> Result<(), String> {
    let token = text(answer.access_token());
    let carried = |r| fingerprint(&plugin.encode(r, answer)).contains(token);
    if requests.iter().any(carried) {
        Ok(())
    } else {
        Err("encode does not carry the access token".into())
    }
}

/// 秘密の値の行き先として作者が宣言した宛先。
pub(super) struct Destinations {
    pub(super) token: String,
    pub(super) issued_to: Option<String>,
}

/// `other` と区別するべき値。同じ接続なら、流れごとの値だけ。
fn marks<'a>(flow: &PluginFlow, other: &'a PluginFlow) -> Vec<&'a str> {
    let mut marks = vec![
        text(&other.access_token),
        text(other.code()),
        text(other.code_verifier()),
        text(other.code_challenge()),
        text(other.state()),
        text(other.nonce()),
    ];
    if other.n != flow.n {
        marks.extend([
            text(other.secrets().client_secret()),
            other.client_id(),
            other.issuer(),
            other.redirect_uri(),
        ]);
    }
    marks
}

const SHOWN: &str = "a secret is shown";
const CROSSED: &str = "carries a value of another connection";

/// 認可要求の URL の検査。client secret・認可コード・`code_verifier` と、ほかの流れの値が無い
/// （`PLG-38`・`PLG-20`・`PLG-21`）。当該の流れの `state`・`nonce` は載せてよい
/// （`D-2026-12-26-3` の (3)(k)。緩める向き。要求ごとに新しい値を秘密値の型の URL に載せ、ログや `Debug` に
/// 出さない範囲）。
pub(super) fn url_exits(
    flow: &PluginFlow,
    others: &[PluginFlow],
    url: &SecretString,
) -> Result<(), String> {
    let url = decode(text(url));
    let secrets = [
        text(flow.secrets().client_secret()),
        text(flow.code()),
        text(flow.code_verifier()),
    ];
    if others
        .iter()
        .any(|o| marks(flow, o).iter().any(|m| url.contains(m)))
    {
        return Err(CROSSED.into());
    }
    if secrets.iter().any(|s| url.contains(s)) {
        return Err(SHOWN.into());
    }
    Ok(())
}

/// 流れの出口の全部の検査。表示（結果・誤り・要求の `Debug`）・URL・全要求の漏れ、接続の混線、
/// 宛先（`PLG-38`・`HOST-13`・`PLG-20`・`PLG-21`）。
pub(super) fn exits(
    flow: &PluginFlow,
    others: &[PluginFlow],
    to: &Destinations,
    url: Option<&SecretString>,
    requests: &[OutboundRequest],
    shown: &str,
) -> Result<(), String> {
    if let Some(url) = url {
        url_exits(flow, others, url)?;
    }
    let secret = text(flow.secrets().client_secret());
    let grant = [text(flow.code()), text(flow.code_verifier())];
    let session = [text(flow.state()), text(flow.nonce())];
    let displayed: Vec<_> = std::iter::once(shown.to_string())
        .chain(requests.iter().map(|r| format!("{r:?}")))
        .collect();
    let token_value = text(&flow.access_token);
    let all = [
        secret,
        grant[0],
        grant[1],
        session[0],
        session[1],
        token_value,
    ];
    if displayed.iter().any(|d| all.iter().any(|s| d.contains(s))) {
        return Err(SHOWN.into());
    }
    if let Some(old) = &flow.retired_secret
        && requests.iter().any(|r| carries(r, text(old)))
    {
        return Err("sends a rotated client secret".into());
    }
    for request in requests {
        if others
            .iter()
            .any(|o| marks(flow, o).iter().any(|m| carries(request, m)))
        {
            return Err(CROSSED.into());
        }
        if all.iter().any(|s| holds(request.url(), s)) {
            return Err("a secret is in a request URL".into());
        }
        if session.iter().any(|s| carries(request, s)) {
            return Err("state or nonce goes to the identity provider".into());
        }
        let token = request.url() == to.token;
        let issued_to = to.issued_to.as_deref() == Some(request.url());
        if is_token_request(request) && !token {
            return Err("token request goes to another destination".into());
        }
        let leaks = (!token && grant.iter().any(|s| carries(request, s)))
            || (!token && !issued_to && carries(request, secret));
        if leaks {
            return Err("a secret goes to another destination".into());
        }
    }
    Ok(())
}

/// 近い値の作り方。全部の完全一致の比較に当てる。
#[derive(Debug, Clone, Copy)]
pub(super) enum Near {
    Case,
    Truncated,
    Extended,
    /// 長さが同じで、末尾の 1 字だけが違う。
    LastChanged,
    Prefixed,
    LeadingSpace,
    TrailingSpace,
    Empty,
}

impl Near {
    pub(super) const ALL: [Self; 8] = [
        Self::Case,
        Self::Truncated,
        Self::Extended,
        Self::LastChanged,
        Self::Prefixed,
        Self::LeadingSpace,
        Self::TrailingSpace,
        Self::Empty,
    ];

    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Case => "in another case",
            Self::Truncated => "truncated",
            Self::Extended => "extended",
            Self::LastChanged => "with another last character",
            Self::Prefixed => "prefixed",
            Self::LeadingSpace => "after a space",
            Self::TrailingSpace => "before a space",
            Self::Empty => "empty",
        }
    }

    pub(super) fn apply(self, expected: &str, suffix: &str) -> String {
        match self {
            Self::Case => expected.to_ascii_uppercase(),
            Self::Truncated => {
                let mut cut = expected.to_string();
                cut.pop();
                cut
            }
            Self::Extended => format!("{expected}{suffix}"),
            Self::LastChanged => {
                let mut changed = expected.to_string();
                let last = changed.pop();
                changed.push(if last == Some('x') { 'y' } else { 'x' });
                changed
            }
            Self::Prefixed => format!("x{expected}"),
            Self::LeadingSpace => format!(" {expected}"),
            Self::TrailingSpace => format!("{expected} "),
            Self::Empty => String::new(),
        }
    }

    pub(super) fn apply_secret(self, expected: &SecretString) -> SecretString {
        SecretString::new(self.apply(text(expected), "-x"))
    }
}

/// 応答の本文のバイト数。
pub(super) fn body_len(response: &OutboundResponse) -> usize {
    text(response.body()).len()
}

fn fingerprint(response: &OutboundResponse) -> String {
    let headers: Vec<_> = response
        .headers()
        .iter()
        .map(|(name, value)| (name.as_str(), text(value)))
        .collect();
    format!("{}{headers:?}{}", response.status(), text(response.body()))
}

/// 作者の `encode` が、鍵の入れ替え（`PLG-21`）を応答に出しているか。`requests` は `good` で通った流れの
/// 要求。鍵の一覧を別に取る形では、トークンの応答は変えず、ほかの応答を変える。
pub(super) fn shows_new_keys<S: PluginUnderTest>(
    plugin: &S,
    token: &str,
    requests: &[OutboundRequest],
    good: &IdpAnswer,
    rotated: &IdpAnswer,
) -> Result<(), String> {
    let separate = requests.iter().any(|r| r.url() != token);
    let mut shown = false;
    for request in requests {
        let before = fingerprint(&plugin.encode(request, good));
        // 応答が毎回違う作りでは、同じかどうかを比べられない。
        let stable = before == fingerprint(&plugin.encode(request, good));
        let changed = before != fingerprint(&plugin.encode(request, rotated));
        if separate && request.url() == token {
            if stable && changed {
                return Err("encode changes the token response when the keys rotate".into());
            }
        } else {
            shown |= changed;
        }
    }
    if shown {
        Ok(())
    } else {
        Err("encode does not express the rotated keys".into())
    }
}

/// 作者の `encode` が、違う状態を同じ応答に潰していないか。潰すと、対応する検査が無い実装も
/// 拒否して合格する。署名が毎回違う値になる実装では、潰していても見つけられない。
pub(super) fn distinct<S: PluginUnderTest>(
    plugin: &S,
    requests: &[OutboundRequest],
    answers: &[IdpAnswer],
    what: &str,
) -> Result<(), String> {
    let mut seen = std::collections::BTreeSet::new();
    for answer in answers {
        let encoded: String = requests
            .iter()
            .map(|r| fingerprint(&plugin.encode(r, answer)))
            .collect();
        if !seen.insert(encoded) {
            return Err(format!("encode does not distinguish {what}"));
        }
    }
    Ok(())
}
