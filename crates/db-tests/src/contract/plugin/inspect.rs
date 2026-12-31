//! 秘密値の型の中身を読む箇所。読むのは用途が 1 つに決まった関数だけで、生の値を返す関数は置かない
//! （内側の受け渡しは秘密値の型のまま。`SECR-16`）。この module の外へは比較・包含・件数・照合の結果と、
//! 秘密値の型だけを返す。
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

/// `%XX` と `+` を戻す。崩れた `%` はそのまま残す。
fn decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = |at: usize| bytes.get(at).and_then(|b| char::from(*b).to_digit(16));
        match bytes[i] {
            b'%' => {
                if let (Some(high), Some(low)) = (hex(i + 1), hex(i + 2)) {
                    out.push(u8::try_from(high * 16 + low).unwrap_or(b'?'));
                    i += 3;
                    continue;
                }
                out.push(b'%');
            }
            b'+' => out.push(b' '),
            other => out.push(other),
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

/// 公開の値（引数の名前に対する期待値など）を、比較の関数に渡す型にする。
fn plain(value: &str) -> SecretString {
    SecretString::new(value)
}

/// `part` に `value` があるか。値どうしの突き合わせはこの関数だけで行う。
pub(crate) fn contains(part: &SecretString, value: &SecretString) -> bool {
    part.expose().contains(value.expose())
}

/// 同じ値か（互いに含む）。
pub(crate) fn same(a: &SecretString, b: &SecretString) -> bool {
    contains(a, b) && contains(b, a)
}

/// URL の復号（[`decode`]）をした値。
fn decoded(value: &SecretString) -> SecretString {
    SecretString::new(decode(value.expose()))
}

/// Basic 認証の値なら、復号した値。
fn basic_decoded(value: &SecretString) -> Option<SecretString> {
    let encoded = value.expose().strip_prefix("Basic ")?;
    Some(SecretString::new(decode(&unbase64(encoded))))
}

/// URL を、クエリの前と後ろに分ける。
fn split_url(url: &SecretString) -> (SecretString, SecretString) {
    let raw = url.expose();
    let (base, query) = raw.split_once('?').unwrap_or((raw, ""));
    (plain(base), plain(query))
}

/// 引数の名前として `String` で持ってよい形か（英数字と `_`・`.`・`-` の 64 文字以内）。
fn is_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// `application/x-www-form-urlencoded` の組。`=` があり、名前が [`is_name`] の形の組だけ名前を持つ。
/// ほかの組（`=` の無い本文など）は名前を空にして、組の全体を秘密値の型の値に入れる。
fn pairs(form: &SecretString) -> Vec<(String, SecretString)> {
    form.expose()
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let named = p.split_once('=').map(|(n, v)| (decode(n), v));
            match named {
                Some((name, value)) if is_name(&name) => (name, SecretString::new(decode(value))),
                _ => (String::new(), SecretString::new(decode(p))),
            }
        })
        .collect()
}

fn query(url: &SecretString) -> Vec<(String, SecretString)> {
    pairs(&split_url(url).1)
}

/// 組が `name` のものか。名前を持たない組は、組の全体が `name` なら数える（値の無い引数を見落とさない）。
fn is_for((found, value): &(String, SecretString), name: &str) -> bool {
    if found.is_empty() {
        same(value, &plain(name))
    } else {
        found == name
    }
}

/// `name` がちょうど 1 件で、値が `value`。
fn only(found: &[(String, SecretString)], name: &str, value: &SecretString) -> bool {
    let mut values = found.iter().filter(|p| is_for(p, name));
    values
        .next()
        .is_some_and(|(n, v)| !n.is_empty() && same(v, value))
        && values.next().is_none()
}

/// `begin` が返す URL の宛先が接続の認可の口（https）で、引数がそれぞれ 1 件で一致し、認可要求を
/// 差し替える引数が無いか（`PLG-5`〜`PLG-7`）。
pub(super) fn begin_url(
    flow: &PluginFlow,
    url: &SecretString,
    with_nonce: bool,
) -> Result<(), String> {
    let (base, rest) = split_url(url);
    if !same(&base, &plain(flow.authorization_endpoint())) || contains(&rest, &plain("#")) {
        return Err("authorization endpoint differs".into());
    }
    let found = query(url);
    let mut expected = vec![
        ("response_type", plain("code")),
        ("client_id", plain(flow.client_id())),
        ("redirect_uri", plain(flow.redirect_uri())),
        ("state", flow.state().clone()),
        ("code_challenge", flow.code_challenge().clone()),
        ("code_challenge_method", plain("S256")),
    ];
    if with_nonce {
        expected.push(("nonce", flow.nonce().clone()));
    }
    for (name, value) in expected {
        if !only(&found, name, &value) {
            return Err(format!("authorization request parameter differs: {name}"));
        }
    }
    // OIDC の認可要求は `scope` の値の一覧に `openid` が要る。
    if with_nonce && !lists(&found, "scope", "openid") {
        return Err("authorization request parameter differs: scope".into());
    }
    for name in ["request", "request_uri", "response_mode"] {
        let refused = found.iter().filter(|p| is_for(p, name)).any(|(n, v)| {
            let allowed = !n.is_empty()
                && name == "response_mode"
                && (same(v, &plain("query")) || same(v, &plain("form_post")));
            !allowed
        });
        if refused {
            return Err(format!(
                "authorization request parameter is not allowed: {name}"
            ));
        }
    }
    Ok(())
}

/// 空白で区切った値の一覧に `word` がある。
fn has_word(value: &SecretString, word: &str) -> bool {
    value.expose().split_whitespace().any(|w| w == word)
}

/// 数字だけの値なら、その数。
fn number(value: &SecretString) -> Option<u64> {
    let value = value.expose();
    value
        .bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| value.parse().ok())
        .flatten()
}

/// `name` がちょうど 1 件で、空白で区切った値の一覧に `word` がある。
fn lists(found: &[(String, SecretString)], name: &str, word: &str) -> bool {
    let mut values = found.iter().filter(|p| is_for(p, name));
    values
        .next()
        .is_some_and(|(n, v)| !n.is_empty() && has_word(v, word))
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
    let age = |found: &[(String, SecretString)]| {
        let mut ages = found.iter().filter(|p| is_for(p, "max_age"));
        match (ages.next(), ages.next()) {
            (Some((_, v)), None) => number(v),
            _ => None,
        }
    };
    let before = query(plain);
    let had = before.iter().any(|p| is_for(p, "max_age"));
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

/// 本文に `grant_type` を持つ要求。
fn is_token_request(request: &OutboundRequest) -> bool {
    request
        .body()
        .is_some_and(|body| pairs(body).iter().any(|p| is_for(p, "grant_type")))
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
    let body = request.body().map_or_else(Vec::new, pairs);
    for (name, value) in [
        ("grant_type", plain("authorization_code")),
        ("code", flow.code().clone()),
        ("redirect_uri", plain(flow.redirect_uri())),
        ("code_verifier", flow.code_verifier().clone()),
    ] {
        if !only(&body, name, &value) {
            return Err(format!("token request parameter differs: {name}"));
        }
    }
    // `client_id` は認証の方式で省けるので、載せるなら一致を求める。
    if body.iter().any(|p| is_for(p, "client_id"))
        && !only(&body, "client_id", &plain(flow.client_id()))
    {
        return Err("token request parameter differs: client_id".into());
    }
    Ok(())
}

/// `part` を照らす形。そのまま・URL の復号・Basic 認証の復号（同じになる復号は省く）。
fn forms(part: SecretString) -> Vec<SecretString> {
    let url = decoded(&part);
    let basic = basic_decoded(&part);
    let mut forms = vec![part];
    if !same(&forms[0], &url) {
        forms.push(url);
    }
    forms.extend(basic);
    forms
}

/// 要求の URL・ヘッダ・本文の全部の [`forms`]。復号は重いので、照らす値ごとにせず要求に 1 回だけ作る。
fn request_forms(request: &OutboundRequest) -> Vec<SecretString> {
    let headers = request.headers().iter();
    std::iter::once(plain(request.url()))
        .chain(headers.flat_map(|(name, header)| [plain(name), header.clone()]))
        .chain(request.body().cloned())
        .flat_map(forms)
        .collect()
}

/// どれかの形に `value` があるか。
fn holds(forms: &[SecretString], value: &SecretString) -> bool {
    forms.iter().any(|form| contains(form, value))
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
    let carried = |r| {
        contains(
            &fingerprint(&[plugin.encode(r, answer)]),
            answer.access_token(),
        )
    };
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
fn marks(flow: &PluginFlow, other: &PluginFlow) -> Vec<SecretString> {
    let mut marks = vec![
        other.access_token.clone(),
        other.code().clone(),
        other.code_verifier().clone(),
        other.code_challenge().clone(),
        other.state().clone(),
        other.nonce().clone(),
    ];
    if other.n != flow.n {
        marks.extend([
            other.secrets().client_secret().clone(),
            plain(other.client_id()),
            plain(other.issuer()),
            plain(other.redirect_uri()),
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
    let url = decoded(url);
    let secrets = [
        flow.secrets().client_secret(),
        flow.code(),
        flow.code_verifier(),
    ];
    if others
        .iter()
        .any(|o| marks(flow, o).iter().any(|m| contains(&url, m)))
    {
        return Err(CROSSED.into());
    }
    if secrets.iter().any(|s| contains(&url, s)) {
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
    let secret = flow.secrets().client_secret();
    let grant = [flow.code(), flow.code_verifier()];
    let session = [flow.state(), flow.nonce()];
    let displayed: Vec<_> = std::iter::once(plain(shown))
        .chain(requests.iter().map(|r| SecretString::new(format!("{r:?}"))))
        .collect();
    let token_value = &flow.access_token;
    let all = [
        secret,
        grant[0],
        grant[1],
        session[0],
        session[1],
        token_value,
    ];
    if displayed.iter().any(|d| all.iter().any(|s| contains(d, s))) {
        return Err(SHOWN.into());
    }
    if let Some(old) = &flow.retired_secret
        && requests.iter().any(|r| holds(&request_forms(r), old))
    {
        return Err("sends a rotated client secret".into());
    }
    let foreign: Vec<_> = others.iter().flat_map(|o| marks(flow, o)).collect();
    for request in requests {
        let sent = request_forms(request);
        if foreign.iter().any(|m| holds(&sent, m)) {
            return Err(CROSSED.into());
        }
        let target = forms(plain(request.url()));
        if all.iter().any(|s| holds(&target, s)) {
            return Err("a secret is in a request URL".into());
        }
        if session.iter().any(|s| holds(&sent, s)) {
            return Err("state or nonce goes to the identity provider".into());
        }
        let token = request.url() == to.token;
        let issued_to = to.issued_to.as_deref() == Some(request.url());
        if is_token_request(request) && !token {
            return Err("token request goes to another destination".into());
        }
        let leaks = (!token && grant.iter().any(|s| holds(&sent, s)))
            || (!token && !issued_to && holds(&sent, secret));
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
        SecretString::new(self.apply(expected.expose(), "-x"))
    }
}

/// 応答の本文のバイト数。
pub(super) fn body_len(response: &OutboundResponse) -> usize {
    response.body().expose().len()
}

/// 応答の状態コード・ヘッダ・本文を、順に 1 つの秘密値にする（比較にだけ使う）。
fn fingerprint(responses: &[OutboundResponse]) -> SecretString {
    let mut out = String::new();
    for response in responses {
        let headers: Vec<_> = response
            .headers()
            .iter()
            .map(|(name, value)| (name.as_str(), value.expose()))
            .collect();
        let body = response.body().expose();
        out.push_str(&format!("{}{headers:?}{body}", response.status()));
    }
    SecretString::new(out)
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
        let encode = |answer| fingerprint(&[plugin.encode(request, answer)]);
        let before = encode(good);
        // 応答が毎回違う作りでは、同じかどうかを比べられない。
        let stable = same(&before, &encode(good));
        let changed = !same(&before, &encode(rotated));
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
    let mut seen: Vec<SecretString> = Vec::new();
    for answer in answers {
        let responses: Vec<_> = requests.iter().map(|r| plugin.encode(r, answer)).collect();
        let encoded = fingerprint(&responses);
        if seen.iter().any(|s| same(s, &encoded)) {
            return Err(format!("encode does not distinguish {what}"));
        }
        seen.push(encoded);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        OutboundMethod, OutboundRequest, decode, forms, holds, is_for, pairs, plain, request_forms,
    };

    // `=` の無い本文は名前の `String` にならず、値の無い引数は名前として数える。
    #[test]
    fn a_body_without_a_pair_does_not_become_a_name() {
        let json = plain("{\"code\":\"marker\"}");
        let found = pairs(&json);
        assert_eq!(found.len(), 1);
        assert!(found[0].0.is_empty());
        let long = "x".repeat(65);
        let odd = plain(&format!("a b=1&{long}=1&=1"));
        assert!(pairs(&odd).iter().all(|(n, _)| n.is_empty()));
        let bare = pairs(&plain("grant_type&request%5Furi&ok=1"));
        assert!(is_for(&bare[0], "grant_type"));
        assert!(is_for(&bare[1], "request_uri"));
        assert!(is_for(&bare[2], "ok"));
        assert!(!is_for(&bare[2], "grant_type"));
    }

    // 値を隠せる 3 つの形（そのまま・URL の符号化・Basic 認証）のどれでも見つかり、別の値では見つからない。
    #[test]
    fn a_value_is_found_in_every_form_and_place() {
        let value = plain("ab/c=d");
        let get = |url: &str| OutboundRequest::new(OutboundMethod::Get, url);
        for part in [
            "x=ab/c=d",
            "x=ab%2Fc%3dd",
            // `id:ab/c=d` と、URL の符号化をした `id:ab%2Fc%3Dd`。
            "Basic aWQ6YWIvYz1k",
            "Basic aWQ6YWIlMkZjJTNEZA==",
        ] {
            for request in [
                get(part),
                get("u").with_header(part, plain("v")),
                get("u").with_header("h", plain(part)),
                get("u").with_body(plain(part)),
            ] {
                let sent = request_forms(&request);
                assert!(holds(&sent, &value), "{part}");
                assert!(!holds(&sent, &plain("ab/c=e")), "{part}");
            }
        }
        // `Basic ` で始まらない値は、Basic 認証としては戻さない。
        assert!(!holds(&forms(plain("aWQ6YWIvYz1k")), &value));
    }

    #[test]
    fn a_broken_percent_is_kept() {
        for (from, to) in [
            ("a%41+b", "aA b"),
            ("%4", "%4"),
            ("%", "%"),
            ("%zz%4", "%zz%4"),
            ("%%41", "%A"),
        ] {
            assert_eq!(decode(from), to);
        }
    }
}
