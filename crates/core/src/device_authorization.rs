//! デバイス認可の開始の入口と入力の検査（`DGRT-30`。誤りの形の全体は `DGRT-39`。TASK-411 1/8）。
//!
//! 名前・置き場は仮称で人の確認待ち（ACPT-7）。置き場は `LIB-15` の判定まで core の crate 内
//! （`D-2026-12-03-20` の (4)(c)(ii)）。
//! 本体は HTTP を受けない（`LIB-1`）。組込み先が渡す Content-Type の値と生の本文を読み、受け付けるか
//! `invalid_request` かを返す。状態コード・JSON 本文・ヘッダの出力は組込み先が行う。
//! `DeviceRequestStore::start_device_request` を呼んでよいのは、`check_start_request`・`check_start_client`
//! （未知のクライアント・クライアント認証の拒否。`DGRT-31`・TASK-411 2/8）・`check_start_scope`
//! （許可していない scope の拒否。`DGRT-32`・TASK-411 3/8）の 3 つが全て `Ok` を返した後だけ。
//! どれも store を取らない同期の純関数で、拒否された要求から要求が作られる経路は無い。
//! 評価順は入口（`invalid_request`）、クライアント（`invalid_client`）、scope（`invalid_scope`）の順。
//! この順は仮置きで人の確認待ち（PoC は `Authorization` ヘッダを重複の検査より先に見ていた）。
//! 検査を通った `StartScoped` から成功応答の 5 項目（`StartSuccess`。`DGRT-1`・`DGRT-2`。TASK-411 4/8）を作る。
//! 成功応答の `no-store` の要求値は `StartSuccess::headers()` が持つ（`DGRT-22`。5/8）。誤りの応答の `no-store` はまだ持たない（`DGRT-39`）。
//! 記録する scope は `record::record_start_scope` が決める（`DGRT-3`。〔提案〕。6/8）。
//! `verification_uri` は `crate::issuer::Issuer` から `<issuer>/device` の形で組み立てる（`DGRT-1`・`DGRT-2`。7/8）。
//! 期限・間隔・コードの長さの値は `TASK-417` が宣言する（`DGRT-21`）。成功と 3 種類の誤りの通しの試験は `shape_tests`（8/8）。
//! JSON の文字列化・ヘッダの出力・DB への保存は組込み先と後の段が行う。

mod form;
pub(crate) mod record;
mod success;
pub(crate) mod user_code;
pub(crate) mod verification_uri;

use std::collections::BTreeMap;
use std::fmt;

use fandhe_auth_secret::SecretString;
use form::{FormDefect, parse_form};

use crate::client_registry::{
    ClientRegistration, ClientType, LoadedRegistrations, ScopeRejection, check_registered,
};
use crate::db_contract::AuthCodeScope;

/// 拒否の内部の分類。入力の値を持たず、外へは `invalid_request` の 1 種類だけを出す。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StartRequestDefect {
    /// Content-Type が無い。
    ContentTypeMissing,
    /// Content-Type が form でない（JSON を含む）、または文字集合が UTF-8 でない。
    ContentTypeNotForm,
    /// 本文の構文の誤り（percent・UTF-8）。
    MalformedBody,
    /// decode 後の名前が重複している。
    DuplicateParameter,
    /// `client_id` が無い、または空。
    ClientIdMissing,
}

/// クライアントの拒否の内部の分類。値を持たず、外へは `invalid_client` の 1 種類だけを出す（列挙の手掛かりを与えない）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StartClientDefect {
    /// 登録に無い `client_id`。
    UnknownClient,
    /// confidential のクライアント。開始はクライアント認証を実装しないため認証の失敗として扱う（〔提案〕。人の確認待ち）。
    NotPublicClient,
    /// 公開クライアントに資格情報が付いている。
    CredentialsPresented,
}

/// scope の拒否の内部の分類。値を持たず、外へは `invalid_scope` の 1 種類だけを出す。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StartScopeDefect {
    /// RFC 6749 3.3 の形でない（空のトークン・`0x20` 以外の空白・範囲外の文字）。
    Malformed,
    /// `scope` が明示されたが空（〔提案〕安全側の拒否。省略と読むと既定が付く。人の確認待ち）。
    EmptyRequest,
    /// 許可の集合（既定 ∪ 追加可能。`OCL-11`）の外を含む。
    NotRegistered,
}

/// 開始の要求の拒否。腕の名前は OAuth の `error` の値に合わせる。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::enum_variant_names)]
pub(crate) enum StartRejection {
    /// 400 の `invalid_request`。
    InvalidRequest(StartRequestDefect),
    /// 401 の `invalid_client`（`DGRT-31`・`DGRT-39`）。
    InvalidClient(StartClientDefect),
    /// 400 の `invalid_scope`（`DGRT-32`・`DGRT-39`）。
    InvalidScope(StartScopeDefect),
}

impl StartRejection {
    /// `error` の値。網羅の match で、腕を足すときに対応付けを決めさせる。
    #[must_use]
    pub(crate) const fn oauth_error(self) -> &'static str {
        match self {
            StartRejection::InvalidRequest(_) => "invalid_request",
            StartRejection::InvalidClient(_) => "invalid_client",
            StartRejection::InvalidScope(_) => "invalid_scope",
        }
    }

    /// HTTP の状態コード。
    #[must_use]
    pub(crate) const fn status(self) -> u16 {
        match self {
            StartRejection::InvalidRequest(_) | StartRejection::InvalidScope(_) => 400,
            StartRejection::InvalidClient(_) => 401,
        }
    }
}

/// 検査を通った開始の要求。`check_start_request` の `Ok` からしか作れない。
///
/// 引数の値には `client_secret` などの秘密値が入りうるため `SecretString` で持ち、取り出しは
/// `expose()` を通す（SECR-10・SECR-16）。`PartialEq`・`Eq` は導出しない。
#[derive(Clone)]
pub(crate) struct StartRequest {
    params: BTreeMap<String, SecretString>,
}

impl StartRequest {
    /// `client_id`（空でない。登録との照合は後の段）。
    #[must_use]
    pub(crate) fn client_id(&self) -> &str {
        self.params
            .get("client_id")
            .map_or("", SecretString::expose)
    }

    /// 名前で引数を引く（decode 済み）。秘密値を `&str` で返さず、取り出しは呼び出し側の
    /// `expose()` に限る（SECR-10・SECR-16）。
    #[must_use]
    pub(crate) fn param(&self, name: &str) -> Option<&SecretString> {
        self.params.get(name)
    }
}

// 値に秘密が入りうるため、入力に依存しない固定の文字列だけを出す（SECR-11）。
impl fmt::Debug for StartRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StartRequest").finish_non_exhaustive()
    }
}

const FORM_MEDIA_TYPE: &str = "application/x-www-form-urlencoded";

/// RFC 9110 5.6.2 の token（空でなく、tchar だけ）。
fn is_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// Content-Type の parameter 値。token か、対になった引用符で囲んだ値だけを受ける。
fn param_value(v: &str) -> Option<&str> {
    let v = v.trim();
    if let Some(inner) = v.strip_prefix('"') {
        let inner = inner.strip_suffix('"')?;
        return (!inner.contains(['"', '\\'])).then_some(inner);
    }
    is_token(v).then_some(v)
}

/// form の media type で、parameter が全て `name=value` の構文で、charset があれば UTF-8 のときだけ true。
/// 曖昧な形（`=` の無い parameter・空の parameter・片側だけの引用符）は拒否する。
fn form_content_type(value: &str) -> bool {
    let mut parts = value.split(';');
    let media = parts.next().unwrap_or("").trim();
    if !media.eq_ignore_ascii_case(FORM_MEDIA_TYPE) {
        return false;
    }
    parts.all(|p| {
        let Some((name, v)) = p.split_once('=') else {
            return false;
        };
        let name = name.trim();
        let Some(v) = param_value(v) else {
            return false;
        };
        is_token(name) && (!name.eq_ignore_ascii_case("charset") || v.eq_ignore_ascii_case("utf-8"))
    })
}

/// 開始の要求の入口。Content-Type の値と生の本文を検査する（DGRT-30）。
///
/// # Errors
/// form でない・本文の誤り・引数の重複・`client_id` の欠けは `invalid_request`。
pub(crate) fn check_start_request(
    content_type: Option<&str>,
    body: &[u8],
) -> Result<StartRequest, StartRejection> {
    let reject = |d| Err(StartRejection::InvalidRequest(d));
    match content_type {
        None => return reject(StartRequestDefect::ContentTypeMissing),
        Some(v) if !form_content_type(v) => return reject(StartRequestDefect::ContentTypeNotForm),
        Some(_) => {}
    }
    let params = match parse_form(body) {
        Ok(p) => p,
        Err(FormDefect::Malformed) => return reject(StartRequestDefect::MalformedBody),
        Err(FormDefect::Duplicate) => return reject(StartRequestDefect::DuplicateParameter),
    };
    // 値の無い引数は省いたものとして扱う（RFC 6749 3.2）。
    if params
        .get("client_id")
        .is_none_or(|v| v.expose().is_empty())
    {
        return reject(StartRequestDefect::ClientIdMissing);
    }
    Ok(StartRequest { params })
}

/// `Authorization` ヘッダの有無。値は本体に運ばない（秘密値の経路を増やさない）。
/// 空・不正な値でも `Present` として渡す。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AuthorizationHeader {
    Absent,
    Present,
}

/// クライアント認証の資格情報を運ぶ本文の引数名（`OCL-5`）。値は空でも提示として扱う。
const CLIENT_CREDENTIAL_PARAMS: [&str; 3] =
    ["client_secret", "client_assertion", "client_assertion_type"];

/// 検査を通った開始の要求と、その登録。`check_start_client` の `Ok` からしか作れない。
pub(crate) struct StartClient<'r> {
    request: StartRequest,
    registration: &'r ClientRegistration,
}

impl<'r> StartClient<'r> {
    #[must_use]
    pub(crate) fn request(&self) -> &StartRequest {
        &self.request
    }

    #[must_use]
    pub(crate) fn registration(&self) -> &'r ClientRegistration {
        self.registration
    }
}

// `client_id`・引数・登録の値を出さない固定の文字列（SECR-11）。
impl fmt::Debug for StartClient<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StartClient").finish_non_exhaustive()
    }
}

/// 未知のクライアントとクライアント認証を拒否する（`DGRT-31`・`OCL-5`）。
///
/// 評価順は未知、confidential、資格情報の提示。どれも外へは 401 の `invalid_client` の 1 種類。
/// 資格情報は名前の有無だけを見る。`client_id` と違い、値が空でも提示として拒否する（fail-closed）。
///
/// # Errors
/// 上のとおり `invalid_client`。
pub(crate) fn check_start_client<'r>(
    request: StartRequest,
    authorization: AuthorizationHeader,
    registrations: &'r LoadedRegistrations,
) -> Result<StartClient<'r>, StartRejection> {
    let reject = |d| Err(StartRejection::InvalidClient(d));
    let Some(registration) = registrations.get(request.client_id()) else {
        return reject(StartClientDefect::UnknownClient);
    };
    if registration.client_type() != ClientType::Public {
        return reject(StartClientDefect::NotPublicClient);
    }
    if authorization == AuthorizationHeader::Present
        || CLIENT_CREDENTIAL_PARAMS
            .iter()
            .any(|n| request.param(n).is_some())
    {
        return reject(StartClientDefect::CredentialsPresented);
    }
    Ok(StartClient {
        request,
        registration,
    })
}

/// 検査を通った開始の要求と、明示された scope。`check_start_scope` の `Ok` からしか作れない。
///
/// 省略時の既定と、明示のときに記録する集合は `record::record_start_scope` が決める（〔提案〕。人の確認待ち）。
pub(crate) struct StartScoped<'r> {
    client: StartClient<'r>,
    requested_scope: Option<AuthCodeScope>,
}

impl<'r> StartScoped<'r> {
    #[must_use]
    pub(crate) fn client(&self) -> &StartClient<'r> {
        &self.client
    }

    /// 明示された scope。`None` は省略。
    #[must_use]
    pub(crate) fn requested_scope(&self) -> Option<&AuthCodeScope> {
        self.requested_scope.as_ref()
    }
}

// scope・`client_id`・登録の値を出さない固定の文字列（SECR-11）。
impl fmt::Debug for StartScoped<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StartScoped").finish_non_exhaustive()
    }
}

/// RFC 6749 3.3 の scope-token の文字（`%x21`・`%x23-5B`・`%x5D-7E`）。
pub(crate) const fn is_scope_char(b: u8) -> bool {
    b == 0x21 || matches!(b, 0x23..=0x5B | 0x5D..=0x7E)
}

/// 許可していない scope を拒否する（`DGRT-32`・`OCL-11`）。
///
/// 区切りは `0x20` 1 文字だけ。許可の集合（登録の既定 ∪ 追加可能）の外を 1 つでも含めば全体を拒否し、
/// 大文字小文字・前後の空白は登録の値と完全一致で見る。省略は `Ok`（`requested_scope` は `None`）。
/// どれも外へは 400 の `invalid_scope` の 1 種類。値は `expose()` で読むだけで、誤りに出さない。
///
/// # Errors
/// 上のとおり `invalid_scope`。
pub(crate) fn check_start_scope(
    client: StartClient<'_>,
) -> Result<StartScoped<'_>, StartRejection> {
    let reject = |d| Err(StartRejection::InvalidScope(d));
    let Some(value) = client.request().param("scope") else {
        return Ok(StartScoped {
            client,
            requested_scope: None,
        });
    };
    let raw = value.expose();
    if raw.is_empty() {
        return reject(StartScopeDefect::EmptyRequest);
    }
    let tokens: Vec<String> = raw.split(' ').map(str::to_owned).collect();
    if tokens
        .iter()
        .any(|t| t.is_empty() || !t.bytes().all(is_scope_char))
    {
        return reject(StartScopeDefect::Malformed);
    }
    match check_registered(client.registration(), &tokens) {
        Ok(()) => {}
        Err(ScopeRejection::NotRegistered) => return reject(StartScopeDefect::NotRegistered),
        Err(ScopeRejection::EmptyRequest) => return reject(StartScopeDefect::EmptyRequest),
        Err(ScopeRejection::InvalidResult) => return reject(StartScopeDefect::Malformed),
    }
    let Some(scope) = AuthCodeScope::new(tokens) else {
        return reject(StartScopeDefect::Malformed);
    };
    Ok(StartScoped {
        client,
        requested_scope: Some(scope),
    })
}

#[cfg(test)]
mod client_tests;
#[cfg(test)]
mod scope_tests;
#[cfg(test)]
mod shape_tests;
#[cfg(test)]
mod tests;
