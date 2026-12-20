//! デバイス認可の開始の入口と入力の検査（`DGRT-30`。誤りの形の全体は `DGRT-39`。TASK-411 1/8）。
//!
//! 名前・置き場は仮称で人の確認待ち（ACPT-7）。置き場は `LIB-15` の判定まで core の crate 内
//! （`D-2026-12-03-20` の (4)(c)(ii)）。
//! 本体は HTTP を受けない（`LIB-1`）。組込み先が渡す Content-Type の値と生の本文を読み、受け付けるか
//! `invalid_request` かを返す。状態コード・JSON 本文・`no-store` の出力は組込み先が行う。
//! `DeviceRequestStore::start_device_request` を呼んでよいのは、`check_start_request` が `Ok` を返した後だけ。
//! この関数は store を取らない同期の純関数で、拒否された要求から要求が作られる経路は無い。

mod form;

use std::collections::BTreeMap;
use std::fmt;

use fandhe_auth_secret::SecretString;
use form::{FormDefect, parse_form};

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

/// 開始の要求の拒否。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StartRejection {
    /// 400 の `invalid_request`。
    InvalidRequest(StartRequestDefect),
}

impl StartRejection {
    /// `error` の値。網羅の match で、腕を足すときに対応付けを決めさせる。
    #[must_use]
    pub(crate) const fn oauth_error(self) -> &'static str {
        match self {
            StartRejection::InvalidRequest(_) => "invalid_request",
        }
    }

    /// HTTP の状態コード。
    #[must_use]
    pub(crate) const fn status(self) -> u16 {
        match self {
            StartRejection::InvalidRequest(_) => 400,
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

#[cfg(test)]
mod tests;
