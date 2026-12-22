//! 画面の応答に要るヘッダの一覧と、実際の応答ヘッダの検査。
//!
//! 一覧と検査は `SecurityHeaders` の同じ表を使う。付与の実行は組込み先で、本体は HTTP の型を受けない（`LIB-1`・`DPOL-1`）。
//! 根拠: `CSRF-29`・`CSRF-31`・`CSRF-32`・`UISF-36`（`Cache-Control`・`Vary` は扱わない）。

use super::{
    ContentSecurityPolicy, ContentTypeOptions, FrameOptions, ReferrerPolicy, SecurityHeaders,
};

/// 画面の応答に要るヘッダの種類。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ScreenHeader {
    /// `Content-Security-Policy`
    ContentSecurityPolicy,
    /// `X-Frame-Options`
    FrameOptions,
    /// `X-Content-Type-Options`
    ContentTypeOptions,
    /// `Referrer-Policy`
    ReferrerPolicy,
}

impl ScreenHeader {
    /// ヘッダの名前。
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ContentSecurityPolicy => ContentSecurityPolicy::HEADER_NAME,
            Self::FrameOptions => FrameOptions::HEADER_NAME,
            Self::ContentTypeOptions => ContentTypeOptions::HEADER_NAME,
            Self::ReferrerPolicy => ReferrerPolicy::HEADER_NAME,
        }
    }
}

/// 応答ヘッダの規則の違反。受け取った名前・値は持たない（`Set-Cookie` などが混ざりうる。`SECR-23`）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum HeaderRuleError {
    /// 要るヘッダが無い。
    MissingHeader(ScreenHeader),
    /// 要るヘッダが 2 件以上ある（値が同じでも拒否する）。
    DuplicateHeader(ScreenHeader),
    /// 要るヘッダの値が要求値と違う。
    UnexpectedValue(ScreenHeader),
}

impl core::fmt::Display for HeaderRuleError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let (what, header) = match self {
            Self::MissingHeader(h) => ("required response header is missing", h),
            Self::DuplicateHeader(h) => ("response header is duplicated", h),
            Self::UnexpectedValue(h) => ("response header has an unexpected value", h),
        };
        write!(f, "{what}: {}", header.name())
    }
}

impl std::error::Error for HeaderRuleError {}

impl SecurityHeaders {
    /// 応答に要るヘッダと値の組を、CSP・フレーム・補助の順に返す。
    #[must_use]
    pub fn required_headers(&self) -> Vec<(ScreenHeader, String)> {
        vec![
            (ScreenHeader::ContentSecurityPolicy, self.csp.header_value()),
            (
                ScreenHeader::FrameOptions,
                self.frame_options.value().to_owned(),
            ),
            (
                ScreenHeader::ContentTypeOptions,
                self.content_type_options.value().to_owned(),
            ),
            (
                ScreenHeader::ReferrerPolicy,
                self.referrer_policy.value().to_owned(),
            ),
        ]
    }

    /// 応答の全ヘッダ（名前と値）が要求値を満たすか検査する。
    ///
    /// - 名前は ASCII の大文字小文字を区別せず、値は `required_headers` と完全一致で比べる
    ///   （CSP の値はこの値の指令の並び順にも依る）。
    /// - 要るヘッダ以外は無視する。
    /// - 対象外: `Cache-Control`・`Vary`（`CSRF-24`・`UISF-36`）、HSTS（`CSRF-53`）と CORS の非サポート（`CSRF-54`。どちらも `TASK-813`）、
    ///   承認画面のスクリプト 0 個。`Ok` はこれらを満たすことを意味しない。
    ///
    /// # Errors
    ///
    /// `required_headers` の順に調べ、最初の欠け・重複・値の違いを返す。
    pub fn check_response(&self, observed: &[(&str, &str)]) -> Result<(), HeaderRuleError> {
        for (header, want) in self.required_headers() {
            let mut values = observed
                .iter()
                .filter(|(name, _)| name.eq_ignore_ascii_case(header.name()))
                .map(|(_, value)| *value);
            let Some(value) = values.next() else {
                return Err(HeaderRuleError::MissingHeader(header));
            };
            if values.next().is_some() {
                return Err(HeaderRuleError::DuplicateHeader(header));
            }
            if value != want {
                return Err(HeaderRuleError::UnexpectedValue(header));
            }
        }
        Ok(())
    }
}
