//! 方式ごとの検証済みの根拠（仮称 `VerifiedEvidence`。`PLG-43`）。Plugin が検証した応答から取る観測値で、照合前の値。
//!
//! 契約:
//! - 作る側は Plugin（各 `new` は [`VerificationScope`] を要る）、照合する側は本体（`external_login::evidence_match`）。
//! - 応答に無い値は無いまま持ち、埋めない。期限（`exp`・`iat` など）は Plugin が検証し、持たせない。
//! - `Debug` は値を出さない（`PLG-38`・`SECR-23`）。
//! - `nonce` は同じ ID トークンから観測した値を根拠に含め、本体が照らす（`PLG-43`・`PLG-7`）。
//! - 同一プロセスの Plugin が偽の観測値を作ることは防げない（`PLG-22`）。
//!
//! 状態: 名前・置き場は仮称で〔提案〕。照合済みの印と型を分けるのは spec の文を両立させる読みで、人の確認待ち。
//! この型があることは `PLG-43` を満たしたことを意味しない（`ACPT-7`）。

// 作る側の Plugin の trait がまだ無い（#7788）。照合は OIDC と OAuth 2.0 で、SAML は無い。
#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "no Plugin entry yet (#7788); only tests build these"
    )
)]

use core::fmt;
use std::sync::Arc;

use fandhe_auth_secret::SecretString;

use super::{EvidenceKind, VerificationScope};

/// 方式ごとの根拠。各 variant の中身は `new` でしか作れない。
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum VerifiedEvidence {
    Oidc(OidcEvidence),
    OAuth(OAuthEvidence),
    Saml(SamlEvidence),
}

impl VerifiedEvidence {
    /// 根拠の方式。
    pub(crate) fn kind(&self) -> EvidenceKind {
        match self {
            Self::Oidc(_) => EvidenceKind::Oidc,
            Self::OAuth(_) => EvidenceKind::OAuth,
            Self::Saml(_) => EvidenceKind::Saml,
        }
    }
}

/// ID トークンから観測した `nonce`（照合前の秘密値）。
/// `==` は同じ観測値の複製だけが真で、値は比べない（別に作った 2 つは同じ値でも等しくない）。
#[derive(Clone)]
struct ObservedNonce(Arc<SecretString>);

impl PartialEq for ObservedNonce {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for ObservedNonce {}

impl fmt::Debug for ObservedNonce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ObservedNonce(<redacted>)")
    }
}

/// OIDC の ID トークンから観測した値。
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct OidcEvidence {
    iss: Option<String>,
    /// 一覧が空なら欠落。要素の空文字は照合で不一致になる。
    aud: Vec<String>,
    azp: Option<String>,
    alg: Option<String>,
    nonce: Option<ObservedNonce>,
}

impl OidcEvidence {
    pub(crate) fn new(
        _scope: &VerificationScope,
        iss: Option<String>,
        aud: Vec<String>,
        azp: Option<String>,
        alg: Option<String>,
        nonce: Option<SecretString>,
    ) -> Self {
        let nonce = nonce.map(|value| ObservedNonce(Arc::new(value)));
        Self {
            iss,
            aud,
            azp,
            alg,
            nonce,
        }
    }

    /// 観測した `nonce`。本体の照合だけが使う。
    pub(crate) fn nonce(&self) -> Option<&SecretString> {
        self.nonce.as_ref().map(|observed| observed.0.as_ref())
    }

    pub(crate) fn iss(&self) -> Option<&str> {
        self.iss.as_deref()
    }

    pub(crate) fn aud(&self) -> &[String] {
        &self.aud
    }

    pub(crate) fn azp(&self) -> Option<&str> {
        self.azp.as_deref()
    }

    pub(crate) fn alg(&self) -> Option<&str> {
        self.alg.as_deref()
    }
}

/// OAuth 2.0 で観測した値（`D-2026-12-17-5` の (3)(b)）。
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct OAuthEvidence {
    /// アクセストークンの発行先。
    token_audience: Option<String>,
    /// userinfo の識別子。
    userinfo_subject: Option<String>,
}

impl OAuthEvidence {
    pub(crate) fn new(
        _scope: &VerificationScope,
        token_audience: Option<String>,
        userinfo_subject: Option<String>,
    ) -> Self {
        Self {
            token_audience,
            userinfo_subject,
        }
    }

    pub(crate) fn token_audience(&self) -> Option<&str> {
        self.token_audience.as_deref()
    }

    pub(crate) fn userinfo_subject(&self) -> Option<&str> {
        self.userinfo_subject.as_deref()
    }
}

/// SAML の Assertion から観測した値。期限は載せない（`D-2026-11-02-1`）。
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct SamlEvidence {
    in_response_to: Option<String>,
    audience: Option<String>,
    recipient: Option<String>,
    destination: Option<String>,
    /// 署名した要素の識別。
    signed_element: Option<String>,
}

impl SamlEvidence {
    pub(crate) fn new(
        _scope: &VerificationScope,
        in_response_to: Option<String>,
        audience: Option<String>,
        recipient: Option<String>,
        destination: Option<String>,
        signed_element: Option<String>,
    ) -> Self {
        Self {
            in_response_to,
            audience,
            recipient,
            destination,
            signed_element,
        }
    }
}

impl fmt::Debug for VerifiedEvidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VerifiedEvidence(<redacted>)")
    }
}

impl fmt::Debug for OidcEvidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OidcEvidence(<redacted>)")
    }
}

impl fmt::Debug for OAuthEvidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OAuthEvidence(<redacted>)")
    }
}

impl fmt::Debug for SamlEvidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SamlEvidence(<redacted>)")
    }
}
