//! 検証部の設定の型（SIGN-5 の前提・SIGN-6。TASK-353 の 1/8）。
//!
//! 役割: `fandhe-auth` 自身が JWT を検証するときの設定を、発行者ごとの登録の署名方式 1 つ・
//! 種別（`typ` の引き元）・期待する `iss`・`aud` として、全て必須の引数で受ける。
//! ヘッダの `alg` は信用しない。方式・`typ` をヘッダ・JWKS・discovery の文字列から作る・上書きする経路は型に置かない
//! （SIGN-6・RFC 8725 3.1。`Default`・`FromStr`・`Deserialize`・setter・検証を外す設定も置かない。DPOL-28）。
//! 範囲外: ヘッダの解析・後続の段で足す拒否の区分（`VerifyRejection` は足した分のみ）・`exp`・署名の口。
//! 許可リスト（`AlgAllowlist`）は設定の登録の方式 1 つだけを持ち、作る口は `VerifierConfig::allowlist` の 1 つ（TASK-353 の 2/8）。
//! TODO(#503): `none`・HS 系・`alg` 書き換えの拒否。
//! TODO(#505): `iss`・`aud`・期限切れ。TODO(#506): `exp` の境界。
//! 置き場と名前は提案で、人の確認待ち（`LIB-15`・`D-2026-12-03-20`）。この型があっても
//! SIGN-5・SIGN-6・SIGN-17 を満たしたことにはならない（ACPT-7）。

use core::fmt;

use crate::jws_issue::TokenKind;
use crate::signing_alg::SigningAlg;

/// 設定の入力を拒んだ区分。入力の値は運ばない。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum VerifierConfigRejected {
    /// `iss` が `https://` で始まらない・本体が空・ホストが空・末尾が `/`・`?`・`#`・`@` や空白・制御文字を含む（CLM-17）。
    IssuerInvalid,
    /// `aud` が空。
    AudienceEmpty,
}

impl fmt::Debug for VerifierConfigRejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::IssuerInvalid => "IssuerInvalid",
            Self::AudienceEmpty => "AudienceEmpty",
        })
    }
}

/// 期待する `iss`。固定値は置かず呼び出し側から受ける（DPOL-48）。
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct VerifyIssuer(String);

impl VerifyIssuer {
    pub(crate) fn new(value: impl Into<String>) -> Result<Self, VerifierConfigRejected> {
        let value = value.into();
        let ok = value
            .strip_prefix("https://")
            .is_some_and(|rest| !rest.is_empty() && !rest.starts_with('/'))
            && !value.ends_with('/')
            && !value.contains(['?', '#', '@'])
            && !value.chars().any(|c| c.is_whitespace() || c.is_control());
        if ok {
            Ok(Self(value))
        } else {
            Err(VerifierConfigRejected::IssuerInvalid)
        }
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

/// 期待する `aud`。空でない値だけを受ける。
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct VerifyAudience(String);

impl VerifyAudience {
    pub(crate) fn new(value: impl Into<String>) -> Result<Self, VerifierConfigRejected> {
        let value = value.into();
        if value.is_empty() {
            Err(VerifierConfigRejected::AudienceEmpty)
        } else {
            Ok(Self(value))
        }
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

/// 発行者 1 つ分の検証の設定。方式は登録の値で 1 つだけ持つ（SIGN-5）。
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct VerifierConfig {
    issuer: VerifyIssuer,
    audience: VerifyAudience,
    kind: TokenKind,
    alg: SigningAlg,
}

impl VerifierConfig {
    pub(crate) fn new(
        issuer: VerifyIssuer,
        audience: VerifyAudience,
        kind: TokenKind,
        alg: SigningAlg,
    ) -> Self {
        Self {
            issuer,
            audience,
            kind,
            alg,
        }
    }

    pub(crate) fn issuer(&self) -> &VerifyIssuer {
        &self.issuer
    }

    pub(crate) fn audience(&self) -> &VerifyAudience {
        &self.audience
    }

    pub(crate) fn kind(&self) -> TokenKind {
        self.kind
    }

    pub(crate) fn alg(&self) -> SigningAlg {
        self.alg
    }

    /// 期待する `typ`。種別から引く（対応表は `TokenKind::typ` の 1 か所。SIGN-9）。
    pub(crate) fn expected_typ(&self) -> &'static str {
        self.kind.typ()
    }
}

/// 拒否の区分。入力の値は運ばない。区分は後続の段で足す。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum VerifyRejection {
    /// ヘッダの `alg` が、登録の方式と一致しない（SIGN-5・SIGN-6）。
    AlgNotAllowed,
}

impl fmt::Debug for VerifyRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::AlgNotAllowed => "AlgNotAllowed",
        })
    }
}

/// 許可する署名方式。登録の方式 1 つだけで、要素数を型で固定する（SIGN-5）。
/// 作る口は [`VerifierConfig::allowlist`] だけで、ヘッダ・JWKS・discovery から導く口は置かない（SIGN-6）。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct AlgAllowlist {
    alg: SigningAlg,
}

impl AlgAllowlist {
    /// ヘッダの `alg` を登録の方式の綴りと完全一致で照合する。一致したときは設定側の方式を返す。
    pub(crate) fn check(&self, header_alg: &str) -> Result<SigningAlg, VerifyRejection> {
        if header_alg == self.alg.header_name() {
            Ok(self.alg)
        } else {
            Err(VerifyRejection::AlgNotAllowed)
        }
    }
}

impl VerifierConfig {
    /// 登録の方式だけの許可リスト（SIGN-5・SIGN-6）。
    pub(crate) fn allowlist(&self) -> AlgAllowlist {
        AlgAllowlist { alg: self.alg }
    }
}

#[cfg(test)]
macro_rules! assert_not_impl {
    ($t:ty: $($bound:tt)+) => {
        const _: fn() = || {
            trait AmbiguousIfImpl<A> {
                fn some_item() {}
            }
            impl<T: ?Sized> AmbiguousIfImpl<()> for T {}
            impl<T: ?Sized + $($bound)+> AmbiguousIfImpl<u8> for T {}
            let _ = <$t as AmbiguousIfImpl<_>>::some_item;
        };
    };
}

#[cfg(test)]
mod allowlist_tests;
#[cfg(test)]
mod config_tests;
