//! `REQ-16` のポリシーへ渡す 4 つの値の型（`TASK-324` 1/6・2/6。`OCL-54`・`SIGN-50`・`OCL-59`）。
//! 値を持つだけで、署名の検証・暗号の計算は持たない。
//! 組み立ての経路は、照合済みの発行者・サービスの `aud`・RP の登録の署名方式を受けるものだけを持つ。
//! 薄い検証部へは [`PolicyValues::into_verifier_policy`] で渡す（依存はこの module からの一方向）。
//! 型の名前は仮称で、crate の外へ出さない。行の要求を満たしたとは言わない（`ACPT-7`）。

use crate::authorization_start::VerifiedIssuer;
use crate::thin_verifier::{
    AllowedAlg, ExpectedAudience, ExpectedIssuer, PolicyKind, PolicyRejected, TokenKind,
    VerifierPolicy,
};

#[cfg(test)]
mod tests;

/// RP の登録の設定が挙げる署名方式（`OCL-54`）。
/// メタデータ・JWKS・ヘッダの値から作らない（`SIGN-6`）。空は未設定を表し、組み立てで拒否する。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RegisteredAlgs(Vec<AllowedAlg>);

impl RegisteredAlgs {
    /// - 前提: `algs` は RP の登録の設定の値
    pub(crate) fn new(algs: Vec<AllowedAlg>) -> Self {
        Self(algs)
    }
}

/// アクセストークン用の `iss`・`aud`・`typ`・許可する署名方式（`SIGN-50`）。既定値は持たない（`OCL-59`）。
/// `iss`・`aud` は秘密値ではない。長さの上限は契約の外なので持たない。
#[derive(Debug, Clone)]
pub(crate) struct PolicyValues {
    issuer: ExpectedIssuer,
    audience: ExpectedAudience,
    allowed: Vec<AllowedAlg>,
}

impl PolicyValues {
    /// 登録の方式をそのまま許可する方式にする。方式を足さず、未設定を既定で補わない（`OCL-59`）。
    /// - 前提: `audience` はトークンを検証するサービスの値（`client_id` を流用しない）
    /// - エラー: 登録の方式が空なら [`PolicyRejected::NoAllowedAlg`]
    pub(crate) fn from_registration(
        issuer: VerifiedIssuer,
        audience: ExpectedAudience,
        registered: RegisteredAlgs,
    ) -> Result<Self, PolicyRejected> {
        Self::new(issuer.into_expected(), audience, registered.0)
    }

    /// - エラー: `allowed` が空なら [`PolicyRejected::NoAllowedAlg`]
    fn new(
        issuer: ExpectedIssuer,
        audience: ExpectedAudience,
        allowed: Vec<AllowedAlg>,
    ) -> Result<Self, PolicyRejected> {
        if allowed.is_empty() {
            return Err(PolicyRejected::NoAllowedAlg);
        }
        Ok(Self {
            issuer,
            audience,
            allowed,
        })
    }

    /// 薄い検証部の方針へ値を渡す（`OCL-54`・`SIGN-49`）。種別はアクセストークンに固定する。
    /// - `max_token_len`: バイト長の上限。4 つの値の外なので呼び出し側が渡す（既定値なし）
    /// - エラー: `max_token_len` が 0 なら [`PolicyRejected::MaxLenZero`]
    pub(crate) fn into_verifier_policy(
        self,
        max_token_len: usize,
    ) -> Result<VerifierPolicy, PolicyRejected> {
        VerifierPolicy::new(
            self.issuer,
            self.audience,
            PolicyKind::Access,
            self.allowed,
            max_token_len,
        )
    }

    /// 期待する `iss`。
    pub(crate) fn issuer(&self) -> &ExpectedIssuer {
        &self.issuer
    }

    /// 期待する `aud`。
    pub(crate) fn audience(&self) -> &ExpectedAudience {
        &self.audience
    }

    /// 期待する `typ`。アクセストークンの固定値（`SIGN-9`・`SIGN-10`）。
    pub(crate) fn typ(&self) -> &'static str {
        TokenKind::Access.typ()
    }

    /// 許可する署名方式。
    pub(crate) fn allowed(&self) -> &[AllowedAlg] {
        &self.allowed
    }
}
