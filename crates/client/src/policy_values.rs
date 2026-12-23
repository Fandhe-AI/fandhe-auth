//! `REQ-16` のポリシーへ渡す 4 つの値の型（`TASK-324` 1/6・2/6。`OCL-54`・`SIGN-50`・`OCL-59`）。
//! 値を持つだけで、署名の検証・暗号の計算は持たない。
//! 組み立ての経路は、許可する署名方式を RP の登録の設定から作るものだけを持つ。
//! 型の名前は仮称で、crate の外へ出さない。行の要求を満たしたとは言わない（`ACPT-7`）。

use crate::thin_verifier::{
    AllowedAlg, ExpectedAudience, ExpectedIssuer, PolicyRejected, TokenKind,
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

/// `iss`・`aud`・`typ`・許可する署名方式。全て必須の引数で受け、既定値は持たない（`OCL-59`）。
/// `iss`・`aud` は秘密値ではない。長さの上限は契約の外なので持たない。
#[derive(Debug, Clone)]
pub(crate) struct PolicyValues {
    issuer: ExpectedIssuer,
    audience: ExpectedAudience,
    kind: TokenKind,
    allowed: Vec<AllowedAlg>,
}

impl PolicyValues {
    /// 登録の方式をそのまま許可する方式にする。方式を足さず、未設定を既定で補わない（`OCL-59`）。
    /// - エラー: 登録の方式が空なら [`PolicyRejected::NoAllowedAlg`]
    pub(crate) fn from_registration(
        issuer: ExpectedIssuer,
        audience: ExpectedAudience,
        kind: TokenKind,
        registered: RegisteredAlgs,
    ) -> Result<Self, PolicyRejected> {
        Self::new(issuer, audience, kind, registered.0)
    }

    /// - エラー: `allowed` が空なら [`PolicyRejected::NoAllowedAlg`]
    fn new(
        issuer: ExpectedIssuer,
        audience: ExpectedAudience,
        kind: TokenKind,
        allowed: Vec<AllowedAlg>,
    ) -> Result<Self, PolicyRejected> {
        if allowed.is_empty() {
            return Err(PolicyRejected::NoAllowedAlg);
        }
        Ok(Self {
            issuer,
            audience,
            kind,
            allowed,
        })
    }

    /// 期待する `iss`。
    pub(crate) fn issuer(&self) -> &ExpectedIssuer {
        &self.issuer
    }

    /// 期待する `aud`。
    pub(crate) fn audience(&self) -> &ExpectedAudience {
        &self.audience
    }

    /// 期待する `typ`。種別ごとの固定値（`SIGN-9`・`SIGN-10`）。
    pub(crate) fn typ(&self) -> &'static str {
        self.kind.typ()
    }

    /// 許可する署名方式。
    pub(crate) fn allowed(&self) -> &[AllowedAlg] {
        &self.allowed
    }
}
