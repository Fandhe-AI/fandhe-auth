//! 9 クレームを欠けうる形で受け、1 つでも欠けたら本人トークンの内容を作らない（CLM-29・CLM-1）。
//!
//! 欠けは既定値で埋めず、サーバー側の誤りとして `AccessClaimsRefused` で返す（fail-closed）。
//! core はログと I/O を持たないので、記録の材料（種別）を返すまでを担う。値は一切載せない（SECR-23・AGCR-27）。
//! 署名の入口が `AccessTokenClaims` だけを受ける形は #451 で守る。
//! TODO(#445): 拒否の記録先（`tracing` の口か監査の種別）の結線は人の決定が要る。
//! この型があっても CLM-29 を満たしたことにはならない（ACPT-7）。置き場と名前は仮称で、人の確認待ち（LIB-15）。

use core::fmt;

use super::{ACCESS_TOKEN_CLAIM_NAMES, AccessTokenClaimParts, AccessTokenClaims};

/// 本人トークンの 9 クレーム。`ALL` と `as_str()` の並びは `ACCESS_TOKEN_CLAIM_NAMES` と同じ。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum AccessClaimName {
    Iss,
    Sub,
    Aud,
    Iat,
    Exp,
    Jti,
    Sid,
    ClientId,
    Scope,
}

impl AccessClaimName {
    pub(crate) const ALL: [Self; 9] = [
        Self::Iss,
        Self::Sub,
        Self::Aud,
        Self::Iat,
        Self::Exp,
        Self::Jti,
        Self::Sid,
        Self::ClientId,
        Self::Scope,
    ];

    pub(crate) fn as_str(self) -> &'static str {
        ACCESS_TOKEN_CLAIM_NAMES[self as usize]
    }
}

/// 発行を拒否した理由の種別。値を持たない。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum IssuanceFault {
    /// 9 クレームのどれかが欠けた。
    MissingClaim(AccessClaimName),
    /// 欠けではないが `AccessTokenClaims::new` が拒否した（空の値・禁止名など）。
    Invalid,
}

/// 発行の拒否。サーバー側の誤りで、クライアント向けの応答の種類と混ぜない。
#[derive(Clone, Copy, PartialEq, Eq)]
#[must_use]
pub(crate) struct AccessClaimsRefused(IssuanceFault);

impl AccessClaimsRefused {
    pub(crate) fn fault(&self) -> IssuanceFault {
        self.0
    }

    /// 常に `true`。呼び出し元の入力の誤りとして数えない。
    pub(crate) fn is_server_side(&self) -> bool {
        true
    }
}

impl fmt::Debug for AccessClaimsRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AccessClaimsRefused({:?})", self.0)
    }
}

/// 欠けうる 9 クレームと認証のクレーム。`iat`・`exp` の 0 は値で、欠けではない。
pub(crate) struct AccessTokenClaimsDraft<'a> {
    pub(crate) iss: Option<&'a str>,
    pub(crate) sub: Option<&'a str>,
    pub(crate) aud: Option<&'a [&'a str]>,
    pub(crate) iat: Option<u64>,
    pub(crate) exp: Option<u64>,
    pub(crate) jti: Option<&'a str>,
    pub(crate) sid: Option<&'a str>,
    pub(crate) client_id: Option<&'a str>,
    pub(crate) scope: Option<&'a str>,
    pub(crate) auth_time: u64,
    pub(crate) acr: &'a str,
    pub(crate) amr: &'a [&'a str],
    pub(crate) auth_event_id: &'a str,
}

impl fmt::Debug for AccessTokenClaimsDraft<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccessTokenClaimsDraft(..)")
    }
}

impl AccessTokenClaims {
    /// 下書きから作る唯一の口。
    /// - 戻り値: 全て揃い検査を通れば `Ok`。
    /// - エラー: 欠けは `ACCESS_TOKEN_CLAIM_NAMES` の並びで最初の 1 つを `MissingClaim` で返す。その他は `Invalid`。
    pub(crate) fn from_draft(
        draft: AccessTokenClaimsDraft<'_>,
    ) -> Result<Self, AccessClaimsRefused> {
        let missing = |n| AccessClaimsRefused(IssuanceFault::MissingClaim(n));
        use AccessClaimName as N;
        let iss = draft.iss.ok_or_else(|| missing(N::Iss))?;
        let sub = draft.sub.ok_or_else(|| missing(N::Sub))?;
        let aud = draft.aud.ok_or_else(|| missing(N::Aud))?;
        let iat = draft.iat.ok_or_else(|| missing(N::Iat))?;
        let exp = draft.exp.ok_or_else(|| missing(N::Exp))?;
        let jti = draft.jti.ok_or_else(|| missing(N::Jti))?;
        let sid = draft.sid.ok_or_else(|| missing(N::Sid))?;
        let client_id = draft.client_id.ok_or_else(|| missing(N::ClientId))?;
        let scope = draft.scope.ok_or_else(|| missing(N::Scope))?;
        Self::new(AccessTokenClaimParts {
            iss,
            sub,
            aud,
            iat,
            exp,
            jti,
            sid,
            client_id,
            scope,
            auth_time: draft.auth_time,
            acr: draft.acr,
            amr: draft.amr,
            auth_event_id: draft.auth_event_id,
        })
        .map_err(|_| AccessClaimsRefused(IssuanceFault::Invalid))
    }
}

#[cfg(test)]
mod tests;
