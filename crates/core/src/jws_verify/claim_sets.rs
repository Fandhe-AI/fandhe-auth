//! アクセストークンの必須・禁止クレームの集合（SIGN-11。TASK-352 の 1/8）。
//!
//! 役割: 種別から固定の集合を引き、署名の段を通ったペイロードの最上位のクレーム名と照合する。
//! 禁止（`events`・`nonce`・`at_hash`）→ 必須 9 つの順で、名前の完全一致だけを見る。値の型は `claims_stage` が受け持つ。
//! 必須の 9 つは発行側の `CLM-1` と同じ集合（並びは別）だが、検証側の独立のリテラルとして持つ。
//! 集合は固定で、空の集合や呼び出し側の集合を受ける口・`Default`・`Deserialize`・外す設定は置かない（SIGN-6・DPOL-28）。
//! 範囲外: ID トークン（#1204）・Logout Token（#1205）の集合、件数の行列（#1206・#1207）。
//! 置き場と名前・拒否の綴りは提案で、人の確認待ち（`LIB-15`）。この型があっても SIGN-11 を満たしたことにはならない（ACPT-7）。

use super::{VerifierConfig, VerifyRejection};
use crate::dpop::json_shape::TopMember;
use crate::jws_issue::TokenKind;

/// アクセストークンの必須クレーム（SIGN-11）。
const ACCESS_REQUIRED_CLAIMS: [&str; 9] = [
    "iss",
    "sub",
    "aud",
    "exp",
    "iat",
    "jti",
    "client_id",
    "scope",
    "sid",
];

/// アクセストークンの禁止クレーム（SIGN-11）。名前があれば値によらず拒む。
const ACCESS_FORBIDDEN_CLAIMS: [&str; 3] = ["events", "nonce", "at_hash"];

/// 種別ごとの必須・禁止のクレーム名の集合。作る口は [`VerifierConfig::claim_sets`] だけ。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct ClaimNameSets {
    required: &'static [&'static str],
    forbidden: &'static [&'static str],
}

impl ClaimNameSets {
    /// 禁止の名前が 1 つでもあれば `ForbiddenClaim`、無ければ必須の欠けを `MissingClaim` で拒む。
    pub(crate) fn check(&self, members: &[TopMember<'_>]) -> Result<(), VerifyRejection> {
        let has = |name: &str| members.iter().any(|m| m.key == name);
        if self.forbidden.iter().any(|n| has(n)) {
            return Err(VerifyRejection::ForbiddenClaim);
        }
        if self.required.iter().any(|n| !has(n)) {
            return Err(VerifyRejection::MissingClaim);
        }
        Ok(())
    }
}

impl VerifierConfig {
    /// 設定の種別の集合。アクセストークンだけが `Some`。
    pub(crate) fn claim_sets(&self) -> Option<ClaimNameSets> {
        match self.kind() {
            TokenKind::Access => Some(ClaimNameSets {
                required: &ACCESS_REQUIRED_CLAIMS,
                forbidden: &ACCESS_FORBIDDEN_CLAIMS,
            }),
            // TODO(TASK-352): ID トークンの集合は #1204、Logout Token の集合は #1205 で足す
            TokenKind::Id | TokenKind::Logout => None,
        }
    }
}

#[cfg(test)]
impl ClaimNameSets {
    /// 試験用: （必須, 禁止）の名前の並び。
    pub(crate) fn names(&self) -> (&'static [&'static str], &'static [&'static str]) {
        (self.required, self.forbidden)
    }
}

/// 試験用: アクセストークンの必須クレームのうち `iss`・`aud`・`exp` 以外を満たす断片（先頭に `,` を付ける）。
#[cfg(test)]
pub(crate) const ACCESS_FILL: &str = ",\"sub\":\"x\",\"iat\":1700000000,\"jti\":\"x\",\"client_id\":\"x\",\"scope\":\"x\",\"sid\":\"x\"";

/// 種別がアクセストークンのときだけ [`ACCESS_FILL`] を返す。
#[cfg(test)]
pub(crate) fn access_fill(kind: TokenKind) -> &'static str {
    match kind {
        TokenKind::Access => ACCESS_FILL,
        TokenKind::Id | TokenKind::Logout => "",
    }
}
