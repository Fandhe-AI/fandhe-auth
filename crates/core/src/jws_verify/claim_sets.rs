//! アクセストークン・ID トークンの必須・禁止クレームの集合（SIGN-11・SIGN-12。TASK-352 の 1/8・2/8）。
//!
//! 役割: 種別から固定の集合を引き、署名の段を通ったペイロードの最上位のクレーム名と照合する。
//! 禁止 → 必須の順で、名前の完全一致だけを見る。値の型は `claims_stage` が `strings` と `iat` で照合する。
//! アクセストークンの必須 9 つは発行側の `CLM-1` と同じ集合（並びは別）だが、検証側の独立のリテラルとして持つ。
//! ID トークンの集合は SIGN-12 の PoC の検証部の集合を出発点にした〔案〕で、根拠と未決は `docs/records/task-352-claim-sets.md`。
//! 集合は固定で、空の集合や呼び出し側の集合を受ける口・`Default`・`Deserialize`・外す設定は置かない（SIGN-6・DPOL-28）。
//! 範囲外: Logout Token（#1205）の集合、件数の行列（#1206・#1207）、`nonce`・`at_hash` との関係の照合（#1210）。
//! 置き場と名前・拒否の綴りは提案で、人の確認待ち（`LIB-15`）。この型があっても SIGN-11・SIGN-12（検討中）を満たしたことにはならない（ACPT-7）。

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

/// ID トークンの必須クレーム〔案。SIGN-12 は検討中で人の確認待ち〕。
const ID_REQUIRED_CLAIMS: [&str; 6] = ["iss", "sub", "aud", "exp", "iat", "sid"];

/// ID トークンの禁止クレーム〔案〕。`nonce`・`at_hash` は載るので入れない（OPRV-38）。
const ID_FORBIDDEN_CLAIMS: [&str; 4] = ["events", "scope", "client_id", "jti"];

/// 種別ごとの必須・禁止のクレーム名の集合。作る口は [`VerifierConfig::claim_sets`] だけ。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct ClaimNameSets {
    required: &'static [&'static str],
    forbidden: &'static [&'static str],
    /// 空でない文字列でなければならない必須クレーム（`iss`・`aud`・`exp` は別の段で照合する）。
    strings: &'static [&'static str],
}

impl ClaimNameSets {
    /// 空でない文字列でなければならないクレーム名。`iat` は別に整数で照合する。
    pub(crate) fn string_claims(&self) -> &'static [&'static str] {
        self.strings
    }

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
    /// 設定の種別の集合。アクセストークンと ID トークンが `Some`。
    pub(crate) fn claim_sets(&self) -> Option<ClaimNameSets> {
        match self.kind() {
            TokenKind::Access => Some(ClaimNameSets {
                required: &ACCESS_REQUIRED_CLAIMS,
                forbidden: &ACCESS_FORBIDDEN_CLAIMS,
                strings: &["sub", "jti", "client_id", "scope", "sid"],
            }),
            TokenKind::Id => Some(ClaimNameSets {
                required: &ID_REQUIRED_CLAIMS,
                forbidden: &ID_FORBIDDEN_CLAIMS,
                strings: &["sub", "sid"],
            }),
            // TODO(TASK-352): Logout Token の集合は #1205 で足す
            TokenKind::Logout => None,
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

/// 試験用: ID トークンの必須クレームのうち `iss`・`aud`・`exp` 以外を満たす断片（先頭に `,` を付ける）。
#[cfg(test)]
pub(crate) const ID_FILL: &str = ",\"sub\":\"x\",\"iat\":1700000000,\"sid\":\"x\"";

/// 種別ごとの素を返す（Logout は集合が未了なので空）。
#[cfg(test)]
pub(crate) fn kind_fill(kind: TokenKind) -> &'static str {
    match kind {
        TokenKind::Access => ACCESS_FILL,
        TokenKind::Id => ID_FILL,
        TokenKind::Logout => "",
    }
}
