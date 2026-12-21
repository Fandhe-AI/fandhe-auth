//! `org_id` のポリシー（SIGN-13。TASK-352 の 6/8）。
//!
//! 役割: `fandhe-auth` が発行するトークンの検証経路は `org_id` を要求しない。変種は `NotRequired` の 1 つだけで、
//! 「要求する」変種は本番に置かない（自社 RP が自ら発行するトークンの経路は core に無く、経路を混ぜる口を型で 0 件にする）。
//! `org_id` 必須の対照は試験の中だけのモデルで持つ（`org_id_policy_tests`。TASK-352 の 7/8）。
//! ポリシーは入力・設定・文字列から作れない。受理・拒否の結果は変えない（AUDB-6）。
//! 置き場と名前は提案で、人の確認待ち（`LIB-15`・`D-2026-12-03-20`）。この型があっても SIGN-13 を満たしたことにはならない（ACPT-7）。

use super::{VerifierConfig, VerifyRejection};
use crate::dpop::json_shape::TopMember;

/// 検証部が `org_id` の要否をどう扱うか。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum OrgIdPolicy {
    /// `org_id` を要求しない。
    NotRequired,
}

impl OrgIdPolicy {
    /// ペイロードの最上位のメンバーに対するポリシーの照合。`NotRequired` は何も拒まない。
    pub(crate) fn check(self, _members: &[TopMember<'_>]) -> Result<(), VerifyRejection> {
        match self {
            Self::NotRequired => Ok(()),
        }
    }
}

impl VerifierConfig {
    /// この設定の `org_id` のポリシー。対象は Access（本人トークン）で、ID トークン・Logout Token も `org*` を
    /// 持たないので同じ値を返す。引数・設定からは変えられない（SIGN-13）。
    pub(crate) fn org_id_policy(&self) -> OrgIdPolicy {
        OrgIdPolicy::NotRequired
    }
}
