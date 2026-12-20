//! 登録の寿命が宣言した上限を超える設定の起動時の検査（`OCL-7` の (ア)。TASK-298 の 3/8・#457）。
//!
//! 分担（`D-2026-10-30-1`）: 本体は、この設定を DB に触れる前に拒否する判定を持つ。`load::load_registrations` が
//! 保存の契約を引数に取らない純関数で、読み込みの中で必ず呼ぶ。「終了コード 1 で終了し待ち受けを始めない」は組込み先が持つ。
//! 比較だけで加算しない。検査を外す引数・設定は置かない（`DPOL-32`）。拒否は項目名と理由だけを持ち、値は持たない（`SECR-11`・`SECR-23`）。
//! 結果は〔モック〕の試験で確かめる範囲で、`OCL-7` を確定にしない（`ACPT-7`）。範囲外: 共通の上限の超過（#458）・境界ちょうどの起動の確認（#459）。

use std::fmt;

use super::ClientRegistration;

pub(super) const ITEM: &str = "token_lifetime_secs";

/// 拒否の理由。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LifetimeLimitReason {
    /// 宣言した上限（`declared_max_lifetime_secs`）を超える。
    ExceedsDeclaredMax,
}

/// 項目名つきの拒否。入力の値は持たない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LifetimeLimitRejected {
    item: &'static str,
    reason: LifetimeLimitReason,
}

impl LifetimeLimitRejected {
    /// 拒否した項目名。
    pub(crate) fn item(&self) -> &'static str {
        self.item
    }
    /// 拒否の理由。
    pub(crate) fn reason(&self) -> LifetimeLimitReason {
        self.reason
    }
}

impl fmt::Display for LifetimeLimitRejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let why = match self.reason {
            LifetimeLimitReason::ExceedsDeclaredMax => "exceeds declared_max_lifetime_secs",
        };
        write!(f, "{}: {why}", self.item)
    }
}

impl std::error::Error for LifetimeLimitRejected {}

/// 寿命が宣言した上限を超えていれば拒否する。上限ちょうどは受理する。
pub(crate) fn check_lifetime_limit(reg: &ClientRegistration) -> Result<(), LifetimeLimitRejected> {
    if reg.token_lifetime_secs() > reg.declared_max_lifetime_secs() {
        return Err(LifetimeLimitRejected {
            item: ITEM,
            reason: LifetimeLimitReason::ExceedsDeclaredMax,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests;
