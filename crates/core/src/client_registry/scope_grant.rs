//! scope の既定・追加の付与の規則（`OCL-11`・`OPRV-11`・`OPRV-12`。TASK-300 の #427）。
//!
//! 省略した要求は登録の既定の scope、明示した要求は「既定 ∪ 明示」を発行する。許可の集合は「既定 ∪ 追加可能」で、
//! その外の scope を 1 つでも含めば全体を拒否し、除いて発行はしない（fail-closed）。結果は `AuthCodeScope::new` で包み、
//! 空・範囲外の文字（登録の値の不備を含む）は発行しない側に倒す。
//! 拒否の型は値・登録を持たず、応答の形は決めない。名前は仮称。時刻・乱数・I/O は持たない。
//! 判定だけで、発行の経路への結線は持たない（`OCL-11` を満たしたことを意味しない。`ACPT-7`）。
//! TODO(#2937): `scope` の文字列の解析・`openid` の検査・authorize と refresh（部分集合の判定）への結線。

use std::collections::BTreeSet;

use super::ClientRegistration;
use crate::db_contract::AuthCodeScope;

/// 拒否の種類（外に出すのは `invalid_scope` の 1 種類）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScopeRejection {
    /// 許可の集合（既定 ∪ 追加可能）の外の scope を含む。
    NotRegistered,
    /// 明示されたが空（〔提案〕安全側の拒否。省略と同じに扱うかは未定）。
    EmptyRequest,
    /// 結果が空、または RFC 6749 3.3 の範囲外の文字を含む。
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "no production caller until an entry point that consumes registrations is published"
        )
    )]
    InvalidResult,
}

fn is_permitted(reg: &ClientRegistration, token: &str) -> bool {
    reg.default_scopes.contains(token) || reg.grantable_scopes.contains(token)
}

/// 要求の scope が許可の集合の内にあるか確かめる（token・refresh の経路でも使う）。空の明示は `grant_scope` と同じく拒否する。
pub(crate) fn check_registered(
    reg: &ClientRegistration,
    requested: &[String],
) -> Result<(), ScopeRejection> {
    if requested.is_empty() {
        return Err(ScopeRejection::EmptyRequest);
    }
    if requested.iter().all(|t| is_permitted(reg, t)) {
        Ok(())
    } else {
        Err(ScopeRejection::NotRegistered)
    }
}

/// 発行する scope を決める。`None` は省略（既定）、`Some` は分けた明示のトークン（順序・重複は問わない）。
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "no production caller until an entry point that consumes registrations is published"
    )
)]
pub(crate) fn grant_scope(
    reg: &ClientRegistration,
    requested: Option<&[String]>,
) -> Result<AuthCodeScope, ScopeRejection> {
    let mut granted: BTreeSet<String> = reg.default_scopes.clone();
    if let Some(explicit) = requested {
        check_registered(reg, explicit)?;
        granted.extend(explicit.iter().cloned());
    }
    AuthCodeScope::new(granted).ok_or(ScopeRejection::InvalidResult)
}

#[cfg(test)]
mod tests;
