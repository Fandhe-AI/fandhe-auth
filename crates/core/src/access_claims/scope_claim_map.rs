//! scope からクレームへの対応表（拡張点）を設定の形で持つ型と読み込み（CLM-25・DPOL-28）。
//!
//! 本番の既定は空で、本番のコードで非空の設定を作る口は置かない（試験用の表の差し込み経路 0 件。DPOL-28・HOST-22）。
//! 非空の設定は `#[cfg(test)]` の `for_test` か子 module の試験（private の欄）だけが作る。読み込み後は不変で、再読み込みの口を持たない（OCL-8）。
//! 読み込みは fail-closed で、1 件でも不正なら全体を拒否する。誤りは位置だけを運び、入力の名前を持たない（AGCR-27）。
//! 試験用の差し込み口は `#[cfg(test)]` の `for_test` だけ（TASK-343 4/6。#497）。付与済みの scope からの選び出しは `claims_for_granted`（5/6。#498。試験は `profile_claim_flow_tests`）。載せる先は OPRV-38・OPRV-48 の担当。使わない拡張点の扱いは D-2026-12-03-20 の (3)(c)(xv) と規則 1 に未決の点がある。
//! この型があっても CLM-25 を満たしたことにはならない（ACPT-7）。置き場と名前は仮称で、人の確認待ち（LIB-15）。

use std::collections::{BTreeMap, BTreeSet};

use super::is_forbidden_claim_name;
use super::{ACCESS_TOKEN_CLAIM_NAMES, AUTH_EVENT_ID_CLAIM_PATH, AUTHN_CLAIM_NAMES};
use crate::db_contract::AuthCodeScope;

/// 対応表の設定の形。scope 名とクレーム名の列を持つ。既定は空。
#[derive(Debug, Default)]
pub(crate) struct ScopeClaimMapConfig {
    entries: Vec<(String, Vec<String>)>,
}

/// 対応表の読み込みの誤り。位置だけを運び、入力の名前を持たない。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ScopeClaimMapError {
    /// scope 名が空か、scope-token（RFC 6749 3.3）の範囲外。
    InvalidScope { index: usize },
    /// `openid` を鍵にした。
    ReservedScope { index: usize },
    /// 同じ scope の重複。
    DuplicateScope { index: usize },
    /// クレーム名が空。
    InvalidClaim { index: usize },
    /// 同じ scope の中のクレーム名の重複。
    DuplicateClaim { index: usize },
    /// 予約されたクレーム名か、禁止パターン（CLM-3）に当たる名前。
    ReservedClaim { index: usize },
}

/// 読み込んだ対応表。不変。
#[derive(Debug)]
pub(crate) struct ScopeClaimMap {
    map: BTreeMap<String, BTreeSet<String>>,
}

fn is_scope_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b == 0x21 || matches!(b, 0x23..=0x5B | 0x5D..=0x7E))
}

fn is_reserved_claim(name: &str) -> bool {
    let event_id = AUTH_EVENT_ID_CLAIM_PATH.trim_start_matches('/');
    ACCESS_TOKEN_CLAIM_NAMES
        .iter()
        .chain(AUTHN_CLAIM_NAMES.iter())
        .any(|r| name.eq_ignore_ascii_case(r))
        || name
            .len()
            .checked_sub(AUTH_EVENT_ID_CLAIM_PATH.len())
            .and_then(|at| name.as_bytes().get(at..))
            .is_some_and(|tail| tail.eq_ignore_ascii_case(AUTH_EVENT_ID_CLAIM_PATH.as_bytes()))
        || name.eq_ignore_ascii_case(event_id)
        || is_forbidden_claim_name(name)
}

impl ScopeClaimMap {
    /// 設定を読み込む。標準クレーム名はここでは拒否しない（発行の段の担当）。
    pub(crate) fn load(config: &ScopeClaimMapConfig) -> Result<Self, ScopeClaimMapError> {
        let mut map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (index, (scope, claims)) in config.entries.iter().enumerate() {
            if !is_scope_token(scope) {
                return Err(ScopeClaimMapError::InvalidScope { index });
            }
            if scope == "openid" {
                return Err(ScopeClaimMapError::ReservedScope { index });
            }
            if map.contains_key(scope) {
                return Err(ScopeClaimMapError::DuplicateScope { index });
            }
            let mut set = BTreeSet::new();
            for claim in claims {
                if claim.is_empty() {
                    return Err(ScopeClaimMapError::InvalidClaim { index });
                }
                if is_reserved_claim(claim) {
                    return Err(ScopeClaimMapError::ReservedClaim { index });
                }
                if !set.insert(claim.clone()) {
                    return Err(ScopeClaimMapError::DuplicateClaim { index });
                }
            }
            map.insert(scope.clone(), set);
        }
        Ok(Self { map })
    }

    /// 対応が 1 件も無いか。
    pub(crate) fn is_empty(&self) -> bool {
        self.map.values().all(BTreeSet::is_empty)
    }

    /// scope に対応するクレーム名。未登録の scope は 0 件。
    pub(crate) fn claims_for(&self, scope: &str) -> impl Iterator<Item = &str> {
        self.map
            .get(scope)
            .into_iter()
            .flat_map(|s| s.iter().map(String::as_str))
    }

    /// 付与済みの scope（OCL-11 を通った `AuthCodeScope`）に対応するクレーム名の和集合（CLM-25）。
    /// 付与されなかった scope からは選ばない。本人トークンの 13 個（CLM-24）には足さず、載せる先は OPRV-38・OPRV-48 の担当。
    /// この関数があっても CLM-25 を満たしたことにはならない（ACPT-7）。
    pub(crate) fn claims_for_granted(&self, granted: &AuthCodeScope) -> BTreeSet<&str> {
        granted.iter().flat_map(|s| self.claims_for(s)).collect()
    }
}

/// 試験用の表の差し込み口（CLM-25・DPOL-28）。`#[cfg(test)]` の中にだけあり、本番のビルドには存在しない。
/// 形を作るだけで検査はしない。必ず `ScopeClaimMap::load` を通す。
#[cfg(test)]
impl ScopeClaimMapConfig {
    pub(crate) fn for_test(entries: &[(&str, &[&str])]) -> Self {
        Self {
            entries: entries
                .iter()
                .map(|(s, cs)| (s.to_string(), cs.iter().map(|c| c.to_string()).collect()))
                .collect(),
        }
    }
}

#[cfg(test)]
mod default_table_flow_tests;
#[cfg(test)]
mod profile_claim_flow_tests;
#[cfg(test)]
mod tests;
