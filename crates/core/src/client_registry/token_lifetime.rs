//! 登録の寿命から `iat`・`exp` を決める部品（`OCL-6`。TASK-298 の 1/8・#455）。
//!
//! `exp − iat` は登録の寿命（`D-2026-10-15-24`）。`iat` は秒未満を切り捨てた整数の秒で、`exp = iat + 寿命`
//! （`D-2026-10-21-19` の (1)）。時計は読まず、`Clock` の値（UTC ミリ秒）を引数で受ける（`DPOL-1`・`DPOL-3`）。
//! 既定の寿命・固定値は置かない。拒否は理由の細目を運ばない。結果は〔モック〕の試験で確かめる範囲で、`OCL-6` を満たしたことを意味しない（`ACPT-7`）。
//! 3 クライアント × 1,000 件の集計の試験は `bulk_tests`（#456）。範囲外: 宣言した上限の起動時の検査は `lifetime_limit`（#457）、共通の上限の検査も `lifetime_limit`（#458。この部品の拒否は代わりにならない）・
//! 認証セッションの期限での頭打ち（TASK-329）。
//! TODO(TASK-284): トークン応答の発行の経路で `issued_window` の出力を下書きの `iat`・`exp` に渡す（`expires_in` との一致は `OPRV-39`）。

use std::fmt;

use super::ClientRegistration;

/// 発行の時刻と有効期限の組（整数の秒）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct IssuedWindow {
    iat: u64,
    exp: u64,
}

impl IssuedWindow {
    /// 発行の時刻（秒。ミリ秒を切り捨てた値）。
    pub(crate) fn iat(self) -> u64 {
        self.iat
    }
    /// 有効期限（秒）。`iat` に登録の寿命を足した値。
    pub(crate) fn exp(self) -> u64 {
        self.exp
    }
}

/// 寿命を決められなかった。理由の細目・登録の値は運ばない。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct LifetimeRefused;

impl fmt::Debug for LifetimeRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LifetimeRefused")
    }
}

/// 登録の寿命から `iat`・`exp` を決める。
/// - 戻り値: `iat = now_ms / 1000`（切り捨て）、`exp = iat + 登録の寿命`。
/// - 引数: `Clock::now` と同じ型（UTC ミリ秒の `i64`）。負の値は発行しない。
/// - エラー: 寿命が 0、加算が溢れる、寿命が宣言した最大を超える、時刻が負の場合は発行しない（fail-closed）。
///   寿命 0 は `exp == iat` で発行時点で失効する組になるため拒否する（`SIGN-17`）。
pub(crate) fn issued_window(
    reg: &ClientRegistration,
    now_ms: i64,
) -> Result<IssuedWindow, LifetimeRefused> {
    let lifetime = reg.token_lifetime_secs().get();
    if lifetime == 0 {
        return Err(LifetimeRefused);
    }
    let now_ms = u64::try_from(now_ms).map_err(|_| LifetimeRefused)?;
    // OCL-7: 起動時の検査を経ない登録でも、宣言した最大を超える寿命は作らない（多層の防御）。
    if lifetime > reg.declared_max_lifetime_secs().get() {
        return Err(LifetimeRefused);
    }
    // D-2026-10-21-19 (1): 秒未満は切り捨て。
    let iat = now_ms / 1000;
    let exp = iat.checked_add(lifetime).ok_or(LifetimeRefused)?;
    Ok(IssuedWindow { iat, exp })
}

#[cfg(test)]
mod bulk_tests;
#[cfg(test)]
mod tests;
