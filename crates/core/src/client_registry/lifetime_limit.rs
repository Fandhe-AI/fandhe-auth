//! 寿命と宣言した上限の起動時の検査（`OCL-7` の (ア)(イ)。TASK-298 の 3/8・#457 と 4/8・#458）。
//! (ア) 寿命が宣言した上限を超える。(イ) 宣言した上限が共通の上限を超える。共通の上限は組込み先が定める値で、引数で受ける。
//!
//! 分担（`D-2026-10-30-1`）: 本体は、この設定を DB に触れる前に拒否する判定を持つ。`load::load_registrations` が
//! 保存の契約を引数に取らない純関数で、読み込みの中で必ず呼ぶ。「終了コード 1 で終了し待ち受けを始めない」は組込み先が持つ。
//! 比較だけで加算しない。検査を外す引数・設定は置かない（`DPOL-32`）。拒否は項目名と理由だけを持ち、値は持たない（`SECR-11`・`SECR-23`）。
//! 結果は〔モック〕の試験で確かめる範囲で、`OCL-7` を確定にしない（`ACPT-7`）。(ウ) 境界ちょうどを含む受理は `accept_tests`（#459）。待ち受けの開始は組込み先の範囲。
//! 違反する設定の拒否が旧い写しに影響しないことの試験は `old_snapshot_tests`（#461・`OCL-8`）。
//! 拒否の理由を組込み先へ渡す文の試験は `rejection_text_tests`（#462・`OCL-8`）。
//! 自社 RP 向けの印を持つ登録の寿命が L 以下かの検査は `check_first_party_rp_lifetime`（`OCL-9`・`OCL-10`。TASK-299 の 1/6・#464）。
//! L の境界（ちょうど・1 秒超）の試験は `first_party_boundary_tests`（`OCL-9`。TASK-299 の 2/6・#465）。
//! どちらの印も無い登録の寿命が L 以下かの検査は `check_unmarked_lifetime`（`OCL-10`。試験は `unmarked_tests`）。
//! 「ステートレス検証のみ」の印を持つ登録の寿命が例外の上限以下かの検査は `check_stateless_exception_lifetime`（`OCL-10`。TASK-299 の 4/6・#467）。
//! 共通の上限の 1 秒超の拒否は `first_party_common_tests`、発行の `exp − iat` が L を超える件数 0 は `first_party_issued_tests`（`OCL-9`。TASK-299 の 3/6・#466）。
//! 例外の上限の境界は `stateless_exception_boundary_tests`、発行の `exp − iat` と登録の寿命の一致は `stateless_exception_issued_tests`（`OCL-10`。TASK-299 の 5/6・#468）。

use std::fmt;

use super::{ClientRegistration, LifetimeSecs};
use crate::session_value::lifetime::SessionAbsoluteLifetime;

pub(super) const ITEM: &str = "token_lifetime_secs";
pub(super) const DECLARED_ITEM: &str = "declared_max_lifetime_secs";

/// 共通の上限（秒）。値は組込み先が定め、本体は既定値を持たない（必須の引数。`HOST-17`）。
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CommonLifetimeMax(u64);

impl CommonLifetimeMax {
    /// 秒数から作る。値は検査せず、大きすぎると対応する検査が効かない。
    #[must_use]
    pub fn new(secs: u64) -> Self {
        Self(secs)
    }
}

impl fmt::Debug for CommonLifetimeMax {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CommonLifetimeMax")
    }
}

/// 寿命の上限 L（秒）。自社 RP 向けの登録と、どちらの印も無い登録に掛かる（`OCL-9`・`OCL-10`）。
/// 値は組込み先が定め、本体は既定値を持たない（必須の引数。`HOST-17`・`D-2026-10-21-2`）。名前は仮称。
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct FirstPartyRpLifetimeMax(u64);

impl FirstPartyRpLifetimeMax {
    /// 秒数から作る。値は検査せず、大きすぎると対応する検査が効かない。
    #[must_use]
    pub fn new(secs: u64) -> Self {
        Self(secs)
    }
}

impl fmt::Debug for FirstPartyRpLifetimeMax {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FirstPartyRpLifetimeMax")
    }
}

/// 「ステートレス検証のみ」の印を持つ登録の寿命の例外の上限（秒）。値は組込み先が定め、本体は既定値を持たない
/// （必須の引数。`OCL-10`・`HOST-17`）。名前は仮称。
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct StatelessExceptionLifetimeMax(u64);

impl StatelessExceptionLifetimeMax {
    /// 秒数から作る。値は検査せず、大きすぎると対応する検査が効かない。
    #[must_use]
    pub fn new(secs: u64) -> Self {
        Self(secs)
    }
}

impl fmt::Debug for StatelessExceptionLifetimeMax {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StatelessExceptionLifetimeMax")
    }
}

/// 読み込みに渡す 3 つの上限の束。どれも必須で、本体は既定値も上端も持たない（`HOST-17`）。
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RegistrationLifetimeLimits {
    pub(super) common: CommonLifetimeMax,
    pub(super) first_party: FirstPartyRpLifetimeMax,
    pub(super) stateless: StatelessExceptionLifetimeMax,
}

impl RegistrationLifetimeLimits {
    /// 共通の上限・上限 L（自社 RP 向けの登録と、どちらの印も無い登録に掛かる）・
    /// 「ステートレス検証のみ」の例外の上限から作る。
    #[must_use]
    pub fn new(
        common: CommonLifetimeMax,
        first_party: FirstPartyRpLifetimeMax,
        stateless: StatelessExceptionLifetimeMax,
    ) -> Self {
        Self {
            common,
            first_party,
            stateless,
        }
    }
}

impl fmt::Debug for RegistrationLifetimeLimits {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RegistrationLifetimeLimits")
    }
}

/// 拒否の理由。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LifetimeLimitReason {
    /// 宣言した上限（`declared_max_lifetime_secs`）を超える。
    ExceedsDeclaredMax,
    /// 宣言した上限が共通の上限を超える。
    ExceedsCommonMax,
    /// 自社 RP 向けの登録の寿命が L を超える（`OCL-9`）。
    FirstPartyRpOverLimit,
    /// 「自社 RP 向け」の印も「ステートレス検証のみ」の印も無い登録の寿命が L を超える（`OCL-10`）。
    UnmarkedOverLimit,
    /// 「ステートレス検証のみ」の登録の寿命が例外の上限を超える（`OCL-10`）。
    StatelessExceptionOverLimit,
    /// 寿命が認証セッションの絶対期限を超える（`SESS-25`）。
    ExceedsSessionLifetime,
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
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "no production caller until an entry point that consumes registrations is published"
        )
    )]
    pub(crate) fn reason(&self) -> LifetimeLimitReason {
        self.reason
    }
}

impl fmt::Display for LifetimeLimitRejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let why = match self.reason {
            LifetimeLimitReason::ExceedsDeclaredMax => "exceeds declared_max_lifetime_secs",
            LifetimeLimitReason::ExceedsCommonMax => "exceeds common lifetime limit",
            LifetimeLimitReason::FirstPartyRpOverLimit => "exceeds first-party RP lifetime limit",
            LifetimeLimitReason::UnmarkedOverLimit => {
                "exceeds lifetime limit L for unmarked registrations"
            }
            LifetimeLimitReason::StatelessExceptionOverLimit => {
                "exceeds stateless-verification exception lifetime limit"
            }
            LifetimeLimitReason::ExceedsSessionLifetime => "exceeds session absolute lifetime",
        };
        write!(f, "{}: {why}", self.item)
    }
}

impl std::error::Error for LifetimeLimitRejected {}

/// (ア) 寿命が宣言した上限を超える、(イ) 宣言した上限が共通の上限を超える、のどちらかなら拒否する。
/// (ア) を先に判定する。ちょうどは受理し、1 秒超は拒否する。比較だけで加算しない。値は拒否に載せない。
pub(crate) fn check_lifetime_limit(
    reg: &ClientRegistration,
    common_max: CommonLifetimeMax,
) -> Result<(), LifetimeLimitRejected> {
    if reg.token_lifetime_secs() > reg.declared_max_lifetime_secs() {
        return Err(LifetimeLimitRejected {
            item: ITEM,
            reason: LifetimeLimitReason::ExceedsDeclaredMax,
        });
    }
    if reg.declared_max_lifetime_secs() > LifetimeSecs(common_max.0) {
        return Err(LifetimeLimitRejected {
            item: DECLARED_ITEM,
            reason: LifetimeLimitReason::ExceedsCommonMax,
        });
    }
    Ok(())
}

/// 自社 RP 向けの印（`first_party_rp`）を持つ登録の寿命が L を超えたら拒否する（`OCL-9`）。
/// 印の無い登録は対象外（どちらの印も無ければ [`check_unmarked_lifetime`]）。ちょうど L は受理し、1 秒超は拒否する。比較だけで加算しない。値は拒否に載せない。
/// L は組込み先の値で、本体に置かない。結果は〔モック〕の試験で確かめる範囲で、確定にしない（`ACPT-7`）。
pub(crate) fn check_first_party_rp_lifetime(
    reg: &ClientRegistration,
    l: FirstPartyRpLifetimeMax,
) -> Result<(), LifetimeLimitRejected> {
    if reg.first_party_rp() && reg.token_lifetime_secs() > LifetimeSecs(l.0) {
        return Err(LifetimeLimitRejected {
            item: ITEM,
            reason: LifetimeLimitReason::FirstPartyRpOverLimit,
        });
    }
    Ok(())
}

/// 「自社 RP 向け」の印も「ステートレス検証のみ」の印も無い登録の寿命が L を超えたら拒否する（`OCL-10`）。
/// どちらかの印がある登録は対象外。ちょうど L は受理し、1 秒超は拒否する。比較だけで加算しない。値は拒否に載せない。
/// 結果は〔モック〕の試験で確かめる範囲で、確定にしない（`ACPT-7`）。
pub(crate) fn check_unmarked_lifetime(
    reg: &ClientRegistration,
    l: FirstPartyRpLifetimeMax,
) -> Result<(), LifetimeLimitRejected> {
    if !reg.first_party_rp()
        && !reg.stateless_verification_only()
        && reg.token_lifetime_secs() > LifetimeSecs(l.0)
    {
        return Err(LifetimeLimitRejected {
            item: ITEM,
            reason: LifetimeLimitReason::UnmarkedOverLimit,
        });
    }
    Ok(())
}

/// 「ステートレス検証のみ」の印（`stateless_verification_only`）を持つ登録の寿命が例外の上限を超えたら拒否する（`OCL-10`）。
/// 印の無い登録は対象外。ちょうどは受理し、1 秒超は拒否する。比較だけで加算しない。値は拒否に載せない。
/// 上限は組込み先の値で、本体に置かない。結果は〔モック〕の試験で確かめる範囲で、確定にしない（`ACPT-7`）。
pub(crate) fn check_stateless_exception_lifetime(
    reg: &ClientRegistration,
    max: StatelessExceptionLifetimeMax,
) -> Result<(), LifetimeLimitRejected> {
    if reg.stateless_verification_only() && reg.token_lifetime_secs() > LifetimeSecs(max.0) {
        return Err(LifetimeLimitRejected {
            item: ITEM,
            reason: LifetimeLimitReason::StatelessExceptionOverLimit,
        });
    }
    Ok(())
}

/// 寿命が認証セッションの絶対期限を超えたら拒否する（`SESS-25`）。ちょうどは受理する。
///
/// 秒の寿命とミリ秒の期限は `u128` のミリ秒で比べ、桁あふれを起こさない。
pub(crate) fn check_session_bound_lifetime(
    reg: &ClientRegistration,
    session: SessionAbsoluteLifetime,
) -> Result<(), LifetimeLimitRejected> {
    let lifetime_ms = u128::from(reg.token_lifetime_secs().get()) * 1_000;
    // 期限は常に正。負になれば 0 として全て拒否する（fail-closed）。
    if lifetime_ms > u128::try_from(session.as_millis()).unwrap_or(0) {
        return Err(LifetimeLimitRejected {
            item: ITEM,
            reason: LifetimeLimitReason::ExceedsSessionLifetime,
        });
    }
    Ok(())
}

#[cfg(test)]
mod session_bound_tests;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod stateless_exception_tests;

#[cfg(test)]
mod unmarked_tests;

#[cfg(test)]
mod first_party_tests;

#[cfg(test)]
mod first_party_boundary_tests;

#[cfg(test)]
mod first_party_common_tests;

#[cfg(test)]
mod first_party_issued_tests;

#[cfg(test)]
mod stateless_exception_boundary_tests;

#[cfg(test)]
mod stateless_exception_issued_tests;

#[cfg(test)]
mod accept_tests;

#[cfg(test)]
mod old_snapshot_tests;

#[cfg(test)]
mod rejection_text_tests;
