//! 組込み先が実装する口の義務を見る入口が共有する報告（`TASK-718`・`LIB-11`・`LIB-13`・`HOST-24`。名前は仮称）。
//!
//! 理由と「確かめていないこと」は固定の文だけで、値・URL・接続 ID・本人の ID を入れない（`SECR-23`〜`SECR-27`）。
//! 合格は、流した実装と環境についての〔モック〕の範囲の証拠で、どの行も確定にしない（`ACPT-7`）。

use std::fmt;
use std::io::Write;
use std::time::Duration;

use crate::contract::attempt_limit::{self, AttemptLimitEnvironment};
use crate::contract::jwks_fetch::{self, JwksFetchUnderTest};
use crate::contract::refresh_request::{self, RefreshRequestEnvironment};
use crate::contract::refresh_revocation::{self, RefreshRevocationEnvironment};
use crate::contract::session_token_store::Task;

/// 1 件の結果。理由は固定の文。
/// non_exhaustive を付けない理由: 合否の 3 値に閉じる。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DutyVerdict {
    /// 合格。
    Passed,
    /// 不合格。
    Failed(&'static str),
    /// 環境が場面を作れず、確かめられなかった。合格に数えない。
    Unconfirmed(&'static str),
}

/// 1 つの口の報告。欄は非公開。
#[must_use = "read the outcomes or call assert_clean"]
#[derive(Debug, Clone)]
pub struct PortDutyReport {
    contract: &'static str,
    implementation: &'static str,
    outcomes: Vec<(&'static str, DutyVerdict)>,
    not_checked: Vec<&'static str>,
}

impl PortDutyReport {
    pub(crate) fn new(
        contract: &'static str,
        implementation: &'static str,
        outcomes: Vec<(&'static str, DutyVerdict)>,
        not_checked: Vec<&'static str>,
    ) -> Self {
        let report = Self {
            contract,
            implementation,
            outcomes,
            not_checked,
        };
        // 試験の出力の取り込みに隠れないように、報告を標準エラーへ直接書く。
        let _ = write!(std::io::stderr().lock(), "{report}");
        report
    }

    /// 契約の名前。
    pub fn contract(&self) -> &'static str {
        self.contract
    }

    /// 流した実装の名前。
    pub fn implementation(&self) -> &'static str {
        self.implementation
    }

    /// ケース名と結果の組。
    pub fn outcomes(&self) -> &[(&'static str, DutyVerdict)] {
        &self.outcomes
    }

    /// この入口が確かめていないこと。
    pub fn not_checked(&self) -> &[&'static str] {
        &self.not_checked
    }

    /// 実行 0 件・不合格・確かめられない件が 1 つでもあれば試験を失敗させる（AUDB-6）。
    ///
    /// # Panics
    ///
    /// 上の条件のどれか。
    pub fn assert_clean(&self) {
        let clean = !self.outcomes.is_empty()
            && self.outcomes.iter().all(|(_, v)| *v == DutyVerdict::Passed);
        assert!(clean, "{self}");
    }
}

impl fmt::Display for PortDutyReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "{} contract for {}: executed={}",
            self.contract,
            self.implementation,
            self.outcomes.len(),
        )?;
        for &(name, verdict) in &self.outcomes {
            match verdict {
                DutyVerdict::Passed => writeln!(f, "  passed: {name}")?,
                DutyVerdict::Failed(reason) => writeln!(f, "  failed: {name}: {reason}")?,
                DutyVerdict::Unconfirmed(reason) => {
                    writeln!(f, "  unconfirmed: {name}: {reason}")?;
                }
            }
        }
        for line in &self.not_checked {
            writeln!(f, "  not checked: {line}")?;
        }
        Ok(())
    }
}

/// 鍵の取得の口の義務を流して報告を返す。引数は [`jwks_fetch()`] と同じ。
pub fn jwks_fetch_report<E: JwksFetchUnderTest>(
    implementation: &'static str,
    environment: &E,
    advance: impl Fn(Task<'_>, Duration),
    response_limit: Duration,
) -> PortDutyReport {
    let outcomes = jwks_fetch::outcomes(environment, &advance, response_limit);
    let not_checked = jwks_fetch::NOT_CHECKED.to_vec();
    PortDutyReport::new("jwks fetch", implementation, outcomes, not_checked)
}

/// 鍵の取得の口（`JwksFetch`）の義務を流し、問題があれば試験を失敗させる（`HOST-24`・`LIB-13`）。
///
/// `advance` は future を完了か上限の時間まで進める関数、`response_limit` は呼び出し 1 回の上限。
///
/// # Panics
///
/// [`PortDutyReport::assert_clean`] の条件。
pub fn jwks_fetch<E: JwksFetchUnderTest>(
    implementation: &'static str,
    environment: &E,
    advance: impl Fn(Task<'_>, Duration),
    response_limit: Duration,
) {
    jwks_fetch_report(implementation, environment, advance, response_limit).assert_clean();
}

/// 試行の制限の口の義務を流して報告を返す。
pub fn attempt_limit_report<E: AttemptLimitEnvironment>(
    implementation: &'static str,
    environment: &E,
) -> PortDutyReport {
    let (outcomes, not_checked) = attempt_limit::outcomes(environment);
    PortDutyReport::new("attempt limit", implementation, outcomes, not_checked)
}

/// 試行の制限の口（`AttemptGate`）の義務を流し、問題があれば試験を失敗させる（`HOST-24`・`HOST-26`）。
///
/// 合格は、前段の制限が本番にあることを示さない（`D-2026-12-03-20` の (4)(c)(i)）。
///
/// # Panics
///
/// [`PortDutyReport::assert_clean`] の条件。
pub fn attempt_limit<E: AttemptLimitEnvironment>(implementation: &'static str, environment: &E) {
    attempt_limit_report(implementation, environment).assert_clean();
}

/// 失効の口（`RefreshRevocationPort`）の義務を流して報告を返す。引数は [`refresh_revocation()`] と同じ。
pub fn refresh_revocation_report<E: RefreshRevocationEnvironment>(
    implementation: &'static str,
    environment: &E,
    advance: impl Fn(Task<'_>, Duration),
    response_limit: Duration,
) -> PortDutyReport {
    let outcomes = refresh_revocation::outcomes(environment, &advance, response_limit);
    let not_checked = refresh_revocation::NOT_CHECKED.to_vec();
    PortDutyReport::new("refresh revocation", implementation, outcomes, not_checked)
}

/// 失効の口（`RefreshRevocationPort`）の義務を流し、問題があれば試験を失敗させる（`HOST-24`・`LIB-13`）。
///
/// `advance` は future を完了か上限の時間まで進める関数、`response_limit` は呼び出し 1 回の上限。
/// 口の実装の打ち切り時間より長くする。
///
/// # Panics
///
/// [`PortDutyReport::assert_clean`] の条件。
pub fn refresh_revocation<E: RefreshRevocationEnvironment>(
    implementation: &'static str,
    environment: &E,
    advance: impl Fn(Task<'_>, Duration),
    response_limit: Duration,
) {
    refresh_revocation_report(implementation, environment, advance, response_limit).assert_clean();
}

/// 更新の口（`RefreshRequestPort`）の義務を流して報告を返す。引数は [`refresh_request()`] と同じ。
pub fn refresh_request_report<E: RefreshRequestEnvironment>(
    implementation: &'static str,
    environment: &E,
    advance: impl Fn(Task<'_>, Duration),
    response_limit: Duration,
) -> PortDutyReport {
    let outcomes = refresh_request::outcomes(environment, &advance, response_limit);
    let not_checked = refresh_request::NOT_CHECKED.to_vec();
    PortDutyReport::new("refresh request", implementation, outcomes, not_checked)
}

/// 更新の口（`RefreshRequestPort`）の義務を流し、問題があれば試験を失敗させる（`HOST-24`・`LIB-13`）。
///
/// `advance` は future を完了か上限の時間まで進める関数、`response_limit` は呼び出し 1 回の上限。
/// 口の実装の打ち切り時間より長くする。
///
/// # Panics
///
/// [`PortDutyReport::assert_clean`] の条件。
pub fn refresh_request<E: RefreshRequestEnvironment>(
    implementation: &'static str,
    environment: &E,
    advance: impl Fn(Task<'_>, Duration),
    response_limit: Duration,
) {
    refresh_request_report(implementation, environment, advance, response_limit).assert_clean();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(outcomes: Vec<(&'static str, DutyVerdict)>) -> PortDutyReport {
        PortDutyReport::new("x", "y", outcomes, vec!["z"])
    }

    fn fails(outcomes: Vec<(&'static str, DutyVerdict)>) -> bool {
        std::panic::catch_unwind(|| report(outcomes).assert_clean()).is_err()
    }

    #[test]
    fn audb_6_only_all_passed_is_clean() {
        assert!(fails(Vec::new()));
        assert!(fails(vec![("a", DutyVerdict::Failed("r"))]));
        assert!(fails(vec![("a", DutyVerdict::Unconfirmed("r"))]));
        assert!(!fails(vec![("a", DutyVerdict::Passed)]));
    }
}
