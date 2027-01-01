//! 外部ログイン Plugin の入口。表も方式も呼び出し側は選べない（`LIB-12`・`PLG-44`。名前は仮称）。

use fandhe_auth_core::external_login::PluginId;
use fandhe_auth_core::plugin_registry::{
    ExternalAuthMethod, PluginContractVersion, PluginDescriptor,
};

use self::assignment::{PluginSuite, SuiteKind, assigned_suites};
use super::Report;
use crate::contract::plugin::PluginUnderTest;
use crate::contract::plugin::common::common_cases;
use crate::contract::plugin::oauth::oauth_cases;
use crate::contract::plugin::oidc::oidc_cases;
use crate::contract::plugin::saml::saml_cases;
use crate::runner::{Case, TableRun, run_cases};

mod assignment;

/// 流した本体の版。core と db-tests は `=` の完全固定で同じ版になる前提で、試験が版と照合する。
/// `env!` で取らないのは、本番メンバーでは `make html-scan` の H3 に数えられるため。
const CORE_VERSION: &str = "0.0.28";

/// 共通の組と方式の組を流した報告。この module の入口だけが作る（欄は非公開）。
///
/// ```compile_fail
/// use fandhe_auth_core::external_login::PluginId;
/// use fandhe_auth_core::plugin_registry::{ExternalAuthMethod, PluginContractVersion};
/// use fandhe_auth_db_tests::suite::{PluginReport, Report};
/// fn forge(
///     report: Report,
///     plugin_id: PluginId,
///     method: ExternalAuthMethod,
///     contract_version: PluginContractVersion,
/// ) -> PluginReport {
///     PluginReport {
///         report,
///         plugin_id,
///         method,
///         contract_version,
///         core_version: "0",
///         descriptor_stable: true,
///         missing: Vec::new(),
///     }
/// }
/// ```
///
/// 型の参照だけなら通る（上の失敗が欄の非公開によることの対照）。
///
/// ```
/// use fandhe_auth_db_tests::suite::PluginReport;
/// let r: Option<PluginReport> = None;
/// ```
#[must_use = "call assert_clean or assert_clean_for"]
#[derive(Debug, Clone)]
pub struct PluginReport {
    report: Report,
    plugin_id: PluginId,
    method: ExternalAuthMethod,
    contract_version: PluginContractVersion,
    core_version: &'static str,
    descriptor_stable: bool,
    missing: Vec<String>,
}

impl PluginReport {
    /// 契約の名前。
    pub fn contract(&self) -> &'static str {
        self.report.contract()
    }

    /// 呼び出し側が渡した実装の表示名。
    pub fn implementation(&self) -> &'static str {
        self.report.implementation()
    }

    /// 流した Plugin の ID。
    pub fn plugin_id(&self) -> &PluginId {
        &self.plugin_id
    }

    /// 流した方式。
    pub fn method(&self) -> ExternalAuthMethod {
        self.method
    }

    /// Plugin が宣言した契約の版。
    pub fn contract_version(&self) -> PluginContractVersion {
        self.contract_version
    }

    /// 流した本体の版。
    pub fn core_version(&self) -> &'static str {
        self.core_version
    }

    /// 表の名前と実行結果の組。
    pub fn tables(&self) -> &[(&'static str, crate::runner::TableRun)] {
        self.report.tables()
    }

    /// 流したケースの件数。
    pub fn executed(&self) -> usize {
        self.report.executed()
    }

    /// 不合格の件数。
    pub fn failed(&self) -> usize {
        self.report.failed()
    }

    /// 流す前後で記述子が同じだったか。`false` は不合格。
    pub fn descriptor_stable(&self) -> bool {
        self.descriptor_stable
    }

    /// 流したケースが 0 件の表の名前。1 つでもあれば不合格。件数の合計だけでは分からない。
    pub fn empty_tables(&self) -> Vec<&'static str> {
        let empty = |(_, run): &&(_, crate::runner::TableRun)| run.executed() == 0;
        self.tables().iter().filter(empty).map(|t| t.0).collect()
    }

    /// 方式に割り当てた組・ケースのうち、流した結果に無いもの。1 つでもあれば不合格。
    pub fn missing(&self) -> &[String] {
        &self.missing
    }

    /// 不合格・実測なし・記述子の変化・割り当ての抜けなら試験を失敗させる。合格を表す値は返さない（`AUDB-6`）。
    ///
    /// 方式の組が 0 件（SAML・未知の方式）なら必ず失敗する。
    ///
    /// # Panics
    ///
    /// 流す前後で記述子が違うか、[`Report::assert_clean`] の条件か、[`Self::missing`] が空でない。
    pub fn assert_clean(&self) {
        assert!(
            self.descriptor_stable,
            "plugin descriptor changed while running: {}",
            self.implementation()
        );
        self.report.assert_clean();
        assert!(
            self.missing.is_empty(),
            "assigned plugin suites did not run: {:?}",
            self.missing
        );
    }

    /// [`Self::assert_clean`] に加え、登録する記述子と本体の版に照らす（`PLG-44`）。登録の前に呼ぶ。
    ///
    /// - 前提: `descriptor` は登録に渡すものそのもの。`core_version` は組込み先が登録先と決めた本体の版で、
    ///   [`Self::core_version`] を渡すと照合にならない。
    /// - 見るのは契約の版・本体の版・Plugin の ID・方式の完全一致だけ。Plugin の crate の版・出所・能力は見ない。
    /// - 本体の登録の口は合否を見ないので、失敗したら登録しないのは呼び出し側。
    ///
    /// # Panics
    ///
    /// [`Self::assert_clean`] の条件か、4 項目のどれかが違う。
    pub fn assert_clean_for(&self, descriptor: &PluginDescriptor, core_version: &str) {
        self.assert_clean();
        let checks = [
            (
                "contract_version",
                self.contract_version == descriptor.contract_version(),
            ),
            ("core_version", self.core_version == core_version),
            ("plugin_id", &self.plugin_id == descriptor.plugin_id()),
            ("method", self.method == descriptor.method()),
        ];
        let mismatched: Vec<_> = checks.iter().filter(|c| !c.1).map(|c| c.0).collect();
        assert!(
            mismatched.is_empty(),
            "plugin report does not match the registration: mismatched={mismatched:?}"
        );
    }
}

/// 組の種類に対応するケース表。
fn cases_for<S: PluginUnderTest>(kind: SuiteKind) -> Vec<Case<S>> {
    match kind {
        SuiteKind::Common => common_cases::<S>(),
        SuiteKind::Oidc => oidc_cases::<S>(),
        SuiteKind::OAuth => oauth_cases::<S>(),
        SuiteKind::Saml => saml_cases::<S>(),
    }
}

/// 割り当てのうち、流した結果に無い組とケース。件数 0 の組もあるので、表の名前の有無も見る。
/// ケースは割り当て先の外の表にもある（`PLG-13`）ので、全部の表を合わせて探す。
fn missing_items(
    assigned: Option<[&PluginSuite; 2]>,
    tables: &[(&'static str, TableRun)],
) -> Vec<String> {
    let Some(suites) = assigned else {
        return vec!["no suite is assigned to this method".to_string()];
    };
    let ran = |case| {
        let mut outcomes = tables.iter().flat_map(|(_, run)| run.outcomes());
        outcomes.any(|o| o.id() == case)
    };
    let mut missing = Vec::new();
    for suite in suites {
        let table = suite.kind().table();
        if !tables.iter().any(|(name, _)| *name == table) {
            missing.push(format!("suite {table}"));
        }
        for (origin, case) in suite.assigned_cases() {
            if !ran(case) {
                missing.push(format!("case {case} of {origin}"));
            }
        }
    }
    missing
}

/// 記述子の方式に割り当てた組（共通の組と方式の組）を全て流し、件数を読める報告を返す。
pub async fn plugin_report<S>(implementation: &'static str, factory: impl Fn() -> S) -> PluginReport
where
    S: PluginUnderTest,
{
    let descriptor = factory().descriptor();
    let assigned = assigned_suites(descriptor.method());
    let mut tables = Vec::new();
    match assigned {
        Some(suites) => {
            for suite in suites {
                let kind = suite.kind();
                let run = run_cases(implementation, &factory, &cases_for::<S>(kind)).await;
                tables.push((kind.table(), run));
            }
        }
        // 未知の方式は 0 件の表にして、合格させない。
        None => {
            let run = run_cases(implementation, &factory, &[]).await;
            tables.push(("plugin::unknown_method", run));
        }
    }
    let missing = missing_items(assigned, &tables);
    PluginReport {
        report: Report {
            contract: "plugin",
            implementation,
            tables,
        },
        descriptor_stable: factory().descriptor() == descriptor,
        plugin_id: descriptor.plugin_id().clone(),
        method: descriptor.method(),
        contract_version: descriptor.contract_version(),
        core_version: CORE_VERSION,
        missing,
    }
}

/// 共通の組と方式の組を全て流し、不合格か 0 件なら試験を失敗させる。
///
/// # Panics
///
/// [`PluginReport::assert_clean`] の条件。
pub async fn plugin<S>(implementation: &'static str, factory: impl Fn() -> S)
where
    S: PluginUnderTest,
{
    plugin_report(implementation, factory).await.assert_clean();
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::future::Future;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    use super::*;

    const METHODS: [ExternalAuthMethod; 3] = [
        ExternalAuthMethod::Oidc,
        ExternalAuthMethod::OAuth,
        ExternalAuthMethod::Saml,
    ];

    fn block_on<F: Future>(f: F) -> F::Output {
        let mut f = pin!(f);
        let mut cx = Context::from_waker(Waker::noop());
        loop {
            if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
                return v;
            }
        }
    }

    /// 必ず合格する偽のケースを流した表。
    fn table(name: &'static str, ids: &[&'static str]) -> (&'static str, TableRun) {
        let cases: Vec<Case<()>> = ids
            .iter()
            .map(|&id| Case {
                id,
                run: |()| Box::pin(async { Ok(()) }),
            })
            .collect();
        (name, block_on(run_cases("fake", || (), &cases)))
    }

    /// 割り当ての全部を流した形の表。SAML の組は 0 件のまま。
    fn assigned_tables(method: ExternalAuthMethod) -> Vec<(&'static str, TableRun)> {
        let [common, own] = assigned_suites(method).expect("suites");
        let common_ids: BTreeSet<_> = common.assigned_cases().map(|c| c.1).collect();
        // `PLG-13/evidence` のように、方式の組の行が指すケースが共通の表にあるものは重ねない。
        let own_ids: BTreeSet<_> = own
            .assigned_cases()
            .map(|c| c.1)
            .filter(|case| !common_ids.contains(case))
            .collect();
        let common_ids: Vec<_> = common_ids.into_iter().collect();
        let own_ids: Vec<_> = own_ids.into_iter().collect();
        vec![
            table(common.kind().table(), &common_ids),
            table(own.kind().table(), &own_ids),
        ]
    }

    fn report(method: ExternalAuthMethod, tables: Vec<(&'static str, TableRun)>) -> PluginReport {
        PluginReport {
            missing: missing_items(assigned_suites(method), &tables),
            report: Report {
                contract: "plugin",
                implementation: "fake",
                tables,
            },
            plugin_id: PluginId::new("fake").expect("id"),
            method,
            contract_version: PluginContractVersion::CURRENT,
            core_version: CORE_VERSION,
            descriptor_stable: true,
        }
    }

    fn failure(check: impl Fn()) -> String {
        let panic = catch_unwind(AssertUnwindSafe(check)).expect_err("must fail");
        panic.downcast_ref::<String>().expect("message").clone()
    }

    /// 表から `case` を抜いて流し直した形。
    fn without(method: ExternalAuthMethod, case: &str) -> Vec<(&'static str, TableRun)> {
        let drop = |(name, run): (&'static str, TableRun)| {
            let ids: Vec<_> = run.outcomes().iter().map(|o| o.id()).collect();
            let kept: Vec<_> = ids.into_iter().filter(|id| *id != case).collect();
            table(name, &kept)
        };
        assigned_tables(method).into_iter().map(drop).collect()
    }

    #[test]
    fn plg44_all_assigned_items_leave_nothing_missing() {
        for method in METHODS {
            let report = report(method, assigned_tables(method));
            assert!(report.missing().is_empty(), "{:?}", report.missing());
        }
    }

    #[test]
    fn plg44_dropping_any_assigned_case_fails() {
        for method in [ExternalAuthMethod::Oidc, ExternalAuthMethod::OAuth] {
            for suite in assigned_suites(method).expect("suites") {
                for (origin, case) in suite.assigned_cases() {
                    let report = report(method, without(method, case));
                    let item = format!("case {case} of {origin}");
                    assert!(report.missing().contains(&item), "{method:?}: {item}");
                    let why = failure(|| report.assert_clean());
                    assert!(why.contains("assigned plugin suites did not run"), "{why}");
                }
            }
        }
    }

    /// 0 件の組（SAML）は、表の名前でしか抜けが分からない。
    #[test]
    fn plg44_dropping_a_whole_suite_fails() {
        for method in METHODS {
            for index in 0..2 {
                let mut tables = assigned_tables(method);
                let (name, _) = tables.remove(index);
                let report = report(method, tables);
                let item = format!("suite {name}");
                assert!(report.missing().contains(&item), "{method:?}: {item}");
                let _ = failure(|| report.assert_clean());
            }
        }
    }

    #[test]
    fn plg36_oauth_needs_the_evidence_case_from_the_common_table() {
        let method = ExternalAuthMethod::OAuth;
        let report = report(method, without(method, "PLG-13/evidence"));
        let item = "case PLG-13/evidence of PLG-13".to_string();
        assert!(report.missing().contains(&item), "{:?}", report.missing());
    }

    #[test]
    fn plg44_a_method_without_a_suite_fails() {
        let missing = missing_items(None, &assigned_tables(ExternalAuthMethod::Oidc));
        assert_eq!(missing, ["no suite is assigned to this method"]);
    }

    #[test]
    fn plg44_the_report_is_matched_against_the_registration() {
        let method = ExternalAuthMethod::Oidc;
        let report = report(method, assigned_tables(method));
        let descriptor = |id, method, version| {
            let id = PluginId::new(id).expect("id");
            PluginDescriptor::new(id, method, version, BTreeSet::new())
        };
        let current = PluginContractVersion::CURRENT;
        let same = descriptor("fake", method, current);
        report.assert_clean_for(&same, CORE_VERSION);
        let next = PluginContractVersion::new(current.major(), current.minor() + 1);
        let cases = [
            (
                "contract_version",
                descriptor("fake", method, next),
                CORE_VERSION,
            ),
            ("core_version", same.clone(), "0.0.0"),
            ("core_version", same, ""),
            (
                "plugin_id",
                descriptor("other", method, current),
                CORE_VERSION,
            ),
            (
                "method",
                descriptor("fake", ExternalAuthMethod::OAuth, current),
                CORE_VERSION,
            ),
        ];
        for (field, descriptor, version) in cases {
            let why = failure(|| report.assert_clean_for(&descriptor, version));
            let expected = format!("mismatched=[\"{field}\"]");
            assert!(why.ends_with(&expected), "{why}");
        }
    }

    /// 版が合っていても、不合格か 0 件なら通さない。
    #[test]
    fn plg44_a_matching_report_with_no_case_still_fails() {
        let method = ExternalAuthMethod::Saml;
        let report = report(method, assigned_tables(method));
        let id = PluginId::new("fake").expect("id");
        let current = PluginContractVersion::CURRENT;
        let descriptor = PluginDescriptor::new(id, method, current, BTreeSet::new());
        let why = failure(|| report.assert_clean_for(&descriptor, CORE_VERSION));
        assert!(why.contains("empty tables="), "{why}");
    }
}
