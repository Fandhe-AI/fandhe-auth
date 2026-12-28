//! 外部ログイン Plugin の入口。表も方式も呼び出し側は選べない（`LIB-12`・`PLG-44`。名前は仮称）。

use fandhe_auth_core::external_login::PluginId;
use fandhe_auth_core::plugin_registry::{ExternalAuthMethod, PluginContractVersion};

use super::Report;
use crate::contract::plugin::PluginUnderTest;
use crate::contract::plugin::common::common_cases;
use crate::contract::plugin::oauth::oauth_cases;
use crate::contract::plugin::oidc::oidc_cases;
use crate::contract::plugin::saml::saml_cases;
use crate::runner::run_cases;

mod assignment;

/// 流した本体の版。core と db-tests は `=` の完全固定で同じ版になる前提で、試験が版と照合する。
/// `env!` で取らないのは、本番メンバーでは `make html-scan` の H3 に数えられるため。
const CORE_VERSION: &str = "0.0.12";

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
#[must_use = "call assert_clean"]
#[derive(Debug, Clone)]
pub struct PluginReport {
    report: Report,
    plugin_id: PluginId,
    method: ExternalAuthMethod,
    contract_version: PluginContractVersion,
    core_version: &'static str,
    descriptor_stable: bool,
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

    /// 不合格・実測なし・記述子の変化なら試験を失敗させる。合格を表す値は返さない（`AUDB-6`）。
    ///
    /// 方式の組が 0 件（SAML・未知の方式）なら必ず失敗する。
    ///
    /// # Panics
    ///
    /// 流す前後で記述子が違うか、[`Report::assert_clean`] の条件。
    pub fn assert_clean(&self) {
        assert!(
            self.descriptor_stable,
            "plugin descriptor changed while running: {}",
            self.implementation()
        );
        self.report.assert_clean();
    }
}

/// 共通の組と、記述子の方式の組を全て流し、件数を読める報告を返す。
pub async fn plugin_report<S>(implementation: &'static str, factory: impl Fn() -> S) -> PluginReport
where
    S: PluginUnderTest,
{
    let descriptor = factory().descriptor();
    let common = common_cases::<S>();
    let (name, cases) = match descriptor.method() {
        ExternalAuthMethod::Oidc => ("plugin::oidc::oidc_cases", oidc_cases::<S>()),
        ExternalAuthMethod::OAuth => ("plugin::oauth::oauth_cases", oauth_cases::<S>()),
        ExternalAuthMethod::Saml => ("plugin::saml::saml_cases", saml_cases::<S>()),
        // 未知の方式は 0 件の表にして、合格させない。
        _ => ("plugin::unknown_method", Vec::new()),
    };
    let tables = vec![
        (
            "plugin::common::common_cases",
            run_cases(implementation, &factory, &common).await,
        ),
        (name, run_cases(implementation, &factory, &cases).await),
    ];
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
