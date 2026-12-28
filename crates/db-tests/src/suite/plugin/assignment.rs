//! 外部ログイン Plugin の契約テストの、組の割り当ての表（`PLG-36`・`PLG-43`・`PLG-44`。名前は全て仮称）。
//!
//! - 割り当ての正本は `PLG-36` の行の「割り当ての一覧」で、ここは写し。行の ID とケース名だけを持つ。
//! - 引数は方式だけで、組や行を省く引数・設定・feature を置かない（`PLG-43`）。
//! - 入口（`plugin.rs`）は、流す組と抜けの確認の両方をこの表から決める。
//! - 表があること、行にケースがあることは、行を満たしたことを意味しない（`ACPT-7`）。

use fandhe_auth_core::plugin_registry::ExternalAuthMethod;

/// 組の種類。ケース表との対応は `plugin.rs` の網羅の `match`。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SuiteKind {
    Common,
    Oidc,
    OAuth,
    Saml,
}

impl SuiteKind {
    /// 表の名前（`suite::TABLES`・`suite::EMPTY_TABLES` と同じ）。
    pub(super) const fn table(self) -> &'static str {
        match self {
            Self::Common => "plugin::common::common_cases",
            Self::Oidc => "plugin::oidc::oidc_cases",
            Self::OAuth => "plugin::oauth::oauth_cases",
            Self::Saml => "plugin::saml::saml_cases",
        }
    }
}

/// 契約テストの 1 つの組。
pub(super) struct PluginSuite {
    kind: SuiteKind,
    /// 割り当ての一覧の行。
    rows: &'static [AssignedRow],
    /// この組の行に無いケース。
    extra_cases: &'static [&'static str],
}

/// 一覧の 1 行。
struct AssignedRow {
    /// ビヘイビア ID。
    id: &'static str,
    /// その行を見るケース（一部だけを見るものを含む）。空は見る入力が無く、充足ではない（`AUDB-6`）。
    cases: &'static [&'static str],
}

impl PluginSuite {
    /// 組の種類。
    pub(super) const fn kind(&self) -> SuiteKind {
        self.kind
    }

    /// 割り当てたケースの（出所、ケース名）。出所は行の ID で、行に無いケースは表の名前。
    pub(super) fn assigned_cases(&self) -> impl Iterator<Item = (&'static str, &'static str)> {
        let table = self.kind.table();
        let rows = self
            .rows
            .iter()
            .flat_map(|r| r.cases.iter().map(|&case| (r.id, case)));
        rows.chain(self.extra_cases.iter().map(move |&case| (table, case)))
    }
}

const fn row(id: &'static str, cases: &'static [&'static str]) -> AssignedRow {
    AssignedRow { id, cases }
}

const COMMON: PluginSuite = PluginSuite {
    kind: SuiteKind::Common,
    rows: &[
        row("PLG-1", &["PLG-20/connection"]),
        row("PLG-2", &[]),
        row("PLG-3", &[]),
        row("PLG-4", &[]),
        // `state` が認可要求に載ることは方式の組が見る。保存と結び付けを見るケースは無い。
        row("PLG-5", &[]),
        row("PLG-12", &[]),
        row("PLG-15", &["PLG-15/identity"]),
        row("PLG-20", &["PLG-20/connection"]),
        row("PLG-21", &["PLG-21/stateless"]),
        row("PLG-29", &[]),
        row("PLG-30", &["PLG-30/malformed"]),
        row("PLG-32", &[]),
        row("PLG-38", &["PLG-38/leak"]),
        row("PLG-40", &[]),
        row("PLG-41", &[]),
        row("PLG-42", &[]),
        // 根拠の種別だけを見る。
        row("PLG-43", &["PLG-13/evidence"]),
    ],
    extra_cases: &["PLG-24/descriptor", "HOST-8/allowlist", "LIB-7/transport"],
};

const OIDC: PluginSuite = PluginSuite {
    kind: SuiteKind::Oidc,
    rows: &[
        // `nonce`。認可要求に載ることだけを見る。
        row("PLG-5", &["PLG-6/pkce"]),
        row("PLG-6", &["PLG-6/pkce"]),
        row("PLG-7", &["PLG-7/nonce"]),
        row("PLG-8", &["PLG-8/signature"]),
        row("PLG-9", &["PLG-9/issuer-audience"]),
        row("PLG-10", &["PLG-10/time"]),
        row("PLG-16", &[]),
        row("PLG-39", &["PLG-39/reauthentication"]),
        row("PLG-42", &[]),
    ],
    extra_cases: &["PLG-30/id-token-claims"],
};

const OAUTH: PluginSuite = PluginSuite {
    kind: SuiteKind::OAuth,
    rows: &[
        row("PLG-6", &["PLG-6/exchange"]),
        // ケースは共通の表にある。
        row("PLG-13", &["PLG-13/evidence"]),
        row("PLG-14", &["PLG-14/token"]),
        row("PLG-16", &[]),
        row("PLG-39", &["PLG-39/reauthentication"]),
        row("PLG-42", &[]),
    ],
    extra_cases: &[],
};

// 0 件の組。否定の試験の 4 種類が必須の最小で、減らすには利用者の決定が要る（`D-2026-12-19-8` の (3)(b)）。
const SAML: PluginSuite = PluginSuite {
    kind: SuiteKind::Saml,
    rows: &[
        row("PLG-16", &[]),
        row("PLG-33", &[]),
        row("PLG-34", &[]),
        row("PLG-39", &[]),
        row("PLG-42", &[]),
    ],
    extra_cases: &[],
};

/// 方式に割り当てた組を、共通の組・方式の組の順で返す。
///
/// `None` は組が無い方式で、呼び出し側は不合格にする（共通の組だけで合格させない）。
/// Should の行も、その方式の組の合格条件に入る（`PLG-36`）。
// method-check: suite
pub(super) const fn assigned_suites(
    method: ExternalAuthMethod,
) -> Option<[&'static PluginSuite; 2]> {
    match method {
        ExternalAuthMethod::Oidc => Some([&COMMON, &OIDC]),
        ExternalAuthMethod::OAuth => Some([&COMMON, &OAUTH]),
        ExternalAuthMethod::Saml => Some([&COMMON, &SAML]),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use fandhe_auth_core::external_login::PluginError;
    use fandhe_auth_core::outbound_http::{
        ConnectionOutbound, OutboundHttp, OutboundRequest, OutboundResponse,
    };
    use fandhe_auth_core::plugin_registry::PluginDescriptor;
    use fandhe_auth_secret::SecretString;

    use super::*;
    use crate::contract::plugin::common::common_cases;
    use crate::contract::plugin::oauth::oauth_cases;
    use crate::contract::plugin::oidc::oidc_cases;
    use crate::contract::plugin::saml::saml_cases;
    use crate::contract::plugin::{
        CodeChallengeSource, IdpAnswer, IdpIdentifier, PluginFlow, PluginOutcome, PluginUnderTest,
        ReauthenticationParameter,
    };
    use crate::suite::{EMPTY_TABLES, TABLES};

    /// ケース名を取るための型。どの口も呼ばれない。
    struct NamesOnly;

    impl CodeChallengeSource for NamesOnly {
        fn code_challenge(&self, _: &SecretString) -> SecretString {
            unreachable!()
        }
    }

    impl PluginUnderTest for NamesOnly {
        fn descriptor(&self) -> PluginDescriptor {
            unreachable!()
        }
        fn destinations(&self, _: &PluginFlow) -> Vec<String> {
            unreachable!()
        }
        fn token_destination(&self, _: &PluginFlow) -> String {
            unreachable!()
        }
        fn issued_to_destination(&self, _: &PluginFlow) -> Option<String> {
            unreachable!()
        }
        fn reauthentication_parameter(&self) -> Option<ReauthenticationParameter> {
            unreachable!()
        }
        fn identifier(&self, _: u32) -> IdpIdentifier {
            unreachable!()
        }
        fn max_response_bytes(&self) -> usize {
            unreachable!()
        }
        fn begin(&self, _: &PluginFlow) -> Result<SecretString, PluginError> {
            unreachable!()
        }
        async fn complete<H: OutboundHttp>(
            &self,
            _: &PluginFlow,
            _: &ConnectionOutbound<'_, H>,
        ) -> Result<PluginOutcome, PluginError> {
            unreachable!()
        }
        fn encode(&self, _: &OutboundRequest, _: &IdpAnswer) -> OutboundResponse {
            unreachable!()
        }
    }

    const METHODS: [ExternalAuthMethod; 3] = [
        ExternalAuthMethod::Oidc,
        ExternalAuthMethod::OAuth,
        ExternalAuthMethod::Saml,
    ];

    fn case_ids(method: Option<ExternalAuthMethod>) -> Vec<&'static str> {
        let cases = match method {
            None => common_cases::<NamesOnly>(),
            Some(ExternalAuthMethod::Oidc) => oidc_cases::<NamesOnly>(),
            Some(ExternalAuthMethod::OAuth) => oauth_cases::<NamesOnly>(),
            Some(ExternalAuthMethod::Saml) => saml_cases::<NamesOnly>(),
            Some(other) => panic!("no case table for {other:?}"),
        };
        cases.iter().map(|c| c.id).collect()
    }

    fn suites(method: ExternalAuthMethod) -> [&'static PluginSuite; 2] {
        assigned_suites(method).expect("suites")
    }

    fn row_ids(suite: &PluginSuite) -> Vec<&'static str> {
        suite.rows.iter().map(|r| r.id).collect()
    }

    fn row_cases(suite: &PluginSuite) -> BTreeSet<&'static str> {
        suite
            .rows
            .iter()
            .flat_map(|r| r.cases.iter().copied())
            .collect()
    }

    #[test]
    fn plg44_every_method_gets_the_common_suite_and_its_own() {
        let expected = [
            "plugin::oidc::oidc_cases",
            "plugin::oauth::oauth_cases",
            "plugin::saml::saml_cases",
        ];
        for (method, own) in METHODS.into_iter().zip(expected) {
            let [common, specific] = suites(method);
            assert_eq!(
                common.kind.table(),
                "plugin::common::common_cases",
                "{method:?}"
            );
            assert_eq!(specific.kind.table(), own, "{method:?}");
        }
    }

    /// 行を消す・足す・移すと落ちる。期待値は `PLG-36` の一覧から直接並べる。
    #[test]
    fn plg36_rows_match_the_assignment_list() {
        let ids = |numbers: &[u32]| -> Vec<String> {
            numbers.iter().map(|n| format!("PLG-{n}")).collect()
        };
        let [common, oidc] = suites(ExternalAuthMethod::Oidc);
        assert_eq!(
            row_ids(common),
            ids(&[
                1, 2, 3, 4, 5, 12, 15, 20, 21, 29, 30, 32, 38, 40, 41, 42, 43
            ])
        );
        assert_eq!(row_ids(oidc), ids(&[5, 6, 7, 8, 9, 10, 16, 39, 42]));
        let oauth = suites(ExternalAuthMethod::OAuth)[1];
        assert_eq!(row_ids(oauth), ids(&[6, 13, 14, 16, 39, 42]));
        let saml = suites(ExternalAuthMethod::Saml)[1];
        assert_eq!(row_ids(saml), ids(&[16, 33, 34, 39, 42]));
    }

    /// 見るケースが無い行（充足ではない）が黙って変わらないようにする。
    #[test]
    fn plg36_rows_without_a_case_are_fixed() {
        let empty = |suite: &PluginSuite| -> Vec<&'static str> {
            suite
                .rows
                .iter()
                .filter(|r| r.cases.is_empty())
                .map(|r| r.id)
                .collect()
        };
        let [common, oidc] = suites(ExternalAuthMethod::Oidc);
        assert_eq!(
            empty(common),
            [
                "PLG-2", "PLG-3", "PLG-4", "PLG-5", "PLG-12", "PLG-29", "PLG-32", "PLG-40",
                "PLG-41", "PLG-42",
            ]
        );
        assert_eq!(empty(oidc), ["PLG-16", "PLG-42"]);
        let oauth = suites(ExternalAuthMethod::OAuth)[1];
        assert_eq!(empty(oauth), ["PLG-16", "PLG-42"]);
        let saml = suites(ExternalAuthMethod::Saml)[1];
        assert_eq!(
            empty(saml),
            ["PLG-16", "PLG-33", "PLG-34", "PLG-39", "PLG-42"]
        );
    }

    #[test]
    fn plg36_cases_and_rows_refer_to_each_other() {
        let common_ids = case_ids(None);
        let mut method_row_cases = BTreeSet::new();
        for method in METHODS {
            let specific = suites(method)[1];
            let own = case_ids(Some(method));
            let rows = row_cases(specific);
            for case in &own {
                assert!(
                    rows.contains(case) || specific.extra_cases.contains(case),
                    "{method:?}: unassigned case {case}"
                );
            }
            for case in rows.iter().chain(specific.extra_cases) {
                assert!(
                    own.contains(case) || common_ids.contains(case),
                    "{method:?}: missing case {case}"
                );
            }
            method_row_cases.extend(rows);
        }
        let common = suites(ExternalAuthMethod::Oidc)[0];
        let rows = row_cases(common);
        for case in &common_ids {
            assert!(
                rows.contains(case)
                    || common.extra_cases.contains(case)
                    || method_row_cases.contains(case),
                "unassigned common case {case}"
            );
        }
        for case in rows.iter().chain(common.extra_cases) {
            assert!(common_ids.contains(case), "missing common case {case}");
        }
    }

    /// この組の行にあるケースは、例外の欄へ逃がせない。
    #[test]
    fn plg36_extra_cases_are_not_listed_rows() {
        for method in METHODS {
            for suite in suites(method) {
                for case in suite.extra_cases {
                    let id = case.split_once('/').expect("case id").0;
                    assert!(!row_ids(suite).contains(&id), "{case}");
                }
            }
        }
    }

    #[test]
    fn plg36_table_names_are_known_to_the_entry_lists() {
        for method in METHODS {
            for suite in suites(method) {
                let name = ("plugin", suite.kind.table());
                assert!(
                    TABLES.contains(&name) || EMPTY_TABLES.contains(&name),
                    "{}",
                    suite.kind.table()
                );
            }
        }
    }

    /// 0 件の組を充足に見せない。
    #[test]
    fn plg36_saml_suite_has_no_case() {
        let saml = suites(ExternalAuthMethod::Saml)[1];
        assert!(case_ids(Some(ExternalAuthMethod::Saml)).is_empty());
        assert!(row_cases(saml).is_empty());
        assert!(saml.extra_cases.is_empty());
    }
}
