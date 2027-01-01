//! 依存ポートの契約テストの報告を束ね、ポートの流し忘れを不合格にする（`HOST-24`・`LIB-11`。名前は全て仮称）。
//!
//! 使い方は、各ポートの `_report` の結果を [`HostPortReports::with`] で足し、
//! [`HostPortReports::assert_clean`] を呼ぶ。
//!
//! 見ない範囲:
//! - `factory` が返す実装が本番と同じであること（自己申告）。
//! - `auth_event_sink` の、`AuthEvent::AdminActionRejected` のほかの種別（[`crate::contract::auth_event_sink`]）。
//! - `HOST-24` が挙げない公開の口（`AttemptGate`〔`HOST-26`。試行の制限〕、`client` の `RefreshRequestPort`・
//!   `RefreshRevocationPort`、`plugin-oidc` の `JwksFetch`）。入口は別にあり（`suite::attempt_limit`・
//!   `jwks_fetch`・`refresh_request`・`refresh_revocation`）、この束にも [`HOST_PORTS_WITHOUT_ENTRY`] にも入らない。
//!   常に許可を返す `AttemptGate` でも、この束は合格する。
//! - 各ポートの契約テストの限界と、全ポートを束ねた並行。

use super::Report;

/// 契約テストの入口がある依存ポート（[`Report::contract`] と同じ語）。
///
/// 本体の版を上げると増えることがあり、増えればこの枠の合否は厳しくなる（`LIB-12`）。
pub const HOST_PORTS: &[&str] = &[
    "auth_event_sink",
    "clock",
    "host_authorizer",
    "outbound_http",
    "rng",
    "secret_provider",
];

/// `HOST-24` が挙げるが、公開の入口が無いポート。この枠は確かめず、合格に数えない。
pub const HOST_PORTS_WITHOUT_ENTRY: &[&str] = &[];

/// 依存ポートの報告の束。
///
/// 合格を表す値は返さない（`AUDB-6`）。同じポートの報告は複数足せて、全件の合格を求める。
#[must_use = "call assert_clean"]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostPortReports {
    reports: Vec<Report>,
}

impl HostPortReports {
    /// 空の束を作る。空のままでは [`HostPortReports::assert_clean`] は失敗する。
    pub fn new() -> Self {
        Self::default()
    }

    /// 報告を 1 件足す。
    pub fn with(mut self, report: Report) -> Self {
        self.reports.push(report);
        self
    }

    /// 足した順の報告。
    pub fn reports(&self) -> &[Report] {
        &self.reports
    }

    /// 全ての報告で流したケースの件数。
    pub fn executed(&self) -> usize {
        self.reports.iter().map(Report::executed).sum()
    }

    /// 全ての報告の不合格の件数。
    ///
    /// 空の束でも 0 で、0 は合格を意味しない。合否は [`HostPortReports::assert_clean`] で見る。
    pub fn failed(&self) -> usize {
        self.reports.iter().map(Report::failed).sum()
    }

    /// [`HOST_PORTS`] のうち、報告が無いポート。
    ///
    /// 報告の不合格・0 件・混入は見ない。空の戻り値は合格を意味せず、合否は [`HostPortReports::assert_clean`] で見る。
    pub fn missing(&self) -> Vec<&'static str> {
        HOST_PORTS
            .iter()
            .copied()
            .filter(|port| !self.reports.iter().any(|r| r.contract() == *port))
            .collect()
    }

    /// 流し忘れ・混入・不合格があれば試験を失敗させる。問題は全部まとめて出す。
    ///
    /// # Panics
    ///
    /// 次のどれか。
    /// - [`HOST_PORTS`] に報告の無いポートがある。
    /// - [`HOST_PORTS`] に無い契約の報告がある。
    /// - どれかの報告が [`Report::assert_clean`] の条件に当たる。
    pub fn assert_clean(&self) {
        let mut problems = Vec::new();
        let missing = self.missing();
        if !missing.is_empty() {
            problems.push(format!("missing ports: {missing:?}"));
        }
        for report in &self.reports {
            if !HOST_PORTS.contains(&report.contract()) {
                problems.push(format!(
                    "not a host port: contract {} for {}",
                    report.contract(),
                    report.implementation()
                ));
            }
            problems.extend(report.problem());
        }
        assert!(
            problems.is_empty(),
            "host port contracts failed: {}",
            problems.join("; ")
        );
    }
}

// `Report` は crate の外から作れないので、混入と 0 件の形はここで確かめる。
#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::{Case, TableRun, run_cases};
    use std::future::Future;
    use std::task::{Context, Poll, Waker};

    struct Nothing;

    fn run(table: &[Case<Nothing>]) -> TableRun {
        let mut fut = std::pin::pin!(run_cases("a", || Nothing, table));
        match fut.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(v) => v,
            Poll::Pending => panic!("pending"),
        }
    }

    fn passing() -> TableRun {
        run(&[Case {
            id: "c1",
            run: |_| Box::pin(async { Ok(()) }),
        }])
    }

    fn report(contract: &'static str, tables: Vec<(&'static str, TableRun)>) -> Report {
        Report {
            contract,
            implementation: "a",
            tables,
        }
    }

    fn every_port() -> HostPortReports {
        HOST_PORTS
            .iter()
            .fold(HostPortReports::new(), |bundle, port| {
                bundle.with(report(port, vec![("t", passing())]))
            })
    }

    #[test]
    fn assert_clean_accepts_every_port() {
        every_port().assert_clean();
    }

    #[test]
    #[should_panic(expected = "not a host port: contract session for a")]
    fn assert_clean_rejects_a_report_that_is_not_a_port() {
        every_port()
            .with(report("session", vec![("t", passing())]))
            .assert_clean();
    }

    #[test]
    #[should_panic(expected = "contract clock failed for a: tables=0")]
    fn assert_clean_rejects_a_port_report_without_tables() {
        every_port()
            .with(report("clock", Vec::new()))
            .assert_clean();
    }

    #[test]
    #[should_panic(expected = "empty tables=[\"empty\"]")]
    fn assert_clean_rejects_a_port_report_without_executed_cases() {
        every_port()
            .with(report("rng", vec![("empty", run(&[]))]))
            .assert_clean();
    }
}
