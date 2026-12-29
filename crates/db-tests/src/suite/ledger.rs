//! 台帳の保存先の候補 1 つに、台帳の 2 つの入口をまとめて流す（TASK-617 1/8。AUDB-68。名前は仮称）。
//!
//! 候補は型が違うので、候補ごとに 1 回呼ぶ。
//! [`super::ledger_raw_records`]（試験専用の口が要る）はここでは流さないので、候補ごとに最後に別に流す。

use super::{Report, ledger_application_report, tombstone_ledger_report};
use crate::contract::ledger_pair::LedgerPair;
use fandhe_auth_core::db_contract::{LedgerApplicationStore, TombstoneLedger};

/// 候補 1 つ分の報告。[`ledger_candidate_report`] だけが作る。
#[must_use = "read the counts or call assert_clean"]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerCandidateReport {
    ledger: Report,
    application: Report,
}

impl LedgerCandidateReport {
    /// 呼び出し側が渡した候補の表示名。
    pub fn candidate(&self) -> &'static str {
        self.ledger.implementation()
    }

    /// `tombstone_ledger` の報告。
    pub fn ledger(&self) -> &Report {
        &self.ledger
    }

    /// `ledger_application` の報告。
    pub fn application(&self) -> &Report {
        &self.application
    }

    /// 2 つの報告で流したケースの件数。
    pub fn executed(&self) -> usize {
        self.ledger.executed() + self.application.executed()
    }

    /// 2 つの報告の不合格の件数。
    pub fn failed(&self) -> usize {
        self.ledger.failed() + self.application.failed()
    }

    /// 2 つの報告のどちらかが不合格か実測なしなら試験を失敗させる（AUDB-6）。
    ///
    /// # Panics
    ///
    /// [`Report::assert_clean`] の条件。文言に候補の表示名が入る。
    pub fn assert_clean(&self) {
        self.ledger.assert_clean();
        self.application.assert_clean();
    }
}

/// 候補に台帳の表、再適用の表の順に流す（再適用の表は番号が止まった状態で終わるので後）。
pub async fn ledger_candidate_report<L, A>(
    candidate: &'static str,
    factory: impl Fn() -> LedgerPair<L, A>,
) -> LedgerCandidateReport
where
    L: TombstoneLedger,
    A: LedgerApplicationStore,
{
    let ledger = tombstone_ledger_report(candidate, &factory).await;
    let application = ledger_application_report(candidate, &factory).await;
    LedgerCandidateReport {
        ledger,
        application,
    }
}

/// [`ledger_candidate_report`] を流し、不合格か 0 件なら試験を失敗させる。
///
/// # Panics
///
/// [`LedgerCandidateReport::assert_clean`] の条件。
pub async fn ledger_candidate<L, A>(candidate: &'static str, factory: impl Fn() -> LedgerPair<L, A>)
where
    L: TombstoneLedger,
    A: LedgerApplicationStore,
{
    ledger_candidate_report(candidate, factory)
        .await
        .assert_clean();
}
