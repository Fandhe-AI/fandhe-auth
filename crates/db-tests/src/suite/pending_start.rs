//! `client` の開始した値の保存の口の契約ケースを流す入口と報告（`OCL-49`・LIB-11・#8097。名前は仮称）。
//!
//! 13 件を流す。保存して取り出せる・上書きしない・同時の保存と消費が 1 回だけ・ほかの行・`peek` が状態を
//! 変えない・期限の境界・渡された時刻だけで判定する・期限切れの行の読み・期限切れは使用済み・`i64::MAX`・
//! 片付けの範囲と件数を見る（`D-2026-12-30-11` の (3)(c)）。
//!
//! 期限の過ぎた行の消し方は [`ExpiredRowDeletion`] で宣言する。宣言は報告に必ず出る。
//! - [`ExpiredRowDeletion::Automatic`] を宣言すると、`NotFound` も合格になる場面が 1 つだけ増える。
//!   期限が実際の時刻より前の行を `peek` し、期限以後の時刻で `consume_once` する件（`expired peek`。
//!   `D-2026-12-30-12` の (3)(c)(e)・`D-2026-12-30-13` の (3)(h)）。期限を先に置いて渡す時刻だけを進める件（期限ちょうど・
//!   `i64::MAX`・片付けで残る行）と、期限内の行の `NotFound` は、宣言しても不合格。片付けで消した行の
//!   `NotFound` は、どの保存先でも正しい。
//! - 見込む分が 10 秒未満の宣言では、保存先が自分の時計でも判定していないかの 1 件を流さず、
//!   「確かめられない」と報告に出す。不合格にしないが、合格にも数えない（同 (3)(i)）。
//!
//! 見ない範囲（組込み先がコードや自分の試験で確かめる）:
//! - 別のプロセス・別の台をまたぐ 1 回だけの消費。同時の呼び出しが実際に重なったか（1 回の合格を、
//!   欠陥が無いことの根拠にしない）。
//! - 見込む分が足りているか、宣言した秒数が実際の設定と同じか、自動の削除が働くか。期限より
//!   1 時間以上前に消す形でない早すぎる削除は見つからないことがある。
//! - 行が残る間は暗号文を返す義務のうち、宣言した保存先が返さない形。
//! - 確定の確認の後に値を返すこと、成否が分からないときに `Err` を返すこと、接続の失敗を `NotFound` に
//!   置き換えないこと（`D-2026-12-30-11` の (3)(b)。この入口は失敗を起こさない）。
//! - 永続化・復元・巻き戻し、ほかの列やログへの書き込み、流した実装が本番と同じであること。
//! - 使用済み・期限切れにした行に、暗号文が残っていること（口の戻り値では分からない。消費の更新で消すことをコードで確かめる）。
//! - 3 つ以上の同時の呼び出しと、保存・消費・片付けの重なり。
//! - 200 行を超える片付けの打ち切り、4,096 文字を超える値、試験が使わない文字を含む値。
//! - 消費に渡された時刻をほかの行の片付けに使う形のうち、`i64::MAX` のときだけ避けるもの。
//! - 使用済みの印を、行の期限より早く消す形（上の早すぎる削除と同じ理由で見つからないことがある）。
//! - 自動削除を宣言した保存先が、期限の過ぎた行を `put` で上書きする形。
//! - 使用済みで、期限が実際の時刻より前の行を `put` で上書きする形（期限内に使った行も、期限切れの取り出しで使用済みにした行も）。
//! - 多くの行を片付けた後の書き込みと、件数が多いときだけ期限内の行や使用済みの印まで消す形。
//! - 見込む分が 10 秒未満の宣言では、行が残っているのに保存先の時計で断る形。
//!
//! 正しい保存先でも落ちる条件:
//! - 保存先の時計の確かめは、試験の環境で時計のずれが見込む分の半分より小さいことを前提にする。
//! - 見込む分がごく小さい保存先で、期限の過ぎた値の `put` を受け付けない作り（保持の時間が 0 になる）。
//!
//! 同期の lock を保ったまま譲り、別の呼び出しが poll の中でその lock を待つ口は、試験が止まる（始めた
//! ケースの名前を標準エラーに出す）。呼び出しは、合格する実装で 1 回の実行につき 1,100 回あまり。

use std::fmt;
use std::io::Write;
use std::time::Duration;

use crate::contract::pending_start_store::{
    ExpiredRowDeletion, PASSED_TIME_ONLY, PendingCx, PendingDrive, PendingStartStoreEnvironment,
    Task, run, store_cases,
};
use crate::contract::session_token_store::{UnconfirmedReason, Verdict};

/// 保存の口の契約ケースの報告。この module の入口だけが作る（欄は非公開）。
///
/// ```compile_fail
/// use fandhe_auth_db_tests::suite::{ExpiredRowDeletion, PendingStartStoreReport};
/// let r = PendingStartStoreReport { implementation: "a", expired_rows: ExpiredRowDeletion::PurgeOnly, outcomes: Vec::new(), accepted_not_found: false };
/// ```
///
/// 型の参照だけなら通る（上の失敗が欄の非公開によることの対照）。
///
/// ```
/// use fandhe_auth_db_tests::suite::PendingStartStoreReport;
/// let r: Option<PendingStartStoreReport> = None;
/// ```
#[must_use = "read the counts or call assert_clean"]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingStartStoreReport {
    implementation: &'static str,
    expired_rows: ExpiredRowDeletion,
    outcomes: Vec<(&'static str, Verdict)>,
    accepted_not_found: bool,
}

impl PendingStartStoreReport {
    /// 呼び出し側が渡した実装の表示名。
    pub fn implementation(&self) -> &'static str {
        self.implementation
    }

    /// 呼び出し側の宣言。
    pub fn expired_rows(&self) -> ExpiredRowDeletion {
        self.expired_rows
    }

    /// ケース名と結果の組。
    pub fn outcomes(&self) -> &[(&'static str, Verdict)] {
        &self.outcomes
    }

    /// 宣言によって、期限の過ぎた行の `NotFound` を認めたことがあるか。
    pub fn accepted_not_found(&self) -> bool {
        self.accepted_not_found
    }

    /// 流したケースの件数。
    pub fn executed(&self) -> usize {
        self.outcomes.len()
    }

    /// 不合格の件数。
    pub fn failed(&self) -> usize {
        self.outcomes
            .iter()
            .filter(|(_, v)| matches!(v, Verdict::Failed(_)))
            .count()
    }

    /// 確かめられなかった件数（合格に数えない）。
    pub fn unconfirmed(&self) -> usize {
        self.outcomes
            .iter()
            .filter(|(_, v)| matches!(v, Verdict::Unconfirmed(_)))
            .count()
    }

    /// 不合格にしない「確かめられない」は、見込む分が短い宣言の 1 件だけ。
    fn tolerated(&self, name: &str, reason: UnconfirmedReason) -> bool {
        name == PASSED_TIME_ONLY
            && reason == UnconfirmedReason::SkewMarginTooShort
            && self.expired_rows.margin_too_short()
    }

    /// 認める条件が漏れないことの試験にだけ使う。
    #[cfg(test)]
    pub(crate) fn set_expired_rows(&mut self, expired_rows: ExpiredRowDeletion) {
        self.expired_rows = expired_rows;
    }

    #[cfg(test)]
    pub(crate) fn set_outcomes(&mut self, outcomes: Vec<(&'static str, Verdict)>) {
        self.outcomes = outcomes;
    }

    fn problems(&self) -> Vec<String> {
        let mut problems = Vec::new();
        if self.outcomes.is_empty() {
            problems.push("no case was executed".to_string());
        }
        for &(name, verdict) in &self.outcomes {
            match verdict {
                Verdict::Failed(reason) => problems.push(format!("failed: {name}: {reason}")),
                Verdict::Unconfirmed(reason) if !self.tolerated(name, reason) => {
                    problems.push(format!("unconfirmed: {name}: {reason:?}"));
                }
                _ => {}
            }
        }
        problems
    }

    /// 不合格・実行 0 件・認めない「確かめられない」のどれかがあれば試験を失敗させる。
    /// 合格を表す値は返さない（AUDB-6）。
    ///
    /// # Panics
    ///
    /// 上の条件のどれか。
    pub fn assert_clean(&self) {
        let problems = self.problems();
        assert!(problems.is_empty(), "{self}problems: {problems:#?}");
    }
}

impl fmt::Display for PendingStartStoreReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "pending start store contract for {}: executed={}, failed={}, unconfirmed={}",
            self.implementation,
            self.executed(),
            self.failed(),
            self.unconfirmed(),
        )?;
        match self.expired_rows {
            ExpiredRowDeletion::PurgeOnly => writeln!(f, "  expired rows: purge only")?,
            ExpiredRowDeletion::Automatic { skew_margin_secs } => writeln!(
                f,
                "  expired rows: automatic deletion, declared margin {skew_margin_secs} s"
            )?,
        }
        if self.accepted_not_found {
            writeln!(
                f,
                "  accepted NotFound for an expired row by the declaration: expired peek"
            )?;
        }
        for &(name, verdict) in &self.outcomes {
            match verdict {
                Verdict::Failed(reason) => writeln!(f, "  failed: {name}: {reason}")?,
                Verdict::Unconfirmed(reason) => writeln!(
                    f,
                    "  unconfirmed (not counted as passed): {name}: {reason:?}"
                )?,
                Verdict::Passed => {}
            }
        }
        Ok(())
    }
}

/// 13 件の報告を、表示せずに作る。
pub(crate) fn pending_report<E: PendingStartStoreEnvironment>(
    implementation: &'static str,
    environment: &E,
    advance: &dyn Fn(Task<'_>, Duration),
    response_limit: Duration,
    expired_rows: ExpiredRowDeletion,
    announce: bool,
) -> PendingStartStoreReport {
    let drive = PendingDrive {
        advance,
        limit: response_limit,
    };
    let mut cx = PendingCx::new(environment, drive, expired_rows);
    cx.announce = announce;
    let outcomes = run(&store_cases(), &cx);
    PendingStartStoreReport {
        implementation,
        expired_rows,
        outcomes,
        accepted_not_found: cx.accepted_not_found.get(),
    }
}

/// 13 件を流して報告を返す。引数は [`pending_start_store`] と同じ。
pub fn pending_start_store_report<E: PendingStartStoreEnvironment>(
    implementation: &'static str,
    environment: &E,
    advance: impl Fn(Task<'_>, Duration),
    response_limit: Duration,
    expired_rows: ExpiredRowDeletion,
) -> PendingStartStoreReport {
    let report = pending_report(
        implementation,
        environment,
        &advance,
        response_limit,
        expired_rows,
        true,
    );
    // 試験の出力の取り込みに隠れないように、報告を標準エラーへ直接書く。
    let _ = write!(std::io::stderr().lock(), "{report}");
    report
}

/// 組込み先の保存の口に契約ケース 13 件を流し、問題があれば試験を失敗させる。
///
/// - `advance`: future を、完了するか渡した時間が過ぎるまで進める関数。
/// - `response_limit`: 応答 1 回の上限。超えた呼び出しは不合格。
/// - `expired_rows`: 期限の過ぎた行を保存先がどう消すか。既定は無い。
///
/// # Panics
///
/// [`PendingStartStoreReport::assert_clean`] の条件。
pub fn pending_start_store<E: PendingStartStoreEnvironment>(
    implementation: &'static str,
    environment: &E,
    advance: impl Fn(Task<'_>, Duration),
    response_limit: Duration,
    expired_rows: ExpiredRowDeletion,
) {
    pending_start_store_report(
        implementation,
        environment,
        advance,
        response_limit,
        expired_rows,
    )
    .assert_clean();
}
