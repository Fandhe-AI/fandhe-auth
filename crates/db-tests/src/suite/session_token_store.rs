//! `client` の保存の口の契約ケースを流す入口と報告（TASK-325。OCL-56・AUDB-20・LIB-11。名前は仮称）。
//!
//! [`session_token_store`] は実際の保存先に流せる 26 件、[`session_token_store_interleaved`] は
//! 割り込みの総当たり 3 件（poll の回数で進み方が決まる模擬専用）を流す。
//!
//! 見ない範囲: 割り込みの総当たり（実際の保存先）、別のプロセス、2 つの口が状態を共有していないこと
//! （型では防げない）、流した実装が本番と同じであること、失効の直後に値の欄を表にある別の値へ
//! 置き換える形、別の保存先に置いたアクセストークンの扱い（読み戻しが返すものだけを見る）。排他の確かめは時間に頼る確率的なもので、
//! 2 つの key の世代が違う保存先では、key を無視する解放の検出が弱くなる。順の実行は呼び出しが多く
//! （6,435 通りと 9,455 通りの手順を、組ごとに新しい記録で流す）、実際の保存先では時間が掛かる。
//!
//! `Err` の呼び出しは、効き（印・書き込み）が残ることも残らないこともあるとして照らす（型の doc。
//! この照らし方は Claude の読み）。同時の開始と保存は、成立を返すのが多くて 1 件で、`Err` があれば
//! 0 件も通し、後の記録で確かめる。同時の呼び出しは 2 つの口に分けるが、重なるかは保存先と進める
//! 関数によるので、実際の保存先では重ならない回がありうる（その回は、口ごとの lock だけの実装も通る）。

use std::fmt;
use std::io::Write;
use std::time::Duration;

use crate::contract::session_token_store::{
    Case, Cx, Drive, POLL_BOUND, SessionTokenStoreEnvironment, Task, UnconfirmedReason, Verdict,
    interleaved_cases, poll_advance, run, store_cases,
};

/// 宣言できる（ケース名, 理由）の組。
const DECLARABLE: [(&str, UnconfirmedReason); 6] = [
    ("held mark", UnconfirmedReason::HolderWaited),
    ("held store", UnconfirmedReason::HolderWaited),
    ("held revoke", UnconfirmedReason::HolderWaited),
    ("held mark over time", UnconfirmedReason::HolderWaited),
    ("marks over time", UnconfirmedReason::TimeNotPassed),
    ("held mark over time", UnconfirmedReason::TimeNotPassed),
];

/// [`session_token_store`] が流さないケース。
const NOT_RUN: &[&str] = &[
    "interleaved begin",
    "interleaved store",
    "interleaved release",
];

/// 保存の口の契約ケースの報告。この module の入口だけが作る（欄は非公開）。
///
/// ```compile_fail
/// use fandhe_auth_db_tests::suite::SessionTokenStoreReport;
/// let r = SessionTokenStoreReport { implementation: "a", outcomes: Vec::new(), declared: Vec::new(), not_run: &[] };
/// ```
///
/// 型の参照だけなら通る（上の失敗が欄の非公開によることの対照）。
///
/// ```
/// use fandhe_auth_db_tests::suite::SessionTokenStoreReport;
/// let r: Option<SessionTokenStoreReport> = None;
/// ```
#[must_use = "read the counts or call assert_clean"]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionTokenStoreReport {
    implementation: &'static str,
    outcomes: Vec<(&'static str, Verdict)>,
    declared: Vec<(&'static str, UnconfirmedReason)>,
    not_run: &'static [&'static str],
}

impl SessionTokenStoreReport {
    /// 呼び出し側が渡した実装の表示名。
    pub fn implementation(&self) -> &'static str {
        self.implementation
    }

    /// ケース名と結果の組。
    pub fn outcomes(&self) -> &[(&'static str, Verdict)] {
        &self.outcomes
    }

    /// この入口が流さなかったケース。
    pub fn not_run(&self) -> &[&'static str] {
        self.not_run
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

    /// 確かめられなかった件数（宣言の有無によらない。合格に数えない）。
    pub fn unconfirmed(&self) -> usize {
        self.outcomes
            .iter()
            .filter(|(_, v)| matches!(v, Verdict::Unconfirmed(_)))
            .count()
    }

    fn problems(&self) -> Vec<String> {
        let mut problems = Vec::new();
        if self.outcomes.is_empty() {
            problems.push("no case was executed".to_string());
        }
        for &(name, verdict) in &self.outcomes {
            match verdict {
                Verdict::Failed(reason) => problems.push(format!("failed: {name}: {reason}")),
                Verdict::Unconfirmed(reason) if !self.declared.contains(&(name, reason)) => {
                    problems.push(format!("unconfirmed and not declared: {name}: {reason:?}"));
                }
                _ => {}
            }
        }
        for (i, pair) in self.declared.iter().enumerate() {
            let (name, reason) = pair;
            if !DECLARABLE.contains(pair) {
                problems.push(format!("cannot be declared: {name}: {reason:?}"));
            }
            if self.declared[..i].contains(pair) {
                problems.push(format!("declared twice: {name}: {reason:?}"));
            }
        }
        problems
    }

    /// 不合格・実行 0 件・宣言の無い「確かめられない」・誤った宣言のどれかがあれば試験を失敗させる。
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

impl fmt::Display for SessionTokenStoreReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "session token store contract for {}: executed={}, failed={}, unconfirmed={}",
            self.implementation,
            self.executed(),
            self.failed(),
            self.unconfirmed(),
        )?;
        for &(name, verdict) in &self.outcomes {
            match verdict {
                Verdict::Failed(reason) => writeln!(f, "  failed: {name}: {reason}")?,
                Verdict::Unconfirmed(reason) => {
                    let declared = self.declared.contains(&(name, reason));
                    writeln!(
                        f,
                        "  unconfirmed (not counted as passed): {name}: {reason:?}, declared={declared}"
                    )?;
                }
                Verdict::Passed => {}
            }
        }
        for &(name, reason) in &self.declared {
            if self.outcomes.contains(&(name, Verdict::Passed)) {
                writeln!(f, "  declared but confirmed: {name}: {reason:?}")?;
            }
        }
        for name in self.not_run {
            writeln!(f, "  not run by this entry: {name}")?;
        }
        Ok(())
    }
}

/// ケースを流して報告を作る。
fn collect<E: SessionTokenStoreEnvironment>(
    implementation: &'static str,
    cases: &[(&'static str, Case<E>)],
    cx: &Cx<'_, E>,
    declared: &[(&'static str, UnconfirmedReason)],
    not_run: &'static [&'static str],
) -> SessionTokenStoreReport {
    SessionTokenStoreReport {
        implementation,
        outcomes: run(cases, cx),
        declared: declared.to_vec(),
        not_run,
    }
}

/// 試験の出力の取り込みに隠れないように、報告を標準エラーへ直接書く。
fn shown(report: SessionTokenStoreReport) -> SessionTokenStoreReport {
    let _ = write!(std::io::stderr().lock(), "{report}");
    report
}

/// 0 件の扱いの試験にだけ使う、ケースを流していない報告。
#[cfg(test)]
pub(crate) fn empty_report() -> SessionTokenStoreReport {
    SessionTokenStoreReport {
        implementation: "none",
        outcomes: Vec::new(),
        declared: Vec::new(),
        not_run: &[],
    }
}

/// 26 件の報告を、表示せずに作る。
pub(crate) fn store_report<E: SessionTokenStoreEnvironment>(
    implementation: &'static str,
    environment: &E,
    advance: &dyn Fn(Task<'_>, Duration),
    response_limit: Duration,
    declared: &[(&'static str, UnconfirmedReason)],
) -> SessionTokenStoreReport {
    let cx = Cx {
        env: environment,
        drive: Drive {
            advance,
            limit: response_limit,
        },
    };
    collect(implementation, &store_cases(), &cx, declared, NOT_RUN)
}

/// 割り込み 3 件の報告を、表示せずに作る。
pub(crate) fn interleaved_report<E: SessionTokenStoreEnvironment>(
    implementation: &'static str,
    environment: &E,
) -> SessionTokenStoreReport {
    let cx = Cx {
        env: environment,
        drive: Drive {
            advance: &poll_advance,
            limit: POLL_BOUND,
        },
    };
    collect(implementation, &interleaved_cases(), &cx, &[], &[])
}

/// 26 件を流して報告を返す。引数は [`session_token_store`] と同じ。
pub fn session_token_store_report<E: SessionTokenStoreEnvironment>(
    implementation: &'static str,
    environment: &E,
    advance: impl Fn(Task<'_>, Duration),
    response_limit: Duration,
    declared: &[(&'static str, UnconfirmedReason)],
) -> SessionTokenStoreReport {
    shown(store_report(
        implementation,
        environment,
        &advance,
        response_limit,
        declared,
    ))
}

/// 組込み先の保存の口に契約ケース 26 件を流し、問題があれば試験を失敗させる。
///
/// - `advance`: future を、完了するか渡した時間が過ぎるまで進める関数（例: ランタイムの
///   `block_on` と時間切れ）。
/// - `response_limit`: 応答 1 回の上限。超えた呼び出しは不合格。排他の確かめはこの 4 倍待つ。
///   環境の非同期の操作（記録の作成・口を開く・読み戻し・失効・再ログイン・時間を進める）にも掛かる。
///   実時間で待つ `pass_time` は、上限を超えれば不合格。
/// - `declared`: 「確かめられない」を受け入れる（ケース名, 理由）。宣言できるのは、保持者を待った
///   `held mark`・`held store`・`held revoke`・`held mark over time` と、時間を進められない
///   `marks over time`・`held mark over time` だけ。
///
/// 合格しても、2 者が同じ refresh を送りうる実装は残る。違う操作（保存と開始、解放と開始など）の
/// 割り込みでだけ割れる形は、模擬専用の割り込みの総当たりでだけ見る
/// （形の一覧は `docs/records/t325-store-obligations.md`）。同時の呼び出しが重ならない回は、
/// 口ごとの lock だけの実装も通る。
///
/// # Panics
///
/// [`SessionTokenStoreReport::assert_clean`] の条件。
pub fn session_token_store<E: SessionTokenStoreEnvironment>(
    implementation: &'static str,
    environment: &E,
    advance: impl Fn(Task<'_>, Duration),
    response_limit: Duration,
    declared: &[(&'static str, UnconfirmedReason)],
) {
    session_token_store_report(
        implementation,
        environment,
        advance,
        response_limit,
        declared,
    )
    .assert_clean();
}

/// 割り込みの総当たり 3 件を流して報告を返す。poll の回数で進むので、模擬専用。
/// `Err` で返った呼び出しは、実行した場合と実行しない場合の両方と照らす。後の呼び出しで確定する
/// 形は通さない。
pub fn session_token_store_interleaved_report<E: SessionTokenStoreEnvironment>(
    implementation: &'static str,
    environment: &E,
) -> SessionTokenStoreReport {
    shown(interleaved_report(implementation, environment))
}

/// 割り込みの総当たり 3 件を流し、問題があれば試験を失敗させる（模擬専用）。
/// `Err` で返った呼び出しは、実行した場合と実行しない場合の両方と照らす。後の呼び出しで確定する
/// 形は通さない。
///
/// # Panics
///
/// [`SessionTokenStoreReport::assert_clean`] の条件。
pub fn session_token_store_interleaved<E: SessionTokenStoreEnvironment>(
    implementation: &'static str,
    environment: &E,
) {
    session_token_store_interleaved_report(implementation, environment).assert_clean();
}
