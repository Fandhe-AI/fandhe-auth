//! 契約テストを複数の DB 実装で流す枠（TASK-9。名前はすべて仮称で、人が確定する）。
//!
//! 呼び出し側（組込み先の試験・将来の PostgreSQL 向け／`fandhe-db` 向けの試験）が、試す実装の型 `S` と
//! 「ケースごとに新しいインスタンスを作る関数」を渡し、同じケース表を実装ごとに流す。
//! 本 module は実装の中身を知らない。`sqlx`・DB ドライバ・非同期ランタイムに依存せず、SQL も持たない
//! （DPOL-37・AUDB-3・LIB-2）。
//!
//! 規則:
//!
//! - ケースごとに factory から新しいインスタンスを作り、前のケースの状態を持ち込まない。
//! - 1 件が不合格でも止めず、表の全ケースを流す（不合格を取りこぼさない。AUDB-4 の向き）。
//! - 実行結果は実装の名前・流した件数・ケースごとの結果を持つ。ケースが 0 件の実行を「契約を満たした」
//!   と読ませない。合格を表す bool は置かず、流した件数と不合格の件数を別々に返す（AUDB-6）。
//!   0 件の実行は、PostgreSQL・`fandhe-db` いずれの契約の充足の根拠にもならない（TASK-628）。
//! - 不合格の理由の文字列に秘密値・接続文字列を入れない（SECR-23〜27）。
//! - 試験用の切り替えの feature・環境変数・設定を足さない（DPOL-30〜32）。
//!
//! 組込み先が契約ごとに全部流す入口は [`crate::suite`]（LIB-11。公開マクロは置かず関数にする）。
//! メモリ実装は TASK-716（LIB-6）、変異による検知の枠は `tests/mutation/` にある（TASK-585。公開しない）。

use std::future::Future;
use std::pin::Pin;

// 表は順に 1 件ずつ流す。並行はケースの中で future を同時に poll して出し、複数接続の実際の並行は実装側（接続プール）が担う（AUDB-2）。

/// ケース 1 件の実行。呼び出し側のランタイムで進める（この crate はランタイムを持たない。LIB-2）。
/// 形は仮称で人の確認待ち。
pub type CaseFuture<'a> = Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;

/// 1 件のケース。`id` は後で `ADB-N` を入れる欄で、`run` は不合格の理由を `Err` で返す。
pub struct Case<S> {
    /// ケースの識別子（`ADB-N` 等）。
    pub id: &'static str,
    /// 新しいインスタンスを受けて合否を返す関数。
    pub run: fn(&S) -> CaseFuture<'_>,
}

/// ケース 1 件の結果。この module の実行だけが作る（欄は非公開）。
///
/// ```compile_fail
/// let o = fandhe_auth_db_tests::runner::CaseOutcome { id: "c1", failure: None };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaseOutcome {
    id: &'static str,
    failure: Option<String>,
}

impl CaseOutcome {
    /// ケースの識別子。
    pub fn id(&self) -> &'static str {
        self.id
    }

    /// 合格なら `None`、不合格なら理由（秘密値を含めない。SECR-23〜27）。
    pub fn failure(&self) -> Option<&str> {
        self.failure.as_deref()
    }
}

/// 任意の表を 1 つの実装に流した実行結果。表は呼び出し側が選べるので、契約の報告ではない
/// （契約の報告は [`crate::suite::Report`]）。
///
/// ```compile_fail
/// let r = fandhe_auth_db_tests::runner::TableRun { implementation: "a", outcomes: Vec::new() };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct TableRun {
    implementation: &'static str,
    outcomes: Vec<CaseOutcome>,
}

impl TableRun {
    /// 呼び出し側が渡した実装の表示名。
    pub fn implementation(&self) -> &'static str {
        self.implementation
    }

    /// ケースごとの結果（表の順）。
    pub fn outcomes(&self) -> &[CaseOutcome] {
        &self.outcomes
    }

    /// 流したケースの件数。0 件は実測なしを意味し、合格として扱わない（AUDB-6）。
    pub fn executed(&self) -> usize {
        self.outcomes.len()
    }

    /// 不合格の件数。
    pub fn failed(&self) -> usize {
        self.outcomes.iter().filter(|o| o.failure.is_some()).count()
    }
}

/// 1 つの実装に表の全ケースを流す。ケースごとに `factory` で新しいインスタンスを作る。
pub async fn run_cases<S>(
    implementation: &'static str,
    factory: impl Fn() -> S,
    table: &[Case<S>],
) -> TableRun {
    let mut outcomes = Vec::with_capacity(table.len());
    for case in table {
        let instance = factory();
        outcomes.push(CaseOutcome {
            id: case.id,
            failure: (case.run)(&instance).await.err(),
        });
    }
    TableRun {
        implementation,
        outcomes,
    }
}

/// 複数の実装に同じ表を流す薄い補助。実装ごとの実行結果を返す。
pub async fn run_all<S>(
    implementations: &[(&'static str, &(dyn Fn() -> S + Sync))],
    table: &[Case<S>],
) -> Vec<TableRun> {
    let mut runs = Vec::with_capacity(implementations.len());
    for (name, factory) in implementations {
        runs.push(run_cases(name, factory, table).await);
    }
    runs
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::task::{Context, Poll, Waker};

    fn block_on<F: Future>(fut: F) -> F::Output {
        let mut fut = std::pin::pin!(fut);
        let mut cx = Context::from_waker(Waker::noop());
        loop {
            if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
                return v;
            }
        }
    }

    // ストレージを持たない試験用の型（TASK-716 のメモリ実装ではない）。
    struct ImplA;
    struct ImplB;

    fn pass_a(_: &ImplA) -> CaseFuture<'_> {
        Box::pin(async { Ok(()) })
    }
    fn fail_a(_: &ImplA) -> CaseFuture<'_> {
        Box::pin(async { Err("expected failure".to_string()) })
    }
    fn pass_b(_: &ImplB) -> CaseFuture<'_> {
        Box::pin(async { Ok(()) })
    }

    #[test]
    fn same_entry_runs_two_implementations() {
        // 枠は実装の型に generic で、同じ入口を実装ごとに通す（DPOL-37）。
        let table_a = [
            Case {
                id: "c1",
                run: pass_a,
            },
            Case {
                id: "c2",
                run: pass_a,
            },
        ];
        let table_b = [
            Case {
                id: "c1",
                run: pass_b,
            },
            Case {
                id: "c2",
                run: pass_b,
            },
        ];
        let a = block_on(run_cases("a", || ImplA, &table_a));
        let b = block_on(run_cases("b", || ImplB, &table_b));
        assert_eq!((a.implementation(), a.executed(), a.failed()), ("a", 2, 0));
        assert_eq!((b.implementation(), b.executed(), b.failed()), ("b", 2, 0));
        let both = block_on(run_all(&[("a", &|| ImplA), ("a2", &|| ImplA)], &table_a));
        assert_eq!(both.len(), 2);
        assert_eq!(both[1].implementation(), "a2");
    }

    #[test]
    fn failure_is_attributed_and_later_cases_still_run() {
        // AUDB-4 の向き: 不合格で止めず、流した実装の報告にだけ現れる。
        let bad = [
            Case {
                id: "c1",
                run: fail_a,
            },
            Case {
                id: "c2",
                run: pass_a,
            },
        ];
        let good = [
            Case {
                id: "c1",
                run: pass_a,
            },
            Case {
                id: "c2",
                run: pass_a,
            },
        ];
        let reports = block_on(run_all(&[("bad", &|| ImplA)], &bad));
        assert_eq!(reports[0].executed(), 2);
        assert_eq!(reports[0].failed(), 1);
        assert_eq!(reports[0].outcomes()[0].failure(), Some("expected failure"));
        let ok = block_on(run_cases("good", || ImplA, &good));
        assert_eq!(ok.failed(), 0);
    }

    #[test]
    fn factory_is_called_once_per_case() {
        let calls = Cell::new(0usize);
        let table = [
            Case {
                id: "c1",
                run: pass_a,
            },
            Case {
                id: "c2",
                run: pass_a,
            },
            Case {
                id: "c3",
                run: pass_a,
            },
        ];
        let r = block_on(run_cases(
            "a",
            || {
                calls.set(calls.get() + 1);
                ImplA
            },
            &table,
        ));
        assert_eq!(calls.get(), table.len());
        assert_eq!(r.executed(), table.len());
    }

    #[test]
    fn empty_table_reports_zero_executed_not_a_pass() {
        // AUDB-6: 0 件は件数 0 として見え、合格の bool は無い。
        let table = Vec::<Case<ImplA>>::new();
        let r = block_on(run_cases("a", || ImplA, &table));
        assert_eq!(r.executed(), 0);
        assert_eq!(r.failed(), 0);
    }
}
