//! 契約テストのケース表を流す共通部（`LIB-6`・`AUDB-6`）。
//!
//! 同じプロセスの中の〔仮想〕の結果で、複数インスタンス・プロセスをまたぐ証拠にならない。

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use fandhe_auth_db_tests::runner::{Case, run_cases};

use super::MemoryStore;

/// 完了まで poll する。止める延長・交換のケースは 1 回の poll では終わらない。
pub(super) fn block_on<T>(f: impl Future<Output = T>) -> T {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
        std::thread::yield_now();
    }
}

/// 表の全ケースが実行され、失敗が無いことを確かめる。空の表は合格にしない。
pub(super) fn run_table(table: Vec<Case<MemoryStore>>) {
    run_table_with(MemoryStore::new, table);
}

/// [`run_table`] を、試験の中の包みの保存先にも使う形。
pub(super) fn run_table_with<S>(factory: fn() -> S, table: Vec<Case<S>>) {
    assert!(!table.is_empty(), "empty table");
    let report = block_on(run_cases("memory", factory, &table));
    let failures: Vec<_> = report
        .outcomes
        .iter()
        .filter_map(|o| o.failure.as_ref().map(|f| format!("{}: {f}", o.id)))
        .collect();
    assert_eq!(failures, Vec::<String>::new());
    assert_eq!(report.failed(), 0);
    assert_eq!(report.executed(), table.len());
}
