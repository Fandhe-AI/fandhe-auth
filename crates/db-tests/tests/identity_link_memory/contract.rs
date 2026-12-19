//! 契約テストの表（`AUDB-74`）をメモリ実装に流す（TASK-751 7/8）。〔モック〕の確認で、充足の根拠にしない（ACPT-7）。
//!
//! メモリ実装の future は即座に終わるので `join_all` の同時は実質逐次で、同時性の証拠にならない。
//! 実スレッドの同時は `main.rs` の試験が持つ。

use fandhe_auth_db_tests::contract::identity_link::{cases, summary::summary_cases};
use fandhe_auth_db_tests::runner::run_cases;

use super::store::MemoryIdentityLinkStore;
use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

fn run<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

#[test]
fn memory_store_passes_the_contract_table() {
    let table = cases();
    assert_eq!(table.len(), 7);
    let r = run(run_cases("memory", MemoryIdentityLinkStore::new, &table));
    assert_eq!((r.executed(), r.failed()), (7, 0), "{:?}", r.outcomes);
}

#[test]
fn memory_store_passes_the_summary_table() {
    let table = summary_cases();
    assert_eq!(table.len(), 3);
    let r = run(run_cases("memory", MemoryIdentityLinkStore::new, &table));
    assert_eq!((r.executed(), r.failed()), (3, 0), "{:?}", r.outcomes);
}
