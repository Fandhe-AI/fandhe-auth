//! 契約テストの表（`AUDB-74`）をメモリ実装に流す（TASK-751 7/8）。〔モック〕の確認で、充足の根拠にしない（ACPT-7）。
//!
//! メモリ実装の future は即座に終わるので `join_all` の同時は実質逐次で、同時性の証拠にならない。
//! 実スレッドの同時は `main.rs` の試験が持つ。

use fandhe_auth_core::db_contract::{
    ExternalIdentityKey, ExternalIdentityLink, ExternalIdentityUnlink, IdentityLinkOutcome,
    IdentityLinkStore, IdentityUnlinkOutcome, LinkedIdentitySummary, PrincipalId, Recorded,
    StoreError,
};
use fandhe_auth_db_tests::contract::identity_link::boundary::{
    IdentityLinkInjection, IdentityLinkInterrupted, IdentityLinkReadBack, IdentityLinkRecordCounts,
    boundary_cases,
};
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

#[test]
fn memory_store_passes_the_boundary_table() {
    let table = boundary_cases();
    assert_eq!(table.len(), 2);
    let r = run(run_cases("memory", MemoryIdentityLinkStore::new, &table));
    assert_eq!((r.executed(), r.failed()), (2, 0), "{:?}", r.outcomes);
}

/// 注入点でも行と記録を確定してから `Err` を返す壊れた包み（空振りの防止。変異の正式の検知は 5/6）。
struct LeakyStore(MemoryIdentityLinkStore);

impl IdentityLinkStore for LeakyStore {
    fn link_external_identity(
        &self,
        link: Recorded<ExternalIdentityLink>,
    ) -> impl Future<Output = Result<IdentityLinkOutcome, StoreError>> + Send {
        self.0.link_external_identity(link)
    }
    fn find_linked_principal(
        &self,
        key: &ExternalIdentityKey,
    ) -> impl Future<Output = Result<Option<PrincipalId>, StoreError>> + Send {
        self.0.find_linked_principal(key)
    }
    fn list_external_identities(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<Vec<ExternalIdentityKey>, StoreError>> + Send {
        self.0.list_external_identities(principal)
    }
    fn list_linked_identity_summaries(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<Vec<LinkedIdentitySummary>, StoreError>> + Send {
        self.0.list_linked_identity_summaries(principal)
    }
    fn unlink_external_identity(
        &self,
        unlink: Recorded<ExternalIdentityUnlink>,
    ) -> impl Future<Output = Result<IdentityUnlinkOutcome, StoreError>> + Send {
        self.0.unlink_external_identity(unlink)
    }
}

impl IdentityLinkReadBack for LeakyStore {
    fn link_record_counts(
        &self,
    ) -> impl Future<Output = Result<IdentityLinkRecordCounts, StoreError>> + Send {
        self.0.link_record_counts()
    }
}

impl IdentityLinkInterrupted for LeakyStore {
    async fn link_interrupted(
        &self,
        link: Recorded<ExternalIdentityLink>,
        _at: IdentityLinkInjection,
    ) -> Result<(), StoreError> {
        self.0.link_external_identity(link).await?;
        Err(StoreError::Unknown)
    }
    fn unlink_interrupted(
        &self,
        unlink: Recorded<ExternalIdentityUnlink>,
        at: IdentityLinkInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.0.unlink_interrupted(unlink, at)
    }
}

#[test]
fn boundary_table_detects_leftover_link() {
    let table = boundary_cases();
    let r = run(run_cases(
        "leaky",
        || LeakyStore(MemoryIdentityLinkStore::new()),
        &table,
    ));
    let failed: Vec<_> = r
        .outcomes
        .iter()
        .filter(|o| o.failure.is_some())
        .map(|o| o.id)
        .collect();
    assert_eq!(failed, vec!["AUDB-74/link-injection-no-partial"]);
}
