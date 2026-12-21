//! 外部 Identity の連結のメモリ実装の試験（TASK-751 5/8。`IDLK-1`〜`IDLK-3`・`IDLK-6`。一覧は TASK-757 2/6 の `IDLK-18`）。
//! 〔モック〕の確認で、`IDLK-2`・`AUDB-74` の充足・確定の根拠にしない（ACPT-7）。
//! 契約テストの表は `contract.rs`、変異の検知は `tests/mutation/identity_link_m74.rs`（7/8）。同じメールでの自動連結の負の試験は `email_negative.rs`（6/8）。
//! 保存した行の形と値の走査は `stored_items.rs`（TASK-757 4/6。`IDLK-19`）。解除は `unlink.rs`（TASK-794 4/6。`IDLK-8`・`IDLK-20`）。

mod contract;
mod email_negative;
mod store;
mod stored_items;
mod unlink;

use fandhe_auth_core::db_contract::{
    ChangeKind, ExternalIdentityKey, ExternalIdentityLink, IdentityLinkOutcome, IdentityLinkStore,
    LinkedIdentitySummary, PrincipalId, Recorded, Rejection, StoreError,
};
use fandhe_auth_core::external_assertion::{AssertionIssuer, ConnectionId, ExternalSubject};
use std::future::Future;
use std::pin::pin;
use std::sync::Barrier;
use std::task::{Context, Poll, Waker};
use store::MemoryIdentityLinkStore;

type LinkResult = Result<IdentityLinkOutcome, StoreError>;

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("future must complete immediately"),
    }
}

fn key(c: &str, i: &str, s: &str) -> ExternalIdentityKey {
    ExternalIdentityKey::new(
        ConnectionId::new(c).unwrap(),
        AssertionIssuer::new(i).unwrap(),
        ExternalSubject::new(s).unwrap(),
    )
}

fn who(b: u8) -> PrincipalId {
    PrincipalId::new(vec![b]).unwrap()
}

fn link(s: &MemoryIdentityLinkStore, p: u8, k: &ExternalIdentityKey) -> LinkResult {
    let l = ExternalIdentityLink::new(who(p), k.clone());
    block_on(s.link_external_identity(Recorded::new(l, ChangeKind::Link)))
}

fn find(s: &MemoryIdentityLinkStore, k: &ExternalIdentityKey) -> Option<PrincipalId> {
    block_on(s.find_linked_principal(k)).unwrap()
}

fn list(s: &MemoryIdentityLinkStore, p: u8) -> Vec<ExternalIdentityKey> {
    block_on(s.list_external_identities(&who(p))).unwrap()
}

// 順序は契約で約束しないので、接続 ID を並べ替えて返す。
fn summaries(s: &MemoryIdentityLinkStore, p: u8) -> Vec<String> {
    let v: Vec<LinkedIdentitySummary> =
        block_on(s.list_linked_identity_summaries(&who(p))).unwrap();
    let mut ids: Vec<String> = v
        .iter()
        .map(|x| x.connection_id().as_str().to_owned())
        .collect();
    ids.sort();
    ids
}

const REJECTED: LinkResult = Err(StoreError::Rejected(Rejection::AlreadyLinked));

#[test]
fn idlk2_other_principal_same_key_is_rejected_without_reassign() {
    let s = MemoryIdentityLinkStore::new();
    let k = key("c", "i", "s");
    assert_eq!(link(&s, 1, &k), Ok(IdentityLinkOutcome::Linked));
    assert_eq!(link(&s, 2, &k), REJECTED);
    assert_eq!(find(&s, &k), Some(who(1)));
    assert!(list(&s, 2).is_empty());
    assert_eq!((s.link_count(), s.record_count()), (1, 1));
}

#[test]
fn idlk6_same_principal_same_key_is_unchanged() {
    let s = MemoryIdentityLinkStore::new();
    let k = key("c", "i", "s");
    assert_eq!(link(&s, 1, &k), Ok(IdentityLinkOutcome::Linked));
    assert_eq!(link(&s, 1, &k), Ok(IdentityLinkOutcome::Unchanged));
    assert_eq!((s.link_count(), s.record_count()), (1, 1));
    assert_eq!(list(&s, 1).len(), 1);
    assert_eq!(s.record_kinds(), vec![ChangeKind::Link]);
}

#[test]
fn idlk3_second_key_on_same_connection_is_rejected() {
    let s = MemoryIdentityLinkStore::new();
    assert_eq!(
        link(&s, 1, &key("c", "i", "s1")),
        Ok(IdentityLinkOutcome::Linked)
    );
    assert_eq!(link(&s, 1, &key("c", "i", "s2")), REJECTED);
    assert_eq!(link(&s, 1, &key("c", "i2", "s1")), REJECTED);
    assert_eq!((s.link_count(), s.record_count()), (1, 1));
    assert_eq!(find(&s, &key("c", "i", "s2")), None);
}

#[test]
fn idlk3_different_connections_link_to_same_principal() {
    let s = MemoryIdentityLinkStore::new();
    assert_eq!(
        link(&s, 1, &key("c1", "i", "s")),
        Ok(IdentityLinkOutcome::Linked)
    );
    assert_eq!(
        link(&s, 1, &key("c2", "i", "s")),
        Ok(IdentityLinkOutcome::Linked)
    );
    assert_eq!(list(&s, 1).len(), 2);
    assert_eq!((s.link_count(), s.record_count()), (2, 2));
}

#[test]
fn idlk1_comparison_is_exact_and_not_normalized() {
    let s = MemoryIdentityLinkStore::new();
    assert_eq!(
        link(&s, 1, &key("c", "i", "Sub")),
        Ok(IdentityLinkOutcome::Linked)
    );
    assert_eq!(
        link(&s, 2, &key("c", "i", "sub")),
        Ok(IdentityLinkOutcome::Linked)
    );
    assert_eq!(find(&s, &key("c", "i", "Sub")), Some(who(1)));
    assert_eq!(find(&s, &key("c", "i", "sub")), Some(who(2)));
}

#[test]
fn idlk2_find_and_list_are_read_only_and_scoped() {
    let s = MemoryIdentityLinkStore::new();
    let k1 = key("c1", "i", "s");
    let k2 = key("c2", "i", "s");
    link(&s, 1, &k1).unwrap();
    link(&s, 2, &k2).unwrap();
    assert_eq!(list(&s, 1), vec![k1.clone()]);
    assert!(list(&s, 9).is_empty());
    assert_eq!(find(&s, &key("c3", "i", "s")), None);
    assert_eq!((s.link_count(), s.record_count()), (2, 2));
}

#[test]
fn idlk18_summaries_return_linked_connections() {
    let s = MemoryIdentityLinkStore::new();
    link(&s, 1, &key("c1", "i", "s")).unwrap();
    link(&s, 1, &key("c2", "i", "s")).unwrap();
    assert_eq!(summaries(&s, 1), vec!["c1", "c2"]);
    assert_eq!(summaries(&s, 1).len(), list(&s, 1).len());
}

#[test]
fn idlk18_summaries_exclude_other_principals() {
    let s = MemoryIdentityLinkStore::new();
    link(&s, 1, &key("c-shared", "i", "s1")).unwrap();
    link(&s, 1, &key("c1", "i", "s1")).unwrap();
    link(&s, 2, &key("c-shared", "i", "s2")).unwrap();
    link(&s, 2, &key("c2", "i", "s2")).unwrap();
    assert_eq!(summaries(&s, 1), vec!["c-shared", "c1"]);
    assert_eq!(summaries(&s, 2), vec!["c-shared", "c2"]);
}

#[test]
fn idlk18_summaries_unknown_principal_is_empty_and_read_only() {
    let s = MemoryIdentityLinkStore::new();
    link(&s, 1, &key("c1", "i", "s")).unwrap();
    assert!(summaries(&s, 9).is_empty());
    assert_eq!(summaries(&s, 1), vec!["c1"]);
    assert_eq!((s.link_count(), s.record_count()), (1, 1));
}

#[test]
fn audb28_poisoned_lock_is_unknown_not_success() {
    let s = MemoryIdentityLinkStore::new();
    let k = key("c", "i", "s");
    link(&s, 1, &k).unwrap();
    s.poison_for_test();
    assert_eq!(link(&s, 1, &key("c2", "i", "s")), Err(StoreError::Unknown));
    assert_eq!(
        block_on(s.find_linked_principal(&k)),
        Err(StoreError::Unknown)
    );
    assert_eq!(
        block_on(s.list_external_identities(&who(1))),
        Err(StoreError::Unknown)
    );
    assert_eq!(
        block_on(s.list_linked_identity_summaries(&who(1))),
        Err(StoreError::Unknown)
    );
}

#[test]
fn secr23_debug_hides_values() {
    let s = MemoryIdentityLinkStore::new();
    link(&s, 7, &key("conn-secret-x", "iss-secret-x", "sub-secret-x")).unwrap();
    for out in [format!("{s:?}"), format!("{s:#?}")] {
        assert!(!out.contains("secret-x"), "{out}");
    }
}

#[test]
fn memory_store_is_send_and_sync() {
    fn is<T: Send + Sync>() {}
    is::<MemoryIdentityLinkStore>();
}

// ---- 同時の連結（実スレッド。`await` の無い実装は逐次に流れるため Barrier で同時に出す）----

const THREADS: usize = 8;
const ROUNDS: usize = 64;

/// 各スレッドの入力 (本人, 鍵) を同時に流し、結果を入力の順で返す。
fn run_concurrent(
    s: &MemoryIdentityLinkStore,
    inputs: &[(u8, ExternalIdentityKey)],
) -> Vec<LinkResult> {
    let barrier = Barrier::new(inputs.len());
    std::thread::scope(|sc| {
        let hs: Vec<_> = inputs
            .iter()
            .map(|(p, k)| {
                let b = &barrier;
                sc.spawn(move || {
                    b.wait();
                    link(s, *p, k)
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    })
}

fn count(rs: &[LinkResult], want: &LinkResult) -> usize {
    rs.iter().filter(|r| *r == want).count()
}

/// 勝者（`Linked`）がちょうど 1 件で、ほかは `other` だけ。`Unknown`・`Retryable` は 0 件。
fn single_winner(rs: &[LinkResult], other: &LinkResult) -> Result<usize, String> {
    let linked = count(rs, &Ok(IdentityLinkOutcome::Linked));
    let others = count(rs, other);
    if linked != 1 || linked + others != rs.len() {
        return Err(format!("linked={linked} others={others} of {}", rs.len()));
    }
    Ok(rs
        .iter()
        .position(|r| *r == Ok(IdentityLinkOutcome::Linked))
        .unwrap())
}

#[test]
fn idlk2_concurrent_same_key_other_principals_one_winner() {
    for _ in 0..ROUNDS {
        let s = MemoryIdentityLinkStore::new();
        let k = key("c", "i", "s");
        let inputs: Vec<_> = (0..THREADS).map(|n| (n as u8 + 1, k.clone())).collect();
        let rs = run_concurrent(&s, &inputs);
        let w = single_winner(&rs, &REJECTED).unwrap();
        assert_eq!(find(&s, &k), Some(who(inputs[w].0)));
        for (n, (p, _)) in inputs.iter().enumerate() {
            assert_eq!(list(&s, *p).len(), usize::from(n == w));
        }
        assert_eq!((s.link_count(), s.record_count()), (1, 1));
    }
}

#[test]
fn idlk6_concurrent_same_key_same_principal_one_linked() {
    for _ in 0..ROUNDS {
        let s = MemoryIdentityLinkStore::new();
        let k = key("c", "i", "s");
        let inputs: Vec<_> = (0..THREADS).map(|_| (1u8, k.clone())).collect();
        let rs = run_concurrent(&s, &inputs);
        single_winner(&rs, &Ok(IdentityLinkOutcome::Unchanged)).unwrap();
        assert_eq!((s.link_count(), s.record_count()), (1, 1));
    }
}

#[test]
fn idlk3_concurrent_same_connection_other_subjects_one_winner() {
    for _ in 0..ROUNDS {
        let s = MemoryIdentityLinkStore::new();
        let inputs: Vec<_> = (0..THREADS)
            .map(|n| {
                let (i, sub) = if n % 2 == 0 {
                    ("i".to_owned(), format!("s{n}"))
                } else {
                    (format!("i{n}"), "s".to_owned())
                };
                (1u8, key("c", &i, &sub))
            })
            .collect();
        let rs = run_concurrent(&s, &inputs);
        let w = single_winner(&rs, &REJECTED).unwrap();
        assert_eq!(list(&s, 1), vec![inputs[w].1.clone()]);
        assert_eq!((s.link_count(), s.record_count()), (1, 1));
    }
}

#[test]
fn idlk3_concurrent_distinct_connections_all_link() {
    for _ in 0..ROUNDS {
        let s = MemoryIdentityLinkStore::new();
        let inputs: Vec<_> = (0..THREADS)
            .map(|n| (1u8, key(&format!("c{n}"), "i", "s")))
            .collect();
        let rs = run_concurrent(&s, &inputs);
        assert_eq!(count(&rs, &Ok(IdentityLinkOutcome::Linked)), THREADS);
        assert_eq!(list(&s, 1).len(), THREADS);
        assert_eq!((s.link_count(), s.record_count()), (THREADS, THREADS));
    }
}
