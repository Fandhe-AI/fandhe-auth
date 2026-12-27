//! 連結の解除のメモリ実装の試験（TASK-794 4/6。`IDLK-8`・`IDLK-20`・`AUDB-74` の期待）。
//! 〔モック〕の確認で、プロセス内のロックの結果は実 DB の原子性の証拠にならず（AUDB-15・LIB-6）、
//! `AUDB-74`・`IDLK-8` の充足・確定の根拠にしない（ACPT-7）。失敗の文言は値を出さない（SECR-23）。

use super::{
    ROUNDS, THREADS, block_on, find, key, link, list, store::MemoryIdentityLinkStore, who,
};
use fandhe_auth_core::db_contract::IdentityLinkStore;
use fandhe_auth_core::db_contract::{
    ChangeKind, ExternalIdentityKey, ExternalIdentityUnlink, IdentityLinkOutcome,
    IdentityUnlinkOutcome, PrincipalId, Recorded, Rejection, StoreError,
};
use fandhe_auth_core::external_assertion::ConnectionId;
use fandhe_auth_db_tests::contract::identity_link::boundary::{
    IdentityLinkInjection, IdentityLinkInterrupted, IdentityLinkReadBack,
};
use std::sync::Barrier;

type UnlinkResult = Result<IdentityUnlinkOutcome, StoreError>;

const LAST: UnlinkResult = Err(StoreError::Rejected(Rejection::LastLoginMethod));
const UNLINKED: UnlinkResult = Ok(IdentityUnlinkOutcome::Unlinked);
const NOT_LINKED: UnlinkResult = Ok(IdentityUnlinkOutcome::NotLinked);

fn unlink(s: &MemoryIdentityLinkStore, p: u8, k: &ExternalIdentityKey) -> UnlinkResult {
    let u = ExternalIdentityUnlink::new(who(p), k.clone());
    block_on(s.unlink_external_identity(Recorded::new(u, ChangeKind::Unlink)))
}

fn interrupted(
    s: &MemoryIdentityLinkStore,
    p: u8,
    k: &ExternalIdentityKey,
    at: IdentityLinkInjection,
) -> Result<(), StoreError> {
    let u = ExternalIdentityUnlink::new(who(p), k.clone());
    block_on(s.unlink_interrupted(Recorded::new(u, ChangeKind::Unlink), at))
}

fn counts(s: &MemoryIdentityLinkStore) -> (usize, usize) {
    (s.link_count(), s.record_count())
}

fn unlink_records(s: &MemoryIdentityLinkStore) -> usize {
    block_on(s.link_record_counts()).unwrap().unlink
}

fn conn(c: &str) -> ConnectionId {
    ConnectionId::new(c).unwrap()
}

#[test]
fn idlk8_unlink_with_passkey_succeeds() {
    let s = MemoryIdentityLinkStore::new();
    let k = key("c", "i", "s");
    link(&s, 1, &k).unwrap();
    s.add_passkey_for_test(&who(1));
    assert_eq!(unlink(&s, 1, &k), UNLINKED);
    assert_eq!(counts(&s), (0, 2));
    assert_eq!(s.record_kinds(), vec![ChangeKind::Link, ChangeKind::Unlink]);
    assert_eq!(find(&s, &k), None);
    assert!(list(&s, 1).is_empty());
}

#[test]
fn idlk8_unlink_with_other_valid_link_succeeds() {
    let s = MemoryIdentityLinkStore::new();
    let k1 = key("c1", "i", "s");
    let k2 = key("c2", "i", "s");
    link(&s, 1, &k1).unwrap();
    link(&s, 1, &k2).unwrap();
    s.enable_connection_for_test(&conn("c2"));
    assert_eq!(unlink(&s, 1, &k1), UNLINKED);
    assert_eq!(list(&s, 1), vec![k2]);
    assert_eq!(counts(&s), (1, 3));
}

#[test]
fn idlk8_unconfirmed_connection_does_not_count() {
    let s = MemoryIdentityLinkStore::new();
    let k1 = key("c1", "i", "s");
    let k2 = key("c2", "i", "s");
    link(&s, 1, &k1).unwrap();
    link(&s, 1, &k2).unwrap();
    // 有効と確認していない接続だけが残る解除は成功させない。
    assert_eq!(unlink(&s, 1, &k1), LAST);
    assert_eq!(counts(&s), (2, 2));
}

#[test]
fn idlk8_last_login_method_is_rejected_without_change() {
    let s = MemoryIdentityLinkStore::new();
    let k = key("c", "i", "s");
    link(&s, 1, &k).unwrap();
    assert_eq!(unlink(&s, 1, &k), LAST);
    assert_eq!(counts(&s), (1, 1));
    assert_eq!(find(&s, &k), Some(who(1)));
}

#[test]
fn idlk8_disabled_connection_does_not_count_and_row_stays() {
    let s = MemoryIdentityLinkStore::new();
    let dead = key("c-dead", "i", "s");
    let live = key("c-live", "i", "s");
    link(&s, 1, &dead).unwrap();
    link(&s, 1, &live).unwrap();
    s.enable_connection_for_test(&conn("c-dead"));
    s.enable_connection_for_test(&conn("c-live"));
    s.disable_connection_for_test(&conn("c-dead"));
    assert_eq!(list(&s, 1).len(), 2, "IDLK-10: 無効化しても行は消えない");
    assert_eq!(unlink(&s, 1, &live), LAST);
    assert_eq!(counts(&s), (2, 2));
    s.add_passkey_for_test(&who(1));
    assert_eq!(unlink(&s, 1, &live), UNLINKED);
    assert_eq!(counts(&s), (1, 3));
}

#[test]
fn thrt25_other_principals_key_is_not_linked_and_untouched() {
    let s = MemoryIdentityLinkStore::new();
    let k = key("c", "i", "s");
    link(&s, 1, &k).unwrap();
    s.add_passkey_for_test(&who(2));
    assert_eq!(unlink(&s, 2, &k), NOT_LINKED);
    assert_eq!(find(&s, &k), Some(who(1)));
    assert_eq!(counts(&s), (1, 1));
}

#[test]
fn unlink_unknown_key_or_principal_is_not_linked() {
    let s = MemoryIdentityLinkStore::new();
    link(&s, 1, &key("c", "i", "s")).unwrap();
    assert_eq!(unlink(&s, 1, &key("c", "i", "other")), NOT_LINKED);
    assert_eq!(unlink(&s, 9, &key("c", "i", "s")), NOT_LINKED);
    assert_eq!(counts(&s), (1, 1));
}

#[test]
fn idlk1_unlink_comparison_is_exact() {
    let s = MemoryIdentityLinkStore::new();
    link(&s, 1, &key("c", "i", "Sub")).unwrap();
    s.add_passkey_for_test(&who(1));
    assert_eq!(unlink(&s, 1, &key("c", "i", "sub")), NOT_LINKED);
    assert_eq!(counts(&s), (1, 1));
}

#[test]
fn relink_after_unlink_keeps_uniqueness() {
    let s = MemoryIdentityLinkStore::new();
    let k = key("c", "i", "s");
    let k2 = key("c", "i", "s2");
    link(&s, 1, &k).unwrap();
    s.add_passkey_for_test(&who(1));
    assert_eq!(
        link(&s, 1, &k2),
        Err(StoreError::Rejected(Rejection::AlreadyLinked))
    );
    assert_eq!(unlink(&s, 1, &k), UNLINKED);
    // （本人, 接続 ID）の枠が空く。
    assert_eq!(link(&s, 1, &k2), Ok(IdentityLinkOutcome::Linked));
    assert_eq!(unlink(&s, 1, &k2), UNLINKED);
    // 同じ本人への再連結。
    assert_eq!(link(&s, 1, &k), Ok(IdentityLinkOutcome::Linked));
    assert_eq!(unlink(&s, 1, &k), UNLINKED);
    // 解除した鍵を別の本人へ。
    assert_eq!(link(&s, 2, &k), Ok(IdentityLinkOutcome::Linked));
    assert_eq!(find(&s, &k), Some(who(2)));
    assert!(list(&s, 1).is_empty());
    assert_eq!(list(&s, 2), vec![k.clone()]);
    assert_eq!(s.link_count(), 1);
    let kinds = s.record_kinds();
    assert_eq!(kinds.iter().filter(|c| **c == ChangeKind::Link).count(), 4);
    assert_eq!(
        kinds.iter().filter(|c| **c == ChangeKind::Unlink).count(),
        3
    );
}

#[test]
fn repeated_unlink_is_not_linked_without_record() {
    let s = MemoryIdentityLinkStore::new();
    let k = key("c", "i", "s");
    link(&s, 1, &k).unwrap();
    s.add_passkey_for_test(&who(1));
    assert_eq!(unlink(&s, 1, &k), UNLINKED);
    assert_eq!(unlink(&s, 1, &k), NOT_LINKED);
    assert_eq!(unlink_records(&s), 1);
}

#[test]
fn audb28_poisoned_lock_unlink_is_unknown() {
    let s = MemoryIdentityLinkStore::new();
    let k = key("c", "i", "s");
    link(&s, 1, &k).unwrap();
    s.poison_for_test();
    assert_eq!(unlink(&s, 1, &k), Err(StoreError::Unknown));
    assert_eq!(
        interrupted(&s, 1, &k, IdentityLinkInjection::BeforeCommit),
        Err(StoreError::Unknown)
    );
}

#[test]
fn host11_interrupted_unlink_changes_nothing() {
    for at in [
        IdentityLinkInjection::AfterLinkChange,
        IdentityLinkInjection::AfterRecord,
        IdentityLinkInjection::BeforeCommit,
    ] {
        let s = MemoryIdentityLinkStore::new();
        let k = key("c", "i", "s");
        link(&s, 1, &k).unwrap();
        s.add_passkey_for_test(&who(1));
        assert_eq!(interrupted(&s, 1, &k, at), Err(StoreError::Unknown));
        assert_eq!(counts(&s), (1, 1));
        assert_eq!(find(&s, &k), Some(who(1)));
        assert_eq!(list(&s, 1), vec![k.clone()]);
        assert_eq!(unlink_records(&s), 0);
        assert_eq!(unlink(&s, 1, &k), UNLINKED);
        assert_eq!(unlink_records(&s), 1);
    }
}

#[test]
fn interrupted_unlink_passes_rejection_through() {
    let s = MemoryIdentityLinkStore::new();
    let k = key("c", "i", "s");
    link(&s, 1, &k).unwrap();
    assert_eq!(
        interrupted(&s, 1, &k, IdentityLinkInjection::AfterRecord),
        Err(StoreError::Rejected(Rejection::LastLoginMethod))
    );
    assert_eq!(counts(&s), (1, 1));
}

#[test]
fn secr23_debug_hides_passkey_and_disabled_values() {
    let s = MemoryIdentityLinkStore::new();
    s.add_passkey_for_test(&PrincipalId::new(b"pid-secret-p".to_vec()).unwrap());
    s.enable_connection_for_test(&conn("conn-secret-e"));
    s.disable_connection_for_test(&conn("conn-secret-y"));
    for out in [format!("{s:?}"), format!("{s:#?}")] {
        assert!(!out.contains("secret-y"), "{out}");
        assert!(!out.contains("secret-e"), "{out}");
        assert!(!out.contains("secret-p"), "{out}");
    }
}

// ---- 同時の解除（実スレッド。回数は試験の値で要件の値ではない）----

fn run_all<T: Send>(jobs: Vec<Box<dyn FnOnce() -> T + Send + '_>>) -> Vec<T> {
    let barrier = Barrier::new(jobs.len());
    std::thread::scope(|sc| {
        let hs: Vec<_> = jobs
            .into_iter()
            .map(|j| {
                let b = &barrier;
                sc.spawn(move || {
                    b.wait();
                    j()
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    })
}

fn count_of(rs: &[UnlinkResult], want: &UnlinkResult) -> usize {
    rs.iter().filter(|r| *r == want).count()
}

#[test]
fn idlk20_concurrent_same_unlink_has_one_winner() {
    for _ in 0..ROUNDS {
        let s = MemoryIdentityLinkStore::new();
        let k = key("c", "i", "s");
        link(&s, 1, &k).unwrap();
        s.add_passkey_for_test(&who(1));
        let jobs: Vec<Box<dyn FnOnce() -> UnlinkResult + Send + '_>> = (0..THREADS)
            .map(|_| {
                let (s, k) = (&s, &k);
                Box::new(move || unlink(s, 1, k)) as Box<dyn FnOnce() -> UnlinkResult + Send + '_>
            })
            .collect();
        let rs = run_all(jobs);
        assert_eq!(count_of(&rs, &UNLINKED), 1, "勝者の数");
        assert_eq!(count_of(&rs, &NOT_LINKED), THREADS - 1);
        assert_eq!(counts(&s), (0, 2));
        assert_eq!(unlink_records(&s), 1);
    }
}

#[test]
fn idlk8_concurrent_unlinks_never_leave_zero_methods() {
    for _ in 0..ROUNDS {
        let s = MemoryIdentityLinkStore::new();
        let ks = [key("c1", "i", "s"), key("c2", "i", "s")];
        for k in &ks {
            link(&s, 1, k).unwrap();
            s.enable_connection_for_test(k.connection_id());
        }
        let jobs: Vec<Box<dyn FnOnce() -> UnlinkResult + Send + '_>> = ks
            .iter()
            .map(|k| {
                let s = &s;
                Box::new(move || unlink(s, 1, k)) as Box<dyn FnOnce() -> UnlinkResult + Send + '_>
            })
            .collect();
        let rs = run_all(jobs);
        assert_eq!(count_of(&rs, &UNLINKED), 1);
        assert_eq!(count_of(&rs, &LAST), 1);
        assert_eq!(s.link_count(), 1);
        assert_eq!(unlink_records(&s), 1);
    }
}

/// 全件を同時に解除する試験の連結の件数と回数（`IDLK-8` の試行の形に合わせた試験の値）。
const ALL_LINKS: usize = 64;
const ALL_ROUNDS: usize = 100;

/// `ks` の解除をそれぞれ別のスレッドから同時に出す。結果は `ks` の順。
fn unlink_all(s: &MemoryIdentityLinkStore, ks: &[ExternalIdentityKey]) -> Vec<UnlinkResult> {
    run_all(
        ks.iter()
            .map(|k| {
                Box::new(move || unlink(s, 1, k)) as Box<dyn FnOnce() -> UnlinkResult + Send + '_>
            })
            .collect(),
    )
}

/// 有効と確認した接続の連結を `n` 件持つ保存先を作る。
fn with_active_links(n: usize) -> (MemoryIdentityLinkStore, Vec<ExternalIdentityKey>) {
    let s = MemoryIdentityLinkStore::new();
    let ks: Vec<ExternalIdentityKey> = (0..n).map(|i| key(&format!("c{i}"), "i", "s")).collect();
    for k in &ks {
        link(&s, 1, k).unwrap();
        s.enable_connection_for_test(k.connection_id());
    }
    (s, ks)
}

#[test]
fn idlk8_concurrent_unlink_of_every_link_keeps_one() {
    for _ in 0..ALL_ROUNDS {
        let (s, ks) = with_active_links(ALL_LINKS);
        let rs = unlink_all(&s, &ks);
        assert_eq!(count_of(&rs, &UNLINKED), ALL_LINKS - 1);
        assert_eq!(count_of(&rs, &LAST), 1);
        let left: Vec<_> = ks.iter().zip(&rs).filter(|(_, r)| **r == LAST).collect();
        assert_eq!(list(&s, 1), vec![left[0].0.clone()]);
        assert_eq!(unlink_records(&s), ALL_LINKS - 1);
    }
}

#[test]
fn idlk8_concurrent_unlinks_keep_one_active_link_beside_disabled_one() {
    for _ in 0..ROUNDS {
        let (s, ks) = with_active_links(3);
        s.disable_connection_for_test(ks[2].connection_id());
        let rs = unlink_all(&s, &ks[..2]);
        assert_eq!(count_of(&rs, &UNLINKED), 1);
        assert_eq!(count_of(&rs, &LAST), 1);
        let left = list(&s, 1);
        assert_eq!(left.len(), 2);
        for (k, r) in ks.iter().zip(&rs) {
            assert_eq!(left.contains(k), *r == LAST);
        }
        assert_eq!(unlink_records(&s), 1);
    }
}

#[test]
fn idlk8_concurrent_unlinks_with_passkey_both_succeed() {
    for _ in 0..ROUNDS {
        let (s, ks) = with_active_links(2);
        s.add_passkey_for_test(&who(1));
        let rs = unlink_all(&s, &ks);
        assert_eq!(count_of(&rs, &UNLINKED), 2);
        assert!(list(&s, 1).is_empty());
        assert_eq!(unlink_records(&s), 2);
    }
}

#[test]
fn idlk20_concurrent_unlink_and_passkey_removal_keep_one_method() {
    for _ in 0..ROUNDS {
        let s = MemoryIdentityLinkStore::new();
        let k = key("c", "i", "s");
        link(&s, 1, &k).unwrap();
        s.enable_connection_for_test(k.connection_id());
        s.add_passkey_for_test(&who(1));
        let b = Barrier::new(2);
        let (u, r) = std::thread::scope(|sc| {
            let h1 = sc.spawn(|| {
                b.wait();
                unlink(&s, 1, &k)
            });
            let h2 = sc.spawn(|| {
                b.wait();
                s.remove_passkey_for_test(&who(1))
            });
            (h1.join().unwrap(), h2.join().unwrap())
        });
        // 直列の 2 通り: 解除が先なら passkey の削除は拒否、削除が先なら解除は拒否。
        let ok = (u == UNLINKED && r == Ok(false)) || (u == LAST && r == Ok(true));
        assert!(ok, "直列のどちらとも一致しない");
        let passkey_left = usize::from(r == Ok(false));
        assert!(s.link_count() + passkey_left >= 1, "残る手段が 0");
    }
}

#[test]
fn idlk20_concurrent_unlink_and_link_match_a_serial_order() {
    for _ in 0..ROUNDS {
        let s = MemoryIdentityLinkStore::new();
        let k1 = key("c1", "i", "s");
        let k2 = key("c2", "i", "s");
        link(&s, 1, &k1).unwrap();
        s.add_passkey_for_test(&who(1));
        let b = Barrier::new(2);
        let (u, l) = std::thread::scope(|sc| {
            let h1 = sc.spawn(|| {
                b.wait();
                unlink(&s, 1, &k1)
            });
            let h2 = sc.spawn(|| {
                b.wait();
                link(&s, 1, &k2)
            });
            (h1.join().unwrap(), l_ok(h2.join().unwrap()))
        });
        assert_eq!(u, UNLINKED);
        assert!(l);
        assert_eq!(list(&s, 1), vec![k2.clone()]);
        assert_eq!(counts(&s), (1, 3));
        assert_eq!(unlink_records(&s), 1);
    }
}

fn l_ok(r: Result<IdentityLinkOutcome, StoreError>) -> bool {
    r == Ok(IdentityLinkOutcome::Linked)
}

#[test]
fn thrt25_inactive_principal_cannot_link_and_nothing_is_written() {
    let s = MemoryIdentityLinkStore::new();
    let k = key("c", "i", "s");
    s.deactivate_principal_for_test(&who(1));
    assert_eq!(
        link(&s, 1, &k),
        Err(StoreError::Rejected(Rejection::AlreadyLinked))
    );
    assert_eq!(counts(&s), (0, 0));
    assert_eq!(find(&s, &k), None);
    // 別の本人は連結できる。
    assert!(link(&s, 2, &k).is_ok());
}
