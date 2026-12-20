//! 最初の passkey の登録の許可のメモリ実装の試験（TASK-796 4/6。`AUDB-79`・`IDLK-22`・`IDLK-23`）。
//!
//! 〔モック〕の確認で、充足・確定の根拠にしない（ACPT-7）。プロセス内のロックだけで守るため、
//! プロセスをまたぐ原子性（`AUDB-15`）の証拠にならない（LIB-6）。失敗の文言に値を出さない（SECR-23〜27）。
//! 契約テストの表・注入・変異は 5/6。名前は仮称。

use crate::store::MemoryEnrollmentStore;
use crate::{block_on, who};
use fandhe_auth_core::db_contract::{
    ChangeKind, CredentialEnrollment, CredentialId, CredentialStore, EnrollmentStore,
    ExternalIdentityKey, FirstPasskeyGrantId, FirstPasskeyGrantRedemption, FirstPasskeyGrantRoute,
    NewCredential, NewFirstPasskeyGrant, Recorded, Rejection, SessionId, StoreError,
};
use fandhe_auth_core::external_assertion::{AssertionIssuer, ConnectionId, ExternalSubject};
use fandhe_auth_db_tests::contract::enrollment::EnrollmentSeed;
use std::sync::{Arc, Barrier};

const EXP: i64 = 1_000;
const AC: StoreError = StoreError::Rejected(Rejection::AlreadyConsumed);
const AR: StoreError = StoreError::Rejected(Rejection::AlreadyRegistered);
const EXPIRED: StoreError = StoreError::Rejected(Rejection::Expired);

fn gid(b: u8) -> FirstPasskeyGrantId {
    FirstPasskeyGrantId::new(vec![b]).unwrap()
}
fn cid(b: u8) -> CredentialId {
    CredentialId::new(vec![b]).unwrap()
}
fn key(s: &str) -> ExternalIdentityKey {
    ExternalIdentityKey::new(
        ConnectionId::new("c").unwrap(),
        AssertionIssuer::new("https://issuer.example").unwrap(),
        ExternalSubject::new(s).unwrap(),
    )
}
fn sid(s: &str) -> SessionId {
    SessionId::new(s).unwrap()
}
fn new_grant(p: u8, g: u8, s: &str) -> Recorded<NewFirstPasskeyGrant> {
    Recorded::new(
        NewFirstPasskeyGrant::new(gid(g), who(p), key("u"), sid(s), EXP),
        ChangeKind::FirstPasskeyGrantIssuance,
    )
}
fn redemption(p: u8, g: u8, k: &str, s: &str, c: u8) -> Recorded<FirstPasskeyGrantRedemption> {
    Recorded::new(
        FirstPasskeyGrantRedemption::new(
            gid(g),
            key(k),
            sid(s),
            NewCredential::new(who(p), cid(c)),
        ),
        ChangeKind::FirstPasskeyGrantConsumption,
    )
}
fn ok_redemption(p: u8, g: u8, c: u8) -> Recorded<FirstPasskeyGrantRedemption> {
    redemption(p, g, "u", "s", c)
}
/// 未登録の本人 `p` に許可 `g` を発行した店。
fn issued(p: u8, g: u8) -> MemoryEnrollmentStore {
    let s = MemoryEnrollmentStore::new();
    block_on(s.seed_not_enrolled(&who(p))).unwrap();
    block_on(s.issue_first_passkey_grant(new_grant(p, g, "s"))).unwrap();
    s
}
fn find(s: &MemoryEnrollmentStore, p: u8, now: i64) -> bool {
    block_on(s.find_pending_first_passkey_grant(&who(p), &sid("s"), now))
        .unwrap()
        .is_some()
}
fn consume(
    s: &MemoryEnrollmentStore,
    r: Recorded<FirstPasskeyGrantRedemption>,
    now: i64,
) -> Result<(), StoreError> {
    block_on(s.consume_first_passkey_grant(r, now))
}

#[test]
fn issue_find_consume_roundtrip() {
    let s = issued(1, 1);
    let p = block_on(s.find_pending_first_passkey_grant(&who(1), &sid("s"), 10))
        .unwrap()
        .expect("pending");
    assert_eq!(p.id(), &gid(1));
    assert_eq!(p.route(), FirstPasskeyGrantRoute::Reissue);
    consume(&s, ok_redemption(1, 1, 9), 10).unwrap();
    assert_eq!(
        block_on(s.credential_enrollment(&who(1))),
        Ok(Some(CredentialEnrollment::Enrolled))
    );
    assert_eq!(block_on(s.list_credentials(&who(1))).unwrap().len(), 1);
    assert_eq!(
        s.record_kinds_for_test(),
        vec![
            ChangeKind::FirstPasskeyGrantIssuance,
            ChangeKind::FirstPasskeyGrantConsumption
        ]
    );
    assert!(!find(&s, 1, 10));
}

#[test]
fn second_consume_is_rejected_and_writes_nothing() {
    let s = issued(1, 1);
    consume(&s, ok_redemption(1, 1, 9), 10).unwrap();
    assert_eq!(consume(&s, ok_redemption(1, 1, 8), 10), Err(AC));
    assert_eq!(s.credential_count_for_test(), 1);
    assert_eq!(s.record_kinds_for_test().len(), 2);
}

#[test]
fn concurrent_consume_succeeds_exactly_once() {
    const THREADS: u8 = 16;
    for trial in 0..50 {
        let s = Arc::new(issued(1, 1));
        let gate = Arc::new(Barrier::new(THREADS as usize));
        let wins: usize = std::thread::scope(|sc| {
            let hs: Vec<_> = (0..THREADS)
                .map(|i| {
                    let (s, gate) = (s.clone(), gate.clone());
                    sc.spawn(move || {
                        gate.wait();
                        consume(&s, ok_redemption(1, 1, 100 + i), 10).is_ok()
                    })
                })
                .collect();
            hs.into_iter().map(|h| h.join().unwrap() as usize).sum()
        });
        assert_eq!(wins, 1, "trial {trial}: success count");
        assert_eq!(
            s.credential_count_for_test(),
            1,
            "trial {trial}: credentials"
        );
        let consumed = s
            .record_kinds_for_test()
            .iter()
            .filter(|k| **k == ChangeKind::FirstPasskeyGrantConsumption)
            .count();
        assert_eq!(consumed, 1, "trial {trial}: records");
        assert_eq!(s.grant_status_counts_for_test(&who(1)), (0, 1, 0));
    }
}

#[test]
fn expiry_boundary() {
    for (now, expect) in [
        (EXP - 1, Ok(())),
        (EXP, Err(EXPIRED)),
        (EXP + 1, Err(EXPIRED)),
    ] {
        let s = issued(1, 1);
        assert_eq!(find(&s, 1, now), expect.is_ok(), "now={now}");
        assert_eq!(
            consume(&s, ok_redemption(1, 1, 9), now),
            expect,
            "now={now}"
        );
        if expect.is_err() {
            assert_eq!(s.credential_count_for_test(), 0);
            assert_eq!(s.grant_status_counts_for_test(&who(1)), (1, 0, 0));
            assert_eq!(s.record_kinds_for_test().len(), 1);
        }
    }
}

#[test]
fn mismatched_binding_is_uniform_even_when_expired() {
    for now in [10, EXP + 5] {
        let s = issued(1, 1);
        block_on(s.seed_not_enrolled(&who(2))).unwrap();
        assert_eq!(
            consume(&s, ok_redemption(2, 1, 9), now),
            Err(AC),
            "principal"
        );
        assert_eq!(
            consume(&s, redemption(1, 1, "other", "s", 9), now),
            Err(AC),
            "key"
        );
        assert_eq!(
            consume(&s, redemption(1, 1, "u", "x", 9), now),
            Err(AC),
            "sid"
        );
        assert_eq!(consume(&s, ok_redemption(1, 7, 9), now), Err(AC), "id");
        assert_eq!(s.grant_status_counts_for_test(&who(1)), (1, 0, 0));
    }
    let s = issued(1, 1);
    let _ = consume(&s, redemption(1, 1, "other", "s", 9), 10);
    consume(&s, ok_redemption(1, 1, 9), 10).unwrap();
}

#[test]
fn reissue_keeps_at_most_one_pending() {
    let s = issued(1, 1);
    block_on(s.issue_first_passkey_grant(new_grant(1, 2, "s"))).unwrap();
    assert_eq!(s.grant_status_counts_for_test(&who(1)), (1, 0, 1));
    assert_eq!(consume(&s, ok_redemption(1, 1, 9), 10), Err(AC));
    consume(&s, ok_redemption(1, 2, 9), 10).unwrap();
}

#[test]
fn issue_rejections_write_nothing() {
    let s = issued(1, 1);
    let before = (
        s.grant_status_counts_for_test(&who(1)),
        s.record_kinds_for_test(),
    );
    // 識別子の重複。
    assert_eq!(
        block_on(s.issue_first_passkey_grant(new_grant(1, 1, "s"))),
        Err(AR)
    );
    // 未知の本人。
    assert!(block_on(s.issue_first_passkey_grant(new_grant(5, 5, "s"))).is_err());
    assert_eq!(
        before,
        (
            s.grant_status_counts_for_test(&who(1)),
            s.record_kinds_for_test()
        )
    );
    assert!(find(&s, 1, 10));
    // 登録済み。
    consume(&s, ok_redemption(1, 1, 9), 10).unwrap();
    let after = (
        s.grant_status_counts_for_test(&who(1)),
        s.record_kinds_for_test(),
    );
    assert_eq!(
        block_on(s.issue_first_passkey_grant(new_grant(1, 3, "s"))),
        Err(AR)
    );
    assert_eq!(
        after,
        (
            s.grant_status_counts_for_test(&who(1)),
            s.record_kinds_for_test()
        )
    );
}

#[test]
fn consume_rejections_keep_grant_pending() {
    let s = issued(1, 1);
    block_on(s.seed_not_enrolled(&who(2))).unwrap();
    block_on(s.register_credential(&NewCredential::new(who(2), cid(9)))).unwrap();
    // credential ID の重複。
    assert_eq!(consume(&s, ok_redemption(1, 1, 9), 10), Err(AR));
    assert_eq!(s.grant_status_counts_for_test(&who(1)), (1, 0, 0));
    assert_eq!(
        block_on(s.credential_enrollment(&who(1))),
        Ok(Some(CredentialEnrollment::NotEnrolled))
    );
    assert_eq!(s.record_kinds_for_test().len(), 1);
    consume(&s, ok_redemption(1, 1, 8), 10).unwrap();
    // 先に登録済みの本人。
    let t = issued(3, 3);
    block_on(t.register_credential(&NewCredential::new(who(3), cid(7)))).unwrap();
    assert_eq!(consume(&t, ok_redemption(3, 3, 6), 10), Err(AR));
    assert!(!find(&t, 3, 10));
}

#[test]
fn invalid_link_connection_or_principal_rejects() {
    type Break = fn(&MemoryEnrollmentStore);
    let cases: [Break; 3] = [
        |s| s.unlink_for_test(&key("u")),
        |s| s.disable_connection_for_test(&ConnectionId::new("c").unwrap()),
        |s| s.disable_principal_for_test(&who(1)),
    ];
    for (i, f) in cases.iter().enumerate() {
        let s = issued(1, 1);
        f(&s);
        assert_eq!(consume(&s, ok_redemption(1, 1, 9), 10), Err(AC), "case {i}");
        assert!(!find(&s, 1, 10), "case {i}");
        assert_eq!(s.credential_count_for_test(), 0, "case {i}");
        assert_eq!(
            s.grant_status_counts_for_test(&who(1)),
            (1, 0, 0),
            "case {i}"
        );
    }
}

#[test]
fn concurrent_reissue_and_consume_have_one_winner() {
    for trial in 0..50 {
        let s = Arc::new(issued(1, 1));
        let gate = Arc::new(Barrier::new(2));
        let (c, i) = std::thread::scope(|sc| {
            let (s1, g1) = (s.clone(), gate.clone());
            let a = sc.spawn(move || {
                g1.wait();
                consume(&s1, ok_redemption(1, 1, 9), 10)
            });
            let (s2, g2) = (s.clone(), gate.clone());
            let b = sc.spawn(move || {
                g2.wait();
                block_on(s2.issue_first_passkey_grant(new_grant(1, 2, "s")))
            });
            (a.join().unwrap(), b.join().unwrap())
        });
        assert!(c.is_ok() != i.is_ok(), "trial {trial}: exactly one wins");
        let (pending, consumed, revoked) = s.grant_status_counts_for_test(&who(1));
        if c.is_ok() {
            assert_eq!(i, Err(AR), "trial {trial}");
            assert_eq!((pending, consumed, revoked), (0, 1, 0), "trial {trial}");
        } else {
            assert_eq!(c, Err(AC), "trial {trial}");
            assert_eq!((pending, consumed, revoked), (1, 0, 1), "trial {trial}");
            assert_eq!(
                block_on(s.credential_enrollment(&who(1))),
                Ok(Some(CredentialEnrollment::NotEnrolled))
            );
        }
    }
}

#[test]
fn poisoned_lock_fails_closed_for_grant_ops() {
    let s = issued(1, 1);
    s.poison_for_test();
    let u = Err(StoreError::Unknown);
    assert_eq!(
        block_on(s.issue_first_passkey_grant(new_grant(1, 2, "s"))),
        u
    );
    assert_eq!(consume(&s, ok_redemption(1, 1, 9), 10), u);
    assert!(matches!(
        block_on(s.find_pending_first_passkey_grant(&who(1), &sid("s"), 10)),
        Err(StoreError::Unknown)
    ));
}
