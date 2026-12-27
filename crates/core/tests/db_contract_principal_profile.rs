//! TASK-610 2/8: 連絡先と role を既存の本人へ 1 度だけ保存する口の形が使える（AUDB-49・LIFE-18）。
//!
//! 〔モック〕のメモリの参照モデル。AUDB-49 の充足の根拠にならない（ACPT-7）。
//! 連絡先の一意の契約ケースは db-tests の `contract::principal`、実 DB の確認は #841。
//! 連絡先の形と比べ方は利用者の答え（TASK-253。#1733。spec の `D-2026-12-27-1` の (3)(e)）。

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::future::Future;
use std::pin::pin;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

use fandhe_auth_core::db_contract::{
    ChangeKind, Contact, ContactRegistration, PrincipalId, PrincipalRole, PrincipalStore, Recorded,
    Rejection, RoleAssignment, StoreError,
};

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    match f.as_mut().poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("future must complete immediately"),
    }
}

#[derive(Default)]
struct State {
    principals: Vec<Vec<u8>>,
    contacts: HashMap<Vec<u8>, Contact>,
    roles: HashMap<Vec<u8>, PrincipalRole>,
}

struct Mem(Mutex<State>);

impl PrincipalStore for Mem {
    fn register_principal_contact(
        &self,
        registration: Recorded<ContactRegistration>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut st = self.0.lock().unwrap();
        let (r, _records) = registration.into_parts();
        let key = r.principal().as_bytes().to_vec();
        let res = if !st.principals.contains(&key) {
            Err(StoreError::Rejected(Rejection::AlreadyConsumed))
        } else if st.contacts.contains_key(&key)
            || st
                .contacts
                .values()
                .any(|c| c.comparison_key() == r.contact().comparison_key())
        {
            Err(StoreError::Rejected(Rejection::AlreadyRegistered))
        } else {
            st.contacts.insert(key, r.contact().clone());
            Ok(())
        };
        std::future::ready(res)
    }

    fn assign_principal_role(
        &self,
        assignment: Recorded<RoleAssignment>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut st = self.0.lock().unwrap();
        let (r, _records) = assignment.into_parts();
        let key = r.principal().as_bytes().to_vec();
        let known = st.principals.contains(&key);
        let res = match st.roles.entry(key) {
            _ if !known => Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
            Entry::Occupied(_) => Err(StoreError::Rejected(Rejection::AlreadyRegistered)),
            Entry::Vacant(e) => {
                e.insert(r.role());
                Ok(())
            }
        };
        std::future::ready(res)
    }
}

fn store() -> Mem {
    Mem(Mutex::new(State {
        principals: vec![vec![1], vec![2]],
        ..State::default()
    }))
}

fn pid(b: u8) -> PrincipalId {
    PrincipalId::new(vec![b]).unwrap()
}

fn contact_op(p: u8, c: &str) -> Recorded<ContactRegistration> {
    Recorded::new(
        ContactRegistration::new(pid(p), Contact::new(c.to_owned()).unwrap(), 0),
        ChangeKind::Issuance,
    )
}

fn role_op(p: u8, role: PrincipalRole) -> Recorded<RoleAssignment> {
    Recorded::new(RoleAssignment::new(pid(p), role, 0), ChangeKind::Issuance)
}

/// AUDB-49・LIFE-18: 初回は成功し、同じ本人の 2 回目・別の本人の同じ連絡先は拒否。本人が無ければ行を作らない。
#[test]
fn contact_is_inserted_once_and_unique() {
    let m = store();
    assert!(block_on(m.register_principal_contact(contact_op(1, "a@example.test"))).is_ok());
    let again = block_on(m.register_principal_contact(contact_op(1, "b@example.test")));
    assert!(matches!(
        again,
        Err(StoreError::Rejected(Rejection::AlreadyRegistered))
    ));
    assert_eq!(
        m.0.lock().unwrap().contacts[&vec![1]].as_str(),
        "a@example.test"
    );
    let dup = block_on(m.register_principal_contact(contact_op(2, "a@example.test")));
    assert!(matches!(
        dup,
        Err(StoreError::Rejected(Rejection::AlreadyRegistered))
    ));
    let none = block_on(m.register_principal_contact(contact_op(9, "c@example.test")));
    assert!(none.is_err());
    assert_eq!(m.0.lock().unwrap().contacts.len(), 1);
}

/// AUDB-49: role は上書きしない。本人が無ければ拒否する。
#[test]
fn role_is_inserted_once() {
    let m = store();
    assert!(block_on(m.assign_principal_role(role_op(1, PrincipalRole::Member))).is_ok());
    let again = block_on(m.assign_principal_role(role_op(1, PrincipalRole::Administrator)));
    assert!(matches!(
        again,
        Err(StoreError::Rejected(Rejection::AlreadyRegistered))
    ));
    assert_eq!(m.0.lock().unwrap().roles[&vec![1]], PrincipalRole::Member);
    assert!(block_on(m.assign_principal_role(role_op(9, PrincipalRole::Member))).is_err());
    assert_eq!(m.0.lock().unwrap().roles.len(), 1);
}

/// LIFE-18: 大文字小文字だけが違う連絡先は同じ比較用キーになり、元の値は書き換わらない。
#[test]
fn contact_case_variants_share_a_key_and_keep_the_value() {
    let new = |v: &str| Contact::new(v.to_owned()).unwrap();
    let lower = new("user+tag@example.test");
    for variant in ["User+Tag@Example.Test", "USER+TAG@EXAMPLE.TEST"] {
        let contact = new(variant);
        assert_eq!(contact.as_str(), variant);
        assert_eq!(contact.comparison_key(), lower.comparison_key());
        assert_ne!(contact.as_str(), lower.as_str(), "{variant}");
    }
}

/// 受ける形はメールアドレス（WHATWG の valid email address と全体 254 文字まで）か電話番号（E.164）。1 つの値に宛先は 1 つ。
#[test]
fn contact_accepts_only_a_single_address_within_the_limits() {
    let label = "d".repeat(63);
    let longest = format!("{}@{label}.{label}.{label}", "a".repeat(62));
    assert_eq!(longest.len(), 254);
    for good in [
        "a@x.test".to_owned(),
        "a@localhost".to_owned(),
        "a@ab.cd".to_owned(),
        ".a..b.@x.test".to_owned(),
        "!#$%&'*+-/=?^_`{|}~.@x.test".to_owned(),
        "a@x-y.test".to_owned(),
        format!("a@{label}.test"),
        longest.clone(),
        "+1".to_owned(),
        "+12025550100".to_owned(),
        "+123456789012345".to_owned(),
        // `@` があればメールの形で見る。
        "+81@x.test".to_owned(),
    ] {
        let contact = Contact::new(good.clone()).expect("contact");
        assert_eq!(contact.as_str(), good);
        assert_eq!(contact.comparison_key(), good.to_ascii_lowercase());
    }
    for bad in [
        format!("a{longest}"),
        format!("a@{label}d.test"),
        // `@` は 1 個。
        "a".to_owned(),
        "a@b@x.test".to_owned(),
        // 電話番号の形から外れる値。
        "+".to_owned(),
        "+0123".to_owned(),
        "00811234".to_owned(),
        "81901234".to_owned(),
        "+1234567890123456".to_owned(),
        "+81 90".to_owned(),
        "+81-90".to_owned(),
        "+(81)90".to_owned(),
        "++81".to_owned(),
        "+81a".to_owned(),
        "+81\n".to_owned(),
        "+\u{ff11}".to_owned(),
        "a@".to_owned(),
        "@x.test".to_owned(),
        // 複数の宛先・飾り。
        "a@x.test,b@y.test".to_owned(),
        "a@x.test,".to_owned(),
        "a,b@x.test".to_owned(),
        "<a@x.test>".to_owned(),
        "\"a\"@x.test".to_owned(),
        "a@x.test;".to_owned(),
        "a;b@x.test".to_owned(),
        "a(c)@x.test".to_owned(),
        "a@x.test(c)".to_owned(),
        "a\\b@x.test".to_owned(),
        "a:b@x.test".to_owned(),
        "a@[192.0.2.1]".to_owned(),
        // ドメインのラベル。
        "a@x.test.".to_owned(),
        "a@.x.test".to_owned(),
        "a@x..test".to_owned(),
        "a@-x.test".to_owned(),
        "a@x.-test".to_owned(),
        "a@x-.test".to_owned(),
        "a@x_y.test".to_owned(),
    ] {
        assert!(Contact::new(bad.clone()).is_none(), "{bad:?}");
    }
}

/// LIFE-18 の変種を作る段で落とす。`Debug` に連絡先が出ない（SECR-23）。
#[test]
fn contact_rejects_odd_values_and_hides_debug() {
    assert!(Contact::new(String::new()).is_none());
    for odd in [
        ' ', '\t', '\n', '\0', '\u{7f}', '\u{a0}', '\u{3000}', '\u{200b}', '\u{feff}', '\u{202e}',
        '\u{ff21}', '\u{e9}', '\u{212a}',
    ] {
        for bad in [
            format!("{odd}a@example.test"),
            format!("a{odd}@example.test"),
            format!("a@example.test{odd}"),
        ] {
            assert!(Contact::new(bad.clone()).is_none(), "{bad:?}");
        }
    }
    let c = Contact::new("a@example.test".to_owned()).unwrap();
    assert!(!format!("{c:?}").contains("example"));
    let reg = ContactRegistration::new(pid(1), c, 0);
    assert!(!format!("{reg:?}").contains("example"));
}

/// AUDB-49: 同じ連絡先を複数の本人が同時に保存しても、成功はちょうど 1 件。
#[test]
fn concurrent_contact_registration_succeeds_exactly_once() {
    let m = std::sync::Arc::new(Mem(Mutex::new(State {
        principals: (1..=32u8).map(|b| vec![b]).collect(),
        ..State::default()
    })));
    let handles: Vec<_> = (1..=32u8)
        .map(|p| {
            let m = m.clone();
            std::thread::spawn(move || {
                block_on(m.register_principal_contact(contact_op(p, "a@example.test")))
            })
        })
        .collect();
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let ok = results.iter().filter(|r| r.is_ok()).count();
    let dup = results
        .iter()
        .filter(|r| matches!(r, Err(StoreError::Rejected(Rejection::AlreadyRegistered))))
        .count();
    assert_eq!((ok, dup), (1, 31));
}
