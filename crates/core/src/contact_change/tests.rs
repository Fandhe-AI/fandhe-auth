//! 連絡先の変更の入口の試験（`SESS-38`・`SESS-45`）。状態を変える側は〔モック〕で、充足や確定の根拠にしない（`ACPT-7`）。

use std::future::{Future, ready};
use std::sync::Mutex;
use std::sync::atomic::Ordering;

use super::{
    ContactChange, ContactChangeEffect, ContactChangeError, ContactChangeRequest,
    change_contact_with_session,
};
use crate::db_contract::{Contact, Rejection, StoreError};
use crate::reauth_gate::fake_tests::{
    AUTH_AT, FRESH, FakeSessions, WINDOW, presented, principal, refusals,
};
use crate::reauth_gate::rejection::ReauthGateRejection;
use crate::session_value::completion_tests::block_on;

const WHO: u8 = 1;
const OTHER: u8 = 2;
const ADDRESS: &str = "tst@example.invalid";

/// 受けた変更の（本人が `WHO` か・連絡先が同じか・時刻・`Debug`）。
type ContactCall = (bool, bool, i64, String);

struct ContactEffect<'a> {
    calls: &'a Mutex<Vec<ContactCall>>,
    result: Result<(), StoreError>,
}

impl ContactChangeEffect for ContactEffect<'_> {
    type Output = Result<(), StoreError>;

    fn apply(self, change: ContactChange) -> impl Future<Output = Self::Output> + Send {
        self.calls.lock().unwrap().push((
            change.principal().as_bytes() == principal(WHO).as_bytes(),
            change.contact().as_str() == ADDRESS,
            change.at_ms(),
            format!("{change:?}"),
        ));
        ready(self.result)
    }
}

fn run(
    sessions: &FakeSessions,
    calls: &Mutex<Vec<ContactCall>>,
    result: Result<(), StoreError>,
    now_ms: i64,
    window: Option<std::time::Duration>,
) -> Result<Result<(), StoreError>, ContactChangeError> {
    let presented = presented();
    let request = ContactChangeRequest {
        presented: &presented,
        contact: Contact::new(ADDRESS.to_owned()).expect("contact"),
        now_ms,
        window,
    };
    let effect = ContactEffect { calls, result };
    block_on(change_contact_with_session(sessions, request, effect))
}

// SESS-38・SECR-23: 窓の内ではセッションの本人で 1 回だけ呼び、`Debug` に値を出さない。
#[test]
fn a_recent_authentication_changes_once() {
    let calls = Mutex::default();
    let sessions = FakeSessions::ok(WHO, AUTH_AT);
    let got = run(&sessions, &calls, Ok(()), FRESH, WINDOW);
    assert!(got == Ok(Ok(())), "{got:?}");
    let want = (true, true, FRESH, "ContactChange(..)".to_owned());
    assert!(*calls.lock().unwrap() == [want]);
}

/// 受けた条件の本人・セッション・時刻と、変更の本人との一致を見る側。
struct ConditionEffect(u8);

impl ContactChangeEffect for ConditionEffect {
    type Output = bool;

    fn apply(self, change: ContactChange) -> impl Future<Output = bool> + Send {
        let acting = change.acting_session();
        ready(
            acting.principal() == &principal(self.0)
                && change.principal() == acting.principal()
                && acting.session().expose() == "tst-id"
                && acting.at_ms() == FRESH,
        )
    }
}

// SESS-38: 条件は提示されたセッションの本人・セッション・判定の時刻になる。
#[test]
fn the_condition_points_at_the_acting_session() {
    for who in [WHO, OTHER] {
        let presented = presented();
        let request = ContactChangeRequest {
            presented: &presented,
            contact: Contact::new(ADDRESS.to_owned()).expect("contact"),
            now_ms: FRESH,
            window: WINDOW,
        };
        let sessions = FakeSessions::ok(who, AUTH_AT);
        let got = block_on(change_contact_with_session(
            &sessions,
            request,
            ConditionEffect(who),
        ));
        assert!(got == Ok(true), "{who}: {got:?}");
    }
}

// SESS-38・SESS-45: 関門の拒否は変更の側を呼ばず、セッションも失効させない。
#[test]
fn a_gate_refusal_changes_nothing() {
    for case in refusals(WHO) {
        let calls = Mutex::default();
        let got = run(&case.sessions, &calls, Ok(()), case.now_ms, case.window);
        let want = Err(ContactChangeError::Gate(case.want));
        assert!(got == want, "{}: {got:?}", case.label);
        assert!(calls.lock().unwrap().is_empty(), "{}", case.label);
        assert!(case.sessions.unused.load(Ordering::SeqCst) == 0);
    }
}

// AUDB-28・AUDB-30: 変更の失敗はそのまま返し、再試行しない。
#[test]
fn a_failed_change_stays_a_failure_without_retry() {
    for error in [StoreError::Retryable, StoreError::Unknown] {
        let calls = Mutex::default();
        let sessions = FakeSessions::ok(WHO, AUTH_AT);
        let got = run(&sessions, &calls, Err(error), FRESH, WINDOW);
        assert!(got == Ok(Err(error)), "{got:?}");
        assert!(calls.lock().unwrap().len() == 1);
    }
}

// SESS-38・THRT-25: 状態を変える側の拒否を写すと、関門の前に失効していたときと同じ外向きの値になる。
#[test]
fn a_refused_write_looks_like_an_invalid_session() {
    let calls = Mutex::default();
    let gone = FakeSessions {
        auth: Ok(None),
        ..FakeSessions::ok(WHO, AUTH_AT)
    };
    let refused = run(&gone, &calls, Ok(()), FRESH, WINDOW).expect_err("gate");
    let before = refused.session_rejection();
    assert!(before.is_some());

    let consumed = StoreError::Rejected(Rejection::AlreadyConsumed);
    let sessions = FakeSessions::ok(WHO, AUTH_AT);
    let written = run(&sessions, &calls, Err(consumed), FRESH, WINDOW).expect("gate passed");
    let after = written.err().and_then(ReauthGateRejection::of_acting_write);
    assert!(after == before);
}
