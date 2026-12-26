//! AUDB-49 の連絡先の一意のケースを、試験専用の偽の実装で確かめる（TASK-610 4/8）。
//! 偽の実装はメモリ実装（TASK-716）でも DB の実装でもない。合格は組込み先の合格に数えない（ACPT-7）。

use fandhe_auth_core::db_contract::{
    Contact, ContactRegistration, PrincipalId, PrincipalStore, Recorded, Rejection, RoleAssignment,
    StoreError,
};
use fandhe_auth_db_tests::contract::{
    self,
    principal::{PrincipalContactProbe, PrincipalSeed},
};
use fandhe_auth_db_tests::runner::{TableRun, run_cases};
use std::future::Future;
use std::sync::Mutex;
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

/// 1 回だけ `Pending` を返し、同時の呼び出しに割り込ませる。
async fn yield_once() {
    let mut yielded = false;
    std::future::poll_fn(|cx| {
        if yielded {
            Poll::Ready(())
        } else {
            yielded = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    })
    .await;
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Correct,
    /// 連絡先の重複を見ず、全員の保存を通す。
    NoUniqueness,
    /// 重複を見てから割り込みを挟み、その後で保存する（読んでから書く）。
    CheckThenAct,
    /// 重複を別の拒否で返す。
    WrongRejection,
    /// 準備が成否不明。
    SeedUnknown,
}

#[derive(Default)]
struct State {
    principals: Vec<Vec<u8>>,
    contacts: Vec<(Vec<u8>, String)>,
}

struct Fake {
    mode: Mode,
    state: Mutex<State>,
}

impl Fake {
    fn new(mode: Mode) -> Self {
        Self {
            mode,
            state: Mutex::default(),
        }
    }
}

impl PrincipalSeed for Fake {
    fn seed_principal(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let res = if self.mode == Mode::SeedUnknown {
            Err(StoreError::Unknown)
        } else {
            self.state
                .lock()
                .unwrap()
                .principals
                .push(principal.as_bytes().to_vec());
            Ok(())
        };
        std::future::ready(res)
    }
}

impl PrincipalContactProbe for Fake {
    fn count_contact_holders(
        &self,
        contact: &Contact,
        principals: &[PrincipalId],
    ) -> impl Future<Output = Result<usize, StoreError>> + Send {
        let s = self.state.lock().unwrap();
        let n = s
            .contacts
            .iter()
            .filter(|(p, c)| {
                c == contact.as_str() && principals.iter().any(|q| q.as_bytes() == p.as_slice())
            })
            .count();
        std::future::ready(Ok(n))
    }
}

impl PrincipalStore for Fake {
    async fn register_principal_contact(
        &self,
        registration: Recorded<ContactRegistration>,
    ) -> Result<(), StoreError> {
        let (r, _records) = registration.into_parts();
        let key = r.principal().as_bytes().to_vec();
        let taken = |s: &State| {
            s.contacts
                .iter()
                .any(|(p, c)| *p == key || c == r.contact().as_str())
        };
        let reject = if self.mode == Mode::WrongRejection {
            Rejection::AlreadyConsumed
        } else {
            Rejection::AlreadyRegistered
        };
        if self.mode == Mode::CheckThenAct {
            let seen_taken = taken(&self.state.lock().unwrap());
            yield_once().await;
            if seen_taken {
                return Err(StoreError::Rejected(reject));
            }
            self.state
                .lock()
                .unwrap()
                .contacts
                .push((key, r.contact().as_str().to_owned()));
            return Ok(());
        }
        let mut s = self.state.lock().unwrap();
        if self.mode != Mode::NoUniqueness && taken(&s) {
            return Err(StoreError::Rejected(reject));
        }
        s.contacts.push((key, r.contact().as_str().to_owned()));
        Ok(())
    }

    fn assign_principal_role(
        &self,
        _: Recorded<RoleAssignment>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

fn run(mode: Mode) -> TableRun {
    block_on(run_cases(
        "fake",
        || Fake::new(mode),
        &contract::principal::cases(),
    ))
}

#[test]
fn correct_store_passes_both_cases() {
    let r = run(Mode::Correct);
    assert_eq!((r.executed(), r.failed()), (2, 0));
}

#[test]
fn no_uniqueness_is_detected() {
    assert!(run(Mode::NoUniqueness).failed() >= 1);
}

#[test]
fn check_then_act_is_detected_by_the_concurrent_case() {
    assert!(run(Mode::CheckThenAct).failed() >= 1);
}

#[test]
fn wrong_rejection_is_detected() {
    assert!(run(Mode::WrongRejection).failed() >= 1);
}

#[test]
fn unknown_seed_is_a_failure() {
    assert_eq!(run(Mode::SeedUnknown).failed(), 2);
}

/// 本人の全ての表を入口で流す（TASK-718 2/10）。
#[test]
fn the_suite_entry_passes() {
    block_on(fandhe_auth_db_tests::suite::principal("fake", || {
        Fake::new(Mode::Correct)
    }));
}
