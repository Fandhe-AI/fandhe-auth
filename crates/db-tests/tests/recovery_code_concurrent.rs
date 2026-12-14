//! ADB-4（AUDB-12）の同時消費と再提示のケースを、試験専用の偽の実装で確かめる（TASK-590 3/4）。
//! 偽の実装はメモリ実装（TASK-716）でも DB の実装でもない。遅延と変異は #735。

use fandhe_auth_core::db_contract::{
    PresentedRecoveryCode, RecoveryCodeStore, Rejection, StoreError,
};
use fandhe_auth_db_tests::contract::{self, recovery_code::RecoveryCodeSeed};
use fandhe_auth_db_tests::runner::{Report, run_cases};
use fandhe_auth_secret::SecretString;
use std::collections::HashSet;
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

fn run<S: RecoveryCodeStore + RecoveryCodeSeed>(make: impl Fn() -> S) -> Report {
    block_on(run_cases("fake", make, &contract::recovery_code::cases()))
}

/// 壊し方。
#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Correct,
    /// 消費済みの印を見ない（毎回成功）。
    AlwaysOk,
    /// 敗者が再試行可能の誤り。
    LoserRetryable,
    /// 敗者が成否不明。
    LoserUnknown,
    /// 敗者が別の拒否。
    LoserExpired,
    /// 再提示の 1 回（1 コード当たりの 66 回目の呼び出し）だけ成功させる。
    ReplayOnce,
    /// 1 本も成功させない。
    NeverOk,
    /// 準備が成否不明。
    SeedUnknown,
}

struct Entry {
    principal: Vec<u8>,
    id: Vec<u8>,
    secret: SecretString,
    used: bool,
    calls: usize,
}

/// 準備と消費を 1 回のロックの中で行う。
struct Fake {
    mode: Mode,
    entries: Mutex<Vec<Entry>>,
}

impl Fake {
    fn new(mode: Mode) -> Self {
        Self {
            mode,
            entries: Mutex::default(),
        }
    }
    fn principals(&self) -> usize {
        let e = self.entries.lock().expect("lock");
        e.iter()
            .map(|x| x.principal.clone())
            .collect::<HashSet<_>>()
            .len()
    }
}

impl RecoveryCodeSeed for Fake {
    fn seed_recovery_code(
        &self,
        code: &PresentedRecoveryCode,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let r = if self.mode == Mode::SeedUnknown {
            Err(StoreError::Unknown)
        } else {
            self.entries.lock().expect("lock").push(Entry {
                principal: code.principal().as_bytes().to_vec(),
                id: code.id().as_bytes().to_vec(),
                secret: SecretString::new(code.secret().expose().to_owned()),
                used: false,
                calls: 0,
            });
            Ok(())
        };
        std::future::ready(r)
    }
}

impl RecoveryCodeStore for Fake {
    fn consume_recovery_code(
        &self,
        code: &PresentedRecoveryCode,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut entries = self.entries.lock().expect("lock");
        let found = entries.iter_mut().find(|e| {
            e.principal == code.principal().as_bytes()
                && e.id == code.id().as_bytes()
                && e.secret.expose() == code.secret().expose()
        });
        let r = match found {
            None => Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
            Some(e) => {
                e.calls += 1;
                let first = !e.used;
                let ok = match self.mode {
                    Mode::AlwaysOk => true,
                    Mode::NeverOk => false,
                    Mode::ReplayOnce => first || e.calls == 66,
                    _ => first,
                };
                if ok {
                    e.used = true;
                    Ok(())
                } else {
                    match self.mode {
                        Mode::LoserRetryable => Err(StoreError::Retryable),
                        Mode::LoserUnknown => Err(StoreError::Unknown),
                        Mode::LoserExpired => Err(StoreError::Rejected(Rejection::Expired)),
                        _ => Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
                    }
                }
            }
        };
        std::future::ready(r)
    }
}

#[test]
fn correct_store_passes_with_ten_principals() {
    let store = Fake::new(Mode::Correct);
    let r = block_on(run_cases(
        "fake",
        || Fake::new(Mode::Correct),
        &contract::recovery_code::cases(),
    ));
    assert_eq!((r.executed(), r.failed()), (1, 0));
    // 準備は本人 10 通りで回る（同じ本人だけで通らない）。
    let r2 = block_on((contract::recovery_code::cases::<Fake>()[0].run)(&store));
    assert!(r2.is_ok());
    assert_eq!(store.principals(), 10);
}

#[test]
fn broken_stores_fail() {
    for mode in [
        Mode::AlwaysOk,
        Mode::LoserRetryable,
        Mode::LoserUnknown,
        Mode::LoserExpired,
        Mode::ReplayOnce,
        Mode::NeverOk,
    ] {
        let r = run(|| Fake::new(mode));
        assert_eq!((r.executed(), r.failed()), (1, 1));
    }
}

#[test]
fn unknown_seed_is_a_failure() {
    let r = run(|| Fake::new(Mode::SeedUnknown));
    assert_eq!((r.executed(), r.failed()), (1, 1));
}

#[test]
fn failure_reasons_do_not_contain_secret_parts() {
    for mode in [Mode::AlwaysOk, Mode::NeverOk, Mode::SeedUnknown] {
        let r = run(|| Fake::new(mode));
        for o in &r.outcomes {
            let msg = o.failure.as_deref().unwrap_or("");
            // 失敗の理由は試行の番号と件数だけ。32 桁以上の 16 進の連なり（秘密部）を含まない。
            let longest = msg
                .split(|c: char| !c.is_ascii_hexdigit())
                .map(str::len)
                .max()
                .unwrap_or(0);
            assert!(longest < 32);
        }
    }
}
