//! ADB-4（AUDB-12）の同時消費と再提示のケースを、試験専用の偽の実装で確かめる（TASK-590 3/4）。
//! 偽の実装はメモリ実装（TASK-716）でも DB の実装でもない。遅延は `RecoveryCodeDelayedConsume` の実装で、変異 M4-1 は `tests/mutation/recovery_code_m4_1.rs`（4/4）。

use fandhe_auth_core::db_contract::{
    PresentedRecoveryCode, RecoveryCodeStore, Rejection, StoreError,
};
use fandhe_auth_db_tests::contract::{
    self,
    recovery_code::{RecoveryCodeDelayedConsume, RecoveryCodeSeed},
};
use fandhe_auth_db_tests::runner::{TableRun, run_cases};
use fandhe_auth_secret::SecretString;
use std::collections::HashSet;
use std::future::Future;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

fn block_on<F: Future>(fut: F) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

fn run<S: RecoveryCodeStore + RecoveryCodeSeed + RecoveryCodeDelayedConsume>(
    make: impl Fn() -> S,
) -> TableRun {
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
    /// 遅延の経路の更新から未消費の条件を外す（契約の操作は正しい）。
    DelayedUnconditional,
    /// 遅延の経路が待たない。
    DelayIgnored,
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
    fn find_recovery_code_owner(
        &self,
        _id: &fandhe_auth_core::db_contract::RecoveryCodeId,
        _secret: &fandhe_auth_secret::SecretString,
    ) -> impl std::future::Future<
        Output = Result<Option<fandhe_auth_core::db_contract::PrincipalId>, StoreError>,
    > + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn revoke_unused_recovery_codes(
        &self,
        _revocation: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::RecoveryCodeRevocation,
        >,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
    fn reissue_recovery_codes(
        &self,
        _reissue: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::RecoveryCodeReissue,
        >,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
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

/// 実時間で `delay` 待つ future（std だけ。busy poll の `block_on` で進む）。
fn sleep(delay: Duration) -> impl Future<Output = ()> + Send {
    let deadline = Instant::now() + delay;
    std::future::poll_fn(move |cx| {
        if Instant::now() >= deadline {
            Poll::Ready(())
        } else {
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    })
}

impl RecoveryCodeDelayedConsume for Fake {
    fn consume_recovery_code_after_delay(
        &self,
        code: &PresentedRecoveryCode,
        delay: Duration,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let matches = |e: &Entry| {
            e.principal == code.principal().as_bytes()
                && e.id == code.id().as_bytes()
                && e.secret.expose() == code.secret().expose()
        };
        async move {
            // 照合（1 回目のロック）。
            let checked = {
                let entries = self.entries.lock().expect("lock");
                entries.iter().any(|e| matches(e) && !e.used)
            };
            if self.mode != Mode::DelayIgnored {
                sleep(delay).await;
            }
            if !checked {
                return Err(StoreError::Rejected(Rejection::AlreadyConsumed));
            }
            // 更新（2 回目のロック）。正しい実装は未消費のときだけ消費済みにする。
            let mut entries = self.entries.lock().expect("lock");
            match entries.iter_mut().find(|e| matches(e)) {
                Some(e) if !e.used || self.mode == Mode::DelayedUnconditional => {
                    e.used = true;
                    Ok(())
                }
                _ => Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
            }
        }
    }
}

#[test]
fn correct_store_passes_with_ten_principals() {
    // 1 つのストアで 3 ケースを回し、同じストアで準備の本人の数を確かめる。
    let store = Fake::new(Mode::Correct);
    for case in contract::recovery_code::cases::<Fake>() {
        assert!(block_on((case.run)(&store)).is_ok());
    }
    // 準備は本人 10 通りで回る（同じ本人だけで通らない）。
    assert_eq!(store.principals(), 10);
}

#[test]
fn delay_defects_fail_only_the_delayed_cases() {
    for mode in [Mode::DelayedUnconditional, Mode::DelayIgnored] {
        let r = run(|| Fake::new(mode));
        let failed: Vec<usize> = (0..r.executed())
            .filter(|i| r.outcomes()[*i].failure().is_some())
            .collect();
        assert_eq!(failed, vec![1, 2]);
    }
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
        assert_eq!(r.executed(), 3);
        assert!(r.outcomes()[0].failure().is_some());
        // 遅延のケースの合否は壊し方による（契約の操作の壊れ方が再提示に出るかどうか）。
    }
}

#[test]
fn unknown_seed_is_a_failure() {
    let r = run(|| Fake::new(Mode::SeedUnknown));
    assert_eq!((r.executed(), r.failed()), (3, 3));
}

#[test]
fn failure_reasons_do_not_contain_secret_parts() {
    for mode in [Mode::AlwaysOk, Mode::NeverOk, Mode::SeedUnknown] {
        let r = run(|| Fake::new(mode));
        for o in r.outcomes() {
            let msg = o.failure().unwrap_or("");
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
