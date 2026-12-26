//! ADB-3（AUDB-10）の同時交換と再提示のケースを、試験専用の偽の実装で確かめる（TASK-589 5/8）。
//! 偽の実装はメモリ実装（TASK-716）でも DB の実装でもない。正式な変異（M3-x）は `tests/mutation/auth_code_m3.rs`。

use fandhe_auth_core::db_contract::{
    AuthCodeBinding, AuthCodeGrant, AuthCodeStore, AuthCodeValue, ChangeKind, IssuedTokenSet,
    NewAuthCode, Recorded, Rejection, SessionId, StoreError,
};
use fandhe_auth_db_tests::contract::{
    self,
    auth_code::{AuthCodeIssuedReadBack, IssuedCounts},
    session::SessionExpirySeed,
};
use fandhe_auth_db_tests::runner::{TableRun, run_cases};
use fandhe_auth_secret::SecretString;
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

fn run(make: impl Fn() -> Fake) -> TableRun {
    block_on(run_cases("fake", make, &contract::auth_code::cases()))
}

/// 壊し方。
#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Correct,
    /// 2 回目の交換も成功させる。
    ExchangeTwice,
    /// 再提示を拒否するだけで失効させない。
    NoRevoke,
    /// 再提示の組も保存する。
    StoreReplay,
    /// 読み出しが常に 0 件。
    ReadEmpty,
    /// 負けた側が再試行可能の誤り。
    LoserRetryable,
    /// 発行が成否不明。
    IssueUnknown,
    /// 記録の種別を検査しない。
    IgnoreKinds,
}

struct Entry {
    value: SecretString,
    grant: AuthCodeGrant,
    consumed: bool,
    stored: usize,
    revoked: bool,
}

/// 保存と交換を 1 回のロックの中で行う。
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
}

impl SessionExpirySeed for Fake {
    fn seed_session_with_expiry(
        &self,
        _id: &SessionId,
        _created_at_ms: i64,
        _auth_time_ms: i64,
        _expires_at_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Ok(()))
    }
}

impl AuthCodeStore for Fake {
    fn issue_auth_code(
        &self,
        code: &NewAuthCode,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let r = if self.mode == Mode::IssueUnknown {
            Err(StoreError::Unknown)
        } else {
            self.entries.lock().expect("lock").push(Entry {
                value: SecretString::new(code.value().secret().expose().to_owned()),
                grant: code.grant().clone(),
                consumed: false,
                stored: 0,
                revoked: false,
            });
            Ok(())
        };
        std::future::ready(r)
    }

    fn exchange_auth_code(
        &self,
        code: &AuthCodeValue,
        presented: &AuthCodeBinding,
        _now_ms: i64,
        issued: Recorded<&IssuedTokenSet>,
    ) -> impl Future<Output = Result<AuthCodeGrant, StoreError>> + Send {
        let (_, records) = issued.into_parts();
        let kinds_ok = records.iter().any(|r| r.kind() == ChangeKind::Issuance)
            && records.iter().any(|r| r.kind() == ChangeKind::Revocation)
            && records
                .iter()
                .all(|r| matches!(r.kind(), ChangeKind::Issuance | ChangeKind::Revocation));
        if !kinds_ok && self.mode != Mode::IgnoreKinds {
            return std::future::ready(Err(StoreError::Unknown));
        }
        let mut entries = self.entries.lock().expect("lock");
        let r = match entries
            .iter_mut()
            .find(|e| e.value.expose() == code.secret().expose())
        {
            None => Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
            Some(e) if !e.consumed && !e.grant.matches(presented) => {
                e.consumed = true;
                Err(StoreError::Rejected(Rejection::AlreadyConsumed))
            }
            Some(e) if !e.consumed || self.mode == Mode::ExchangeTwice => {
                e.consumed = true;
                e.stored += 1;
                Ok(e.grant.clone())
            }
            Some(e) => {
                if self.mode == Mode::StoreReplay {
                    e.stored += 1;
                }
                if self.mode != Mode::NoRevoke {
                    e.revoked = true;
                }
                if self.mode == Mode::LoserRetryable {
                    Err(StoreError::Retryable)
                } else {
                    Err(StoreError::Rejected(Rejection::AlreadyConsumed))
                }
            }
        };
        std::future::ready(r)
    }
}

impl AuthCodeIssuedReadBack for Fake {
    fn count_issued(
        &self,
        code: &AuthCodeValue,
    ) -> impl Future<Output = Result<IssuedCounts, StoreError>> + Send {
        let entries = self.entries.lock().expect("lock");
        let r = match entries
            .iter()
            .find(|e| e.value.expose() == code.secret().expose())
        {
            Some(e) if self.mode != Mode::ReadEmpty => {
                let live = if e.revoked { 0 } else { e.stored.min(1) };
                Ok(IssuedCounts {
                    stored: e.stored,
                    live_refresh: live,
                    live_access_jti: live,
                })
            }
            _ => Ok(IssuedCounts {
                stored: 0,
                live_refresh: 0,
                live_access_jti: 0,
            }),
        };
        std::future::ready(r)
    }
}

#[test]
fn correct_store_passes_both_cases() {
    let r = run(|| Fake::new(Mode::Correct));
    assert_eq!((r.executed(), r.failed()), (3, 0));
}

#[test]
fn broken_stores_fail() {
    // (壊し方, 不合格になるケースの番号)
    let table: [(Mode, &[usize]); 7] = [
        (Mode::ExchangeTwice, &[0, 1]),
        (Mode::NoRevoke, &[0, 1]),
        (Mode::StoreReplay, &[1]),
        (Mode::ReadEmpty, &[1]),
        (Mode::LoserRetryable, &[0]),
        (Mode::IssueUnknown, &[0, 1, 2]),
        (Mode::IgnoreKinds, &[2]),
    ];
    for (mode, want) in table {
        let r = run(|| Fake::new(mode));
        assert_eq!(r.executed(), 3);
        for i in want {
            assert!(r.outcomes()[*i].failure().is_some(), "case {i}");
        }
    }
}

#[test]
fn failure_reasons_do_not_contain_secret_parts() {
    for mode in [Mode::ExchangeTwice, Mode::NoRevoke, Mode::IssueUnknown] {
        let r = run(|| Fake::new(mode));
        for o in r.outcomes() {
            let msg = o.failure().unwrap_or("");
            // 失敗の理由は段の名前・試行の番号・件数だけ。32 桁以上の 16 進の連なり（値）を含まない。
            let longest = msg
                .split(|c: char| !c.is_ascii_hexdigit())
                .map(str::len)
                .max()
                .unwrap_or(0);
            assert!(longest < 32);
        }
    }
}
