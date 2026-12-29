//! AUDB-48・OPRV-32 のクライアント不一致のケースを、試験専用の偽の実装で確かめる（TASK-609 5/8）。
//! 偽の実装はメモリ実装（TASK-716）でも DB の実装でもない。正式な変異は TASK-609 8/8。

use fandhe_auth_core::db_contract::{
    AuthCodeBinding, AuthCodeGrant, AuthCodeStore, AuthCodeValue, IssuedTokenSet, NewAuthCode,
    Recorded, Rejection, SessionId, StoreError,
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
    block_on(run_cases(
        "fake",
        make,
        &contract::auth_code::binding_mismatch_cases(),
    ))
}

/// 壊し方。
#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Correct,
    /// クライアントを見ず成功させる。
    IgnoreClient,
    /// 不一致を拒否するが消費しない。
    NoConsumeOnMismatch,
    /// 不一致を拒否しつつ発行物を保存する。
    StoreOnMismatch,
    /// 不一致を再試行可能の誤りで返す。
    MismatchRetryable,
    /// 不一致を成否不明で返す。
    MismatchUnknown,
    /// 読み出しが常に 0 件。
    ReadEmpty,
    /// クライアントの大小を無視する。
    CaseInsensitiveClient,
    /// 提示の末尾の空白を落として比べる。
    TrimsClient,
    /// クライアントを先頭の一致だけで通す。
    PrefixClientMatch,
}

/// クライアントだけを緩く比べる壊し方。ほかの結び付けは厳密のまま。
fn matches(mode: Mode, grant: &AuthCodeGrant, presented: &AuthCodeBinding) -> bool {
    let (owner, given) = (grant.client().as_bytes(), presented.client().as_bytes());
    let loose = match mode {
        Mode::CaseInsensitiveClient => owner.eq_ignore_ascii_case(given),
        Mode::TrimsClient => owner == given.trim_ascii_end(),
        Mode::PrefixClientMatch => owner.starts_with(given) || given.starts_with(owner),
        _ => return grant.matches(presented),
    };
    loose
        && presented.redirect_uri() == Some(grant.redirect_uri())
        && presented.pkce() == Some(grant.pkce())
}

struct Entry {
    value: SecretString,
    grant: AuthCodeGrant,
    consumed: bool,
    stored: usize,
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
        self.entries.lock().expect("lock").push(Entry {
            value: SecretString::new(code.value().secret().expose().to_owned()),
            grant: code.grant().clone(),
            consumed: false,
            stored: 0,
        });
        std::future::ready(Ok(()))
    }

    fn exchange_auth_code(
        &self,
        code: &AuthCodeValue,
        presented: &AuthCodeBinding,
        _now_ms: i64,
        _issued: Recorded<&IssuedTokenSet>,
    ) -> impl Future<Output = Result<AuthCodeGrant, StoreError>> + Send {
        let mut entries = self.entries.lock().expect("lock");
        let used = Err(StoreError::Rejected(Rejection::AlreadyConsumed));
        let r = match entries
            .iter_mut()
            .find(|e| e.value.expose() == code.secret().expose())
        {
            None => used,
            Some(e) if e.consumed => used,
            Some(e)
                if self.mode == Mode::IgnoreClient || matches(self.mode, &e.grant, presented) =>
            {
                e.consumed = true;
                e.stored += 1;
                Ok(e.grant.clone())
            }
            Some(e) => {
                if self.mode != Mode::NoConsumeOnMismatch {
                    e.consumed = true;
                }
                if self.mode == Mode::StoreOnMismatch {
                    e.stored += 1;
                }
                match self.mode {
                    Mode::MismatchRetryable => Err(StoreError::Retryable),
                    Mode::MismatchUnknown => Err(StoreError::Unknown),
                    _ => used,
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
        let stored = match entries
            .iter()
            .find(|e| e.value.expose() == code.secret().expose())
        {
            Some(e) if self.mode != Mode::ReadEmpty => e.stored,
            _ => 0,
        };
        std::future::ready(Ok(IssuedCounts {
            stored,
            live_refresh: stored,
            live_access_jti: stored,
        }))
    }
}

#[test]
fn correct_store_passes_both_cases() {
    let r = run(|| Fake::new(Mode::Correct));
    assert_eq!((r.executed(), r.failed()), (2, 0));
}

#[test]
fn broken_stores_fail() {
    // (壊し方, 不合格になるケースの番号)
    let table: [(Mode, &[usize]); 6] = [
        (Mode::IgnoreClient, &[0, 1]),
        (Mode::NoConsumeOnMismatch, &[0]),
        (Mode::StoreOnMismatch, &[0, 1]),
        (Mode::MismatchRetryable, &[0]),
        (Mode::MismatchUnknown, &[0]),
        (Mode::ReadEmpty, &[0]),
    ];
    for (mode, want) in table {
        let r = run(|| Fake::new(mode));
        assert_eq!(r.executed(), 2);
        for i in want {
            assert!(r.outcomes()[*i].failure().is_some(), "case {i}");
        }
    }
}

/// 持ち主に近い値を通す壊し方は、クライアント不一致のケース（[0]）だけが落とす。
#[test]
fn stores_that_compare_the_client_loosely_fail_the_mismatch_case() {
    for mode in [
        Mode::CaseInsensitiveClient,
        Mode::TrimsClient,
        Mode::PrefixClientMatch,
    ] {
        let r = run(|| Fake::new(mode));
        let failed: Vec<bool> = r.outcomes().iter().map(|o| o.failure().is_some()).collect();
        assert_eq!(failed, [true, false]);
    }
}

#[test]
fn failure_reasons_do_not_contain_secret_parts() {
    for mode in [Mode::IgnoreClient, Mode::StoreOnMismatch, Mode::ReadEmpty] {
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

#[test]
fn suite_ids_match_the_grant_suite_table() {
    // TASK-609 8/8: 流したケースの ID が一式の対応表と過不足なく一致する（AUDB-48）。
    let r = run(|| Fake::new(Mode::Correct));
    assert_eq!(r.failed(), 0);
    contract::grant_suite::assert_table_matches(
        "auth_code::binding_mismatch_cases",
        r.outcomes().iter().map(|o| o.id()).collect(),
    );
}
