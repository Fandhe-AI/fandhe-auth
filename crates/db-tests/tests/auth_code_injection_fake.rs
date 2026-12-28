//! 認可コードの交換の途中失敗の注入のケース（TASK-619 3/4。AUDB-52）を、試験専用の偽の実装で確かめる。
//! 偽の実装はメモリ実装（TASK-716）でも DB の実装でもない。合格は組込み先の合格でも `AUDB-52` の確定でもない（ACPT-7）。
//! 一式の入口（TASK-619 4/4）は、この偽が通せる注入の 2 ケースを ID の期待件数つきで流す。残りの 4 表は専用の偽の試験が持つ。
//! 正しい偽は作業用の写しに適用し、注入点に当たったら捨てる。壊した偽は途中の状態を残す。

use fandhe_auth_core::db_contract::{
    AuthCodeBinding, AuthCodeGrant, AuthCodeStore, AuthCodeValue, IssuedTokenSet, NewAuthCode,
    Recorded, Rejection, SessionId, StoreError,
};
use fandhe_auth_db_tests::contract::{
    self,
    auth_code::{
        AuthCodeIssuedReadBack, IssuedCounts,
        injection::{
            AuthCodeInterruptedExchange, AuthCodeRecordReadBack, ExchangeInjection as Inj,
            RecordCounts,
        },
    },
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
        &contract::auth_code::injection::injection_cases(),
    ))
}

/// 壊し方。
#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Correct,
    /// 発行物だけ残して記録を捨てる。
    IssueWithoutRecord,
    /// 記録だけ残して発行物を捨てる。
    RecordWithoutIssue,
    /// 消費だけ残す。
    ConsumeLeaks,
    /// 再提示の失効だけ残す。
    RevokeOnly,
    /// 再提示の失効の記録だけ残す。
    RevocationRecordOnly,
    /// 注入が効かず通常の結果を返す。
    NotInjected,
    /// 注入の失敗を拒否に見せる。
    RejectedOnFault,
    /// 記録の読み出しが常に 0 件。
    RecordsReadEmpty,
}

#[derive(Clone, Copy, Default)]
struct St {
    consumed: bool,
    stored: usize,
    revoked: bool,
    issuance: usize,
    revocation: usize,
}

struct Entry {
    value: SecretString,
    grant: AuthCodeGrant,
    st: St,
}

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

    /// 1 回のロックの中の交換。`at` に当たったら、正しい偽は写しを捨て、壊した偽は途中の状態を残す。
    fn exchange(
        &self,
        code: &AuthCodeValue,
        presented: &AuthCodeBinding,
        at: Option<Inj>,
    ) -> Result<AuthCodeGrant, StoreError> {
        let mut entries = self.entries.lock().expect("lock");
        let Some(e) = entries
            .iter_mut()
            .find(|e| e.value.expose() == code.secret().expose())
        else {
            return Err(StoreError::Rejected(Rejection::AlreadyConsumed));
        };
        let at = if self.mode == Mode::NotInjected {
            None
        } else {
            at
        };
        let mut w = e.st;
        let r = Self::apply(&mut w, &e.grant, presented, at);
        match r {
            Err(StoreError::Unknown) if at.is_some() => {
                e.st = self.leftover(e.st, at);
                if self.mode == Mode::RejectedOnFault {
                    return Err(StoreError::Rejected(Rejection::Expired));
                }
                r
            }
            _ => {
                e.st = w;
                r
            }
        }
    }

    fn apply(
        w: &mut St,
        grant: &AuthCodeGrant,
        presented: &AuthCodeBinding,
        at: Option<Inj>,
    ) -> Result<AuthCodeGrant, StoreError> {
        let hit = |p: Inj| {
            if at == Some(p) {
                Err(StoreError::Unknown)
            } else {
                Ok(())
            }
        };
        if !w.consumed {
            w.consumed = true;
            if !grant.matches(presented) {
                return Err(StoreError::Rejected(Rejection::AlreadyConsumed));
            }
            hit(Inj::AfterConsume)?;
            hit(Inj::AfterLineageStart)?;
            w.stored = 1;
            hit(Inj::AfterIssue)?;
            w.issuance = 1;
            hit(Inj::AfterIssueRecord)?;
            return Ok(grant.clone());
        }
        w.revoked = true;
        hit(Inj::AfterRevoke)?;
        hit(Inj::AfterLineageRevoke)?;
        w.revocation = 1;
        hit(Inj::AfterRevocationRecord)?;
        Err(StoreError::Rejected(Rejection::AlreadyConsumed))
    }

    /// 注入で失敗したとき、DB に残る状態。正しい偽は元のまま。
    fn leftover(&self, before: St, at: Option<Inj>) -> St {
        let replay = matches!(
            at,
            Some(Inj::AfterRevoke | Inj::AfterLineageRevoke | Inj::AfterRevocationRecord)
        );
        let mut s = before;
        match self.mode {
            Mode::IssueWithoutRecord if !replay => s.stored = 1,
            Mode::RecordWithoutIssue if !replay => s.issuance = 1,
            Mode::ConsumeLeaks if !replay => s.consumed = true,
            Mode::RevokeOnly if replay => s.revoked = true,
            Mode::RevocationRecordOnly if replay => s.revocation = 1,
            _ => {}
        }
        s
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
            st: St::default(),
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
        std::future::ready(self.exchange(code, presented, None))
    }
}

impl AuthCodeInterruptedExchange for Fake {
    fn exchange_auth_code_interrupted(
        &self,
        code: &AuthCodeValue,
        presented: &AuthCodeBinding,
        _now_ms: i64,
        _issued: Recorded<&IssuedTokenSet>,
        at: Inj,
    ) -> impl Future<Output = Result<AuthCodeGrant, StoreError>> + Send {
        std::future::ready(self.exchange(code, presented, Some(at)))
    }
}

impl AuthCodeIssuedReadBack for Fake {
    fn count_issued(
        &self,
        code: &AuthCodeValue,
    ) -> impl Future<Output = Result<IssuedCounts, StoreError>> + Send {
        let entries = self.entries.lock().expect("lock");
        let st = entries
            .iter()
            .find(|e| e.value.expose() == code.secret().expose())
            .map(|e| e.st)
            .unwrap_or_default();
        let live = if st.revoked { 0 } else { st.stored };
        std::future::ready(Ok(IssuedCounts {
            stored: st.stored,
            live_refresh: live,
            live_access_jti: live,
        }))
    }
}

impl AuthCodeRecordReadBack for Fake {
    fn count_records(
        &self,
        code: &AuthCodeValue,
    ) -> impl Future<Output = Result<RecordCounts, StoreError>> + Send {
        let entries = self.entries.lock().expect("lock");
        let st = entries
            .iter()
            .find(|e| e.value.expose() == code.secret().expose())
            .map(|e| e.st)
            .unwrap_or_default();
        let r = if self.mode == Mode::RecordsReadEmpty {
            RecordCounts {
                issuance: 0,
                revocation: 0,
            }
        } else {
            RecordCounts {
                issuance: st.issuance,
                revocation: st.revocation,
            }
        };
        std::future::ready(Ok(r))
    }
}

#[test]
fn correct_store_passes_both_cases() {
    let r = run(|| Fake::new(Mode::Correct));
    // 0 件を合格と読まない（AUDB-6）。
    assert_eq!((r.executed(), r.failed()), (2, 0));
}

#[test]
fn broken_stores_fail_the_expected_case() {
    // (壊し方, 不合格になるケースの番号。それ以外は合格)
    let table: [(Mode, &[usize]); 8] = [
        (Mode::IssueWithoutRecord, &[0]),
        (Mode::RecordWithoutIssue, &[0]),
        (Mode::ConsumeLeaks, &[0]),
        (Mode::RevokeOnly, &[1]),
        (Mode::RevocationRecordOnly, &[1]),
        (Mode::NotInjected, &[0, 1]),
        (Mode::RejectedOnFault, &[0, 1]),
        (Mode::RecordsReadEmpty, &[0, 1]),
    ];
    for (mode, want) in table {
        let r = run(|| Fake::new(mode));
        assert_eq!(r.executed(), 2);
        for (i, o) in r.outcomes().iter().enumerate() {
            assert_eq!(o.failure().is_some(), want.contains(&i), "case {i}");
        }
    }
}

#[test]
fn failure_reasons_do_not_contain_secret_parts() {
    for mode in [
        Mode::IssueWithoutRecord,
        Mode::RevokeOnly,
        Mode::NotInjected,
    ] {
        let r = run(|| Fake::new(mode));
        for o in r.outcomes() {
            let msg = o.failure().unwrap_or("");
            // 段の名前・注入点・試行の番号・件数だけ。32 桁以上の 16 進の連なり（値）を含まない。
            let longest = msg
                .split(|c: char| !c.is_ascii_hexdigit())
                .map(str::len)
                .max()
                .unwrap_or(0);
            assert!(longest < 32);
        }
    }
}

/// 一式の入口。ID ごとの期待件数を照らし、不合格の ID を返す（AUDB-6。件数の合計だけで代えない）。
fn run_suite(mode: Mode) -> Vec<&'static str> {
    let r = run(|| Fake::new(mode));
    let expected: [(&str, usize); 2] = [
        ("ADB-3/AUDB-52/success-path", 1),
        ("ADB-3/AUDB-52/replay-path", 1),
    ];
    for (id, n) in expected {
        assert_eq!(
            r.outcomes().iter().filter(|o| o.id() == id).count(),
            n,
            "{id}"
        );
    }
    assert_eq!(r.executed(), 2);
    r.outcomes()
        .iter()
        .filter(|o| o.failure().is_some())
        .map(|o| o.id())
        .collect()
}

#[test]
fn auth_code_issuance_suite_runs_every_case_and_passes() {
    assert!(run_suite(Mode::Correct).is_empty());
}

#[test]
fn auth_code_issuance_suite_reports_failures() {
    assert_eq!(
        run_suite(Mode::IssueWithoutRecord),
        ["ADB-3/AUDB-52/success-path"]
    );
    assert_eq!(run_suite(Mode::RevokeOnly), ["ADB-3/AUDB-52/replay-path"]);
}
