//! 提示の不一致の拒否と再保存の拒否のケース（OPRV-32・OPRV-34・AUDB-30。TASK-718）を、試験専用の偽の実装で確かめる。
//! 偽の実装はメモリ実装（TASK-716）でも DB の実装でもない。合格は組込み先の合格にも確定にも数えない（ACPT-7）。

use fandhe_auth_core::db_contract::{
    AuthCodeBinding, AuthCodeGrant, AuthCodeStore, AuthCodeValue, IssuedTokenSet, NewAuthCode,
    Recorded, Rejection, SessionId, StoreError,
};
use fandhe_auth_db_tests::contract;
use fandhe_auth_db_tests::contract::auth_code::{AuthCodeIssuedReadBack, IssuedCounts};
use fandhe_auth_db_tests::contract::session::SessionExpirySeed;
use fandhe_auth_db_tests::runner::{TableRun, run_cases};
use std::collections::HashMap;
use std::future::{Future, ready};
use std::hash::{DefaultHasher, Hasher};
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

/// 値を保持しないための試験用の摘要（暗号用ではない）。
fn digest(value: &str) -> u64 {
    let mut h = DefaultHasher::new();
    h.write(value.as_bytes());
    h.finish()
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Correct,
    /// `redirect_uri` を見ない。
    IgnoresRedirect,
    /// `redirect_uri` の省略だけ通す。
    AllowsOmittedRedirect,
    /// `redirect_uri` を接頭辞の一致で通す。
    PrefixRedirect,
    /// PKCE を見ない。
    IgnoresPkce,
    /// PKCE の省略だけ通す。
    AllowsOmittedPkce,
    /// 不一致で消費しない。
    KeepsOnMismatch,
    /// 不一致でも発行物を保存する。
    IssuesOnMismatch,
    /// 再保存で上書きする。
    Overwrites,
    /// 再保存を拒むが、付与を上書きする。
    RefusesButOverwritesGrant,
    /// 再保存を拒むが、セッションの参照だけを上書きする。
    RefusesButOverwritesSession,
    /// 再保存を拒むが、消費済みを未消費に戻す。
    RefusesButRevives,
    /// 再保存を何も変えずに成功で返す。
    OkWithoutChange,
    /// 再保存を拒むが、期限だけ上書きする。
    ExtendsExpiry,
}

struct Code {
    grant: AuthCodeGrant,
    session: u64,
    expires: i64,
    consumed: bool,
    /// 発行物ごとの「失効していない」。
    issued: Vec<bool>,
}

struct Fake {
    mode: Mode,
    codes: Mutex<HashMap<u64, Code>>,
    sessions: Mutex<HashMap<u64, i64>>,
}

impl Fake {
    fn new(mode: Mode) -> Self {
        Self {
            mode,
            codes: Mutex::default(),
            sessions: Mutex::default(),
        }
    }

    fn redirect_matches(&self, grant: &AuthCodeGrant, presented: &AuthCodeBinding) -> bool {
        let saved = grant.redirect_uri().as_str();
        match presented.redirect_uri() {
            _ if self.mode == Mode::IgnoresRedirect => true,
            None => self.mode == Mode::AllowsOmittedRedirect,
            Some(u) if self.mode == Mode::PrefixRedirect => {
                u.as_str().starts_with(saved) || saved.starts_with(u.as_str())
            }
            Some(u) => u.as_str() == saved,
        }
    }

    fn pkce_matches(&self, grant: &AuthCodeGrant, presented: &AuthCodeBinding) -> bool {
        match presented.pkce() {
            _ if self.mode == Mode::IgnoresPkce => true,
            None => self.mode == Mode::AllowsOmittedPkce,
            Some(p) => p == grant.pkce(),
        }
    }

    fn issue(&self, new: &NewAuthCode) -> Result<(), StoreError> {
        let refused = Err(StoreError::Rejected(Rejection::AlreadyRegistered));
        let row = Code {
            grant: new.grant().clone(),
            session: digest(new.session().expose()),
            expires: new.expires_at_ms(),
            consumed: false,
            issued: Vec::new(),
        };
        let key = digest(new.value().secret().expose());
        let mut codes = self.codes.lock().unwrap();
        let Some(old) = codes.get_mut(&key) else {
            codes.insert(key, row);
            return Ok(());
        };
        match self.mode {
            Mode::Overwrites => {
                *old = row;
                Ok(())
            }
            Mode::OkWithoutChange => Ok(()),
            Mode::RefusesButOverwritesGrant => {
                old.grant = row.grant;
                refused
            }
            Mode::RefusesButOverwritesSession => {
                old.session = row.session;
                refused
            }
            Mode::RefusesButRevives => {
                old.consumed = false;
                refused
            }
            Mode::ExtendsExpiry => {
                old.expires = old.expires.max(row.expires);
                refused
            }
            _ => refused,
        }
    }

    fn exchange(
        &self,
        code: &AuthCodeValue,
        presented: &AuthCodeBinding,
        now_ms: i64,
    ) -> Result<AuthCodeGrant, StoreError> {
        let consumed = Err(StoreError::Rejected(Rejection::AlreadyConsumed));
        let mut codes = self.codes.lock().unwrap();
        let Some(row) = codes.get_mut(&digest(code.secret().expose())) else {
            return consumed;
        };
        if row.consumed {
            row.issued.iter_mut().for_each(|live| *live = false);
            return consumed;
        }
        let session = self.sessions.lock().unwrap().get(&row.session).copied();
        if now_ms >= row.expires || session.is_none_or(|e| now_ms >= e) {
            return Err(StoreError::Rejected(Rejection::Expired));
        }
        let matches = presented.client() == row.grant.client()
            && self.redirect_matches(&row.grant, presented)
            && self.pkce_matches(&row.grant, presented);
        if !matches {
            if self.mode != Mode::KeepsOnMismatch {
                row.consumed = true;
            }
            if self.mode == Mode::IssuesOnMismatch {
                row.issued.push(true);
            }
            return consumed;
        }
        row.consumed = true;
        row.issued.push(true);
        Ok(row.grant.clone())
    }
}

impl AuthCodeStore for Fake {
    fn issue_auth_code(
        &self,
        code: &NewAuthCode,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(self.issue(code))
    }

    fn exchange_auth_code(
        &self,
        code: &AuthCodeValue,
        presented: &AuthCodeBinding,
        now_ms: i64,
        _: Recorded<&IssuedTokenSet>,
    ) -> impl Future<Output = Result<AuthCodeGrant, StoreError>> + Send {
        ready(self.exchange(code, presented, now_ms))
    }
}

impl SessionExpirySeed for Fake {
    fn seed_session_with_expiry(
        &self,
        id: &SessionId,
        _: i64,
        _: i64,
        expires_at_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.sessions
            .lock()
            .unwrap()
            .insert(digest(id.expose()), expires_at_ms);
        ready(Ok(()))
    }
}

impl AuthCodeIssuedReadBack for Fake {
    fn count_issued(
        &self,
        code: &AuthCodeValue,
    ) -> impl Future<Output = Result<IssuedCounts, StoreError>> + Send {
        let codes = self.codes.lock().unwrap();
        let issued = codes
            .get(&digest(code.secret().expose()))
            .map(|c| c.issued.as_slice())
            .unwrap_or_default();
        let live = issued.iter().filter(|l| **l).count();
        ready(Ok(IssuedCounts {
            stored: issued.len(),
            live_refresh: live,
            live_access_jti: live,
        }))
    }
}

fn run(mode: Mode) -> TableRun {
    block_on(run_cases(
        "fake",
        || Fake::new(mode),
        &contract::auth_code::rejection_cases(),
    ))
}

/// 不合格になったケースの位置（表の順）。理由に値の 16 進が出ないことも確かめる（SECR-23〜27）。
fn failed_at(mode: Mode) -> Vec<usize> {
    let r = run(mode);
    assert_eq!(r.executed(), 4, "0 件や欠けを合格と読まない（AUDB-6）");
    r.outcomes()
        .iter()
        .enumerate()
        .filter_map(|(i, o)| {
            let reason = o.failure()?;
            let longest = reason
                .split(|c: char| !c.is_ascii_hexdigit())
                .map(str::len)
                .max()
                .unwrap_or(0);
            assert!(longest < 32);
            Some(i)
        })
        .collect()
}

#[test]
fn correct_store_passes_all_cases() {
    assert_eq!(failed_at(Mode::Correct), Vec::<usize>::new());
}

#[test]
fn every_broken_binding_check_is_detected() {
    assert_eq!(failed_at(Mode::IgnoresRedirect), vec![0, 3]);
    assert_eq!(failed_at(Mode::AllowsOmittedRedirect), vec![0, 3]);
    assert_eq!(failed_at(Mode::PrefixRedirect), vec![0]);
    assert_eq!(failed_at(Mode::IgnoresPkce), vec![1]);
    assert_eq!(failed_at(Mode::AllowsOmittedPkce), vec![1]);
    assert_eq!(failed_at(Mode::KeepsOnMismatch), vec![0, 1, 3]);
    assert_eq!(failed_at(Mode::IssuesOnMismatch), vec![0, 1, 2, 3]);
}

#[test]
fn every_broken_reissue_check_is_detected() {
    assert_eq!(failed_at(Mode::Overwrites), vec![2, 3]);
    assert_eq!(failed_at(Mode::RefusesButOverwritesGrant), vec![2]);
    assert_eq!(failed_at(Mode::RefusesButOverwritesSession), vec![2]);
    assert_eq!(failed_at(Mode::RefusesButRevives), vec![3]);
    assert_eq!(failed_at(Mode::OkWithoutChange), vec![2, 3]);
    assert_eq!(failed_at(Mode::ExtendsExpiry), vec![2]);
}
