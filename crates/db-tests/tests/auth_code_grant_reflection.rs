//! AUDB-48・OPRV-32 の交換の戻り値の反映のケースを、試験専用の偽の実装で確かめる（TASK-609 6/8）。
//! 偽の実装はメモリ実装（TASK-716）でも DB の実装でもない。正式な変異は TASK-609 8/8。

use fandhe_auth_core::db_contract::{
    AuthCodeBinding, AuthCodeClientId, AuthCodeGrant, AuthCodeRedirectUri, AuthCodeScope,
    AuthCodeStore, AuthCodeValue, IssuedTokenSet, NewAuthCode, PkceS256Challenge, Recorded,
    Rejection, SessionId, StoreError,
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
        &contract::auth_code::grant_reflection_cases(),
    ))
}

/// 壊し方。
#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Correct,
    /// scope を固定の 1 要素に置き換える。
    ReturnsDefaultScope,
    /// scope の要素を 1 つ落とす。
    DropsOneScopeToken,
    /// `auth_time_ms` に 1 を足す。
    ShiftsAuthTime,
    /// 交換時刻を `auth_time_ms` として返す。
    AuthTimeFromNow,
    /// 最後に発行されたグラントを返す。
    ReturnsLastIssued,
    /// 別のコードの `redirect_uri` を返す。
    SwapsRedirectUri,
    /// PKCE を 0 埋めにする。
    ZeroPkce,
    /// クライアントを別の値で返す。
    DifferentClient,
    /// 成功を返すが保存しない。
    NoStoreOnSuccess,
}

struct Entry {
    value: SecretString,
    grant: AuthCodeGrant,
    consumed: bool,
    stored: usize,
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
}

fn rebuilt(
    g: &AuthCodeGrant,
    client: Option<AuthCodeClientId>,
    redirect: Option<AuthCodeRedirectUri>,
    pkce: Option<PkceS256Challenge>,
    scope: Option<AuthCodeScope>,
    auth_time_ms: i64,
) -> AuthCodeGrant {
    AuthCodeGrant::new(
        g.id().clone(),
        client.unwrap_or_else(|| g.client().clone()),
        redirect.unwrap_or_else(|| g.redirect_uri().clone()),
        pkce.unwrap_or_else(|| g.pkce().clone()),
        scope.unwrap_or_else(|| g.scope().clone()),
        auth_time_ms,
    )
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
        now_ms: i64,
        _issued: Recorded<&IssuedTokenSet>,
    ) -> impl Future<Output = Result<AuthCodeGrant, StoreError>> + Send {
        let mut entries = self.entries.lock().expect("lock");
        let used = Err(StoreError::Rejected(Rejection::AlreadyConsumed));
        let last = entries.last().map(|e| e.grant.clone());
        let other_redirect = entries
            .iter()
            .find(|e| e.value.expose() != code.secret().expose())
            .map(|e| e.grant.redirect_uri().clone());
        let mode = self.mode;
        let r = match entries
            .iter_mut()
            .find(|e| e.value.expose() == code.secret().expose())
        {
            Some(e) if !e.consumed && e.grant.matches(presented) => {
                e.consumed = true;
                if mode != Mode::NoStoreOnSuccess {
                    e.stored += 1;
                }
                let g = e.grant.clone();
                Ok(match mode {
                    Mode::ReturnsDefaultScope => rebuilt(
                        &g,
                        None,
                        None,
                        None,
                        AuthCodeScope::new(["openid".to_owned()]),
                        g.auth_time_ms(),
                    ),
                    Mode::DropsOneScopeToken => {
                        let kept: Vec<String> =
                            g.scope().iter().skip(1).map(str::to_owned).collect();
                        let scope = AuthCodeScope::new(if kept.is_empty() {
                            vec!["openid".to_owned()]
                        } else {
                            kept
                        });
                        rebuilt(&g, None, None, None, scope, g.auth_time_ms())
                    }
                    Mode::ShiftsAuthTime => {
                        rebuilt(&g, None, None, None, None, g.auth_time_ms() + 1)
                    }
                    Mode::AuthTimeFromNow => rebuilt(&g, None, None, None, None, now_ms),
                    Mode::ReturnsLastIssued => last.unwrap_or(g),
                    Mode::SwapsRedirectUri => {
                        rebuilt(&g, None, other_redirect, None, None, g.auth_time_ms())
                    }
                    Mode::ZeroPkce => rebuilt(
                        &g,
                        None,
                        None,
                        PkceS256Challenge::new(&[0u8; 32]),
                        None,
                        g.auth_time_ms(),
                    ),
                    Mode::DifferentClient => rebuilt(
                        &g,
                        AuthCodeClientId::new(vec![0xEE; 8]),
                        None,
                        None,
                        None,
                        g.auth_time_ms(),
                    ),
                    Mode::Correct | Mode::NoStoreOnSuccess => g,
                })
            }
            _ => used,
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
        let stored = entries
            .iter()
            .find(|e| e.value.expose() == code.secret().expose())
            .map_or(0, |e| e.stored);
        std::future::ready(Ok(IssuedCounts {
            stored,
            live_refresh: stored,
            live_access_jti: stored,
        }))
    }
}

#[test]
fn correct_store_passes() {
    let r = run(|| Fake::new(Mode::Correct));
    assert_eq!((r.executed(), r.failed()), (1, 0));
}

const BROKEN: [Mode; 9] = [
    Mode::ReturnsDefaultScope,
    Mode::DropsOneScopeToken,
    Mode::ShiftsAuthTime,
    Mode::AuthTimeFromNow,
    Mode::ReturnsLastIssued,
    Mode::SwapsRedirectUri,
    Mode::ZeroPkce,
    Mode::DifferentClient,
    Mode::NoStoreOnSuccess,
];

#[test]
fn broken_stores_fail() {
    for mode in BROKEN {
        let r = run(|| Fake::new(mode));
        assert_eq!(r.executed(), 1);
        let i = BROKEN.iter().position(|m| *m == mode).expect("mode");
        assert!(r.outcomes()[0].failure().is_some(), "mode {i}");
    }
}

#[test]
fn failure_reasons_do_not_contain_secret_parts() {
    for mode in BROKEN {
        let r = run(|| Fake::new(mode));
        for o in r.outcomes() {
            let msg = o.failure().unwrap_or("");
            // 失敗の理由は段・欄名・試行の番号・件数だけ。32 桁以上の 16 進の連なり（値）を含まない。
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
        "auth_code::grant_reflection_cases",
        r.outcomes().iter().map(|o| o.id()).collect(),
    );
}
