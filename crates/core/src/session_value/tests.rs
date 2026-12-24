//! `session_value` の単体試験（`SESS-2`・`SECR-1`・`SECR-34`・`HOST-2`）。値は実行時に作り、固定の秘密値を書かない。

use std::cell::RefCell;

use ring::rand::{SecureRandom, SystemRandom};

use super::{
    IssuedSessionValue, SESSION_VALUE_CHARS, SESSION_VALUE_RANDOM_BYTES, issue_session_value,
    session_value_hash,
};
use crate::db_contract::SessionValueHash;
use crate::dpop::base64url;
use crate::dpop::thumbprint::Sha256Port;
use crate::ports::fixed::FixedRng;
use crate::ports::{Rng, RngError};
use fandhe_auth_secret::SecretString;

struct RingSha;

impl Sha256Port for RingSha {
    fn digest(&self, input: &[u8]) -> [u8; 32] {
        let d = ring::digest::digest(&ring::digest::SHA256, input);
        let mut out = [0u8; 32];
        out.copy_from_slice(d.as_ref());
        out
    }
}

/// 呼び出しの入力を記録する口。入力はセッション平文なので `SecretString` で持つ（SECR-30・SECR-33）。
struct RecordingSha(RefCell<Vec<SecretString>>);

impl RecordingSha {
    fn new() -> Self {
        Self(RefCell::new(Vec::new()))
    }
}

impl Sha256Port for RecordingSha {
    fn digest(&self, input: &[u8]) -> [u8; 32] {
        self.0.borrow_mut().push(SecretString::new(
            String::from_utf8_lossy(input).into_owned(),
        ));
        RingSha.digest(input)
    }
}

struct FailingRng;

impl Rng for FailingRng {
    fn fill(&self, _buf: &mut [u8]) -> Result<(), RngError> {
        Err(RngError::Unavailable)
    }
}

/// 本物の乱数（試験専用の `ring`）。
struct RealRng(SystemRandom);

impl Rng for RealRng {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        self.0.fill(buf).map_err(|_| RngError::Unavailable)
    }
}

macro_rules! assert_not_impl {
    ($t:ty: $($bound:tt)+) => {
        const _: fn() = || {
            trait AmbiguousIfImpl<A> {
                fn some_item() {}
            }
            impl<T: ?Sized> AmbiguousIfImpl<()> for T {}
            impl<T: ?Sized + $($bound)+> AmbiguousIfImpl<u8> for T {}
            let _ = <$t as AmbiguousIfImpl<_>>::some_item;
        };
    };
}

assert_not_impl!(IssuedSessionValue: core::fmt::Display);
assert_not_impl!(IssuedSessionValue: Clone);
assert_not_impl!(IssuedSessionValue: PartialEq);
assert_not_impl!(IssuedSessionValue: core::hash::Hash);

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn hashes_whole_plaintext_once() {
    let sha = RecordingSha::new();
    let mut issued = issue_session_value(&FixedRng::new(1), &sha).expect("rng ok");
    let plain = issued.take_plaintext().expect("first take");
    let calls = sha.0.borrow();
    assert!(calls.len() == 1, "sha must be called exactly once");
    assert!(
        calls[0].expose() == plain.expose(),
        "input must be the whole plaintext"
    );
    assert!(
        issued.hash().expose() == RingSha.digest(plain.expose().as_bytes()),
        "stored form is SHA-256 of the whole value"
    );
}

#[test]
fn presented_value_hashes_to_the_same_form() {
    let mut issued = issue_session_value(&FixedRng::new(2), &RingSha).expect("rng ok");
    let plain = issued.take_plaintext().expect("first take");
    let again = session_value_hash(&plain, &RingSha).expect("non-empty");
    assert!(again.expose() == issued.hash().expose(), "same form");
}

#[test]
fn plaintext_is_not_in_stored_form_or_debug() {
    let rng = FixedRng::new(3);
    let mut raw = [0u8; SESSION_VALUE_RANDOM_BYTES];
    // 同じ初期値の別の口で、発行と同じ生のバイト列を得る。
    FixedRng::new(3).fill(&mut raw).expect("fixed rng");
    let mut issued = issue_session_value(&rng, &RingSha).expect("rng ok");
    let debug_before = format!("{issued:?}");
    let plain = issued.take_plaintext().expect("first take");
    let h = issued.hash().expose();
    assert!(!contains(&h, &raw), "raw bytes must not be in the hash");
    assert!(
        !contains(&h, plain.expose().as_bytes()),
        "plaintext must not be in the hash"
    );
    assert!(
        !contains(hex(&h).as_bytes(), hex(&raw).as_bytes()),
        "hex of raw bytes must not be in the hash"
    );
    for dbg in [
        debug_before,
        format!("{issued:?}"),
        format!("{:?}", issued.hash()),
    ] {
        assert!(!dbg.contains(plain.expose()), "debug must not show value");
        assert!(!dbg.contains(&hex(&h)), "debug must not show the hash");
    }
}

#[test]
fn plaintext_is_taken_only_once() {
    let mut issued = issue_session_value(&FixedRng::new(4), &RingSha).expect("rng ok");
    assert!(issued.take_plaintext().is_some(), "first take");
    assert!(issued.take_plaintext().is_none(), "second take is None");
    let _h: SessionValueHash = issued.into_hash();
}

#[test]
fn length_and_alphabet() {
    let mut issued = issue_session_value(&FixedRng::new(5), &RingSha).expect("rng ok");
    let plain = issued.take_plaintext().expect("first take");
    let s = plain.expose();
    assert!(s.len() == SESSION_VALUE_CHARS, "43 chars without padding");
    assert!(
        s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_'),
        "base64url alphabet only"
    );
    let decoded = base64url::decode(s.as_bytes()).expect("decodes");
    assert!(decoded.len() == SESSION_VALUE_RANDOM_BYTES, "32 bytes");
}

#[test]
fn rng_failure_makes_nothing_and_skips_sha() {
    let sha = RecordingSha::new();
    let r = issue_session_value(&FailingRng, &sha);
    assert!(r.is_err(), "rng failure must be returned");
    assert!(sha.0.borrow().is_empty(), "sha must not be called");
}

#[test]
fn no_collisions_in_1000_real_issues() {
    // ダンプ走査（#765・#766）の代わりではない。
    let rng = RealRng(SystemRandom::new());
    // 平文は生の文字列の集合に写さず、`SecretString` のまま明示的に比べる（SECR-10・SECR-30・SECR-33）。
    let mut plains: Vec<SecretString> = Vec::new();
    let mut hashes = std::collections::HashSet::new();
    for _ in 0..1000 {
        let mut i = issue_session_value(&rng, &RingSha).expect("rng ok");
        let p = i.take_plaintext().expect("first take");
        assert!(
            plains.iter().all(|q| q.expose() != p.expose()),
            "plaintext unique"
        );
        plains.push(p);
        assert!(hashes.insert(i.hash().expose()), "hash unique");
    }
}

#[test]
fn empty_value_has_no_hash() {
    assert!(session_value_hash(&SecretString::new(String::new()), &RingSha).is_none());
}

mod create {
    use std::future::Future;
    use std::sync::Mutex;
    use std::task::{Context, Poll, Waker};

    use super::{FailingRng, RingSha, SessionValueHash};
    use crate::db_contract::{
        AuthenticatedSession, ChangeKind, PresentedSession, PrincipalId, PrincipalSessionSummary,
        Recorded, Rejection, SessionAuthentication, SessionId, SessionLineageId,
        SessionOriginRevocation, SessionReauthentication, SessionRecord, SessionRevocation,
        SessionScopeAssignment, SessionStore, StoreError,
    };
    use crate::ports::fixed::FixedRng;
    use crate::session_value::{SessionCreateError, create_login_session, session_value_hash};

    fn block_on<F: Future>(f: F) -> F::Output {
        let mut f = std::pin::pin!(f);
        let mut cx = Context::from_waker(Waker::noop());
        loop {
            if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
                return v;
            }
        }
    }

    /// 受けた行を保持する模擬（〔モック〕。契約の充足の根拠にしない）。ほかの操作は `Unknown`。
    struct Fake {
        result: Result<(), StoreError>,
        seen: Mutex<Vec<(SessionRecord, Vec<ChangeKind>)>>,
    }

    impl Fake {
        fn new(result: Result<(), StoreError>) -> Self {
            Self {
                result,
                seen: Mutex::new(Vec::new()),
            }
        }
    }

    #[cfg(test)]
    impl SessionStore for Fake {
        fn insert_session(
            &self,
            record: Recorded<SessionRecord>,
        ) -> impl Future<Output = Result<(), StoreError>> + Send {
            let (row, records) = record.into_parts();
            let kinds = records.iter().map(|r| r.kind()).collect();
            self.seen.lock().unwrap().push((row, kinds));
            std::future::ready(self.result)
        }
        fn authenticate_session(
            &self,
            _: &PresentedSession,
            _: i64,
        ) -> impl Future<Output = Result<Option<AuthenticatedSession>, StoreError>> + Send {
            std::future::ready(Err(StoreError::Unknown))
        }
        fn touch_session(
            &self,
            _: &SessionId,
            _: i64,
        ) -> impl Future<Output = Result<(), StoreError>> + Send {
            std::future::ready(Err(StoreError::Unknown))
        }
        fn revoke_session(
            &self,
            _: Recorded<SessionRevocation>,
        ) -> impl Future<Output = Result<(), StoreError>> + Send {
            std::future::ready(Err(StoreError::Unknown))
        }
        fn revoke_sessions_by_connection(
            &self,
            _: Recorded<SessionOriginRevocation>,
        ) -> impl Future<Output = Result<(), StoreError>> + Send {
            std::future::ready(Err(StoreError::Unknown))
        }
        fn record_session_reauthentication(
            &self,
            _: Recorded<SessionReauthentication>,
        ) -> impl Future<Output = Result<(), StoreError>> + Send {
            std::future::ready(Err(StoreError::Unknown))
        }
        fn session_authentication(
            &self,
            _: &SessionId,
            _: i64,
        ) -> impl Future<Output = Result<Option<SessionAuthentication>, StoreError>> + Send
        {
            std::future::ready(Err(StoreError::Unknown))
        }
        fn assign_session_scope(
            &self,
            _: Recorded<SessionScopeAssignment>,
        ) -> impl Future<Output = Result<(), StoreError>> + Send {
            std::future::ready(Err(StoreError::Unknown))
        }
        fn list_principal_sessions(
            &self,
            _: &PrincipalId,
            _: Option<&SessionId>,
            _: i64,
        ) -> impl Future<Output = Result<Vec<PrincipalSessionSummary>, StoreError>> + Send {
            std::future::ready(Err(StoreError::Unknown))
        }
    }

    fn ids() -> (SessionLineageId, PrincipalId) {
        (
            SessionLineageId::new(vec![7, 7]).unwrap(),
            PrincipalId::new(vec![1, 2]).unwrap(),
        )
    }

    fn create(
        store: &Fake,
        rng: &dyn crate::ports::Rng,
        created: i64,
        expires: i64,
    ) -> Result<fandhe_auth_secret::SecretString, SessionCreateError> {
        let (l, p) = ids();
        block_on(create_login_session(
            store, rng, &RingSha, l, p, created, expires,
        ))
    }

    #[test]
    fn stores_only_the_hash_and_returns_the_plaintext() {
        let store = Fake::new(Ok(()));
        let plain = create(&store, &FixedRng::new(11), 1_000, 5_000).expect("created");
        let seen = store.seen.lock().unwrap();
        assert!(seen.len() == 1, "exactly one insert");
        let (row, kinds) = &seen[0];
        let want: SessionValueHash = session_value_hash(&plain, &RingSha).unwrap();
        assert!(
            row.value_hash().expose() == want.expose(),
            "hash of the returned value"
        );
        assert!(kinds == &[ChangeKind::Issuance], "issuance record");
        assert!(row.created_at_ms() == 1_000, "created");
        assert!(row.auth_time_ms() == 1_000, "auth_time at login");
        assert!(row.last_active_at_ms() == 1_000, "last_active at login");
        assert!(row.expires_at_ms() == 5_000, "expiry as given");
        assert!(row.revoked_at_ms().is_none(), "not revoked");
    }

    #[test]
    fn store_failure_returns_no_plaintext() {
        for e in [
            StoreError::Unknown,
            StoreError::Retryable,
            StoreError::Rejected(Rejection::AlreadyRegistered),
        ] {
            let store = Fake::new(Err(e));
            let r = create(&store, &FixedRng::new(12), 1, 2);
            assert!(
                r.err() == Some(SessionCreateError::Store(e)),
                "store error passes through"
            );
            assert!(store.seen.lock().unwrap().len() == 1, "no retry");
        }
    }

    #[test]
    fn rng_failure_does_not_call_the_store() {
        let store = Fake::new(Ok(()));
        let r = create(&store, &FailingRng, 1, 2);
        assert!(matches!(r, Err(SessionCreateError::Random(_))), "rng error");
        assert!(store.seen.lock().unwrap().is_empty(), "store untouched");
    }

    #[test]
    fn inverted_window_is_rejected_before_rng_and_store() {
        let store = Fake::new(Ok(()));
        for (c, e) in [(5, 5), (5, 4)] {
            let r = create(&store, &FailingRng, c, e);
            assert!(r.err() == Some(SessionCreateError::Window), "window");
        }
        assert!(store.seen.lock().unwrap().is_empty(), "store untouched");
    }

    #[test]
    fn error_debug_has_no_value() {
        let store = Fake::new(Err(StoreError::Unknown));
        let r = create(&store, &FixedRng::new(13), 1, 2);
        assert!(format!("{r:?}") == "Err(Store(Unknown))", "fixed debug");
    }
}

mod authenticate {
    use std::collections::VecDeque;
    use std::future::Future;
    use std::sync::Mutex;
    use std::task::{Context, Poll, Waker};

    use fandhe_auth_secret::SecretString;

    use super::{RingSha, issue_session_value};
    use crate::db_contract::{
        AuthenticatedSession, PresentedSession, PrincipalId, PrincipalSessionSummary, Recorded,
        Rejection, SessionAuthentication, SessionId, SessionOriginRevocation,
        SessionReauthentication, SessionRecord, SessionRevocation, SessionScopeAssignment,
        SessionStore, StoreError,
    };
    use crate::ports::fixed::FixedRng;
    use crate::session_cookie::{SameSite, SessionCookieAttributes};
    use crate::session_value::{SessionAuthError, authenticate_presented_session};

    type Reply = Result<Option<AuthenticatedSession>, StoreError>;

    fn block_on<F: Future>(f: F) -> F::Output {
        let mut f = std::pin::pin!(f);
        let mut cx = Context::from_waker(Waker::noop());
        // 模擬は即時に完了するので、上限を超えたら試験の失敗にする（無限待ちにしない）。
        for _ in 0..1_000 {
            if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
                return v;
            }
        }
        panic!("future stayed pending");
    }

    /// 照会の回数・引数を記録する模擬（〔モック〕。契約の充足の根拠にしない）。尽きたら `Unknown`。
    struct QueryFake {
        replies: Mutex<VecDeque<Reply>>,
        calls: Mutex<Vec<(bool, i64)>>,
        expected: SecretString,
    }

    impl QueryFake {
        fn new(expected: &PresentedSession, replies: Vec<Reply>) -> Self {
            Self {
                replies: Mutex::new(replies.into()),
                calls: Mutex::new(Vec::new()),
                expected: SecretString::new(expected.secret().expose()),
            }
        }
        fn count(&self) -> usize {
            self.calls.lock().unwrap().len()
        }
    }

    #[cfg(test)]
    impl SessionStore for QueryFake {
        fn insert_session(
            &self,
            _: Recorded<SessionRecord>,
        ) -> impl Future<Output = Result<(), StoreError>> + Send {
            std::future::ready(Err(StoreError::Unknown))
        }
        fn authenticate_session(
            &self,
            p: &PresentedSession,
            now_ms: i64,
        ) -> impl Future<Output = Reply> + Send {
            let same = p.secret().expose() == self.expected.expose();
            self.calls.lock().unwrap().push((same, now_ms));
            let r = self
                .replies
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(Err(StoreError::Unknown));
            std::future::ready(r)
        }
        fn touch_session(
            &self,
            _: &SessionId,
            _: i64,
        ) -> impl Future<Output = Result<(), StoreError>> + Send {
            std::future::ready(Err(StoreError::Unknown))
        }
        fn revoke_session(
            &self,
            _: Recorded<SessionRevocation>,
        ) -> impl Future<Output = Result<(), StoreError>> + Send {
            std::future::ready(Err(StoreError::Unknown))
        }
        fn revoke_sessions_by_connection(
            &self,
            _: Recorded<SessionOriginRevocation>,
        ) -> impl Future<Output = Result<(), StoreError>> + Send {
            std::future::ready(Err(StoreError::Unknown))
        }
        fn record_session_reauthentication(
            &self,
            _: Recorded<SessionReauthentication>,
        ) -> impl Future<Output = Result<(), StoreError>> + Send {
            std::future::ready(Err(StoreError::Unknown))
        }
        fn session_authentication(
            &self,
            _: &SessionId,
            _: i64,
        ) -> impl Future<Output = Result<Option<SessionAuthentication>, StoreError>> + Send
        {
            std::future::ready(Err(StoreError::Unknown))
        }
        fn assign_session_scope(
            &self,
            _: Recorded<SessionScopeAssignment>,
        ) -> impl Future<Output = Result<(), StoreError>> + Send {
            std::future::ready(Err(StoreError::Unknown))
        }
        fn list_principal_sessions(
            &self,
            _: &PrincipalId,
            _: Option<&SessionId>,
            _: i64,
        ) -> impl Future<Output = Result<Vec<PrincipalSessionSummary>, StoreError>> + Send {
            std::future::ready(Err(StoreError::Unknown))
        }
    }

    /// 実行時に発行した本物の形の値を提示値にする。
    fn presented() -> PresentedSession {
        let mut issued = issue_session_value(&FixedRng::new(21), &RingSha).expect("issued");
        PresentedSession::new(issued.take_plaintext().expect("plaintext")).expect("non-empty")
    }

    fn found() -> Reply {
        Ok(Some(AuthenticatedSession::new(
            SessionId::new("s".repeat(8)).expect("id"),
            PrincipalId::new(vec![1, 2]).unwrap(),
        )))
    }

    fn run(
        store: &QueryFake,
        p: Option<&PresentedSession>,
        now: i64,
    ) -> Result<AuthenticatedSession, SessionAuthError> {
        block_on(authenticate_presented_session(store, p, now))
    }

    // SESS-9: 呼ぶたびにストアを引き、now_ms をそのまま渡す（AUDB-16）。
    #[test]
    fn each_call_queries_the_store() {
        let p = presented();
        let store = QueryFake::new(&p, (0..5).map(|_| found()).collect());
        for i in 0..5 {
            assert!(run(&store, Some(&p), 100 + i).is_ok(), "found");
        }
        let calls = store.calls.lock().unwrap();
        assert!(calls.len() == 5, "one query per call");
        assert!(
            calls.iter().enumerate().all(|(i, c)| c.1 == 100 + i as i64),
            "now passed through"
        );
    }

    // SESS-9: 間の失効は次の呼び出しで効く。
    #[test]
    fn revocation_between_calls_takes_effect_on_next_call() {
        let p = presented();
        let store = QueryFake::new(&p, vec![found(), Ok(None)]);
        assert!(run(&store, Some(&p), 1).is_ok(), "first");
        assert!(
            run(&store, Some(&p), 2).err() == Some(SessionAuthError::Invalid),
            "second denied"
        );
    }

    // SESS-2・SESS-9: 本物の形の値でも、行が無ければ通らない。
    #[test]
    fn well_formed_value_alone_is_not_accepted() {
        let p = presented();
        let store = QueryFake::new(&p, vec![Ok(None)]);
        assert!(
            run(&store, Some(&p), 1).err() == Some(SessionAuthError::Invalid),
            "invalid"
        );
        assert!(store.count() == 1, "store consulted");
    }

    // AUDB-28・AUDB-30: ストアの失敗は拒否で、再試行しない。
    #[test]
    fn store_errors_deny_without_retry() {
        for e in [
            StoreError::Unknown,
            StoreError::Retryable,
            StoreError::Rejected(Rejection::AlreadyRegistered),
        ] {
            let p = presented();
            let store = QueryFake::new(&p, vec![Err(e), found()]);
            assert!(
                run(&store, Some(&p), 1).err() == Some(SessionAuthError::Store(e)),
                "denied"
            );
            assert!(store.count() == 1, "no retry");
        }
    }

    #[test]
    fn missing_value_does_not_reach_store() {
        let p = presented();
        let store = QueryFake::new(&p, vec![found()]);
        assert!(
            run(&store, None, 1).err() == Some(SessionAuthError::Missing),
            "missing"
        );
        assert!(store.count() == 0, "store untouched");
    }

    #[test]
    fn presented_value_is_passed_through() {
        let p = presented();
        let store = QueryFake::new(&p, vec![found()]);
        let _ = run(&store, Some(&p), 7);
        assert!(
            store.calls.lock().unwrap()[0] == (true, 7),
            "same value and now"
        );
    }

    // SECR-11・SECR-23: 誤りと結果の Debug に値を出さない。
    #[test]
    fn error_debug_has_no_value() {
        let p = presented();
        let store = QueryFake::new(&p, vec![found(), Ok(None)]);
        let ok = format!("{:?}", run(&store, Some(&p), 1));
        let err = format!("{:?}", run(&store, Some(&p), 2));
        let v = p.secret().expose();
        assert!(!ok.contains(v) && !err.contains(v), "no value");
        assert!(err == "Err(Invalid)", "fixed debug");
    }

    // SESS-4: 同名の Cookie が 2 つあれば、値が有効でも照会せずに「なし」になる。
    #[test]
    fn duplicate_cookie_is_missing_even_when_the_value_is_valid() {
        let cookie = SessionCookieAttributes::new("__Host-sid", SameSite::Lax).expect("cookie");
        let p = presented();
        let one = format!("__Host-sid={}", p.secret().expose());

        let store = QueryFake::new(&p, vec![found()]);
        let read = cookie.read_session_value([one.as_bytes()]);
        assert!(run(&store, read.as_ref(), 7).is_ok(), "control");
        assert!(store.calls.lock().unwrap()[..] == [(true, 7)], "same value");

        let joined = format!("{one}; {one}");
        for lines in [vec![joined.as_bytes()], vec![one.as_bytes(); 2]] {
            let store = QueryFake::new(&p, vec![found()]);
            let read = cookie.read_session_value(lines);
            assert!(
                run(&store, read.as_ref(), 7).err() == Some(SessionAuthError::Missing),
                "missing"
            );
            assert!(store.count() == 0, "store untouched");
        }
    }

    // 発見的な字句の走査〔仮想〕。SESS-9 の根拠でも確定でもない。
    #[test]
    fn entry_point_holds_no_state() {
        let src = include_str!("../session_value.rs");
        let prod = src.split("#[cfg(test)]").next().unwrap();
        let prod: String = prod
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            prod.contains("fn authenticate_presented_session"),
            "entry point is in the scanned range"
        );
        assert!(
            prod.contains("fn record_passkey_reauthentication"),
            "reauthentication entry point is in the scanned range"
        );
        assert!(
            prod.contains("fn reauthenticate_session"),
            "rotating reauthentication entry point is in the scanned range"
        );
        for w in [
            "static ",
            "OnceLock",
            "LazyLock",
            "thread_local",
            "Mutex",
            "RwLock",
            "RefCell",
            "Cell<",
            "HashMap",
            "BTreeMap",
        ] {
            assert!(!prod.contains(w), "stateful item in production part: {w}");
        }
    }
}

mod reauthenticate {
    use std::collections::hash_map::RandomState;
    use std::future::Future;
    use std::hash::{BuildHasher, Hasher};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll, Waker};

    use crate::db_contract::{
        AuthenticatedSession, ChangeKind, PresentedSession, PrincipalId, PrincipalSessionSummary,
        Recorded, Rejection, SessionAuthentication, SessionId, SessionOriginRevocation,
        SessionReauthentication, SessionRecord, SessionRevocation, SessionScope,
        SessionScopeAssignment, SessionStore, StoreError,
    };
    use crate::session_value::{SessionReauthError, record_passkey_reauthentication};

    fn block_on<F: Future>(f: F) -> F::Output {
        let mut f = std::pin::pin!(f);
        let mut cx = Context::from_waker(Waker::noop());
        // 模擬は即時に完了するので、上限を超えたら試験の失敗にする（無限待ちにしない）。
        for _ in 0..1_000 {
            if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
                return v;
            }
        }
        panic!("future stayed pending");
    }

    /// 再認証の呼び出しを記録し、ほかの操作は回数だけ数える模擬（〔モック〕。契約の充足の根拠にしない）。
    struct ReauthFake {
        result: Result<(), StoreError>,
        seen: Mutex<Vec<(SessionReauthentication, Vec<ChangeKind>)>>,
        /// 書き込みの前の読み取りの応答と、受けた識別子・時刻。
        read: Result<Option<SessionAuthentication>, StoreError>,
        reads: Mutex<Vec<(SessionId, i64)>>,
        others: AtomicUsize,
    }

    impl ReauthFake {
        fn new(result: Result<(), StoreError>) -> Self {
            Self {
                result,
                seen: Mutex::new(Vec::new()),
                read: Ok(Some(SessionAuthentication::new(
                    0,
                    Some(SessionScope::Standard),
                ))),
                reads: Mutex::new(Vec::new()),
                others: AtomicUsize::new(0),
            }
        }
        fn other<T: Send>(&self) -> std::future::Ready<Result<T, StoreError>> {
            self.others.fetch_add(1, Ordering::SeqCst);
            std::future::ready(Err(StoreError::Unknown))
        }
    }

    #[cfg(test)]
    impl SessionStore for ReauthFake {
        fn insert_session(
            &self,
            _: Recorded<SessionRecord>,
        ) -> impl Future<Output = Result<(), StoreError>> + Send {
            self.other()
        }
        fn authenticate_session(
            &self,
            _: &PresentedSession,
            _: i64,
        ) -> impl Future<Output = Result<Option<AuthenticatedSession>, StoreError>> + Send {
            self.other()
        }
        fn touch_session(
            &self,
            _: &SessionId,
            _: i64,
        ) -> impl Future<Output = Result<(), StoreError>> + Send {
            self.other()
        }
        fn revoke_session(
            &self,
            _: Recorded<SessionRevocation>,
        ) -> impl Future<Output = Result<(), StoreError>> + Send {
            self.other()
        }
        fn revoke_sessions_by_connection(
            &self,
            _: Recorded<SessionOriginRevocation>,
        ) -> impl Future<Output = Result<(), StoreError>> + Send {
            self.other()
        }
        fn record_session_reauthentication(
            &self,
            r: Recorded<SessionReauthentication>,
        ) -> impl Future<Output = Result<(), StoreError>> + Send {
            let (row, records) = r.into_parts();
            let kinds = records.iter().map(|x| x.kind()).collect();
            self.seen.lock().unwrap().push((row, kinds));
            std::future::ready(self.result)
        }
        fn session_authentication(
            &self,
            id: &SessionId,
            at_ms: i64,
        ) -> impl Future<Output = Result<Option<SessionAuthentication>, StoreError>> + Send
        {
            self.reads.lock().unwrap().push((id.clone(), at_ms));
            std::future::ready(self.read)
        }

        fn assign_session_scope(
            &self,
            _: Recorded<SessionScopeAssignment>,
        ) -> impl Future<Output = Result<(), StoreError>> + Send {
            self.other()
        }
        fn list_principal_sessions(
            &self,
            _: &PrincipalId,
            _: Option<&SessionId>,
            _: i64,
        ) -> impl Future<Output = Result<Vec<PrincipalSessionSummary>, StoreError>> + Send {
            self.other()
        }
    }

    /// 実行時に作る試験専用の識別子（値をコミットしない。`SECR-23`）。
    fn runtime_id() -> SessionId {
        let n = RandomState::new().build_hasher().finish();
        SessionId::new(format!("{n:016x}")).expect("id")
    }

    fn run(store: &ReauthFake, id: &SessionId, at_ms: i64) -> Result<(), SessionReauthError> {
        let session = AuthenticatedSession::new(id.clone(), PrincipalId::new(vec![1, 2]).unwrap());
        block_on(record_passkey_reauthentication(store, &session, at_ms))
    }

    // SESS-13・AUDB-2・SESS-18: 再認証の操作だけを 1 回呼ぶ。
    #[test]
    fn calls_only_the_reauthentication_operation_once() {
        let store = ReauthFake::new(Ok(()));
        let id = runtime_id();
        assert!(run(&store, &id, 4_242) == Ok(()), "recorded");
        let seen = store.seen.lock().unwrap();
        assert!(seen.len() == 1, "exactly one call");
        let (row, kinds) = &seen[0];
        assert!(row.id().expose() == id.expose(), "same id");
        assert!(row.at_ms() == 4_242, "time passed through");
        assert!(kinds == &[ChangeKind::Issuance], "one record");
        let reads = store.reads.lock().unwrap();
        assert!(reads.len() == 1, "one read");
        assert!(reads[0].0.expose() == id.expose(), "read id");
        assert!(reads[0].1 == 4_242, "read time");
        assert!(
            store.others.load(Ordering::SeqCst) == 0,
            "no other operation"
        );
    }

    // THRT-25: 条件に合わない拒否は区別しない 1 種類。
    #[test]
    fn expired_rejection_is_invalid() {
        let store = ReauthFake::new(Err(StoreError::Rejected(Rejection::Expired)));
        assert!(
            run(&store, &runtime_id(), 1) == Err(SessionReauthError::Invalid),
            "invalid"
        );
        assert!(store.seen.lock().unwrap().len() == 1, "no retry");
        assert!(store.reads.lock().unwrap().len() == 1, "one read");
    }

    // AUDB-28・AUDB-30: ストアの失敗は成功にせず、再試行しない。
    #[test]
    fn store_errors_fail_without_retry() {
        for e in [
            StoreError::Unknown,
            StoreError::Retryable,
            StoreError::Rejected(Rejection::AlreadyRegistered),
        ] {
            let store = ReauthFake::new(Err(e));
            assert!(
                run(&store, &runtime_id(), 1) == Err(SessionReauthError::Store(e)),
                "failed"
            );
            assert!(store.seen.lock().unwrap().len() == 1, "no retry");
            assert!(store.reads.lock().unwrap().len() == 1, "one read");
            assert!(
                store.others.load(Ordering::SeqCst) == 0,
                "no other operation"
            );
        }
    }

    // SECR-11・SECR-23: 誤りの Debug は固定の文字列で、ID を含まない。
    #[test]
    fn error_debug_has_no_value() {
        for (e, want) in [
            (StoreError::Rejected(Rejection::Expired), "Err(Invalid)"),
            (StoreError::Unknown, "Err(Store(Unknown))"),
        ] {
            let r = format!("{:?}", run(&ReauthFake::new(Err(e)), &runtime_id(), 1));
            assert!(r == want, "fixed debug");
        }
    }

    // SESS-12・LIFE-29・AUDB-49: 通常のスコープでなければ、何も書かない。
    #[test]
    fn a_session_without_the_standard_scope_is_not_recorded() {
        let auth = |scope| Some(SessionAuthentication::new(0, scope));
        for read in [
            None,
            auth(None),
            auth(Some(SessionScope::RecoveryPasskeyRegistration)),
        ] {
            let mut store = ReauthFake::new(Ok(()));
            store.read = Ok(read);
            assert!(
                run(&store, &runtime_id(), 1) == Err(SessionReauthError::Invalid),
                "invalid"
            );
            assert!(store.seen.lock().unwrap().is_empty(), "nothing written");
        }
    }

    // AUDB-28・AUDB-30: 読み取りの失敗は通過と読まず、再試行しない。
    #[test]
    fn a_read_error_writes_nothing() {
        for e in [StoreError::Unknown, StoreError::Retryable] {
            let mut store = ReauthFake::new(Ok(()));
            store.read = Err(e);
            assert!(
                run(&store, &runtime_id(), 1) == Err(SessionReauthError::Store(e)),
                "failed"
            );
            assert!(store.seen.lock().unwrap().is_empty(), "nothing written");
            assert!(store.reads.lock().unwrap().len() == 1, "no retry");
        }
    }
}
