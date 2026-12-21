//! start の出力の型の試験（TASK-190 5/8。`PKEY-9`・`PKEY-14`。`D-2026-12-19-6` の (3)(d)）。
//! store は〔モック〕で、契約の充足の根拠にしない。応答の実物の `Set-Cookie` は組込み先で確かめる残りで、
//! この試験は `PKEY-9` を満たした根拠でも確定でもない（`ACPT-7`）。

use std::any::TypeId;
use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use super::issue::{IssueStateError, issue_state};
use super::{StateBinding, StateId};
use crate::db_contract::{
    PrincipalId, StoreError, WebauthnState, WebauthnStateId, WebauthnStateStore,
};
use crate::ports::fixed::FixedRng;
use fandhe_auth_secret::SecretString;

type StartOutput = Result<StateId, IssueStateError>;

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

struct OkStore;

impl WebauthnStateStore for OkStore {
    fn issue_webauthn_state(
        &self,
        _state: &WebauthnState,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Ok(()))
    }
    fn consume_webauthn_state(
        &self,
        _id: &WebauthnStateId,
        _now_ms: i64,
    ) -> impl Future<Output = Result<Option<WebauthnState>, StoreError>> + Send {
        std::future::ready(Ok(None))
    }
}

fn bindings() -> [StateBinding; 4] {
    let pid = || PrincipalId::new(vec![9, 8, 7]).unwrap();
    [
        StateBinding::Register,
        StateBinding::Login,
        StateBinding::Reauth(pid()),
        StateBinding::AddPasskey(pid()),
    ]
}

/// 実行ごとに変わる本体を作る（固定の秘密値の形をコミットしない。`secret-values.md`）。
fn random_body() -> SecretString {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write(b"body");
    SecretString::new(format!("body-{:016x}", h.finish()))
}

/// 出力の型が `StartOutput` でなければコンパイルが通らない。
fn pin_start_output<F: Future<Output = StartOutput>>(f: F) -> F {
    f
}

fn output_type_id<F: Future>(_: &F) -> TypeId
where
    F::Output: 'static,
{
    TypeId::of::<F::Output>()
}

#[test]
fn pkey9_start_output_is_state_id_only_for_all_kinds() {
    for (seed, b) in (3u64..).zip(bindings()) {
        let rng = FixedRng::new(seed);
        let body = random_body();
        let fut = pin_start_output(issue_state(&OkStore, &rng, &b, &body, 1_000, 300_000));
        assert_eq!(output_type_id(&fut), TypeId::of::<StartOutput>());
        let id = block_on(fut).unwrap();
        let text = id.expose();
        assert!(
            text.chars()
                .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c) || c == '-')
        );
        assert!(
            !text.contains([':', ';', '=', ' ', '\r', '\n']),
            "state_id がヘッダ・Cookie の構文の文字を含む"
        );
        assert!(StateId::parse(text).is_some());
    }
}

#[test]
fn pkey9_state_id_holds_only_the_opaque_value() {
    assert_eq!(
        std::mem::size_of::<StateId>(),
        std::mem::size_of::<SecretString>()
    );
}

#[test]
fn pkey9_issue_error_carries_no_owned_text() {
    fn assert_copy<T: Copy>() {}
    assert_copy::<IssueStateError>();
}

#[test]
fn pkey9_type_check_tells_apart_outputs_with_cookie_or_header() {
    struct CookieValue(#[allow(dead_code)] String);
    let start = TypeId::of::<StartOutput>();
    assert_ne!(
        start,
        TypeId::of::<Result<(StateId, CookieValue), IssueStateError>>()
    );
    assert_ne!(
        start,
        TypeId::of::<Result<(StateId, Vec<(String, String)>), IssueStateError>>()
    );
}
