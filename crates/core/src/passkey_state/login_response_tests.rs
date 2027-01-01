//! login/finish の失敗の応答が 1 種類であることの試験（TASK-473 2/10。`THRT-25`・`D-2026-12-11-1` の (3)(問2)・SECR-23）。
//!
//! 応答（状態コード・本文）を返すのは組込み先で（`LIB-1`）、ここでは試験の中の模型に写して集合を見る。
//! 本文の形と 5xx の値は仮（`PKEY-34`・`PKEY-35` は未決）。署名の検証は列挙子の代役で、実物ではない。
//! store は〔モック〕で、`THRT-25` を満たした・確定にした根拠にしない（ACPT-7）。`login/start` は扱わない。

use std::collections::BTreeSet;

use super::consume_count_tests::CountStore;
use super::consume_tests::{block_on, pid};
use super::login::{LoginStateError, consume_login_state};
use super::login_count_tests::issue_kind;
use super::{StateBinding, StateId};
use crate::uniform_failure::{LoginFailureReason, UniformFailure};

/// `issue_kind` が発行に使う期限（発行 1_000 + TTL 300_000）。期限の 1ms 前の対照で固定する。
const EXPIRES_AT: i64 = 301_000;
const NOW: i64 = 2_000;
const N: usize = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Response {
    status: u16,
    body: &'static str,
}

const OK: Response = Response {
    status: 200,
    body: "",
};
const LOGIN_FAILED: Response = Response {
    status: 401,
    body: r#"{"error":"login_failed"}"#,
};
const UNAVAILABLE: Response = Response {
    status: 503,
    body: "",
};
const INTERNAL: Response = Response {
    status: 500,
    body: "",
};

/// 失敗の応答。引数が `UniformFailure` だけなので、理由やハンドルで分けられない。
fn login_failed(_: UniformFailure) -> Response {
    LOGIN_FAILED
}

fn uniform(reason: LoginFailureReason) -> Response {
    login_failed(reason.fold())
}

/// 署名などの検証の代役。
#[derive(Clone, Copy)]
enum Assertion {
    Valid,
    Invalid,
    UnknownHandle,
}

fn finish(
    reject: fn(LoginFailureReason) -> Response,
    store: &CountStore,
    text: &str,
    now: i64,
    assertion: Assertion,
) -> Response {
    match block_on(consume_login_state(store, text, now)) {
        Ok(_) => match assertion {
            Assertion::Valid => OK,
            Assertion::Invalid => reject(LoginFailureReason::AssertionInvalid),
            Assertion::UnknownHandle => reject(LoginFailureReason::UnknownHandle),
        },
        Err(LoginStateError::Rejected(r)) => reject(r),
        Err(LoginStateError::Store(_)) => UNAVAILABLE,
        Err(LoginStateError::Internal) => INTERNAL,
    }
}

/// 拒否される入力の種類。
#[derive(Debug, Clone, Copy)]
enum Input {
    NonCanonical,
    Unknown,
    Consumed,
    ExpiresNow,
    Expired,
    Register,
    Reauth,
    AddPasskey,
    VerificationFails,
}

const INPUTS: [Input; 9] = [
    Input::NonCanonical,
    Input::Unknown,
    Input::Consumed,
    Input::ExpiresNow,
    Input::Expired,
    Input::Register,
    Input::Reauth,
    Input::AddPasskey,
    Input::VerificationFails,
];

#[derive(Debug, Clone, Copy)]
enum Handle {
    Registered,
    Unregistered,
}

/// 1 種類の入力を `N` 件送った応答。登録済みの側は、state を誤って受理すると 200 になる代役を渡す。
fn send(reject: fn(LoginFailureReason) -> Response, input: Input, handle: Handle) -> Vec<Response> {
    let store = CountStore::new(true);
    let binding = match input {
        Input::Register => StateBinding::Register,
        Input::Reauth => StateBinding::Reauth(pid()),
        Input::AddPasskey => StateBinding::AddPasskey(pid()),
        Input::NonCanonical
        | Input::Unknown
        | Input::Consumed
        | Input::ExpiresNow
        | Input::Expired
        | Input::VerificationFails => StateBinding::Login,
    };
    // 保存されていない ID は、別の store で発行する。
    let other = CountStore::new(true);
    let issue_to = match input {
        Input::Unknown => &other,
        _ => &store,
    };
    let assertion = match (handle, input) {
        (Handle::Unregistered, _) => Assertion::UnknownHandle,
        (Handle::Registered, Input::VerificationFails) => Assertion::Invalid,
        (Handle::Registered, _) => Assertion::Valid,
    };
    let now = match input {
        Input::ExpiresNow => EXPIRES_AT,
        Input::Expired => EXPIRES_AT + 1,
        _ => NOW,
    };
    issue_kind(issue_to, 71, &binding, N)
        .iter()
        .map(|id: &StateId| match input {
            Input::NonCanonical => {
                let text = id.expose().to_ascii_uppercase();
                finish(reject, &store, &text, now, assertion)
            }
            Input::Consumed => {
                let first = finish(reject, &store, id.expose(), now, Assertion::Valid);
                assert_eq!(first, OK);
                finish(reject, &store, id.expose(), now, assertion)
            }
            _ => finish(reject, &store, id.expose(), now, assertion),
        })
        .collect()
}

fn kinds(responses: &[Response]) -> BTreeSet<Response> {
    responses.iter().copied().collect()
}

fn all_kinds(reject: fn(LoginFailureReason) -> Response) -> BTreeSet<Response> {
    let mut seen = BTreeSet::new();
    for input in INPUTS {
        for handle in [Handle::Registered, Handle::Unregistered] {
            let responses = send(reject, input, handle);
            assert_eq!(responses.len(), N, "{input:?} {handle:?}");
            seen.extend(responses);
        }
    }
    seen
}

#[test]
fn thrt25_login_finish_failures_share_one_response() {
    assert_eq!(all_kinds(uniform), BTreeSet::from([LOGIN_FAILED]));
}

#[test]
fn thrt25_registered_and_unregistered_responses_do_not_differ() {
    for input in INPUTS {
        let registered = kinds(&send(uniform, input, Handle::Registered));
        let unregistered = kinds(&send(uniform, input, Handle::Unregistered));
        assert_eq!(registered, unregistered, "{input:?}");
    }
}

#[test]
fn valid_login_is_the_only_success() {
    let store = CountStore::new(true);
    let ids = issue_kind(&store, 81, &StateBinding::Login, 2);
    for (id, now) in ids.iter().zip([NOW, EXPIRES_AT - 1]) {
        let r = finish(uniform, &store, id.expose(), now, Assertion::Valid);
        assert_eq!(r, OK);
    }
}

#[test]
fn reason_dependent_mapping_is_detected() {
    fn split(reason: LoginFailureReason) -> Response {
        let body = match reason {
            LoginFailureReason::CeremonyStateInvalid => r#"{"error":"state_invalid"}"#,
            _ => r#"{"error":"assertion_invalid"}"#,
        };
        Response { status: 401, body }
    }
    assert_eq!(
        all_kinds(split),
        BTreeSet::from([
            Response {
                status: 401,
                body: r#"{"error":"state_invalid"}"#,
            },
            Response {
                status: 401,
                body: r#"{"error":"assertion_invalid"}"#,
            },
        ])
    );

    // 未登録の側だけ本文が変わる写し方は、登録済みとの差として現れる。
    fn split_unknown(reason: LoginFailureReason) -> Response {
        match reason {
            LoginFailureReason::UnknownHandle => Response {
                status: 401,
                body: r#"{"error":"unknown_handle"}"#,
            },
            _ => LOGIN_FAILED,
        }
    }
    let input = Input::VerificationFails;
    let registered = kinds(&send(split_unknown, input, Handle::Registered));
    let unregistered = kinds(&send(split_unknown, input, Handle::Unregistered));
    assert_ne!(registered, unregistered);
}
