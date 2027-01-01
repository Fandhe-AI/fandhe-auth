//! 復旧の開始の失敗の応答が 1 種類であることの試験（TASK-473 3/10。`THRT-25`・`SECR-23`）。
//!
//! 応答（状態コード・本文）を返すのは組込み先で（`LIB-1`）、ここでは試験の中の模型に写して集合を見る。
//! 本文の形と 5xx の値は仮。段 1 の成功には応答を割り当てず、段 2 まで通した結果だけを写す。
//! 最初の要求の応答の形（`LIFE-63`）は見ない。保存先は〔モック〕で、充足や確定の根拠にしない（ACPT-7）。

use std::collections::BTreeSet;

use fandhe_auth_secret::SecretString;

use super::{EXPIRY, NOW, RedeemModelStore, allow, block_on, confirmation, issue, request, who};
use crate::attempt_gate::fake::{FakeAttemptGate, Injected};
use crate::attempt_gate::{AttemptDecision, AttemptKind};
use crate::db_contract::{Rejection, SessionId, StoreError};
use crate::recovery_code_redeem::{
    RecoveryCodeVerifyError, RecoveryConfirmationAccepted, RecoveryRedeemError,
    VerifiedRecoveryCode, start_recovery_with_verified_codes, verify_recovery_code,
};
use crate::uniform_failure::{RecoveryFailureReason, UniformFailure};

/// 本人の数と、本人ごとに送る回数。積が 1 つの入力の件数になる。
const PRINCIPALS: u8 = 20;
const ROUNDS: usize = 5;
const N: usize = PRINCIPALS as usize * ROUNDS;
/// 発行していないコードを作る側の本人の番号のずれ（乱数の列が重ならないようにする）。
const UNISSUED_OFFSET: u8 = 100;
/// 確認の印の残り時間の上限（`LIFE-63` の 10 分）。
const CONFIRM_LIMIT: i64 = 10 * 60 * 1_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Response {
    status: u16,
    body: &'static str,
}

const OK: Response = Response {
    status: 200,
    body: "",
};
const RECOVERY_FAILED: Response = Response {
    status: 401,
    body: r#"{"error":"recovery_failed"}"#,
};
const RATE_LIMITED: Response = Response {
    status: 429,
    body: r#"{"error":"rate_limited"}"#,
};
const UNAVAILABLE: Response = Response {
    status: 503,
    body: "",
};
const INTERNAL: Response = Response {
    status: 500,
    body: "",
};

type Reject = fn(RecoveryFailureReason) -> Response;

/// 失敗の応答。引数が `UniformFailure` だけなので、理由やハンドルで分けられない。
fn recovery_failed(_: UniformFailure) -> Response {
    RECOVERY_FAILED
}

fn uniform(reason: RecoveryFailureReason) -> Response {
    recovery_failed(reason.fold())
}

fn stage1(
    reject: Reject,
    gate: &FakeAttemptGate,
    store: &RedeemModelStore,
    handle: Option<u8>,
    code: &SecretString,
) -> Result<VerifiedRecoveryCode, Response> {
    let principal = handle.map(who);
    block_on(verify_recovery_code(
        gate,
        store,
        principal.as_ref(),
        request(1),
        code,
    ))
    .map_err(|e| match e {
        RecoveryCodeVerifyError::Refused(r) => reject(r),
        // 模型の前段の拒否は上限超過だけを扱う。
        RecoveryCodeVerifyError::NotAdmitted => RATE_LIMITED,
        RecoveryCodeVerifyError::Lookup(_) => UNAVAILABLE,
    })
}

fn stage2(
    reject: Reject,
    store: &RedeemModelStore,
    code: VerifiedRecoveryCode,
    mark: RecoveryConfirmationAccepted,
) -> Response {
    let session = SessionId::new("recovery-session").expect("session");
    match block_on(start_recovery_with_verified_codes(
        store, code, mark, session, EXPIRY, NOW,
    )) {
        Ok(()) => OK,
        Err(RecoveryRedeemError::Refused(r)) => reject(r),
        Err(RecoveryRedeemError::Start(_)) => UNAVAILABLE,
        Err(RecoveryRedeemError::InvalidExpiry) => INTERNAL,
    }
}

/// 復旧コードと確認の印の両方を送る 1 回の要求。
fn present(
    reject: Reject,
    gate: &FakeAttemptGate,
    store: &RedeemModelStore,
    handle: Option<u8>,
    code: &SecretString,
    mark: RecoveryConfirmationAccepted,
) -> Response {
    match stage1(reject, gate, store, handle, code) {
        Ok(verified) => stage2(reject, store, verified, mark),
        Err(response) => response,
    }
}

/// 拒否される入力の種類。
#[derive(Debug, Clone, Copy)]
enum Input {
    Malformed,
    Unissued,
    Used,
    Revoked,
    AnotherPrincipalsCode,
    MarkOfAnotherPrincipal,
    MarkOfAnotherRequest,
    MarkExpired,
    MarkOverLimit,
}

const INPUTS: [Input; 9] = [
    Input::Malformed,
    Input::Unissued,
    Input::Used,
    Input::Revoked,
    Input::AnotherPrincipalsCode,
    Input::MarkOfAnotherPrincipal,
    Input::MarkOfAnotherRequest,
    Input::MarkExpired,
    Input::MarkOverLimit,
];

#[derive(Debug, Clone, Copy)]
enum Handle {
    Registered,
    Unregistered,
}

/// 形の不正な値。空・短い・区切りなし・1 文字不足・末尾が正準でない。
fn malformed(shape: usize) -> SecretString {
    let (id, secret) = ("A".repeat(11), "A".repeat(21));
    SecretString::new(match shape {
        0 => String::new(),
        1 => "A".repeat(3),
        2 => "A".repeat(34),
        3 => format!("{id}.{secret}"),
        _ => format!("{id}.{secret}B"),
    })
}

/// 次の番号の本人。
fn next(n: u8) -> u8 {
    n % PRINCIPALS + 1
}

/// 本人 `1..=PRINCIPALS`（番号は `offset` を足す）の平文を、本人の順に返す。
fn issue_all(store: &RedeemModelStore, offset: u8) -> Vec<Vec<SecretString>> {
    (1..=PRINCIPALS).map(|n| issue(store, n + offset)).collect()
}

/// 1 種類の入力を `N` 件送った応答。登録済みと未登録は同じコードと同じ印を送る。
/// 対象の条件のほかは正しい。印の 4 種類は、本体が誤って受理すれば 200 が混ざる。ほかは開始の回数で見る。
fn send(reject: Reject, input: Input, handle: Handle) -> Vec<Response> {
    let store = RedeemModelStore::default();
    let codes = issue_all(&store, 0);
    // 発行していないコードは、別の store で発行する。
    let other = RedeemModelStore::default();
    let unissued = issue_all(&other, UNISSUED_OFFSET);
    {
        let (mine, theirs) = (store.state.lock().unwrap(), other.state.lock().unwrap());
        assert!(
            theirs
                .rows
                .iter()
                .all(|t| mine.rows.iter().all(|m| m.id != t.id))
        );
    }
    if matches!(input, Input::Revoked) {
        let mut s = store.state.lock().unwrap();
        s.rows.iter_mut().for_each(|r| r.revoked = true);
    }

    let mut responses = Vec::with_capacity(N);
    let gate = allow();
    for round in 0..ROUNDS {
        for n in 1..=PRINCIPALS {
            let i = usize::from(n - 1);
            let bad;
            let code = match input {
                Input::Malformed => {
                    bad = malformed(round);
                    &bad
                }
                Input::Unissued => &unissued[i][round],
                Input::AnotherPrincipalsCode => &codes[usize::from(next(n) - 1)][round],
                Input::Used
                | Input::Revoked
                | Input::MarkOfAnotherPrincipal
                | Input::MarkOfAnotherRequest
                | Input::MarkExpired
                | Input::MarkOverLimit => &codes[i][round],
            };
            let mark = match input {
                Input::MarkOfAnotherPrincipal => confirmation(next(n), 1),
                Input::MarkOfAnotherRequest => confirmation(n, 2),
                Input::MarkExpired => RecoveryConfirmationAccepted {
                    expires_at_ms: NOW,
                    ..confirmation(n, 1)
                },
                Input::MarkOverLimit => RecoveryConfirmationAccepted {
                    expires_at_ms: NOW + CONFIRM_LIMIT + 1,
                    ..confirmation(n, 1)
                },
                Input::Malformed
                | Input::Unissued
                | Input::Used
                | Input::Revoked
                | Input::AnotherPrincipalsCode => confirmation(n, 1),
            };
            match input {
                Input::Used => {
                    let first =
                        present(uniform, &allow(), &store, Some(n), code, confirmation(n, 1));
                    assert_eq!(first, OK, "principal {n}");
                }
                // 印の入力は段 1 を通る。拒否は段 2 で起きる。
                Input::MarkOfAnotherPrincipal
                | Input::MarkOfAnotherRequest
                | Input::MarkExpired
                | Input::MarkOverLimit => {
                    let passed = stage1(uniform, &allow(), &store, Some(n), code);
                    assert!(passed.is_ok(), "{input:?} principal {n}");
                }
                Input::Malformed
                | Input::Unissued
                | Input::Revoked
                | Input::AnotherPrincipalsCode => {}
            }
            let principal = match handle {
                Handle::Registered => Some(n),
                Handle::Unregistered => None,
            };
            responses.push(present(reject, &gate, &store, principal, code, mark));
        }
    }
    // HOST-26: 検証 1 回につき 1 回、同じ種類で問う。登録の有無で変わらない。
    let asked = gate.requests();
    assert_eq!(asked.len(), N, "{input:?} {handle:?}");
    assert!(asked.iter().all(|(kind, principal)| {
        *kind == AttemptKind::RecoveryCode
            && principal.is_some() == matches!(handle, Handle::Registered)
    }));
    // 拒否は開始の操作の前に決まり、照会の回数は登録の有無で変わらない。
    let (lookups, starts) = match input {
        Input::Malformed => (0, 0),
        Input::Unissued | Input::Revoked | Input::AnotherPrincipalsCode => (N, 0),
        Input::Used => (2 * N, N),
        Input::MarkOfAnotherPrincipal
        | Input::MarkOfAnotherRequest
        | Input::MarkExpired
        | Input::MarkOverLimit => (2 * N, 0),
    };
    assert_eq!(store.counts(), (lookups, starts, 0), "{input:?} {handle:?}");
    responses
}

fn kinds(responses: &[Response]) -> BTreeSet<Response> {
    responses.iter().copied().collect()
}

fn all_kinds(reject: Reject) -> BTreeSet<Response> {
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
fn thrt25_recovery_start_failures_share_one_response() {
    assert_eq!(all_kinds(uniform), BTreeSet::from([RECOVERY_FAILED]));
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
fn thrt25_losing_the_use_of_one_code_gives_the_same_response() {
    let store = RedeemModelStore::default();
    let codes = issue(&store, 1);
    let passed = |code| stage1(uniform, &allow(), &store, Some(1), code).expect("stage 1");
    let first = passed(&codes[0]);
    let second = passed(&codes[0]);
    assert_eq!(stage2(uniform, &store, first, confirmation(1, 1)), OK);
    let lost = stage2(uniform, &store, second, confirmation(1, 1));
    assert_eq!(lost, RECOVERY_FAILED);
    assert_eq!(store.counts().1, 2);
}

#[test]
fn thrt25_every_store_rejection_gives_the_same_response() {
    for (error, expected) in [
        (
            StoreError::Rejected(Rejection::AlreadyConsumed),
            RECOVERY_FAILED,
        ),
        (StoreError::Rejected(Rejection::Expired), RECOVERY_FAILED),
        (
            StoreError::Rejected(Rejection::StateMismatch),
            RECOVERY_FAILED,
        ),
        // AUDB-28: 障害と成否不明は拒否に畳まない。
        (StoreError::Retryable, UNAVAILABLE),
        (StoreError::Unknown, UNAVAILABLE),
    ] {
        let store = RedeemModelStore {
            start_fails: Some(error),
            ..RedeemModelStore::default()
        };
        let codes = issue(&store, 1);
        let mark = confirmation(1, 1);
        let got = present(uniform, &allow(), &store, Some(1), &codes[0], mark);
        assert_eq!(got, expected);
        assert_eq!(store.counts(), (1, 1, 0));
    }
}

#[test]
fn thrt25_limited_attempts_share_one_response() {
    let store = RedeemModelStore::default();
    let codes = issue(&store, 1);
    let other = RedeemModelStore::default();
    let wrong = issue(&other, UNISSUED_OFFSET);
    let bad = malformed(1);
    let deny = FakeAttemptGate::always(Injected::Respond(AttemptDecision::Deny));
    let mut seen = BTreeSet::new();
    for code in [&codes[0], &bad, &wrong[0]] {
        for handle in [Some(1), None] {
            let mark = confirmation(1, 1);
            seen.insert(present(uniform, &deny, &store, handle, code, mark));
        }
    }
    assert_eq!(seen, BTreeSet::from([RATE_LIMITED]));
    assert_eq!(deny.calls(), 6);
    assert_eq!(store.counts(), (0, 0, 0));
    assert_eq!(store.used(), 0);
}

#[test]
fn thrt25_lookup_failure_does_not_depend_on_registration() {
    for error in [StoreError::Retryable, StoreError::Unknown] {
        let store = RedeemModelStore {
            lookup_fails: Some(error),
            ..RedeemModelStore::default()
        };
        let codes = issue(&store, 1);
        let bad = malformed(1);
        for handle in [Some(1), None] {
            let mark = confirmation(1, 1);
            let got = present(uniform, &allow(), &store, handle, &codes[0], mark);
            assert_eq!(got, UNAVAILABLE);
            let mark = confirmation(1, 1);
            let got = present(uniform, &allow(), &store, handle, &bad, mark);
            assert_eq!(got, RECOVERY_FAILED);
        }
    }
}

#[test]
fn valid_codes_are_the_only_success() {
    let store = RedeemModelStore::default();
    let codes = issue_all(&store, 0);
    for (n, mine) in (1..=PRINCIPALS).zip(&codes) {
        let mark = confirmation(n, 1);
        let got = present(uniform, &allow(), &store, Some(n), &mine[0], mark);
        assert_eq!(got, OK, "principal {n}");
    }
    assert_eq!(store.used(), usize::from(PRINCIPALS));
    assert_eq!(store.sessions(), usize::from(PRINCIPALS));
}

#[test]
fn reason_dependent_mapping_is_detected() {
    fn split(reason: RecoveryFailureReason) -> Response {
        let body = match reason {
            RecoveryFailureReason::UnknownHandle => r#"{"error":"unknown_handle"}"#,
            RecoveryFailureReason::CodeMalformed => r#"{"error":"code_malformed"}"#,
            RecoveryFailureReason::CodeRejected => r#"{"error":"code_rejected"}"#,
        };
        Response { status: 401, body }
    }
    assert_eq!(
        all_kinds(split),
        BTreeSet::from([
            split(RecoveryFailureReason::UnknownHandle),
            split(RecoveryFailureReason::CodeMalformed),
            split(RecoveryFailureReason::CodeRejected),
        ])
    );

    // 未登録の側だけ本文が変わる写し方は、登録済みとの差として現れる。
    fn split_unknown(reason: RecoveryFailureReason) -> Response {
        match reason {
            RecoveryFailureReason::UnknownHandle => Response {
                status: 401,
                body: r#"{"error":"unknown_handle"}"#,
            },
            RecoveryFailureReason::CodeMalformed | RecoveryFailureReason::CodeRejected => {
                RECOVERY_FAILED
            }
        }
    }
    let input = Input::Unissued;
    let registered = kinds(&send(split_unknown, input, Handle::Registered));
    let unregistered = kinds(&send(split_unknown, input, Handle::Unregistered));
    assert_ne!(registered, unregistered);
}
