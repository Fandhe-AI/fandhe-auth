//! 認証の失敗と前段の拒否が、組込み先の応答の形につながるかの試験（〔モック〕。`THRT-21`・`OPRV-41`・`OPRV-42`）。
//!
//! 応答の出力は組込み先の担当で、ここの状態コードと `error` は模型。どの行も満たした・確定にする根拠にしない。
//! 失敗の模型は 1 種類に固定なので、言えるのは「誤りが成功に写らない」ことまで。呼ぶのは basic の入口だけ。

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};

use fandhe_auth_secret::SecretString;

use super::exchange_tests::{KINDS, bad_request};
use super::tests::{Answers, BASIC, FakePort, registrations, run, secret};
use super::{ClientAuthRejected, authenticate_client_secret_basic};
use crate::attempt_gate::{AttemptDecision, AttemptGate, AttemptKind};
use crate::client_registry::LoadedRegistrations;
use crate::db_contract::PrincipalId;

/// 要求ごとに作り、`admit` 1 回で使い切る口。形は `attempt_gate` の使い方の例と同じ。
struct PerRequestGate {
    upstream: AttemptDecision,
    asked: AtomicBool,
    /// 429 を見分けるためだけに持つ。許可の判定には読まない。
    limited: AtomicBool,
}

impl PerRequestGate {
    fn new(upstream: AttemptDecision) -> Self {
        Self {
            upstream,
            asked: AtomicBool::new(false),
            limited: AtomicBool::new(false),
        }
    }
}

impl AttemptGate for PerRequestGate {
    async fn admit(&self, kind: AttemptKind, _: Option<&PrincipalId>) -> AttemptDecision {
        if kind != AttemptKind::ClientAuthentication || self.asked.swap(true, Ordering::SeqCst) {
            return AttemptDecision::Deny;
        }
        if self.upstream == AttemptDecision::Deny {
            self.limited.store(true, Ordering::SeqCst);
        }
        self.upstream
    }
}

/// 組込み先が出す応答の模型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Response {
    status: u16,
    error: &'static str,
}

const OK: Response = Response {
    status: 200,
    error: "",
};
const RATE_LIMITED: Response = Response {
    status: 429,
    error: "invalid_client",
};

/// 認証の失敗の応答。引数は失敗の型だけで、誤りの理由では分けられない。
fn unauthorized(_: ClientAuthRejected) -> Response {
    Response {
        status: 401,
        error: "invalid_client",
    }
}

/// 429 の見分けに口の答えを読むか。
#[derive(Debug, Clone, Copy)]
enum Mapping {
    ReadsGate,
    IgnoresGate,
}

/// 提示する `(client_id, secret)` の並び。
type Presented = Vec<(String, SecretString)>;

/// 誤りの 4 種類を 25 件ずつと、正しい secret の 3 件。
fn requests() -> (Presented, Presented) {
    let wrong = KINDS
        .into_iter()
        .flat_map(|kind| (0..25).map(move |k| bad_request(kind, k)))
        .map(|(id, presented, _)| (id, presented))
        .collect();
    let correct = (0..BASIC.len())
        .map(|i| (BASIC[i].to_owned(), secret(i)))
        .collect();
    (wrong, correct)
}

/// 要求ごとに口を作って流し、送った件数と応答の集合を返す。
fn respond_all(
    upstream: AttemptDecision,
    mapping: Mapping,
    port: &FakePort,
    regs: &LoadedRegistrations,
    requests: &[(String, SecretString)],
) -> (usize, BTreeSet<Response>) {
    let mut sent = 0;
    let mut responses = BTreeSet::new();
    for (client_id, presented) in requests {
        let gate = PerRequestGate::new(upstream);
        let got = run(authenticate_client_secret_basic(
            &gate, port, regs, client_id, presented,
        ));
        let limited = match mapping {
            Mapping::ReadsGate => gate.limited.load(Ordering::SeqCst),
            Mapping::IgnoresGate => false,
        };
        responses.insert(match got {
            Ok(_) => OK,
            Err(_) if limited => RATE_LIMITED,
            Err(rejected) => unauthorized(rejected),
        });
        sent += 1;
    }
    (sent, responses)
}

#[test]
fn oprv42_client_auth_errors_map_to_one_response() {
    let regs = registrations();
    let (wrong, correct) = requests();
    let port = FakePort::new(Answers::Table);
    let allow = AttemptDecision::Allow;

    let got = respond_all(allow, Mapping::ReadsGate, &port, &regs, &wrong);
    let expected = BTreeSet::from([unauthorized(ClientAuthRejected)]);
    assert_eq!(got, (100, expected));

    // 対照: 同じ写し方で、正しい secret は成功になる。
    let got = respond_all(allow, Mapping::ReadsGate, &port, &regs, &correct);
    assert_eq!(got, (3, BTreeSet::from([OK])));
}

#[test]
fn thrt21_denied_requests_map_to_one_response_before_verification() {
    let regs = registrations();
    let (wrong, correct) = requests();
    let all = [wrong, correct].concat();
    let port = FakePort::new(Answers::Table);
    let deny = AttemptDecision::Deny;

    let got = respond_all(deny, Mapping::ReadsGate, &port, &regs, &all);
    assert_eq!(got, (103, BTreeSet::from([RATE_LIMITED])));

    // 対照: 口の答えを読まない写し方では 401 に変わり、上の比較で見分けられる。
    let got = respond_all(deny, Mapping::IgnoresGate, &port, &regs, &all);
    let expected = BTreeSet::from([unauthorized(ClientAuthRejected)]);
    assert_eq!(got, (103, expected));
    assert_eq!(port.calls(), 0);
}
