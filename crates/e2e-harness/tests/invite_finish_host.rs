//! 招待の登録の options と完了を受ける模擬の受付の試験。ブラウザ不要（TASK-247 7/8）。
//!
//! 受付と台帳は試験コードの中の模擬で、WebAuthn の検証も本体の判定もしない。ここが通っても
//! `LIFE-10`・`LIFE-11` の合格に数えない（ACPT-7）。失敗の文に state・challenge を出さない（SECR-23）。
#![cfg(unix)]

mod support;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;

use fandhe_auth_e2e_harness::{
    Browser, BrowserVersion, InviteStartObservation, RegisterFinishObservation, RunResult,
};
use fandhe_auth_secret::SecretString;
use serde_json::{Value, json};
use support::invite_finish::{Expect, FinishRecord, Ledger, RunOutcome};
use support::invite_host::{InviteHost, fresh_invite};

const OPTIONS: &str = "/invite/register/options";
const FINISH: &str = "/invite/register/finish";

struct Reply {
    status: u16,
    head: String,
    /// options の応答は state・challenge を含む（SECR-30）。
    body: SecretString,
}

impl Reply {
    fn is_register_failed(&self) -> bool {
        self.status == 401 && self.body.expose() == "{\"error\":\"register_failed\"}"
    }
}

fn send(host: &InviteHost, raw: &str) -> Reply {
    let mut s = TcpStream::connect(("127.0.0.1", host.port())).expect("connect");
    s.write_all(raw.as_bytes()).expect("write");
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    let (head, body) = out.split_once("\r\n\r\n").expect("response");
    let status = head.split_whitespace().nth(1).and_then(|c| c.parse().ok());
    Reply {
        status: status.expect("status"),
        head: head.to_ascii_lowercase(),
        body: SecretString::new(body.to_string()),
    }
}

fn request(method: &str, path: &str, host_hdr: &str, origin: &str, body: &str) -> String {
    format!(
        "{method} {path} HTTP/1.1\r\nHost: {host_hdr}\r\nOrigin: {origin}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn post(host: &InviteHost, path: &str, body: &str) -> Reply {
    let host_hdr = format!("localhost:{}", host.port());
    send(
        host,
        &request("POST", path, &host_hdr, &host.origin(), body),
    )
}

/// 受理する招待を実行時に作る受付と、開始の要求の本文。
fn host(expect: Expect) -> (InviteHost, Arc<Ledger>, String) {
    let invite = fresh_invite();
    let known = invite.clone();
    let ledger = Ledger::new(expect);
    let host = InviteHost::start_with_registration(
        Arc::new(move |v| v.expose() == known.expose()),
        Arc::clone(&ledger),
    );
    (
        host,
        ledger,
        json!({ "invite": invite.expose() }).to_string(),
    )
}

/// 開始と options までを済ませた受付と、options の本文。
fn issued(expect: Expect) -> (InviteHost, Arc<Ledger>, Value) {
    let (host, ledger, start) = host(expect);
    assert_eq!(post(&host, "/invite/start", &start).status, 200);
    let r = post(&host, OPTIONS, "{}");
    assert_eq!(r.status, 200);
    let options = serde_json::from_str(r.body.expose()).expect("json");
    (host, ledger, options)
}

/// ブラウザの代わりに組み立てる完了の本文。
fn finish_body(options: &Value, origin: &str) -> Value {
    let client = json!({
        "type": "webauthn.create",
        "origin": origin,
        "challenge": options["challenge"],
    });
    json!({
        "state": options["state"],
        "credentialId": "AbCd",
        "clientDataJSON": client.to_string(),
        "attestationLen": 10,
    })
}

#[test]
fn a_correct_order_is_accepted_once_and_the_state_cannot_be_reused() {
    let (host, ledger, options) = issued(Expect::Issued);
    // ページが base64url として読むため、長さは 4 の倍数。
    for key in ["state", "challenge", "userId"] {
        assert_eq!(options[key].as_str().map(str::len), Some(64), "{key}");
    }
    let body = finish_body(&options, &host.origin()).to_string();
    assert_eq!(post(&host, FINISH, &body).status, 200);
    assert!(post(&host, FINISH, &body).is_register_failed());
    assert_eq!(ledger.counts(), (1, 2, 1));
}

#[test]
fn options_are_issued_only_once_and_only_after_an_accepted_start() {
    let (h, ledger, start) = host(Expect::Issued);
    assert!(post(&h, OPTIONS, "{}").is_register_failed());
    let wrong = json!({ "invite": "not-the-invite" }).to_string();
    assert_eq!(post(&h, "/invite/start", &wrong).status, 401);
    assert!(post(&h, OPTIONS, "{}").is_register_failed());
    assert_eq!(post(&h, "/invite/start", &start).status, 200);
    assert_eq!(post(&h, OPTIONS, "{}").status, 200);
    assert!(post(&h, OPTIONS, "{}").is_register_failed());
    assert_eq!(post(&h, "/invite/start", &start).status, 200);
    assert!(post(&h, OPTIONS, "{}").is_register_failed());
    assert_eq!(ledger.counts(), (1, 0, 0));
}

#[test]
fn a_response_that_does_not_match_the_request_is_not_accepted() {
    let client = |options: &Value, key: &str, value: &str, origin: &str| {
        let mut body = finish_body(options, origin);
        let text = body["clientDataJSON"].as_str().expect("client data");
        let mut data: Value = serde_json::from_str(text).expect("json");
        data[key] = json!(value);
        body["clientDataJSON"] = json!(data.to_string());
        body
    };
    for case in [
        "state",
        "challenge",
        "origin",
        "type",
        "credentialId",
        "attestationLen",
    ] {
        let (host, ledger, options) = issued(Expect::Issued);
        let origin = host.origin();
        let mut body = finish_body(&options, &origin);
        match case {
            "state" => body["state"] = json!("0".repeat(64)),
            "challenge" => body = client(&options, "challenge", "AAAA", &origin),
            "origin" => body = client(&options, "origin", "http://localhost:1", &origin),
            "type" => body = client(&options, "type", "webauthn.get", &origin),
            "credentialId" => body["credentialId"] = json!(""),
            _ => body["attestationLen"] = json!(0),
        }
        assert!(
            post(&host, FINISH, &body.to_string()).is_register_failed(),
            "{case}"
        );
        assert_eq!(ledger.counts(), (1, 1, 0), "{case}");
    }
}

#[test]
fn a_failed_finish_with_the_issued_state_spends_the_state() {
    let (host, ledger, options) = issued(Expect::Issued);
    let origin = host.origin();
    let mut other = options.clone();
    other["challenge"] = json!("AAAA");
    let failed = finish_body(&other, &origin).to_string();
    assert!(post(&host, FINISH, &failed).is_register_failed());
    // 同じ state は、照合に失敗した後の正しい完了でも受けない。
    let body = finish_body(&options, &origin).to_string();
    assert!(post(&host, FINISH, &body).is_register_failed());
    assert_eq!(ledger.counts(), (1, 2, 0));
}

#[test]
fn a_host_expecting_another_challenge_accepts_nothing() {
    let (host, ledger, options) = issued(Expect::Other);
    let body = finish_body(&options, &host.origin()).to_string();
    assert!(post(&host, FINISH, &body).is_register_failed());
    assert_eq!(ledger.counts(), (1, 1, 0));
}

#[test]
fn rejected_requests_do_not_reach_the_ledger() {
    let (host, ledger, options) = issued(Expect::Issued);
    let origin = host.origin();
    let own = format!("localhost:{}", host.port());
    let body = finish_body(&options, &origin).to_string();
    let long = "x".repeat(5 * 1024);
    let cases = [
        (request("POST", FINISH, "example.test", &origin, &body), 400),
        (
            request("POST", FINISH, &own, "http://example.test", &body),
            403,
        ),
        (request("GET", FINISH, &own, &origin, ""), 405),
        (request("POST", FINISH, &own, &origin, &long), 400),
        (request("POST", FINISH, &own, &origin, "not json"), 400),
        (
            request("POST", OPTIONS, &own, "http://example.test", "{}"),
            403,
        ),
    ];
    for (i, (raw, want)) in cases.iter().enumerate() {
        assert_eq!(send(&host, raw).status, *want, "case {i}");
    }
    assert_eq!(ledger.counts(), (1, 0, 0));
    // 同じ state は、ここまで使われていない。
    assert_eq!(post(&host, FINISH, &body).status, 200);
}

#[test]
fn the_registration_routes_are_absent_without_a_ledger() {
    let host = InviteHost::start(Arc::new(|_| true));
    for path in [OPTIONS, FINISH] {
        assert_eq!(post(&host, path, "{}").status, 404, "{path}");
    }
}

#[test]
fn responses_carry_safety_headers_and_no_cookie() {
    let (host, _ledger, start) = host(Expect::Issued);
    let replies = [
        post(&host, "/invite/start", &start),
        post(&host, OPTIONS, "{}"),
        post(&host, FINISH, "{}"),
    ];
    for r in replies {
        for want in [
            "content-security-policy: default-src 'none'; connect-src 'self';",
            "frame-ancestors 'none'",
            "x-content-type-options: nosniff",
            "cache-control: no-store",
        ] {
            assert!(r.head.contains(want), "{want}");
        }
        assert!(!r.head.contains("set-cookie"));
        assert!(!r.head.contains("wasm-unsafe-eval"));
    }
}

#[test]
fn the_record_counts_only_established_runs_and_carries_no_url() {
    let established = RunOutcome {
        start: InviteStartObservation::Accepted,
        registration: RunResult::Succeeded,
        finish: Some(RegisterFinishObservation::Accepted),
        authentication: Some(RunResult::Succeeded),
        counts: (1, 1, 1, 1),
    };
    let refused = RunOutcome {
        finish: Some(RegisterFinishObservation::RegisterFailed),
        authentication: None,
        counts: (1, 1, 1, 0),
        ..established
    };
    let mut record = FinishRecord::new(Browser::Chrome, Expect::Issued);
    record.push(BrowserVersion::Unknown, established);
    record.push(BrowserVersion::Unknown, refused);
    let unobserved = RunOutcome {
        finish: None,
        ..refused
    };
    record.push(BrowserVersion::Unknown, unobserved);
    let text = record.render();
    for want in [
        "evidence: Virtual",
        "counts_as_real_device: false",
        "completion: simulated",
        "webauthn_verification: none",
        "runs: 3",
        "established: 1",
        "finish=RegisterFailed",
        "finish=not_observed",
        "completed: false",
    ] {
        assert!(text.contains(want), "{text}");
    }
    assert!(
        !text.contains("localhost") && !text.contains("http"),
        "{text}"
    );
    record.finish();
}
