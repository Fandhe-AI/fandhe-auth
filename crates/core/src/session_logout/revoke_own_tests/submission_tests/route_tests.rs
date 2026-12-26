//! 設定した経路を通る個別失効の送信の試験（`SESS-29`・`CSRF-4`・`THRT-25`）。
//!
//! 照合 → CSRF の Gate → 認証 → 入口の順の模型〔モック〕で、本番の経路ではない。経路の文字列は試験の代わりの名前で、
//! 送信先の候補でも決定でもない（確定は `TASK-35`）。

use super::*;
use crate::csrf_gate::{CsrfGateDecision, CsrfGatePolicy, CsrfGateRequest, decide};
use crate::session_logout::own_revoke_route::OwnRevokeRoute;

const FIRST: &str = "/stand-in-route-a";
const SECOND: &str = "/stand-in-route-b/nested";
const ORIGIN: &str = "https://app.example";

/// 送信がどこで止まったか。
#[derive(Debug, PartialEq, Eq)]
enum Routed {
    NotThisRoute,
    GateStopped(CsrfGateDecision),
    Submitted(Outcome),
}

/// 要求のうち、経路と Gate が見る部分。
#[derive(Clone, Copy)]
struct Sent<'a> {
    method: &'a str,
    path: &'a str,
    sec_fetch_site: Option<&'a str>,
    origin: Option<&'a str>,
}

fn same_origin(path: &str) -> Sent<'_> {
    Sent {
        method: "POST",
        path,
        sec_fetch_site: Some("same-origin"),
        origin: Some(ORIGIN),
    }
}

/// `is_route` が経路の照合。Gate が `Allow` の要求だけを `submit` へ通す。
fn dispatch(
    model: &Model,
    recorder: &Recorder<'_>,
    is_route: impl Fn(&str, &str) -> bool,
    sent: Sent<'_>,
    cookie_lines: &[String],
    handle: SessionHandle,
) -> Routed {
    if !is_route(sent.method, sent.path) {
        return Routed::NotThisRoute;
    }
    let policy =
        CsrfGatePolicy::new(vec![ORIGIN.to_owned()], Vec::new()).expect("no excluded paths");
    let request = CsrfGateRequest {
        method: sent.method,
        path: sent.path,
        sec_fetch_site: sent.sec_fetch_site,
        origin: sent.origin,
        sec_fetch_mode: None,
        sec_fetch_dest: None,
    };
    match decide(&policy, &request) {
        CsrfGateDecision::Allow => Routed::Submitted(submit(
            model,
            recorder,
            cookie_lines,
            handle,
            SessionRouteKind::Page,
            None,
        )),
        stopped => Routed::GateStopped(stopped),
    }
}

fn configured(raw: &str) -> OwnRevokeRoute {
    OwnRevokeRoute::new(raw).expect("well formed stand-in")
}

fn all_valid(model: &Model, s: &Sessions) -> bool {
    valid_for(model, &s.current, 1)
        && valid_for(model, &s.target, 1)
        && valid_for(model, &s.stranger, 2)
}

const REVOKED_ONE: Routed = Routed::Submitted(Outcome::Revoked {
    clears_cookie: false,
});

// 受け入れ条件: 経路名を設定で変えても、本人の指した 1 件だけが失効する。
#[test]
fn sess29_each_configured_route_revokes_only_the_named_session() {
    for raw in [FIRST, SECOND] {
        let route = configured(raw);
        let model = Model::default();
        let s = log_in(&model, 0);
        let recorder = Recorder::new(&model, session_of(&model, &s.current));
        let got = dispatch(
            &model,
            &recorder,
            |m, p| route.matches(m, p),
            same_origin(route.as_str()),
            &[pair(&s.current)],
            handle_of(&model, &s.target),
        );
        assert!(got == REVOKED_ONE && recorder.call_count() == 1, "{raw}");
        assert!(!valid_for(&model, &s.target, 1));
        assert!(valid_for(&model, &s.current, 1) && valid_for(&model, &s.stranger, 2));
    }
}

/// 設定を `SECOND` に差し替えた後、前の経路（`FIRST`）へ送る。失効の契約に届かなければ真。
fn old_route_is_closed(is_route: impl Fn(&str, &str) -> bool) -> bool {
    let model = Model::default();
    let s = log_in(&model, 0);
    let recorder = Recorder::new(&model, session_of(&model, &s.current));
    let got = dispatch(
        &model,
        &recorder,
        is_route,
        same_origin(FIRST),
        &[pair(&s.current)],
        handle_of(&model, &s.target),
    );
    got == Routed::NotThisRoute
        && recorder.call_count() == 0
        && recorder.other_count() == 0
        && all_valid(&model, &s)
}

#[test]
fn sess29_a_replaced_route_no_longer_reaches_the_revocation() {
    let route = configured(SECOND);
    assert!(old_route_is_closed(|m, p| route.matches(m, p)));
}

// 陰性対照: 設定を見ず固定の経路で照合する模型を検知する。
#[test]
fn a_model_that_ignores_the_configured_route_is_detected() {
    assert!(!old_route_is_closed(|m, p| m == "POST" && p == FIRST));
}

/// 本人の Cookie を付けた送信が `want` で止まり、失効の契約に届かないことを確かめる。
fn assert_stopped(route: &OwnRevokeRoute, sent: Sent<'_>, want: &Routed) {
    let model = Model::default();
    let s = log_in(&model, 0);
    let recorder = Recorder::new(&model, session_of(&model, &s.current));
    let got = dispatch(
        &model,
        &recorder,
        |m, p| route.matches(m, p),
        sent,
        &[pair(&s.current)],
        handle_of(&model, &s.target),
    );
    assert!(got == *want, "{}", sent.method);
    assert!(recorder.call_count() == 0 && recorder.other_count() == 0);
    assert!(all_valid(&model, &s));
}

#[test]
fn csrf4_a_get_submission_does_not_reach_the_revocation() {
    for raw in [FIRST, SECOND] {
        let sent = Sent {
            method: "GET",
            ..same_origin(raw)
        };
        assert_stopped(&configured(raw), sent, &Routed::NotThisRoute);
    }
}

// CSRF-5: どの経路名でも、除外なしの Gate は別 origin の送信と両ヘッダの無い送信を拒否する。
#[test]
fn csrf5_the_gate_rejects_a_foreign_submission_on_any_configured_route() {
    let rejected = Routed::GateStopped(CsrfGateDecision::Reject);
    for raw in [FIRST, SECOND] {
        let headers = [
            (Some("cross-site"), Some("https://other.example")),
            (None, Some("https://other.example")),
            (None, None),
        ];
        for (sec_fetch_site, origin) in headers {
            let sent = Sent {
                sec_fetch_site,
                origin,
                ..same_origin(raw)
            };
            assert_stopped(&configured(raw), sent, &rejected);
        }
    }
}

// SESS-29・THRT-25: どの経路名でも、他の本人の識別子と未知の識別子は同じ拒否。
#[test]
fn thrt25_refusals_stay_uniform_on_any_configured_route() {
    let refused = Routed::Submitted(Outcome::Refused(RevokeOwnSessionError::Refused));
    for raw in [FIRST, SECOND] {
        let route = configured(raw);
        let model = Model::default();
        let s = log_in(&model, 0);
        let unknown =
            SessionHandle::new(SecretString::new("unknown".to_owned())).expect("non-empty");
        for handle in [handle_of(&model, &s.stranger), unknown] {
            let recorder = Recorder::new(&model, session_of(&model, &s.current));
            let got = dispatch(
                &model,
                &recorder,
                |m, p| route.matches(m, p),
                same_origin(route.as_str()),
                &[pair(&s.current)],
                handle,
            );
            assert!(got == refused && recorder.call_count() == 1, "{raw}");
        }
        assert!(all_valid(&model, &s));
    }
}
