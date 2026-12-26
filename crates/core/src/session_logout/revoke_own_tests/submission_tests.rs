//! 個別失効の送信（Cookie の読み取り → 認証 → 入口）の拒否の試験（`SESS-29`・`THRT-25`）。
//!
//! 送信の模型は〔モック〕で本番の経路ではなく、合格を `SESS-29` の充足・確定の根拠にしない（`ACPT-7`）。
//! 本番の順序は CSRF の Gate → 認証 → 入口で、CSRF の拒否は `TASK-524` が持つ。
//! 値は実行時に作り、失敗の表示には件数と分類名だけを出す（`SECR-23`）。

use super::*;
use crate::session_cookie::{SameSite, SessionCookieAttributes};
use crate::session_value::SessionRouteKind;

mod route_tests;

const NAME: &str = "__Host-sid";
const REVOKED_SEED: u64 = 90;
const UNKNOWN_SEED: u64 = 70_000;
const ROUTES: [SessionRouteKind; 2] = [SessionRouteKind::Api, SessionRouteKind::Page];

/// 送信の結果の分類。応答の形は決めない。
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Unauthenticated(Option<u16>),
    Refused(RevokeOwnSessionError),
    Revoked { clears_cookie: bool },
}

/// 送信の模型。本人は Cookie の認証結果からだけ取る。
/// `fallback` は陰性対照用で、認証できないときに別の認証結果で代用する壊れた模型になる。
fn submit(
    model: &Model,
    recorder: &Recorder<'_>,
    cookie_lines: &[String],
    handle: SessionHandle,
    route: SessionRouteKind,
    fallback: Option<&AuthenticatedSession>,
) -> Outcome {
    let cookie = SessionCookieAttributes::new(NAME, SameSite::Lax).expect("valid attributes");
    let presented = cookie.read_session_value(cookie_lines.iter().map(String::as_bytes));
    let authenticated = block_on(authenticate_presented_session(
        model,
        presented.as_ref(),
        REVOKE_AT,
    ));
    let current = match (&authenticated, fallback) {
        (Ok(current), _) | (Err(_), Some(current)) => current,
        (Err(e), None) => return Outcome::Unauthenticated(e.unauthenticated_status(route)),
    };
    match block_on(revoke_own_session(
        model, recorder, current, handle, REVOKE_AT,
    )) {
        Ok(clear) => Outcome::Revoked {
            clears_cookie: clear.is_some(),
        },
        Err(e) => Outcome::Refused(e),
    }
}

fn pair(value: &SecretString) -> String {
    format!("{NAME}={}", value.expose())
}

/// 認証できない送信の分類と Cookie の行。`revoked` は失効済みのセッションの値。
fn unauthenticated_cookies(
    s: &Sessions,
    revoked: &SecretString,
) -> [(&'static str, Vec<String>); 6] {
    let other_name = format!("__Host-other={}", s.current.expose());
    [
        ("no cookie line", Vec::new()),
        ("other cookie only", vec![other_name]),
        ("empty value", vec![format!("{NAME}=")]),
        ("duplicate name", vec![pair(&s.current), pair(&s.current)]),
        ("unknown value", vec![pair(&foreign_value(UNKNOWN_SEED))]),
        ("revoked session", vec![pair(revoked)]),
    ]
}

/// 認証できない送信を全分類・2 つの対象・2 つの経路で出し、拒否にならなかった件数を返す。
/// `falls_back` は壊れた模型（操作中の認証結果で代用する）。
fn violations(falls_back: bool) -> (usize, usize) {
    let (mut sent, mut violated) = (0, 0);
    for route in ROUTES {
        let status = match route {
            SessionRouteKind::Api => 401,
            SessionRouteKind::Page => 303,
        };
        for target_is_stranger in [false, true] {
            for index in 0..6 {
                let model = Model::default();
                let s = log_in(&model, 0);
                let revoked = finish(&model, None, REVOKED_SEED, 90, 1);
                let gone = session_of(&model, &revoked);
                model.end_session(gone.session()).expect("live");
                let current = session_of(&model, &s.current);
                let recorder = Recorder::new(&model, session_of(&model, &s.current));
                let (kind, lines) = unauthenticated_cookies(&s, &revoked)
                    .into_iter()
                    .nth(index)
                    .expect("index in range");
                let target = if target_is_stranger {
                    &s.stranger
                } else {
                    &s.target
                };
                let got = submit(
                    &model,
                    &recorder,
                    &lines,
                    handle_of(&model, target),
                    route,
                    falls_back.then_some(&current),
                );
                let kept = valid_for(&model, &s.current, 1)
                    && valid_for(&model, &s.target, 1)
                    && valid_for(&model, &s.stranger, 2);
                let refused = got == Outcome::Unauthenticated(Some(status))
                    && recorder.call_count() == 0
                    && recorder.other_count() == 0
                    && kept;
                if !refused && !falls_back {
                    eprintln!("not refused: {kind}");
                }
                sent += 1;
                violated += usize::from(!refused);
            }
        }
    }
    (sent, violated)
}

// SESS-29: 認証 Cookie で認証できない送信は、失効の契約に届かない。
#[test]
fn a_submission_without_a_usable_cookie_is_unauthenticated() {
    assert!(violations(false) == (24, 0));
}

// 陰性対照: 認証できないときに別の認証結果で代用する模型を検知する。
#[test]
fn a_model_that_falls_back_to_another_authentication_is_detected() {
    assert!(violations(true) == (24, 24));
}

/// 本人 1 の Cookie で `target` の識別子を送る。
fn send_as_owner(model: &Model, s: &Sessions, handle: SessionHandle) -> (Outcome, usize) {
    let recorder = Recorder::new(model, session_of(model, &s.current));
    let got = submit(
        model,
        &recorder,
        &[pair(&s.current)],
        handle,
        SessionRouteKind::Api,
        None,
    );
    (got, recorder.call_count())
}

// SESS-29・THRT-25: 他の本人の識別子の送信は、未知の識別子と同じ拒否で、誰も失効しない。
#[test]
fn another_principals_handle_in_a_submission_is_refused_like_an_unknown_one() {
    let model = Model::default();
    let s = log_in(&model, 0);
    let (stranger, calls) = send_as_owner(&model, &s, handle_of(&model, &s.stranger));
    assert!(stranger == Outcome::Refused(RevokeOwnSessionError::Refused) && calls == 1);
    let unknown = SessionHandle::new(SecretString::new("unknown".to_owned())).expect("non-empty");
    let (got, _) = send_as_owner(&model, &s, unknown);
    assert!(got == stranger, "same refusal");
    assert!(
        valid_for(&model, &s.current, 1)
            && valid_for(&model, &s.target, 1)
            && valid_for(&model, &s.stranger, 2)
    );
}

// 陽性対照: 本人の別のセッションの識別子の送信は、その 1 件だけを失効させる。
#[test]
fn an_own_handle_in_a_submission_revokes_only_that_session() {
    let model = Model::default();
    let s = log_in(&model, 0);
    let (got, calls) = send_as_owner(&model, &s, handle_of(&model, &s.target));
    let want = Outcome::Revoked {
        clears_cookie: false,
    };
    assert!(got == want && calls == 1);
    assert!(!valid_for(&model, &s.target, 1));
    assert!(valid_for(&model, &s.current, 1) && valid_for(&model, &s.stranger, 2));
}
