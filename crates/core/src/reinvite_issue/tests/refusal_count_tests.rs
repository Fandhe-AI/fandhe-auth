//! member の再招待・管理者の自己再招待・再認証が古い管理者の再招待が、件数で成功 0 になることの試験
//! （`LIFE-40`・`HOST-15`・`SESS-38`・`SESS-45`）。
//! 認可・監査の送り先・発行する側は〔モック〕で、充足や確定の根拠にしない（`ACPT-7`）。
//! member の結果は「認可が拒否すれば発行しない」ことまでで、組込み先の役割の判定は確かめていない。

use super::*;
use crate::auth_event_sink::AuthEvent;
use crate::db_contract::SessionScope;
use crate::host_authorizer::{ActorId, AuthorizeError, HostAuthorizer, ResourceId};
use crate::session_value::rejection_tests::TRIALS;

const MEMBER: u8 = 2;
const OTHER: u8 = 200;

/// 管理者と決めた本人にだけ許可する認可の模擬。問われた操作者と対象を残す。
struct AdministratorOnly {
    admin: String,
    asked: Mutex<Vec<(String, String)>>,
}

impl HostAuthorizer for AdministratorOnly {
    fn authorize(
        &self,
        actor: &ActorId,
        _: AdminAction,
        resource: &ResourceId,
    ) -> impl Future<Output = Result<Decision, AuthorizeError>> + Send {
        let asked = (actor.as_str().to_owned(), resource.as_str().to_owned());
        self.asked.lock().unwrap().push(asked);
        let decision = if actor.as_str() == self.admin {
            Decision::Allow
        } else {
            Decision::Deny
        };
        std::future::ready(Ok(decision))
    }
}

/// 要求の件数の集計。
#[derive(Debug, Default, PartialEq, Eq)]
struct Tally {
    succeeded: u64,
    issued: usize,
    /// 再認証を促した拒否（`SESS-45`）。
    reauth: u64,
    /// 理由を区別しない 1 種類の拒否（`HOST-15`）。
    uniform: u64,
    other: u64,
    asked: usize,
    /// 認可に問うた操作者と対象が同じだった件数。
    asked_about_self: usize,
    session_writes: usize,
    audited: usize,
    /// 操作と理由の語が期待どおりの監査。
    audited_as_expected: usize,
}

impl Tally {
    /// 全件を区別しない拒否にし、発行せず、1 件につき監査が 1 件の形。
    fn all_refused(asked_about_self: usize) -> Self {
        let n = TRIALS as usize;
        Self {
            uniform: TRIALS,
            asked: n,
            asked_about_self,
            audited: n,
            audited_as_expected: n,
            ..Self::default()
        }
    }

    /// 全件に再認証を促し、発行せず、1 件につき監査が 1 件の形。
    fn all_reauth() -> Self {
        Self {
            reauth: TRIALS,
            uniform: 0,
            ..Self::all_refused(0)
        }
    }
}

/// 1 件の要求。
struct Attempt {
    sessions: FakeSessions,
    admin: u8,
    target: u8,
    now_ms: i64,
}

/// `TRIALS` 件を流して数える。`reason` は監査に期待する理由の語。
fn tally(attempt: impl Fn(u8) -> Attempt, reason: &str) -> Tally {
    let mut tally = Tally::default();
    for i in 0..u8::try_from(TRIALS).unwrap() {
        let case = attempt(i);
        let host = AdministratorOnly {
            admin: principal_ref(&principal(case.admin)),
            asked: Mutex::default(),
        };
        let sink = FakeAuthEventSink::always(SinkInjected::Accept);
        let received = Mutex::default();
        let presented = presented();
        let method = METHODS[usize::from(i) % METHODS.len()];
        let request = ReinviteIssueRequest {
            presented: &presented,
            target: principal(case.target),
            body: body(Some(true), Some(method), Some("tst-attestation")),
            now_ms: case.now_ms,
            window: WINDOW,
        };
        let deps = AdminAuditDeps {
            host: &host,
            sink: &sink,
            clock: &FixedClock,
        };
        match block_on(issue_reinvite_with_session(
            &case.sessions,
            &deps,
            request,
            Recording(&received),
        )) {
            Ok(_) => tally.succeeded += 1,
            Err(ReinviteIssueError::Refused(InvitationIssueError::Refused {
                reauth: Some(refusal),
                recorded: Ok(()),
                ..
            })) if is_dedicated(refusal) => tally.reauth += 1,
            Err(ReinviteIssueError::Refused(InvitationIssueError::Refused {
                reauth: None,
                refused,
                recorded: Ok(()),
            })) if refused.to_string() == "admin operation not permitted"
                && format!("{refused:?}") == "AdminOperationRefused" =>
            {
                tally.uniform += 1;
            }
            Err(_) => tally.other += 1,
        }
        let asked = host.asked.into_inner().unwrap();
        tally.asked += asked.len();
        tally.asked_about_self += asked.iter().filter(|(a, r)| a == r).count();
        tally.issued += received.into_inner().unwrap().len();
        tally.session_writes += case.sessions.unused.load(Ordering::SeqCst);
        let events = sink.received();
        tally.audited += events.len();
        tally.audited_as_expected += events
            .iter()
            .filter(|event| {
                matches!(event, AuthEvent::AdminActionRejected { detail, .. }
                    if detail.operation() == "reinvite" && detail.reason_code() == reason)
            })
            .count();
    }
    tally
}

/// 窓の内・窓の外・鮮度の起点なし。
const FRESHNESS: [&str; 3] = ["recent", "stale", "no origin"];

fn session(who: u8, freshness: &str) -> (FakeSessions, i64) {
    let sessions = FakeSessions::ok(who, AUTH_AT);
    match freshness {
        "recent" => (sessions, FRESH),
        "stale" => (sessions, FRESH + 1),
        "past" => (sessions, FRESH + 2),
        "no origin" => (
            FakeSessions {
                info: Ok(Some((None, Some(SessionScope::Standard)))),
                ..sessions
            },
            FRESH,
        ),
        _ => panic!("unknown freshness"),
    }
}

/// 件ごとに別の管理者が、別の本人を対象にする。
fn other_reinvite(freshness: &str) -> impl Fn(u8) -> Attempt + '_ {
    move |i| {
        let who = i + 1;
        let (sessions, now_ms) = session(who, freshness);
        Attempt {
            sessions,
            admin: who,
            target: OTHER,
            now_ms,
        }
    }
}

/// 件ごとに別の管理者が、自分自身を対象にする。
fn self_reinvite(freshness: &str) -> impl Fn(u8) -> Attempt + '_ {
    move |i| {
        let who = i + 1;
        let (sessions, now_ms) = session(who, freshness);
        Attempt {
            sessions,
            admin: who,
            target: who,
            now_ms,
        }
    }
}

// LIFE-40・HOST-15: member は鮮度によらず 100 件とも区別しない拒否。再認証を促さない。
#[test]
fn life_40_a_member_never_reinvites() {
    for freshness in FRESHNESS {
        let got = tally(
            |_| {
                let (sessions, now_ms) = session(MEMBER, freshness);
                Attempt {
                    sessions,
                    admin: WHO,
                    target: OTHER,
                    now_ms,
                }
            },
            "host_denied",
        );
        assert_eq!(got, Tally::all_refused(0), "{freshness}");
    }
}

// LIFE-40・HOST-15・SESS-45: 認可が許可しても自己再招待は 100 件とも拒否。
// 鮮度が足りなくても、再認証では直らないので促さない。
#[test]
fn life_40_an_administrator_never_reinvites_themselves() {
    for freshness in FRESHNESS {
        let got = tally(self_reinvite(freshness), "self_target");
        assert_eq!(got, Tally::all_refused(TRIALS as usize), "{freshness}");
    }
}

// LIFE-40・HOST-15: 権限の無い本人の自己再招待は、認可の拒否のまま。
#[test]
fn life_40_a_member_self_reinvite_stays_a_host_denial() {
    let got = tally(
        |_| {
            let (sessions, now_ms) = session(MEMBER, "recent");
            Attempt {
                sessions,
                admin: WHO,
                target: MEMBER,
                now_ms,
            }
        },
        "host_denied",
    );
    assert_eq!(got, Tally::all_refused(TRIALS as usize));
}

// 陽性の対照: 同じ模擬で対象が別の本人なら、100 件とも 1 回ずつ発行し、拒否の監査は無い。
#[test]
fn life_40_an_administrator_reinvites_another_principal() {
    let got = tally(other_reinvite("recent"), "");
    let n = TRIALS as usize;
    let want = Tally {
        succeeded: TRIALS,
        issued: n,
        asked: n,
        ..Tally::default()
    };
    assert_eq!(got, want);
}

// LIFE-40・SESS-38・SESS-45: 再認証が古い管理者は、ちょうど窓の 100 件と窓を 1 ms 過ぎた 100 件で
// 1 件も発行せず、全件の理由が専用のエラーへ畳める（畳むのは試験で、入口は理由を返すだけ）。
#[test]
fn life_40_an_administrator_with_a_stale_authentication_never_reinvites() {
    let (mut succeeded, mut issued, mut reauth) = (0, 0, 0);
    for freshness in ["stale", "past"] {
        let got = tally(other_reinvite(freshness), "reauth_required");
        assert_eq!(got, Tally::all_reauth(), "{freshness}");
        succeeded += got.succeeded;
        issued += got.issued;
        reauth += got.reauth;
    }
    assert_eq!((succeeded, issued, reauth), (0, 0, 2 * TRIALS));
}

// LIFE-40・SESS-45: 鮮度の起点が無いセッションの管理者も、同じく 1 件も発行しない。
#[test]
fn life_40_an_administrator_without_an_origin_never_reinvites() {
    let got = tally(other_reinvite("no origin"), "reauth_required");
    assert_eq!(got, Tally::all_reauth());
}
