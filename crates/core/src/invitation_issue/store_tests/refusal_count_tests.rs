//! 発行してはいけない操作者の試行が、件数で成功 0 になることの試験（`LIFE-6`・`SESS-38`・`SESS-45`・`HOST-15`）。
//! 認可・保存先・乱数は〔モック〕で、充足や確定の根拠にしない（`ACPT-7`）。
//! 拒否の形は 2 つ（`D-2026-12-25-5`）。権限の無い本人は理由を区別しない 1 種類、
//! 鮮度の足りない管理者は再認証を促す専用のエラー。

use super::*;
use crate::db_contract::SessionScope;
use crate::host_authorizer::principal_ref;
use crate::invitation_issue::InvitationIssueError;
use crate::reauth_gate::ReauthGateRefusal;
use crate::reauth_gate::fake_tests::principal;
use crate::reauth_gate::rejection::ReauthGateRejection;
use crate::session_value::rejection_tests::TRIALS;

const MEMBER: u8 = 2;
const ROLES: [PrincipalRole; 2] = [PrincipalRole::Member, PrincipalRole::Administrator];

/// 操作者が管理者の本人（`WHO`）のときだけ、どの操作も許可する認可の模擬。問われた回数を数える。
#[derive(Default)]
struct AdministratorsOnly {
    asked: AtomicUsize,
}

impl HostAuthorizer for AdministratorsOnly {
    fn authorize(
        &self,
        actor: &ActorId,
        _: AdminAction,
        _: &ResourceId,
    ) -> impl Future<Output = Result<Decision, AuthorizeError>> + Send {
        self.asked.fetch_add(1, Ordering::SeqCst);
        let decision = if actor.as_str() == principal_ref(&principal(WHO)) {
            Decision::Allow
        } else {
            Decision::Deny
        };
        std::future::ready(Ok(decision))
    }
}

/// `TRIALS` 回の結果の件数。
#[derive(Debug, Default, PartialEq, Eq)]
struct Tally {
    succeeded: u64,
    /// 専用のエラー（`SESS-45`）。
    reauth: u64,
    /// 理由を区別しない 1 種類の拒否（`HOST-15`）。
    uniform: u64,
    other: u64,
    stored: usize,
    drawn: usize,
    asked: usize,
    session_writes: usize,
    audited: usize,
    /// 操作と理由の語が期待どおりの監査。
    audited_as_expected: usize,
}

impl Tally {
    /// 全件を拒否し、値も保存も無く、1 件につき監査が 1 件の形。
    fn all_refused(reauth: u64, uniform: u64) -> Self {
        let n = TRIALS as usize;
        Self {
            reauth,
            uniform,
            asked: n,
            audited: n,
            audited_as_expected: n,
            ..Self::default()
        }
    }
}

/// 同じ条件の発行を `TRIALS` 回流して数える。`reason` は監査に期待する理由の語。
fn run(sessions: &FakeSessions, now_ms: i64, role: PrincipalRole, reason: &str) -> Tally {
    let host = AdministratorsOnly::default();
    let sink = FakeAuthEventSink::always(SinkInjected::Accept);
    let (store, rng) = (IssueStore::returning(Ok(())), CountingRng::default());
    let mut tally = Tally::default();
    for _ in 0..TRIALS {
        let args = (sessions, now_ms, true);
        match issue_as(role, &host, &sink, args, &store, &rng) {
            Ok(_) => tally.succeeded += 1,
            Err(InvitationStoreIssueError::Refused(InvitationIssueError::Refused {
                reauth,
                refused,
                recorded: Ok(()),
            })) => match reauth.map(ReauthGateRefusal::fold) {
                // 状態コードとコードは仮の値（`TODO(TASK-34)`）。
                Some(ReauthGateRejection::ReauthRequired(error))
                    if error.status() == 403 && error.code() == "reauth_required" =>
                {
                    tally.reauth += 1;
                }
                None if refused.to_string() == "admin operation not permitted"
                    && format!("{refused:?}") == "AdminOperationRefused" =>
                {
                    tally.uniform += 1;
                }
                _ => tally.other += 1,
            },
            // 関門の前の拒否・書き込みの失敗・監査の失敗は、別の理由の拒否として数える。
            Err(_) => tally.other += 1,
        }
    }
    let operation = match role {
        PrincipalRole::Member => "invite",
        PrincipalRole::Administrator => "invite_administrator",
    };
    let events = sink.received();
    tally.stored = store.calls();
    tally.drawn = rng.calls.load(Ordering::SeqCst);
    tally.asked = host.asked.load(Ordering::SeqCst);
    tally.session_writes = sessions.unused.load(Ordering::SeqCst);
    tally.audited = events.len();
    tally.audited_as_expected = events
        .iter()
        .filter(|event| {
            matches!(event, AuthEvent::AdminActionRejected { detail, .. }
                if detail.operation() == operation && detail.reason_code() == reason)
        })
        .count();
    tally
}

/// 認証の時刻（鮮度の起点）を持たないセッション。
fn without_origin(who: u8) -> FakeSessions {
    FakeSessions {
        info: Ok(Some((None, Some(SessionScope::Standard)))),
        ..FakeSessions::ok(who, AUTH_AT)
    }
}

// LIFE-6・HOST-15: member は鮮度によらず 100 件とも区別しない拒否。再認証を促さない。
#[test]
fn life_6_a_member_never_issues() {
    let cases = [
        ("recent", FakeSessions::ok(MEMBER, AUTH_AT), FRESH),
        ("stale", FakeSessions::ok(MEMBER, AUTH_AT), FRESH + 1),
        ("no origin", without_origin(MEMBER), FRESH),
    ];
    for role in ROLES {
        for (label, sessions, now_ms) in &cases {
            let got = run(sessions, *now_ms, role, "host_denied");
            assert_eq!(got, Tally::all_refused(0, TRIALS), "{label} {role:?}");
        }
    }
}

// LIFE-6・SESS-38・SESS-45: 窓の端と外の管理者は 100 件とも専用のエラー。セッションは失効させない。
#[test]
fn life_6_an_administrator_with_a_stale_authentication_never_issues() {
    let sessions = FakeSessions::ok(WHO, AUTH_AT);
    for role in ROLES {
        for now_ms in [FRESH + 1, FRESH + 2] {
            let got = run(&sessions, now_ms, role, "reauth_required");
            assert_eq!(got, Tally::all_refused(TRIALS, 0), "{now_ms} {role:?}");
        }
    }
}

// LIFE-6・SESS-45: 鮮度の起点が無い管理者は 100 件とも専用のエラー。
#[test]
fn life_6_an_administrator_without_reauthentication_never_issues() {
    let sessions = without_origin(WHO);
    for role in ROLES {
        let got = run(&sessions, FRESH, role, "reauth_required");
        assert_eq!(got, Tally::all_refused(TRIALS, 0), "{role:?}");
    }
}

// 陽性対照: 同じ認可の模擬で、窓の内の管理者は 100 件とも発行でき、拒否の監査は無い。
#[test]
fn life_6_a_recently_authenticated_administrator_always_issues() {
    let sessions = FakeSessions::ok(WHO, AUTH_AT);
    let n = TRIALS as usize;
    for role in ROLES {
        let got = run(&sessions, FRESH, role, "");
        let want = Tally {
            succeeded: TRIALS,
            stored: n,
            // 1 件につき招待の値と識別子の 2 回。
            drawn: 2 * n,
            asked: n,
            ..Tally::default()
        };
        assert_eq!(got, want, "{role:?}");
    }
}
