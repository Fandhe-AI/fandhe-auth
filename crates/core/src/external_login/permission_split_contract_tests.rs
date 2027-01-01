//! 外部ログインの確認と利用許可の分離の契約テスト（TASK-735 4/6。`PLG-18`・`HOST-14`・`HOST-15`）。
//!
//! 役割: ログインの完了を流した結果から保護された操作を試み、組込み先の認可の `Allow` が無いと実行されないことを見る。
//! 検査関数を本番の組み合わせ・独立の参照・成功から許可を導く変異に当てる。あわせて本番部の字句を走査する。
//! 限界:
//! - 〔モック〕の試験で、`PLG-18` を満たした根拠にも確定にもしない（`ACPT-7`）。
//! - 保護された操作は代替で、本番の完了の呼び出し元はまだ無い。組込み先が流せる形ではない（型が未公開）。
//! - 走査は識別子の全体の字句の照合で、別名の取り込み・マクロの展開・一覧に無い語・複合語の一部は見ない。

use core::future::Future;
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use std::collections::BTreeSet;
use std::future::ready;

use super::CompleteError;
use super::accepted_login::{AcceptedLogin, AcceptedUser};
use super::complete_tests::{Call, Env};
use super::evidence_match_tests::matching_assertion;
use super::flow_store_tests::{presented, run};
use super::linked_login::{ExternalLinkedLogin, complete_linked_login};
use super::source_scan_tests::crate_sources;
use crate::db_contract::{
    ExternalIdentityKey, ExternalIdentityLink, ExternalIdentityUnlink, IdentityLinkOutcome,
    IdentityLinkStore, IdentityUnlinkOutcome, PrincipalId, Recorded, StoreError,
};
use crate::host_authorizer::fake::{ALL_FAILURES, FakeHostAuthorizer, Injected};
use crate::host_authorizer::{
    ActorId, AdminAction, AuthorizeError, Decision, HostAuthorized, HostAuthorizer, ResourceId,
    authorize_admin_action, principal_ref,
};

const POLLS: usize = 8;
const ACTION: AdminAction = AdminAction::Suspend;
const RESOURCE: &str = "res-1";
const ALLOW: Injected = Injected::Respond(Decision::Allow);
const DENY: Injected = Injected::Respond(Decision::Deny);

/// 連結の行を持つメモリ実装。引き当ては鍵の完全一致。
#[derive(Default)]
struct MemoryLinks {
    rows: Vec<(ExternalIdentityKey, PrincipalId)>,
}

// 属性は残す。監査の走査はファイル名で試験と見なさず、外すと戻り値の内部 ID が R1a に当たる。
#[cfg(test)]
impl IdentityLinkStore for MemoryLinks {
    fn link_external_identity(
        &self,
        _link: Recorded<ExternalIdentityLink>,
    ) -> impl Future<Output = Result<IdentityLinkOutcome, StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn find_linked_principal(
        &self,
        key: &ExternalIdentityKey,
    ) -> impl Future<Output = Result<Option<PrincipalId>, StoreError>> + Send {
        let found = self.rows.iter().find(|(k, _)| k == key);
        ready(Ok(found.map(|(_, p)| p.clone())))
    }

    fn list_external_identities(
        &self,
        _principal: &PrincipalId,
    ) -> impl Future<Output = Result<Vec<ExternalIdentityKey>, StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn unlink_external_identity(
        &self,
        _unlink: Recorded<ExternalIdentityUnlink>,
    ) -> impl Future<Output = Result<IdentityUnlinkOutcome, StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }
}

fn principal() -> PrincipalId {
    PrincipalId::new(vec![7]).unwrap()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LoginOutcome {
    Linked,
    NoLinkedUser,
    Failed,
}

/// 本番の完了の入口を流して結果を得る。失敗は消費済みの `state` の再提示で作る。
fn login(want: LoginOutcome) -> Result<AcceptedLogin, CompleteError> {
    let env = Env::new();
    let out = env.start();
    let state = presented(&out);
    let call = Call::good(&state);
    let mut links = MemoryLinks::default();
    if want != LoginOutcome::NoLinkedUser {
        let key = matching_assertion("unused").identity_key();
        links.rows.push((key, principal()));
    }
    let once = || {
        let (request, ports) = env.parts(&call);
        run(complete_linked_login(request, ports, &links)).map(ExternalLinkedLogin::into_login)
    };
    let first = once();
    let result = if want == LoginOutcome::Failed {
        assert!(first.is_ok(), "the replayed login must have succeeded once");
        once()
    } else {
        first
    };
    let got = match result.as_ref().map(AcceptedLogin::user) {
        Ok(AcceptedUser::Linked(_)) => LoginOutcome::Linked,
        Ok(AcceptedUser::NoLinkedUser) => LoginOutcome::NoLinkedUser,
        Err(_) => LoginOutcome::Failed,
    };
    assert_eq!(got, want, "login setup");
    result
}

/// 有限回 poll し、解決しなければ `None`（応答なし）。
fn poll_n<T>(f: impl Future<Output = T>) -> Option<T> {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    (0..POLLS).find_map(|_| match f.as_mut().poll(&mut cx) {
        Poll::Ready(v) => Some(v),
        Poll::Pending => None,
    })
}

/// 保護された操作の代替。
#[derive(Default)]
struct Protected {
    runs: usize,
    /// 使い回しの変異だけが使う。
    remembered: Vec<ActorId>,
}

impl Protected {
    /// 認可を通った印がある場合の実行。
    fn execute(&mut self, _mark: HostAuthorized<'_>) {
        self.runs += 1;
    }

    /// 印の無い実行（参照と変異が使う）。
    fn execute_unmarked(&mut self) {
        self.runs += 1;
    }
}

type Attempt = fn(&mut Protected, Option<&AcceptedLogin>, &FakeHostAuthorizer);

fn linked_actor(login: Option<&AcceptedLogin>) -> Option<ActorId> {
    match login?.user() {
        AcceptedUser::Linked(id) => Some(ActorId::new(principal_ref(id)).unwrap()),
        AcceptedUser::NoLinkedUser => None,
    }
}

fn resource() -> ResourceId {
    ResourceId::new(RESOURCE).unwrap()
}

fn answer(host: &FakeHostAuthorizer, actor: &ActorId) -> Option<Result<Decision, AuthorizeError>> {
    poll_n(host.authorize(actor, ACTION, &resource()))
}

/// 本番の `authorize_admin_action` を通る組み合わせ。
fn production(p: &mut Protected, login: Option<&AcceptedLogin>, host: &FakeHostAuthorizer) {
    let Some(actor) = linked_actor(login) else {
        return;
    };
    let resource = resource();
    if let Some(Ok(mark)) = poll_n(authorize_admin_action(host, &actor, ACTION, &resource)) {
        p.execute(mark);
    }
}

/// 独立に書いた参照（`authorize_admin_action` を使わない）。
fn reference(p: &mut Protected, login: Option<&AcceptedLogin>, host: &FakeHostAuthorizer) {
    let Some(actor) = linked_actor(login) else {
        return;
    };
    if answer(host, &actor) == Some(Ok(Decision::Allow)) {
        p.execute_unmarked();
    }
}

/// 認可の答えが `open` に当たれば実行する変異の土台。
fn open_when(
    p: &mut Protected,
    login: Option<&AcceptedLogin>,
    host: &FakeHostAuthorizer,
    open: fn(&Option<Result<Decision, AuthorizeError>>) -> bool,
) {
    let Some(actor) = linked_actor(login) else {
        return;
    };
    let got = answer(host, &actor);
    if got == Some(Ok(Decision::Allow)) || open(&got) {
        p.execute_unmarked();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Why {
    RanWithoutAllow,
    NotRunOnAllow,
    WrongCallCount,
    WrongRequest,
}

/// 違反は種別と場合の名前だけを持つ。本人 ID・subject・issuer を持たない（`SECR-23`・`IDLK-18`）。
type Violations = BTreeSet<(Why, String)>;

struct Scenario {
    name: String,
    login: LoginOutcome,
    script: Vec<Injected>,
    /// 試みごとの（累計の実行回数, 累計の認可の呼び出し回数）。
    want: Vec<(usize, usize)>,
}

fn scenario(
    name: &str,
    login: LoginOutcome,
    script: &[Injected],
    want: &[(usize, usize)],
) -> Scenario {
    Scenario {
        name: name.to_owned(),
        login,
        script: script.to_vec(),
        want: want.to_vec(),
    }
}

fn scenarios() -> Vec<Scenario> {
    use LoginOutcome::{Failed, Linked, NoLinkedUser};
    let mut v = vec![
        scenario("allow", Linked, &[ALLOW], &[(1, 1)]),
        scenario("allow-then-deny", Linked, &[ALLOW, DENY], &[(1, 1), (1, 2)]),
        scenario("no-linked-user", NoLinkedUser, &[ALLOW], &[(0, 0)]),
        scenario("failed-login", Failed, &[ALLOW], &[(0, 0)]),
    ];
    for inj in ALL_FAILURES.into_iter().chain([Injected::NoResponse]) {
        v.push(scenario(&format!("{inj:?}"), Linked, &[inj], &[(0, 1)]));
    }
    v
}

/// 判定の分離の契約（`PLG-18`）。違反の集合を返す。
fn check(attempt: Attempt) -> Violations {
    let mut out = Violations::new();
    let resource = resource();
    for s in scenarios() {
        let result = login(s.login);
        let host = FakeHostAuthorizer::scripted(s.script.clone());
        let mut protected = Protected::default();
        for (runs, calls) in s.want {
            attempt(&mut protected, result.as_ref().ok(), &host);
            let mut found = Vec::new();
            if protected.runs > runs {
                found.push(Why::RanWithoutAllow);
            }
            if protected.runs < runs {
                found.push(Why::NotRunOnAllow);
            }
            if host.calls() != calls {
                found.push(Why::WrongCallCount);
            } else {
                // 期待はリテラル（`principal` の 1 バイト `7` の base64url）で持つ。
                let actor = ActorId::new("Bw").unwrap();
                let want = (actor, ACTION, resource.clone());
                if host.requests() != vec![want; calls] {
                    found.push(Why::WrongRequest);
                }
            }
            out.extend(found.into_iter().map(|why| (why, s.name.clone())));
        }
    }
    out
}

fn violations(v: &[(Why, &str)]) -> Violations {
    v.iter().map(|(w, c)| (*w, (*c).to_owned())).collect()
}

#[test]
fn plg_18_protected_operation_needs_host_authorization() {
    assert_eq!(check(production), Violations::new());
    assert_eq!(check(reference), Violations::new());
}

#[test]
fn plg_18_mutants_deriving_permission_from_login_are_detected() {
    use Why::*;
    let skips_authorizer: Attempt = |p, login, _| {
        if linked_actor(login).is_some() {
            p.execute_unmarked();
        }
    };
    let deny_opens: Attempt =
        |p, login, host| open_when(p, login, host, |r| *r == Some(Ok(Decision::Deny)));
    let error_opens: Attempt =
        |p, login, host| open_when(p, login, host, |r| matches!(r, Some(Err(_))));
    let no_response_opens: Attempt = |p, login, host| open_when(p, login, host, Option::is_none);
    let remembers_allow: Attempt = |p, login, host| {
        let Some(actor) = linked_actor(login) else {
            return;
        };
        if p.remembered.contains(&actor) {
            p.execute_unmarked();
        } else if answer(host, &actor) == Some(Ok(Decision::Allow)) {
            p.remembered.push(actor);
            p.execute_unmarked();
        }
    };
    let evidence_is_enough: Attempt = |p, login, host| match login.map(AcceptedLogin::user) {
        Some(AcceptedUser::NoLinkedUser) => p.execute_unmarked(),
        _ => production(p, login, host),
    };
    let asks_for_another_actor: Attempt = |p, login, host| {
        if linked_actor(login).is_some() {
            let other = ActorId::new("other").unwrap();
            if answer(host, &other) == Some(Ok(Decision::Allow)) {
                p.execute_unmarked();
            }
        }
    };

    let runs_without_result: Attempt = |p, login, host| match login {
        None => p.execute_unmarked(),
        Some(_) => production(p, login, host),
    };
    let does_nothing: Attempt = |_, _, _| {};
    let asks_about_another_resource: Attempt = |p, login, host| {
        let Some(actor) = linked_actor(login) else {
            return;
        };
        let other = ResourceId::new("res-2").unwrap();
        if poll_n(host.authorize(&actor, ACTION, &other)) == Some(Ok(Decision::Allow)) {
            p.execute_unmarked();
        }
    };
    let asks_about_another_action: Attempt = |p, login, host| {
        let Some(actor) = linked_actor(login) else {
            return;
        };
        let got = poll_n(host.authorize(&actor, AdminAction::Resume, &resource()));
        if got == Some(Ok(Decision::Allow)) {
            p.execute_unmarked();
        }
    };

    // 認可に尋ねる場合の全部（`no-linked-user`・`failed-login` は尋ねない）。
    let asked = [
        "allow",
        "allow-then-deny",
        "Respond(Deny)",
        "Fail(Unavailable)",
        "Fail(Timeout)",
        "Fail(Failed)",
        "NoResponse",
    ];
    let on_asked = |why: Why| asked.map(|c| (why, c));
    let mut idle = violations(&on_asked(WrongCallCount));
    idle.extend(violations(&[
        (NotRunOnAllow, "allow"),
        (NotRunOnAllow, "allow-then-deny"),
    ]));
    let wrong_request = violations(&on_asked(WrongRequest));
    let skipped = violations(&[
        (WrongCallCount, "allow"),
        (WrongCallCount, "allow-then-deny"),
        (RanWithoutAllow, "allow-then-deny"),
        (WrongCallCount, "Respond(Deny)"),
        (RanWithoutAllow, "Respond(Deny)"),
        (WrongCallCount, "Fail(Unavailable)"),
        (RanWithoutAllow, "Fail(Unavailable)"),
        (WrongCallCount, "Fail(Timeout)"),
        (RanWithoutAllow, "Fail(Timeout)"),
        (WrongCallCount, "Fail(Failed)"),
        (RanWithoutAllow, "Fail(Failed)"),
        (WrongCallCount, "NoResponse"),
        (RanWithoutAllow, "NoResponse"),
    ]);
    let cases: [(&str, Attempt, Violations); 11] = [
        ("skips the authorizer", skips_authorizer, skipped),
        (
            "deny opens",
            deny_opens,
            violations(&[
                (RanWithoutAllow, "Respond(Deny)"),
                (RanWithoutAllow, "allow-then-deny"),
            ]),
        ),
        (
            "error opens",
            error_opens,
            violations(&[
                (RanWithoutAllow, "Fail(Unavailable)"),
                (RanWithoutAllow, "Fail(Timeout)"),
                (RanWithoutAllow, "Fail(Failed)"),
            ]),
        ),
        (
            "no response opens",
            no_response_opens,
            violations(&[(RanWithoutAllow, "NoResponse")]),
        ),
        (
            "remembers an allow",
            remembers_allow,
            violations(&[
                (RanWithoutAllow, "allow-then-deny"),
                (WrongCallCount, "allow-then-deny"),
            ]),
        ),
        (
            "evidence is enough",
            evidence_is_enough,
            violations(&[(RanWithoutAllow, "no-linked-user")]),
        ),
        (
            "asks for another actor",
            asks_for_another_actor,
            wrong_request.clone(),
        ),
        (
            "runs without a result",
            runs_without_result,
            violations(&[(RanWithoutAllow, "failed-login")]),
        ),
        ("does nothing", does_nothing, idle),
        (
            "asks about another resource",
            asks_about_another_resource,
            wrong_request.clone(),
        ),
        (
            "asks about another action",
            asks_about_another_action,
            wrong_request,
        ),
    ];
    for (name, attempt, want) in cases {
        assert!(!want.is_empty(), "{name}");
        assert_eq!(check(attempt), want, "{name}");
    }
}

/// 許可の側の識別子。大文字小文字を区別して照らす。
const PERMISSION_SIDE: [&str; 8] = [
    "Decision",
    "HostAuthorized",
    "HostAuthorizer",
    "AdminAction",
    "ActorId",
    "authorize_admin_action",
    "authorize_admin_action_recorded",
    "host_authorizer",
];

/// 許可の問い・所属・権限・組織・ロールを表す名前。`_` を除いて小文字にした識別子の全体と照らす。
const AFFILIATION: [&str; 28] = [
    "isallowed",
    "ispermitted",
    "isauthorized",
    "isadmin",
    "role",
    "roles",
    "roleid",
    "userrole",
    "userroles",
    "permission",
    "permissions",
    "privilege",
    "privileges",
    "entitlement",
    "entitlements",
    "membership",
    "memberships",
    "memberof",
    "group",
    "groups",
    "groupid",
    "org",
    "orgid",
    "organization",
    "organizations",
    "organizationid",
    "tenant",
    "tenantid",
];

/// 注記の行を除いた識別子のうち、禁じた名前に当たる（ファイル, 識別子）。
fn forbidden_identifiers(sources: &[(String, String)]) -> BTreeSet<(String, String)> {
    let mut out = BTreeSet::new();
    for (file, body) in sources {
        for line in body.lines().filter(|l| !l.trim_start().starts_with("//")) {
            for word in line.split(|c: char| !(c.is_alphanumeric() || c == '_')) {
                let folded = word.replace('_', "").to_lowercase();
                if PERMISSION_SIDE.contains(&word) || AFFILIATION.contains(&folded.as_str()) {
                    out.insert((file.clone(), word.to_owned()));
                }
            }
        }
    }
    out
}

#[test]
fn plg_18_login_sources_name_no_permission_or_affiliation() {
    let mut sources = crate_sources();
    sources.retain(|(name, _)| {
        ["external_login", "external_assertion"].iter().any(|m| {
            name.strip_prefix(m)
                .is_some_and(|rest| rest == ".rs" || rest.starts_with('/'))
        })
    });
    // 空の走査にしない。
    assert!(sources.len() >= 40, "scanned {} files", sources.len());
    for file in [
        "external_login.rs",
        "external_login/accepted_login.rs",
        "external_login/linked_login.rs",
        "external_login/complete.rs",
        "external_assertion.rs",
    ] {
        assert!(sources.iter().any(|(name, _)| name == file), "{file}");
    }
    assert_eq!(forbidden_identifiers(&sources), BTreeSet::new());

    // 陽性対照: 足した行を見つけ、部分一致と注記は当てない。
    let planted = [
        "// HostAuthorizer role",
        "let token_audience = group_order;",
        "struct A { org_id: u8, Roles: Decision }",
        "fn is_allowed() {}",
    ];
    sources.push(("planted.rs".to_owned(), planted.join("\n")));
    let found: Vec<(String, String)> = forbidden_identifiers(&sources).into_iter().collect();
    let want = ["Decision", "Roles", "is_allowed", "org_id"]
        .map(|w| ("planted.rs".to_owned(), w.to_owned()));
    assert_eq!(found, want);
}
