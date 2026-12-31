//! `SameSite` の比較の受付と記録の試験（ブラウザなし。生の TCP。`make test` で流れる。TASK-538）。
//!
//! 見るのは受付の応答と記録の組み立てだけで、ブラウザが Cookie を送るか・消すかは確かめない。
#![cfg(unix)]

mod support;

use std::io::{Read, Write};
use std::net::TcpStream;

use fandhe_auth_e2e_harness::Browser;
use support::same_site_host::{
    Config, CookieKind, FetchDest, FetchMode, FetchUser, OpSeen, Role, SCENES, SameSiteHost, Scene,
    Site, case,
};
use support::same_site_record::{Outcome, SameSiteRecord};

const ROLES: [Role; 3] = [Role::Rp, Role::Op, Role::OtherSite];
const CONFIGS: [Config; 2] = [Config::Lax, Config::Strict];

fn http(port: u16, host: &str, method: &str, target: &str, extra: &[&str]) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    let mut req = format!("{method} {target} HTTP/1.1\r\nHost: {host}\r\n");
    for e in extra {
        req.push_str(e);
        req.push_str("\r\n");
    }
    if method == "POST" {
        req.push_str("Content-Length: 0\r\n");
    }
    req.push_str("Connection: close\r\n\r\n");
    s.write_all(req.as_bytes()).expect("write");
    let mut out = String::new();
    s.read_to_string(&mut out).expect("read");
    out
}

fn host_of(env: &SameSiteHost, r: Role) -> String {
    env.origin(r).trim_start_matches("http://").to_string()
}

fn req(env: &SameSiteHost, r: Role, method: &str, path: &str, extra: &[&str]) -> String {
    http(env.port(r), &host_of(env, r), method, path, extra)
}

fn status(r: &str) -> &str {
    r.split("\r\n").next().unwrap_or("")
}

fn headers<'a>(r: &'a str, name: &str) -> Vec<&'a str> {
    r.split("\r\n\r\n")
        .next()
        .unwrap_or("")
        .split("\r\n")
        .filter_map(|l| l.strip_prefix(name)?.strip_prefix(": "))
        .collect()
}

/// `Set-Cookie` が 1 つで、対照表の行の属性を持つことを見て、`name=value` を返す。
fn issued(r: &str, config: Config) -> String {
    let [line] = headers(r, "Set-Cookie")[..] else {
        panic!("expected one Set-Cookie");
    };
    let suffix = case(&format!("issue {}", config.word()));
    let pair = line.strip_suffix(suffix).expect("issued attributes differ");
    let (name, value) = pair.split_once('=').expect("pair");
    let tag = name.strip_prefix(case("prefix")).expect("prefix");
    assert_eq!(tag.len().to_string(), case("tag_chars"));
    assert_eq!(value.len().to_string(), case("value_chars"));
    pair.to_string()
}

/// 開始して Cookie の組と、認証側を通った戻りの先（`/callback?...`）を返す。
fn start_and_return(env: &SameSiteHost, config: Config) -> (String, String) {
    let started = req(env, Role::Rp, "GET", "/start", &[]);
    assert!(status(&started).contains("303"));
    let op = format!("{}/authorize", env.origin(Role::Op));
    assert!(
        headers(&started, "Location") == [op.as_str()],
        "start did not redirect to the authorization page"
    );
    let pair = issued(&started, config);
    let back = req(env, Role::Op, "GET", "/continue", &[]);
    let [location] = headers(&back, "Location")[..] else {
        panic!("expected one Location");
    };
    let path = location
        .strip_prefix(&env.origin(Role::Rp))
        .expect("returns to rp");
    (pair, path.to_string())
}

#[test]
fn host_mismatch_and_duplicate_are_rejected_on_all_roles() {
    let env = SameSiteHost::start(Config::Lax, Scene::ReturnScreenOk);
    for r in ROLES {
        let p = env.port(r);
        let other = if r == Role::Rp {
            format!("127.0.0.1:{p}")
        } else {
            format!("localhost:{p}")
        };
        assert!(status(&http(p, &other, "GET", "/", &[])).contains("400"));
        let dup = format!("Host: {}", host_of(&env, r));
        assert!(status(&http(p, &host_of(&env, r), "GET", "/", &[&dup])).contains("400"));
    }
}

#[test]
fn csrf49_callback_clears_only_a_cookie_that_matched() {
    for config in CONFIGS {
        for (scene, expected) in [
            (Scene::ReturnScreenOk, "200"),
            (Scene::ReturnScreenReject, "403"),
            (Scene::ReturnSilentOk, "200"),
            (Scene::ReturnSilentReject, "403"),
        ] {
            let env = SameSiteHost::start(config, scene);
            let (pair, path) = start_and_return(&env, config);
            let name = pair.split_once('=').expect("pair").0;
            let clear = format!("{name}={}", case(&format!("clear {}", config.word())));

            let absent = req(&env, Role::Rp, "GET", &path, &[]);
            assert!(status(&absent).contains("403"));
            assert!(headers(&absent, "Set-Cookie").is_empty());
            let wrong = format!("Cookie: {name}=0");
            let mismatch = req(&env, Role::Rp, "GET", &path, &[&wrong]);
            assert!(status(&mismatch).contains("403"));
            assert!(headers(&mismatch, "Set-Cookie").is_empty());

            let cookie = format!("Cookie: other=1; {pair}");
            let used = req(&env, Role::Rp, "GET", &path, &[&cookie]);
            assert!(status(&used).contains(expected), "{scene:?}");
            assert!(headers(&used, "Set-Cookie") == [clear.as_str()]);

            let bad_state = req(&env, Role::Rp, "GET", "/callback?state=0", &[&cookie]);
            assert!(headers(&bad_state, "Set-Cookie").is_empty());

            let seen: Vec<_> = env
                .returns()
                .iter()
                .map(|r| (r.cookie, r.state_ok, r.cleared))
                .collect();
            assert_eq!(
                seen,
                [
                    (CookieKind::Absent, true, false),
                    (CookieKind::Mismatch, true, false),
                    (CookieKind::Match, true, true),
                    (CookieKind::Match, false, false),
                ]
            );
        }
    }
}

#[test]
fn silent_scene_redirects_without_a_page_and_screen_scene_shows_a_link() {
    let env = SameSiteHost::start(Config::Lax, Scene::ReturnSilentOk);
    req(&env, Role::Rp, "GET", "/start", &[]);
    assert!(status(&req(&env, Role::Op, "GET", "/authorize", &[])).contains("303"));
    assert_eq!(
        env.op(),
        OpSeen {
            authorize: 1,
            proceed: 0,
            returned: 1
        }
    );
    let env = SameSiteHost::start(Config::Lax, Scene::ReturnScreenOk);
    let page = req(&env, Role::Op, "GET", "/authorize", &[]);
    assert!(status(&page).contains("200") && page.contains("id=\"continue\""));
    assert_eq!(
        env.op(),
        OpSeen {
            authorize: 1,
            proceed: 0,
            returned: 0
        }
    );
}

#[test]
fn csrf49_probe_reports_the_first_issued_cookie() {
    let env = SameSiteHost::start(Config::Strict, Scene::StartSameGet);
    let first = issued(&req(&env, Role::Rp, "GET", "/start", &[]), Config::Strict);
    let cookie = format!("Cookie: {first}");
    let second = req(&env, Role::Rp, "GET", "/start", &[&cookie]);
    assert!(status(&second).contains("200"));
    assert!(issued(&second, Config::Strict) != first);
    req(&env, Role::Rp, "GET", "/probe", &[&cookie]);
    req(&env, Role::Rp, "GET", "/probe", &[]);
    assert_eq!(env.probes(), [CookieKind::Match, CookieKind::Absent]);
    assert_eq!(env.starts()[1].cookie, CookieKind::Match);
}

#[test]
fn csrf49_post_start_goes_through_the_gate() {
    let env = SameSiteHost::start(Config::Lax, Scene::StartCrossPost);
    let same = req(
        &env,
        Role::Rp,
        "POST",
        "/start",
        &["Sec-Fetch-Site: same-origin"],
    );
    assert!(status(&same).contains("200"));
    issued(&same, Config::Lax);
    for extra in [
        &["Sec-Fetch-Site: cross-site"][..],
        &["Sec-Fetch-Site: same-origin", "Sec-Fetch-Site: cross-site"],
        &[],
    ] {
        let r = req(&env, Role::Rp, "POST", "/start", extra);
        assert!(status(&r).contains("403"), "{extra:?}");
        assert!(headers(&r, "Set-Cookie").is_empty());
    }
    let allowed: Vec<_> = env.starts().iter().map(|s| s.allowed).collect();
    assert_eq!(allowed, [Some(true), Some(false), Some(false), Some(false)]);
}

#[test]
fn only_the_other_site_role_widens_form_action_and_no_page_has_script() {
    let env = SameSiteHost::start(Config::Lax, Scene::ReturnScreenOk);
    for (role, path) in [
        (Role::Rp, "/"),
        (Role::Op, "/authorize"),
        (Role::OtherSite, "/"),
    ] {
        let r = req(&env, role, "GET", path, &["X-Probe: reflected-marker"]);
        let [csp] = headers(&r, "Content-Security-Policy")[..] else {
            panic!("expected one CSP");
        };
        let target = if role == Role::OtherSite {
            env.origin(Role::Rp)
        } else {
            "'self'".to_string()
        };
        assert!(csp.ends_with(&format!("form-action {target}")));
        assert!(!csp.contains("connect-src"));
        assert!(headers(&r, "Vary") == ["Cookie"]);
        assert!(!r.contains("<script") && !r.contains("reflected-marker"));
    }
}

fn outcome(cookie: CookieKind, probe: CookieKind) -> Outcome {
    Outcome {
        arrived: true,
        site: Some(Site::Cross),
        cookie: Some(cookie),
        state_ok: true,
        allowed: None,
        clear_sent: cookie == CookieKind::Match,
        probe: Some(probe),
        meta: None,
        op: OpSeen::default(),
    }
}

#[test]
fn outcome_validity_does_not_depend_on_whether_the_cookie_was_attached() {
    let scene = Scene::ReturnScreenOk;
    for (cookie, probe) in [
        (CookieKind::Match, CookieKind::Absent),
        (CookieKind::Match, CookieKind::Match),
        (CookieKind::Absent, CookieKind::Match),
    ] {
        assert!(
            outcome(cookie, probe).is_valid(scene),
            "{cookie:?} {probe:?}"
        );
    }
    // 保存されていない・不一致・未到達は、測り方の失敗。
    let lost = outcome(CookieKind::Absent, CookieKind::Absent);
    assert!(!lost.is_valid(scene));
    assert!(!outcome(CookieKind::Mismatch, CookieKind::Match).is_valid(scene));
    let mut missing = outcome(CookieKind::Absent, CookieKind::Match);
    missing.arrived = false;
    assert!(!missing.is_valid(scene));
    // `Sec-Fetch-Site` と Gate の結果が想定と違う回も、測り方の失敗。
    let mut wrong_site = outcome(CookieKind::Match, CookieKind::Absent);
    wrong_site.site = Some(Site::SameOrigin);
    assert!(!wrong_site.is_valid(scene));
    for site in [Site::None, Site::SameSiteOnly, Site::Absent, Site::Other] {
        let mut o = outcome(CookieKind::Match, CookieKind::Absent);
        o.site = Some(site);
        assert!(!o.is_valid(scene), "{site:?}");
    }
    for (scene, site, expected, wrong) in [
        (Scene::ReturnScreenOk, Site::Cross, None, Some(true)),
        (
            Scene::StartSamePost,
            Site::SameOrigin,
            Some(true),
            Some(false),
        ),
        (Scene::StartCrossPost, Site::Cross, Some(false), Some(true)),
    ] {
        let mut o = outcome(CookieKind::Match, CookieKind::Match);
        o.site = Some(site);
        o.allowed = expected;
        assert!(o.is_valid(scene), "{scene:?}");
        o.allowed = wrong;
        assert!(!o.is_valid(scene), "{scene:?}");
    }
    // 消去を送っていない回と、消去なしで消えた開始の回も、測り方の失敗。
    let mut unsent = outcome(CookieKind::Match, CookieKind::Match);
    unsent.clear_sent = false;
    assert!(!unsent.is_valid(Scene::ReturnScreenOk));
    let mut vanished = outcome(CookieKind::Match, CookieKind::Absent);
    vanished.site = Some(Site::SameOrigin);
    vanished.clear_sent = false;
    assert!(!vanished.is_valid(Scene::StartSameGet));
}

#[test]
fn record_body_shows_how_many_runs_are_invalid() {
    let render = |broken: bool| {
        let mut record = SameSiteRecord::new(Browser::Chrome, Config::Lax, 1);
        for scene in SCENES {
            let mut o = outcome(CookieKind::Match, CookieKind::Match);
            o.site = Some(scene.expected_site());
            o.allowed = scene.expected_gate();
            if broken && scene == Scene::StartSameGet {
                o.site = Some(Site::Other);
            }
            record.add(scene, o);
        }
        record.render()
    };
    assert!(render(false).contains("\ninvalid_runs: 0\n"));
    assert!(render(true).contains("\ninvalid_runs: 1\n"));
}

#[test]
fn record_counts_by_scene_and_leaves_out_values() {
    let env = SameSiteHost::start(Config::Strict, Scene::ReturnScreenOk);
    let (pair, path) = start_and_return(&env, Config::Strict);
    let cookie = format!("Cookie: {pair}");
    let site = "Sec-Fetch-Site: cross-site";
    req(&env, Role::Rp, "GET", &path, &[&cookie, site]);
    req(&env, Role::Rp, "GET", "/probe", &[]);
    let observed = Outcome::observe(&env, Scene::ReturnScreenOk);
    assert!(observed.arrived && observed.clear_sent);

    let mut record = SameSiteRecord::new(Browser::Chrome, Config::Strict, 2);
    record.add(Scene::ReturnScreenOk, observed);
    record.add(
        Scene::ReturnScreenOk,
        outcome(CookieKind::Absent, CookieKind::Match),
    );
    let text = record.render();
    assert!(text.contains(
        "scene_return_screen_success: runs=2 arrived=2 not_arrived=0 cookie_present=1 cookie_absent=1 cookie_mismatch=0 clear_sent=1 removed=1 remaining=0 removal_not_applicable=1\n"
    ));
    assert!(text.contains("completed: false\n"));
    // 流れていない 7 場面の 2 回ずつが、本文にも出る。
    assert!(text.contains("invalid_runs: 14\n"));
    let (name, value) = pair.split_once('=').expect("pair");
    let state = path.split_once("state=").expect("state").1;
    for hidden in [name, value, state, "localhost", "127.0.0.1", "http://"] {
        assert!(!text.contains(hidden), "record leaks a hidden value");
    }
    for r in ROLES {
        assert!(!text.contains(&env.port(r).to_string()));
    }
    // 流れていない場面は、そろわなかった回として残る。
    assert_eq!(record.invalid_runs().len(), 7);
}

#[test]
fn return_request_fetch_metadata_is_classified_and_the_op_is_counted() {
    for (headers, site, mode) in [
        (
            &["Sec-Fetch-Site: cross-site", "Sec-Fetch-Mode: navigate"][..],
            Site::Cross,
            FetchMode::Navigate,
        ),
        (&["Sec-Fetch-Site: none"], Site::None, FetchMode::Absent),
        (
            &["Sec-Fetch-Site: same-site"],
            Site::SameSiteOnly,
            FetchMode::Absent,
        ),
        (&[], Site::Absent, FetchMode::Absent),
        (
            &[
                "Sec-Fetch-Site: cross-site",
                "Sec-Fetch-Site: cross-site",
                "Sec-Fetch-Mode: surprise",
            ],
            Site::Other,
            FetchMode::Other,
        ),
    ] {
        let env = SameSiteHost::start(Config::Lax, Scene::ReturnScreenOk);
        let (_, path) = start_and_return(&env, Config::Lax);
        req(&env, Role::Rp, "GET", &path, headers);
        let seen = env.returns()[0];
        assert_eq!((seen.site, seen.meta.mode), (site, mode));
        assert_eq!(
            (seen.meta.dest, seen.meta.user),
            (FetchDest::Absent, FetchUser::Absent)
        );
        // `start_and_return` は `/continue` だけを呼ぶ。
        assert_eq!(
            env.op(),
            OpSeen {
                authorize: 0,
                proceed: 1,
                returned: 1
            }
        );
    }
}

#[test]
fn record_shows_fetch_metadata_counts_for_return_scenes() {
    let mut o = outcome(CookieKind::Match, CookieKind::Absent);
    o.site = Some(Site::None);
    let mut record = SameSiteRecord::new(Browser::Firefox, Config::Lax, 1);
    record.add(Scene::ReturnScreenOk, o);
    let text = record.render();
    assert!(text.contains(
        "fetch_site_return_screen_success: cross_site=0 same_site=0 same_origin=0 none=1 absent=0 unknown=0\n"
    ));
    assert!(!text.contains("fetch_site_start_"));
}
