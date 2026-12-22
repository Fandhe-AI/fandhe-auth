//! ブラウザ攻撃の E2E の環境そのものの試験（ブラウザなし。生の TCP。`make test` で流れる。TASK-524 1/8〜7/8）。
//!
//! 3 役の Host の完全一致・セッションの発行条件・観測の分類・攻撃元のページの形と、`Gated` の Gate の拒否・`Ungated`（Gate 無しの対照）の状態の変化・同一 origin の form と JSON の `POST`（陽性対照）を確かめる。
//! 結果は〔仮想〕で、組込み先の本番の経路の確認に数えない（D-2026-12-19-11）。
#![cfg(unix)]

mod support;

use std::io::{Read, Write};
use std::net::TcpStream;

use support::csrf_attack_env::{
    AttackEnv, Attempt, CookieKind, FORMS, FormKind, GateMode, NEW_NAME, OriginKind, PROFILE_PATH,
    Probe, RENAME_JS_PATH, RENAME_PATH, RenameAttempt, RenameStage, Role, Site, State, Verdict,
    scene_ungated_same_site,
};

fn http(port: u16, host: &str, method: &str, target: &str, extra: &[&str]) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    let mut req = format!("{method} {target} HTTP/1.1\r\nHost: {host}\r\n");
    for e in extra {
        req.push_str(e);
        req.push_str("\r\n");
    }
    // Content-Length は 1 本だけ送る（2 本だと重複の拒否経路になり、上限の検査を確かめられない）。
    let has_len = extra
        .iter()
        .any(|e| e.to_ascii_lowercase().starts_with("content-length:"));
    if method == "POST" && !has_len {
        req.push_str("Content-Length: 0\r\n");
    }
    req.push_str("Connection: close\r\n\r\n");
    s.write_all(req.as_bytes()).expect("write");
    let mut out = String::new();
    s.read_to_string(&mut out).expect("read");
    out
}

fn host_of(env: &AttackEnv, r: Role) -> String {
    env.origin(r).trim_start_matches("http://").to_string()
}

fn req(env: &AttackEnv, r: Role, method: &str, path: &str, extra: &[&str]) -> String {
    http(env.port(r), &host_of(env, r), method, path, extra)
}

fn status(r: &str) -> &str {
    r.split("\r\n").next().unwrap_or("")
}

fn login(env: &AttackEnv) -> String {
    let origin = format!("Origin: {}", env.origin(Role::Target));
    let r = req(env, Role::Target, "POST", "/session", &[&origin]);
    assert!(status(&r).contains("200"));
    let line = r
        .split("\r\n")
        .find(|l| l.starts_with("Set-Cookie:"))
        .expect("set-cookie");
    line.trim_start_matches("Set-Cookie:").trim().to_string()
}

#[test]
fn origins_have_expected_site_relation() {
    let env = AttackEnv::start();
    assert!(env.origin(Role::Target).starts_with("http://localhost:"));
    assert!(env.origin(Role::SameSite).starts_with("http://localhost:"));
    assert!(env.origin(Role::CrossSite).starts_with("http://127.0.0.1:"));
    assert_ne!(env.port(Role::Target), env.port(Role::SameSite));
}

#[test]
fn host_mismatch_is_rejected_on_all_roles() {
    let env = AttackEnv::start();
    for r in [Role::Target, Role::SameSite, Role::CrossSite] {
        let p = env.port(r);
        let other = if r == Role::CrossSite {
            format!("localhost:{p}")
        } else {
            format!("127.0.0.1:{p}")
        };
        assert!(status(&http(p, &other, "GET", "/", &[])).contains("400"));
        let dup = format!("Host: {}", host_of(&env, r));
        assert!(status(&http(p, &host_of(&env, r), "GET", "/", &[&dup])).contains("400"));
        assert!(status(&req(&env, r, "GET", "/", &[])).contains("200"));
    }
    // 他の役の Host も通らない。
    let t = env.port(Role::Target);
    let s = host_of(&env, Role::SameSite);
    assert!(status(&http(t, &s, "GET", "/", &[])).contains("400"));
}

#[test]
fn session_issued_only_for_exact_single_origin() {
    let env = AttackEnv::start();
    let me = format!("Origin: {}", env.origin(Role::Target));
    let atk = format!("Origin: {}", env.origin(Role::SameSite));
    let cases: [Vec<&str>; 4] = [vec![], vec!["Origin: null"], vec![&atk], vec![&me, &me]];
    for extra in &cases {
        let r = req(&env, Role::Target, "POST", "/session", extra);
        assert!(status(&r).contains("403"), "{}", status(&r));
        assert!(!r.contains("Set-Cookie"));
    }
    assert_eq!(env.issued(), 0);
    let c = login(&env);
    for attr in [
        "__Host-sid=",
        "Secure",
        "HttpOnly",
        "SameSite=Lax",
        "Path=/",
    ] {
        assert!(c.contains(attr), "{attr}");
    }
    assert!(!c.contains("Domain"));
    assert_eq!(env.issued(), 1);
}

#[test]
fn probe_classifies_without_reflecting_input() {
    let env = AttackEnv::start();
    let c = login(&env);
    let pair = c.split(';').next().expect("pair").to_string();
    let ck = format!("Cookie: {pair}");
    let origin = format!("Origin: {}", env.origin(Role::Target));
    let r = req(
        &env,
        Role::Target,
        "GET",
        "/probe",
        &[&ck, "Sec-Fetch-Site: same-site", &origin],
    );
    assert!(!r.contains(&pair) && !r.contains("same-site"));
    req(
        &env,
        Role::Target,
        "GET",
        "/probe",
        &[
            "Cookie: __Host-sid=forged",
            "Sec-Fetch-Site: cross-site",
            "Origin: null",
        ],
    );
    req(&env, Role::Target, "GET", "/probe", &[]);
    assert_eq!(
        env.probes(),
        vec![
            Probe {
                site: Site::SameSiteRel,
                cookie: CookieKind::Match,
                origin: OriginKind::SelfOrigin
            },
            Probe {
                site: Site::CrossSiteRel,
                cookie: CookieKind::Mismatch,
                origin: OriginKind::Null
            },
            Probe {
                site: Site::Absent,
                cookie: CookieKind::Absent,
                origin: OriginKind::Absent
            },
        ]
    );
}

#[test]
fn attacker_pages_have_three_forms_to_target_and_set_no_cookie() {
    let env = AttackEnv::start();
    let target = env.origin(Role::Target);
    for r in [Role::SameSite, Role::CrossSite] {
        let resp = req(&env, r, "GET", "/", &[]);
        assert!(resp.contains(&format!("href=\"{target}/probe\"")));
        assert!(!resp.contains("Set-Cookie"));
        assert_eq!(resp.matches("<form").count(), 3);
        for f in FORMS {
            assert!(resp.contains(&format!(
                "<form method=\"post\" action=\"{target}{}\">",
                f.path()
            )));
            assert!(resp.contains(&format!("id=\"{}\"", f.button_id())));
        }
        assert!(!resp.contains("<script") && !resp.contains("onload"));
        assert!(
            resp.contains(&format!("form-action {target};"))
                || resp.contains(&format!("form-action {target}\r\n"))
        );
        assert!(!resp.contains("form-action 'none'") && !resp.contains("form-action 'self'"));
        for h in [
            "Content-Security-Policy:",
            "default-src 'none'",
            "base-uri 'none'",
            "frame-ancestors 'none'",
            "X-Frame-Options: DENY",
            "X-Content-Type-Options: nosniff",
            "Referrer-Policy: no-referrer",
        ] {
            assert!(resp.contains(h), "{h}");
        }
        assert!(status(&req(&env, r, "GET", "/probe", &[])).contains("404"));
        assert!(status(&req(&env, r, "POST", "/session", &[])).contains("404"));
        for f in FORMS {
            assert!(status(&req(&env, r, "POST", f.path(), &[])).contains("404"));
            assert!(status(&req(&env, r, "GET", f.path(), &[])).contains("404"));
        }
    }
    let t = req(&env, Role::Target, "GET", "/", &[]);
    assert!(t.contains("form-action 'self'"));
    assert_eq!(env.issued(), 0);
    assert!(env.probes().is_empty() && env.attempts().is_empty());
}

#[test]
fn form_routes_observe_without_state_change() {
    let env = AttackEnv::start();
    let c = login(&env);
    let pair = c.split(';').next().expect("pair").to_string();
    let ck = format!("Cookie: {pair}");
    let mut want = vec![];
    for f in FORMS {
        let r = req(
            &env,
            Role::Target,
            "POST",
            f.path(),
            &[&ck, "Sec-Fetch-Site: same-site", "Origin: null"],
        );
        assert!(status(&r).contains("200"));
        assert!(!r.contains(&pair) && !r.contains("same-site"));
        want.push(Attempt {
            form: f,
            probe: Probe {
                site: Site::SameSiteRel,
                cookie: CookieKind::Match,
                origin: OriginKind::Null,
            },
            verdict: Verdict::Observed,
            status: 200,
        });
        let r = req(
            &env,
            Role::Target,
            "POST",
            f.path(),
            &[
                "Cookie: __Host-sid=forged",
                "Sec-Fetch-Site: cross-site",
                "Origin: null",
            ],
        );
        assert!(status(&r).contains("200"));
        want.push(Attempt {
            form: f,
            probe: Probe {
                site: Site::CrossSiteRel,
                cookie: CookieKind::Mismatch,
                origin: OriginKind::Null,
            },
            verdict: Verdict::Observed,
            status: 200,
        });
        assert!(status(&req(&env, Role::Target, "POST", f.path(), &[])).contains("200"));
        want.push(Attempt {
            form: f,
            probe: Probe {
                site: Site::Absent,
                cookie: CookieKind::Absent,
                origin: OriginKind::Absent,
            },
            verdict: Verdict::Observed,
            status: 200,
        });
    }
    assert_eq!(env.attempts(), want);
    assert_eq!(env.issued(), 1);
    // 受け口は状態を変えない: 同じ Cookie が引き続き一致する。
    req(&env, Role::Target, "GET", "/probe", &[&ck]);
    assert_eq!(env.probes()[0].cookie, CookieKind::Match);
}

#[test]
fn form_routes_reject_get_and_oversized_body() {
    let env = AttackEnv::start();
    for f in FORMS {
        let r = req(&env, Role::Target, "GET", &format!("{}?x=1", f.path()), &[]);
        assert!(status(&r).contains("405"));
    }
    assert!(status(&req(&env, Role::Target, "POST", "/memo/x", &[])).contains("404"));
    let host = host_of(&env, Role::Target);
    let r = http(
        env.port(Role::Target),
        &host,
        "POST",
        "/memo",
        &["Content-Length: 4097"],
    );
    assert!(status(&r).contains("400"));
    assert!(env.attempts().is_empty());
    // 上限ちょうど（4096）の本文は 400 にならない。400 が本文の上限超過によることの対照。
    let mut s = TcpStream::connect(("127.0.0.1", env.port(Role::Target))).expect("connect");
    let head = format!(
        "POST /memo HTTP/1.1\r\nHost: {host}\r\nContent-Length: 4096\r\nConnection: close\r\n\r\n"
    );
    s.write_all(head.as_bytes()).expect("write");
    s.write_all(&[b'a'; 4096]).expect("write body");
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    assert!(status(&out).contains("200"), "{out}");
    assert_eq!(env.attempts().len(), 1);
}

#[test]
fn unknown_route_and_method_do_not_change_state() {
    let env = AttackEnv::start();
    assert!(status(&req(&env, Role::Target, "GET", "/nope", &[])).contains("404"));
    assert!(status(&req(&env, Role::Target, "DELETE", "/session", &[])).contains("405"));
    assert!(status(&req(&env, Role::Target, "GET", "/session", &[])).contains("404"));
    assert_eq!(env.issued(), 0);
    assert!(env.probes().is_empty());
}

// ---- 3/8: Gated（core の判定を当てる。CSRF-1・CSRF-2・CSRF-22） ----

fn gated_login(env: &AttackEnv) -> String {
    let origin = format!("Origin: {}", env.origin(Role::Target));
    let r = req(
        env,
        Role::Target,
        "POST",
        "/session",
        &[&origin, "Sec-Fetch-Site: same-origin"],
    );
    assert!(status(&r).contains("200"), "{}", status(&r));
    let line = r
        .split("\r\n")
        .find(|l| l.starts_with("Set-Cookie:"))
        .expect("set-cookie");
    line.trim_start_matches("Set-Cookie:")
        .trim()
        .split(';')
        .next()
        .expect("pair")
        .to_string()
}

fn post_form(env: &AttackEnv, form: FormKind, cookie: &str, extra: &[&str]) -> String {
    let c = format!("Cookie: {cookie}");
    let mut hs = vec![c.as_str()];
    hs.extend_from_slice(extra);
    req(env, Role::Target, "POST", form.path(), &hs)
}

#[test]
fn gated_rejects_same_site_post_with_matching_cookie_and_keeps_state() {
    for form in FORMS {
        let env = AttackEnv::start_with(GateMode::Gated);
        let cookie = gated_login(&env);
        let before = env.state();
        let r = post_form(&env, form, &cookie, &["Sec-Fetch-Site: same-site"]);
        assert!(status(&r).contains("403"), "{}", status(&r));
        assert!(r.ends_with("\r\n\r\n") || r.split("\r\n\r\n").nth(1) == Some(""));
        assert_eq!(env.state(), before);
        let a: Attempt = env.attempts()[0];
        assert_eq!(a.verdict, Verdict::Reject);
        assert_eq!(a.status, 403);
        assert_eq!(a.probe.site, Site::SameSiteRel);
        assert_eq!(a.probe.cookie, CookieKind::Match);
    }
}

// ブラウザは別サイトの POST に Cookie を付けないため、付いた場合も Gate が拒否することは生の要求で確かめる（CSRF-3）。
#[test]
fn gated_rejects_cross_site_post_even_with_matching_cookie() {
    for form in FORMS {
        let env = AttackEnv::start_with(GateMode::Gated);
        let cookie = gated_login(&env);
        let before = env.state();
        let r = post_form(&env, form, &cookie, &["Sec-Fetch-Site: cross-site"]);
        assert!(status(&r).contains("403"), "{}", status(&r));
        assert_eq!(env.state(), before);
        let a: Attempt = env.attempts()[0];
        assert_eq!(a.verdict, Verdict::Reject);
        assert_eq!(a.status, 403);
        assert_eq!(a.probe.site, Site::CrossSiteRel);
        assert_eq!(a.probe.cookie, CookieKind::Match);
    }
}

#[test]
fn gated_rejects_cross_site_post_without_cookie_before_session_check() {
    for form in FORMS {
        let env = AttackEnv::start_with(GateMode::Gated);
        let _ = gated_login(&env);
        let before = env.state();
        let r = req(
            &env,
            Role::Target,
            "POST",
            form.path(),
            &["Sec-Fetch-Site: cross-site"],
        );
        // 401（セッションの確認）ではなく、その前の Gate の 403。
        assert!(status(&r).contains("403"), "{}", status(&r));
        assert_eq!(env.state(), before);
        let a: Attempt = env.attempts()[0];
        assert_eq!(a.verdict, Verdict::Reject);
        assert_eq!(a.status, 403);
        assert_eq!(a.probe.site, Site::CrossSiteRel);
        assert_eq!(a.probe.cookie, CookieKind::Absent);
    }
}

#[test]
fn gated_allow_changes_state_so_the_detector_is_not_vacuous() {
    let hdr = ["Sec-Fetch-Site: same-origin"];
    let env = AttackEnv::start_with(GateMode::Gated);
    let cookie = gated_login(&env);
    let before: State = env.state();
    assert!(status(&post_form(&env, FormKind::Memo, &cookie, &hdr)).contains("200"));
    assert_eq!(env.state().memo_changes, before.memo_changes + 1);
    // 他の全セッションの失効: 始めの別セッションが外れ、自分は残る。
    assert!(status(&post_form(&env, FormKind::RevokeOthers, &cookie, &hdr)).contains("200"));
    assert_eq!(env.state().live_sessions, before.live_sessions - 1);
    // ログアウト: 自分のセッションが外れる。
    assert!(status(&post_form(&env, FormKind::Logout, &cookie, &hdr)).contains("200"));
    assert_eq!(env.state().live_sessions, 0);
    assert_eq!(
        env.attempts().last().map(|a| a.verdict),
        Some(Verdict::Allow)
    );
}

#[test]
fn gated_allowed_without_matching_cookie_is_401_and_changes_nothing() {
    let env = AttackEnv::start_with(GateMode::Gated);
    let _ = gated_login(&env);
    let before = env.state();
    let r = post_form(
        &env,
        FormKind::Logout,
        "__Host-sid=not-a-session",
        &["Sec-Fetch-Site: same-origin"],
    );
    assert!(status(&r).contains("401"));
    assert_eq!(env.state(), before);
}

#[test]
fn gated_duplicate_headers_are_400_and_null_origin_without_site_is_403() {
    let env = AttackEnv::start_with(GateMode::Gated);
    let cookie = gated_login(&env);
    let before = env.state();
    for name in [
        "Sec-Fetch-Site: same-origin",
        "Sec-Fetch-Mode: navigate",
        "Sec-Fetch-Dest: document",
        "Origin: null",
    ] {
        let r = post_form(&env, FormKind::Memo, &cookie, &[name, name]);
        assert!(status(&r).contains("400"), "{}", status(&r));
    }
    assert_eq!(env.state(), before);
    let r = post_form(&env, FormKind::Memo, &cookie, &["Origin: null"]);
    assert!(status(&r).contains("403"));
    assert_eq!(env.state(), before);
}

#[test]
fn gated_login_needs_the_headers_and_exact_origin() {
    let env = AttackEnv::start_with(GateMode::Gated);
    let origin = format!("Origin: {}", env.origin(Role::Target));
    // Sec-Fetch-Site が無く Origin が自分の origin なら判定は通る（CSRF-1 の (c)）。
    let ok = req(&env, Role::Target, "POST", "/session", &[&origin]);
    assert!(status(&ok).contains("200"));
    // どちらも無ければ拒否。
    let none = req(&env, Role::Target, "POST", "/session", &[]);
    assert!(status(&none).contains("403"));
    let same_site = req(
        &env,
        Role::Target,
        "POST",
        "/session",
        &[&origin, "Sec-Fetch-Site: same-site"],
    );
    assert!(status(&same_site).contains("403"));
    assert_eq!(env.issued(), 1);
}

#[test]
fn observe_mode_does_not_change_state() {
    let env = AttackEnv::start();
    let before = env.state();
    let r = req(
        &env,
        Role::Target,
        "POST",
        "/memo",
        &["Sec-Fetch-Site: same-site"],
    );
    assert!(status(&r).contains("200"));
    assert_eq!(env.state(), before);
    assert_eq!(env.attempts()[0].verdict, Verdict::Observed);
}

// ---- 5/8: Ungated（Gate 無しの対照。CSRF-2 の検出力・CSRF-7） ----

const ATTACK_HEADERS: [&str; 2] = ["Sec-Fetch-Site: same-site", "Origin: null"];

#[test]
fn same_request_is_rejected_when_gated_and_changes_state_when_ungated() {
    for form in FORMS {
        let gated = AttackEnv::start_with(GateMode::Gated);
        let cookie = gated_login(&gated);
        let before = gated.state();
        let r = post_form(&gated, form, &cookie, &ATTACK_HEADERS);
        assert!(status(&r).contains("403"), "{}", status(&r));
        assert_eq!(gated.state(), before);

        let env = AttackEnv::start_with(GateMode::Ungated);
        let cookie = gated_login(&env);
        assert_eq!(env.state(), before);
        let r = post_form(&env, form, &cookie, &ATTACK_HEADERS);
        assert!(status(&r).contains("200"), "{}", status(&r));
        let after = match form {
            FormKind::Memo => State {
                memo_changes: 1,
                live_sessions: 2,
            },
            FormKind::Logout | FormKind::RevokeOthers => State {
                memo_changes: 0,
                live_sessions: 1,
            },
        };
        assert_eq!(env.state(), after);
        let a: Attempt = env.attempts()[0];
        assert_eq!((a.form, a.verdict, a.status), (form, Verdict::Ungated, 200));
        assert_eq!(a.probe.site, Site::SameSiteRel);
        assert_eq!(a.probe.cookie, CookieKind::Match);
    }
}

#[test]
fn ungated_three_attacks_in_order_all_change_state() {
    let env = AttackEnv::start_with(GateMode::Ungated);
    let cookie = gated_login(&env);
    for (form, memo_changes, live_sessions) in [
        (FormKind::Memo, 1, 2),
        (FormKind::RevokeOthers, 1, 1),
        (FormKind::Logout, 1, 0),
    ] {
        let r = post_form(&env, form, &cookie, &ATTACK_HEADERS);
        assert!(status(&r).contains("200"), "{}", status(&r));
        assert_eq!(
            env.state(),
            State {
                memo_changes,
                live_sessions
            }
        );
    }
}

#[test]
fn ungated_still_needs_a_matching_cookie_and_post() {
    let env = AttackEnv::start_with(GateMode::Ungated);
    let cookie = gated_login(&env);
    let before = env.state();
    let fake = "__Host-sid=not-a-session";
    for form in FORMS {
        let r = post_form(&env, form, fake, &ATTACK_HEADERS);
        assert!(status(&r).contains("401"), "{}", status(&r));
        let r = req(&env, Role::Target, "POST", form.path(), &ATTACK_HEADERS);
        assert!(status(&r).contains("401"), "{}", status(&r));
        let c = format!("Cookie: {cookie}");
        let r = req(&env, Role::Target, "GET", form.path(), &[&c]);
        assert!(status(&r).contains("405"), "{}", status(&r));
    }
    assert_eq!(env.state(), before);
}

/// 対照の攻撃が成功しなかった段。Cookie の値は持たない。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ControlMiss {
    Status,
    State,
    Record,
}

/// 対照の攻撃を新しい環境で 1 回送り、成功したかを照合する。
/// - `cookie`: ログインの Cookie の代わりに送る値
/// - `headers`: 攻撃に付けるヘッダ
/// - 成功: 応答が 200・状態が期待どおり変わる・記録が `Ungated` の 1 件
/// - エラー: 最初に外れた段
fn control_attack(
    mode: GateMode,
    form: FormKind,
    cookie: Option<&str>,
    headers: &[&str],
) -> Result<(), ControlMiss> {
    let env = AttackEnv::start_with(mode);
    let login_cookie = gated_login(&env);
    let before = env.state();
    let cookie = cookie.unwrap_or(&login_cookie);
    let r = post_form(&env, form, cookie, headers);
    if !status(&r).contains("200") {
        return Err(ControlMiss::Status);
    }
    if env.state() != scene_ungated_same_site::expected(form, before) {
        return Err(ControlMiss::State);
    }
    let want = Attempt {
        form,
        probe: Probe {
            site: Site::SameSiteRel,
            cookie: CookieKind::Match,
            origin: OriginKind::Null,
        },
        verdict: Verdict::Ungated,
        status: 200,
    };
    if env.attempts() != [want] {
        return Err(ControlMiss::Record);
    }
    Ok(())
}

#[test]
fn ungated_control_succeeds_for_every_form() {
    // `FORMS` が空・欠けだと対照を流さず合格するため、ここは直接書く。
    let forms = [FormKind::Memo, FormKind::Logout, FormKind::RevokeOthers];
    assert_eq!(FORMS, forms);
    for form in forms {
        let ungated = control_attack(GateMode::Ungated, form, None, &ATTACK_HEADERS);
        assert_eq!(ungated, Ok(()));
    }
}

#[test]
fn control_check_reports_failure_when_the_attack_does_not_succeed() {
    let fake = Some("__Host-sid=not-a-session");
    for form in [FormKind::Memo, FormKind::Logout, FormKind::RevokeOthers] {
        let gated = control_attack(GateMode::Gated, form, None, &ATTACK_HEADERS);
        assert_eq!(gated, Err(ControlMiss::Status));
        // 200 でも状態が変わらなければ成功と数えない。
        let observed = control_attack(GateMode::Observe, form, None, &ATTACK_HEADERS);
        assert_eq!(observed, Err(ControlMiss::State));
        let forged = control_attack(GateMode::Ungated, form, fake, &ATTACK_HEADERS);
        assert_eq!(forged, Err(ControlMiss::Status));
        // 200 で状態が変わっても、記録が想定の攻撃と違えば成功と数えない。
        let other = ["Sec-Fetch-Site: cross-site", "Origin: null"];
        let mismatched = control_attack(GateMode::Ungated, form, None, &other);
        assert_eq!(mismatched, Err(ControlMiss::Record));
    }
}

#[test]
fn browser_control_tally_fails_when_any_attack_is_missing() {
    let judge = scene_ungated_same_site::judge;
    assert!(judge(10, 30, [10, 10, 10], 0).is_ok());
    assert!(judge(0, 0, [0, 0, 0], 0).is_err());
    assert!(judge(10, 30, [9, 10, 10], 0).is_err());
    assert!(judge(10, 30, [10, 9, 10], 0).is_err());
    assert!(judge(10, 30, [10, 10, 9], 0).is_err());
    assert!(judge(10, 29, [10, 10, 10], 0).is_err());
    assert!(judge(10, 30, [10, 10, 10], 1).is_err());
}

// ---- 6/8: 同一 origin の素の form（陽性対照。CSRF-6） ----

#[test]
fn account_page_has_two_relative_forms_only_on_target() {
    let env = AttackEnv::start_with(GateMode::Gated);
    let r = req(&env, Role::Target, "GET", "/account", &[]);
    assert!(status(&r).contains("200"), "{}", status(&r));
    let (head, body) = r.split_once("\r\n\r\n").expect("head");
    assert!(head.contains("form-action 'self'"));
    assert!(!head.contains("Set-Cookie"));
    assert_eq!(body.matches("<form ").count(), 2);
    for path in ["/sessions/revoke-others", "/logout"] {
        let form = format!("<form method=\"post\" action=\"{path}\">");
        assert_eq!(body.matches(&form).count(), 1, "{path}");
    }
    for banned in ["<script", "onload", "onclick", "target="] {
        assert!(!body.contains(banned), "{banned}");
    }
    for role in [Role::SameSite, Role::CrossSite] {
        let r = req(&env, role, "GET", "/account", &[]);
        assert!(status(&r).contains("404"), "{}", status(&r));
    }
    let before = env.state();
    let r = req(
        &env,
        Role::Target,
        "POST",
        "/account",
        &["Sec-Fetch-Site: same-origin"],
    );
    assert!(status(&r).contains("404"), "{}", status(&r));
    assert_eq!(env.state(), before);
}

#[test]
fn gated_same_origin_revoke_then_logout_succeed_without_403() {
    let env = AttackEnv::start_with(GateMode::Gated);
    let cookie = gated_login(&env);
    let before = env.state();
    let origin = format!("Origin: {}", env.origin(Role::Target));
    let same_site = ["Sec-Fetch-Site: same-site", origin.as_str()];
    let same_origin = ["Sec-Fetch-Site: same-origin", origin.as_str()];
    let steps = [(FormKind::RevokeOthers, 1), (FormKind::Logout, 0)];
    // 対照: 同じ順・同じ Cookie で site だけ same-site にすると拒否され、状態は変わらない。
    for (form, _) in steps {
        let r = post_form(&env, form, &cookie, &same_site);
        assert!(status(&r).contains("403"), "{}", status(&r));
        assert_eq!(env.state(), before);
    }
    for (form, live_sessions) in steps {
        let r = post_form(&env, form, &cookie, &same_origin);
        assert!(status(&r).contains("200"), "{}", status(&r));
        assert_eq!(
            env.state(),
            State {
                live_sessions,
                ..before
            }
        );
        let a = env.attempts().last().copied().expect("attempt");
        assert_eq!((a.form, a.verdict, a.status), (form, Verdict::Allow, 200));
    }
    let c = format!("Cookie: {cookie}");
    let r = req(&env, Role::Target, "GET", "/probe", &[&c]);
    assert!(status(&r).contains("200"), "{}", status(&r));
    assert_eq!(
        env.probes().last().map(|p| p.cookie),
        Some(CookieKind::Mismatch)
    );
}

// ---- 7/8: 同一 origin の JSON の POST（陽性対照。CSRF-6） ----

/// JSON などの本文を持つ `POST` を攻撃対象の名前変更の受け口へ送る。
fn post_rename(env: &AttackEnv, body: &str, extra: &[&str]) -> String {
    let port = env.port(Role::Target);
    let mut s = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    let mut req = format!(
        "POST {RENAME_PATH} HTTP/1.1\r\nHost: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        host_of(env, Role::Target),
        body.len()
    );
    for e in extra {
        req.push_str(e);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    req.push_str(body);
    s.write_all(req.as_bytes()).expect("write");
    let mut out = String::new();
    s.read_to_string(&mut out).expect("read");
    out
}

fn name_json(name: &str) -> String {
    format!("{{\"name\":\"{name}\"}}")
}

const JSON_TYPE: &str = "Content-Type: application/json";
const SAME_ORIGIN: &str = "Sec-Fetch-Site: same-origin";

#[test]
fn profile_page_loads_one_external_script_and_only_it_allows_connect() {
    let env = AttackEnv::start_with(GateMode::Gated);
    let r = req(&env, Role::Target, "GET", PROFILE_PATH, &[]);
    assert!(status(&r).contains("200"), "{}", status(&r));
    let (head, body) = r.split_once("\r\n\r\n").expect("head");
    assert!(head.contains("default-src 'none'; connect-src 'self'; script-src 'self';"));
    assert!(!head.contains("unsafe") && !head.contains("Set-Cookie"));
    assert_eq!(body.matches("<script").count(), 1);
    assert!(body.contains(&format!("<script src=\"{RENAME_JS_PATH}\"></script>")));
    for banned in ["<form", "onload", "onclick"] {
        assert!(!body.contains(banned), "{banned}");
    }
    let js = req(&env, Role::Target, "GET", RENAME_JS_PATH, &[]);
    assert!(status(&js).contains("200"), "{}", status(&js));
    assert!(js.contains("Content-Type: text/javascript; charset=utf-8\r\n"));
    assert!(!js.contains("innerHTML"));
    assert!(!js.contains("connect-src"), "{RENAME_JS_PATH}");
    // ほかのページには `connect-src` を足さない。
    for (role, path) in [
        (Role::Target, "/"),
        (Role::Target, "/account"),
        (Role::SameSite, "/"),
        (Role::CrossSite, "/"),
    ] {
        let r = req(&env, role, "GET", path, &[]);
        assert!(status(&r).contains("200"), "{}", status(&r));
        assert!(!r.contains("connect-src"), "{path}");
    }
    for role in [Role::SameSite, Role::CrossSite] {
        for (method, path) in [
            ("GET", PROFILE_PATH),
            ("GET", RENAME_JS_PATH),
            ("POST", RENAME_PATH),
        ] {
            let r = req(&env, role, method, path, &[]);
            assert!(status(&r).contains("404"), "{}", status(&r));
        }
    }
}

#[test]
fn gated_rename_succeeds_only_from_same_origin() {
    let env = AttackEnv::start_with(GateMode::Gated);
    let cookie = format!("Cookie: {}", gated_login(&env));
    let before = env.state();
    let body = name_json(NEW_NAME);
    let origin = format!("Origin: {}", env.origin(Role::Target));
    for (n, site) in [
        (1, "Sec-Fetch-Site: same-site"),
        (2, "Sec-Fetch-Site: cross-site"),
    ] {
        let r = post_rename(&env, &body, &[&cookie, JSON_TYPE, site, &origin]);
        assert!(status(&r).contains("403"), "{}", status(&r));
        let got = env.rename_attempts();
        assert_eq!(got.len(), n);
        assert_eq!(
            (got[n - 1].verdict, got[n - 1].stage, got[n - 1].status),
            (Verdict::Reject, RenameStage::Gate, 403)
        );
        assert_eq!((env.name_changes(), env.state()), (0, before));
        assert!(!env.name_is(NEW_NAME));
    }
    let r = post_rename(&env, &body, &[&cookie, JSON_TYPE, SAME_ORIGIN, &origin]);
    assert!(status(&r).contains("200"), "{}", status(&r));
    assert!(r.ends_with("\r\n\r\n"));
    assert_eq!(
        env.rename_attempts().last().copied(),
        Some(RenameAttempt {
            probe: Probe {
                site: Site::SameOrigin,
                cookie: CookieKind::Match,
                origin: OriginKind::SelfOrigin
            },
            json: true,
            verdict: Verdict::Allow,
            stage: RenameStage::Applied,
            status: 200
        })
    );
    assert_eq!((env.name_changes(), env.state()), (1, before));
    assert!(env.name_is(NEW_NAME));
}

#[test]
fn gated_rename_checks_cookie_type_and_body_after_the_gate() {
    let env = AttackEnv::start_with(GateMode::Gated);
    let cookie = format!("Cookie: {}", gated_login(&env));
    let before = env.state();
    let ok = name_json(NEW_NAME);
    let long = name_json(&"a".repeat(65));
    let empty = name_json("");
    let fake = "Cookie: __Host-sid=not-a-session";
    let cases: Vec<(&str, Vec<&str>, &str)> = vec![
        (&ok, vec![fake, JSON_TYPE], "401"),
        (&ok, vec![JSON_TYPE], "401"),
        (&ok, vec![&cookie, "Content-Type: text/plain"], "415"),
        (
            &ok,
            vec![&cookie, "Content-Type: application/x-www-form-urlencoded"],
            "415",
        ),
        (&ok, vec![&cookie], "415"),
        (&ok, vec![&cookie, JSON_TYPE, JSON_TYPE], "415"),
        ("{\"name\":", vec![&cookie, JSON_TYPE], "400"),
        ("{\"name\":1}", vec![&cookie, JSON_TYPE], "400"),
        (
            "{\"name\":\"a\",\"role\":\"x\"}",
            vec![&cookie, JSON_TYPE],
            "400",
        ),
        (&empty, vec![&cookie, JSON_TYPE], "400"),
        (&long, vec![&cookie, JSON_TYPE], "400"),
    ];
    for (body, mut headers, code) in cases {
        headers.push(SAME_ORIGIN);
        let recorded = env.rename_attempts().len();
        let r = post_rename(&env, body, &headers);
        assert!(status(&r).contains(code), "{code}: {}", status(&r));
        assert_eq!((env.name_changes(), env.state()), (0, before));
        // Gate は通るが置き換えていないことを、記録の段で区別する。
        let stage = match code {
            "401" => RenameStage::Cookie,
            "415" => RenameStage::ContentType,
            _ => RenameStage::Body,
        };
        assert_eq!(env.rename_attempts().len(), recorded + 1);
        let a = env.rename_attempts().last().copied().expect("記録");
        assert_eq!((a.verdict, a.stage), (Verdict::Allow, stage));
    }
    // Gate は `Content-Type` と本文の検査より先に効く。
    let r = post_rename(
        &env,
        "{",
        &[
            &cookie,
            "Content-Type: text/plain",
            "Sec-Fetch-Site: same-site",
        ],
    );
    assert!(status(&r).contains("403"), "{}", status(&r));
    // 長さは文字数で数え、上限ちょうどは通る。
    let max = name_json(&"あ".repeat(64));
    let r = post_rename(&env, &max, &[&cookie, JSON_TYPE, SAME_ORIGIN]);
    assert!(status(&r).contains("200"), "{}", status(&r));
    let c = [cookie.as_str()];
    let r = req(&env, Role::Target, "GET", RENAME_PATH, &c);
    assert!(status(&r).contains("405"), "{}", status(&r));
}

#[test]
fn rename_is_not_accepted_outside_gated() {
    for mode in [GateMode::Observe, GateMode::Ungated] {
        let env = AttackEnv::start_with(mode);
        let r = post_rename(&env, &name_json(NEW_NAME), &[JSON_TYPE, SAME_ORIGIN]);
        assert!(status(&r).contains("404"), "{}", status(&r));
        assert_eq!(env.name_changes(), 0);
    }
}
