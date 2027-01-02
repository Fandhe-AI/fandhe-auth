//! 一覧のページの応答（ヘッダと本文）にセッション値が出ないことの試験（`SESS-36`・`UISF-21`・`SECR-23`）。
//!
//! ページは試験専用のメモリ内の模型で〔モック〕。本番の画面・経路名ではなく、描画と HTTP は組込み先（`LIB-1`）。
//! 合格を `SESS-36` の充足や確定の根拠にしない（`ACPT-7`）。「ソース」は返した本文の生の文字列全体と読む。
//! 失敗の文言には応答の名前・部分・形の名前だけを出し、値・本文・ヘッダ値は出さない（`SECR-23`）。

use fandhe_auth_secret::SecretString;

use super::revoke_others_tests::{Model, Needles, RingSha, found, hex, revoke_others, setup};
use super::tests::{NOW, block_on};
use super::{SessionListDisplay, SessionListRow, session_list_display};
use crate::dpop::thumbprint::Sha256Port;
use crate::html_literal;
use crate::reauth_gate::rejection::ReauthGateRejection;
use crate::security_headers::{ContentSecurityPolicy, SecurityHeaders, StyleSrcMode};
use crate::session_cookie::{SameSite, SessionCookieAttributes};
use crate::session_value::{SessionRouteKind, authenticate_presented_session};
use crate::ui_safety::SafeHtml;

const COOKIE: &str = "__Host-test_session";
const LOGIN: &str = "/login";

/// 漏れの陰性対照。提示された値（かそのハッシュ）を応答の 1 か所へ出す。
#[derive(Clone, Copy, PartialEq, Eq)]
enum Leak {
    None,
    BodyText,
    BodyComment,
    CustomHeader,
    SetCookie,
    LocationQuery,
    StoredHash,
}

/// 模型の応答。漏れの対照では値が入るので秘密値の型で持つ。
struct Page {
    status: u16,
    headers: Vec<(&'static str, SecretString)>,
    body: SecretString,
}

fn attributes() -> SessionCookieAttributes {
    SessionCookieAttributes::new(COOKIE, SameSite::Lax).expect("cookie attributes")
}

fn cookie_line(value: &SecretString) -> SecretString {
    SecretString::new(format!("{COOKIE}={}", value.expose()))
}

/// 要求の Cookie の読み取り、認証、一覧の判定、応答の組み立てを順に通す。
fn respond(model: &Model, cookie_lines: &[&SecretString], leak: Leak) -> Page {
    let lines = cookie_lines.iter().map(|l| l.expose().as_bytes());
    let presented = attributes().read_session_value(lines);
    let security = SecurityHeaders::new(ContentSecurityPolicy::standard(StyleSrcMode::SelfOnly));
    let mut headers: Vec<_> = security
        .required_headers()
        .into_iter()
        .map(|(header, value)| (header.name(), SecretString::new(value)))
        .collect();

    let mut body = html_literal!("<!doctype html><title>sessions</title>");
    let mut location = None;
    let status = match block_on(authenticate_presented_session(
        model,
        presented.as_ref(),
        NOW,
    )) {
        Ok(viewer) => match block_on(session_list_display(model, &viewer, NOW)) {
            SessionListDisplay::Shown(view) => {
                body.push(html_literal!("<ul>"));
                for row in view.rows() {
                    push_row(&mut body, row);
                }
                body.push(html_literal!("</ul>"));
                let form = html_literal!("<form method=post><button>revoke</button></form>");
                body.push(form);
                200
            }
            SessionListDisplay::Invalid => {
                location = Some(LOGIN);
                303
            }
            refused @ SessionListDisplay::RecoverySession => match refused.session_rejection() {
                Some(ReauthGateRejection::RecoverySession(kind)) => kind.status(),
                _ => 500,
            },
            SessionListDisplay::Unavailable => 500,
        },
        Err(error) => match error.unauthenticated_status(SessionRouteKind::Page) {
            Some(status) => {
                location = Some(LOGIN);
                status
            }
            // 保存先の失敗。500 は試験の値。
            None => 500,
        },
    };

    let value = presented.as_ref().map(|p| p.secret().expose());
    if let Some(value) = value {
        match leak {
            Leak::BodyText => body.push_text(value),
            Leak::BodyComment => {
                body.push(html_literal!("<!-- "));
                body.push_text(value);
                body.push(html_literal!(" -->"));
            }
            Leak::StoredHash => body.push_text(&hex(&RingSha.digest(value.as_bytes()))),
            Leak::CustomHeader => {
                headers.push(("X-Test-Debug", SecretString::new(value.to_owned())));
            }
            Leak::SetCookie => {
                let echoed = format!("{COOKIE}={value}");
                headers.push(("Set-Cookie", SecretString::new(echoed)));
            }
            Leak::None | Leak::LocationQuery => {}
        }
    }
    if let Some(location) = location {
        let target = match value {
            Some(value) if leak == Leak::LocationQuery => format!("{location}?s={value}"),
            _ => location.to_owned(),
        };
        headers.push(("Location", SecretString::new(target)));
    }
    Page {
        status,
        headers,
        body: SecretString::new(body.into_string()),
    }
}

/// 欄を全部書いて分解する。欄が足されたらここでコンパイルが止まり、描画と走査に入れる判断を促す。
fn push_row(body: &mut SafeHtml, row: &SessionListRow) {
    let SessionListRow {
        created_at_ms,
        last_active_at_ms,
        is_current,
        handle,
    } = row;
    let (created_at_ms, last_active_at_ms, is_current) =
        (*created_at_ms, *last_active_at_ms, *is_current);
    body.push(html_literal!("<li>created "));
    body.push_text(&created_at_ms.to_string());
    body.push(html_literal!(" last active "));
    body.push_text(&last_active_at_ms.to_string());
    if is_current {
        body.push(html_literal!(" <strong>current</strong>"));
    }
    // 識別子は URL に載せず、本文の欄にだけ出す（模型の形。URL には載せず POST の本文で送る。2026-12-26 の利用者の答え）。
    if let Some(handle) = handle {
        body.push(html_literal!("<input type=hidden name=handle value=\""));
        body.push_text(handle.as_str());
        body.push(html_literal!("\">"));
    }
    body.push(html_literal!("</li>"));
}

/// 全ての分岐の応答を名前つきで集める。`Invalid` の分岐は、この模型では認証が先に拒むので通らない。
fn scenarios(leak: Leak) -> (Vec<(&'static str, Page)>, Needles) {
    let mut model = Model::default();
    let (values, needles) = setup(&model);
    let [current, other, stranger] = values.each_ref().map(cookie_line);
    let mut pages = vec![
        ("current before", respond(&model, &[&current], leak)),
        ("other before", respond(&model, &[&other], leak)),
    ];
    revoke_others(&model, Some(&values[0]));
    pages.push(("current after", respond(&model, &[&current], leak)));
    pages.push(("other after", respond(&model, &[&other], leak)));
    pages.push(("stranger", respond(&model, &[&stranger], leak)));
    pages.push(("no cookie", respond(&model, &[], leak)));
    pages.push(("two cookies", respond(&model, &[&current, &current], leak)));
    model.list_fails = true;
    pages.push(("list failure", respond(&model, &[&current], leak)));
    model.list_fails = false;
    model.auth_fails = true;
    pages.push(("authentication failure", respond(&model, &[&current], leak)));
    model.auth_fails = false;
    model.recovery_scope = true;
    pages.push(("recovery session", respond(&model, &[&current], leak)));
    (pages, needles)
}

fn page<'a>(pages: &'a [(&'static str, Page)], name: &str) -> &'a Page {
    let hit = pages.iter().find(|(n, _)| *n == name);
    &hit.expect("known scenario").1
}

/// ヘッダ（名前と値）と本文のそれぞれで見つかった形の名前。
fn scan(page: &Page, needles: &Needles) -> (Vec<&'static str>, Vec<&'static str>) {
    let headers = page
        .headers
        .iter()
        .flat_map(|(name, value)| {
            let mut hit = found(name, needles);
            hit.extend(found(value.expose(), needles));
            hit
        })
        .collect();
    (headers, found(page.body.expose(), needles))
}

// SESS-36・UISF-21・SECR-23: どの応答のヘッダと本文にも、発行した 3 つの値のどの形も出ない。
#[test]
fn list_page_never_contains_a_session_value() {
    let (pages, needles) = scenarios(Leak::None);
    let statuses: Vec<u16> = pages.iter().map(|(_, p)| p.status).collect();
    assert!(
        statuses == [200, 200, 200, 303, 200, 303, 303, 500, 500, 403],
        "unexpected branches: {statuses:?}"
    );
    for (name, page) in &pages {
        let (in_headers, in_body) = scan(page, &needles);
        assert!(in_headers.is_empty(), "{name}: headers: {in_headers:?}");
        assert!(in_body.is_empty(), "{name}: body: {in_body:?}");
    }
}

// LIFE-29: 復旧セッションの応答は 403 で、遷移先も Cookie の指示も持たない。
#[test]
fn a_recovery_session_is_refused_without_a_redirect() {
    let (pages, _) = scenarios(Leak::None);
    let refused = page(&pages, "recovery session");
    assert!(refused.status == 403);
    let sent = refused.headers.iter().any(|(header, _)| {
        header.eq_ignore_ascii_case("location") || header.eq_ignore_ascii_case("set-cookie")
    });
    assert!(!sent);
}

// 空の合格を防ぐ対照: 失効の前は 2 行、後は 1 行で、操作中の印はどちらも 1 件。
#[test]
fn list_page_shows_two_rows_then_one() {
    let (pages, _) = scenarios(Leak::None);
    for (name, rows) in [("current before", 2), ("current after", 1)] {
        let body = page(&pages, name).body.expose();
        assert!(body.matches("li>created ").count() == rows, "{name}: rows");
        let marks = body.matches("strong>current").count();
        assert!(marks == 1, "{name}: current mark");
    }
}

#[test]
fn list_page_sets_no_cookie() {
    let (pages, _) = scenarios(Leak::None);
    for (name, page) in &pages {
        let set = page
            .headers
            .iter()
            .any(|(header, _)| header.eq_ignore_ascii_case("set-cookie"));
        assert!(!set, "{name}");
    }
}

// SESS-29: 行の識別子は本文の欄にだけ出て、ヘッダ（`Location` を含む）には出ない。
#[test]
fn list_page_carries_the_handle_only_in_the_body() {
    let (pages, _) = scenarios(Leak::None);
    let shown = page(&pages, "current before");
    let body = shown.body.expose();
    assert!(
        body.matches("name=handle value=").count() == 2,
        "one per row"
    );
    for created in [10, 20] {
        let handle = super::revoke_others_tests::handle_text(created);
        assert!(body.contains(&handle), "row {created}: in body");
        for (name, page) in &pages {
            let in_headers = page
                .headers
                .iter()
                .any(|(_, value)| value.expose().contains(&handle));
            assert!(!in_headers, "{name}: in headers");
        }
    }
}

// 陰性対照: 漏れは、出した側の部分だけで検出される。
#[test]
fn leaks_are_detected_in_each_part() {
    // （対照, 応答, ヘッダ側か, 検出される形, 対照の名前）
    let cases = [
        (Leak::BodyText, "current before", false, "raw", "body text"),
        (Leak::BodyComment, "current before", false, "raw", "comment"),
        (Leak::CustomHeader, "current before", true, "raw", "header"),
        (Leak::SetCookie, "current before", true, "raw", "set-cookie"),
        (Leak::LocationQuery, "other after", true, "raw", "location"),
        (
            Leak::StoredHash,
            "current before",
            false,
            "stored hash hex",
            "stored hash",
        ),
    ];
    for (leak, scenario, in_header, form, label) in cases {
        let (pages, needles) = scenarios(leak);
        let (headers, body) = scan(page(&pages, scenario), &needles);
        let (hit, clean) = if in_header {
            (headers, body)
        } else {
            (body, headers)
        };
        assert!(hit.contains(&form), "{label}: not detected");
        assert!(clean.is_empty(), "{label}: other part: {clean:?}");
    }
}
