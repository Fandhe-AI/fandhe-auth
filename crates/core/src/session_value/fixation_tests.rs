//! 固定化の試験: 攻撃者が決めた値の Cookie を付けたまま完了しても、その値は使えない（`SESS-11`・`SESS-10`）。
//! 要求の行の読み取りから発行、次の要求の読み取りまでをつなぐ。値は実行時に作る。
//! 保存先と要求の行は〔モック〕で、合格を充足や確定の根拠にしない（`ACPT-7`）。

use fandhe_auth_secret::SecretString;

use super::SessionAuthError;
use super::completion_tests::{Model, authenticated_at, grant_standard, person};
use super::rejection_tests::{Sent, Tally, finish, prepare};
use crate::session_cookie::{SameSite, SessionCookieAttributes};

/// 完了の時刻と、その後の時刻。
const DONE: i64 = 100;
const LATER: i64 = 9_000;
/// 1 分類あたりの試行回数。
const TRIALS: u64 = 100;

/// 攻撃者が決められる値の分類。本人の旧い値は `rejection_tests` の範囲。
const ATTACKER_CHOSEN: [Sent; 5] = [
    Sent::UnregisteredShape,
    Sent::Arbitrary(1),
    Sent::Arbitrary(43),
    Sent::Arbitrary(200),
    Sent::AttackerSession,
];

/// 読み取った提示値と乱数の seed を受け、発行値を返す完了。
type Complete = fn(&Model, Option<&SecretString>, u64) -> SecretString;

/// 本人 1（被害者）の完了。
fn victim_completes(model: &Model, read: Option<&SecretString>, seed: u64) -> SecretString {
    finish(model, read, seed, 3, 1)
}

fn cookie() -> SessionCookieAttributes {
    SessionCookieAttributes::new("__Host-sid", SameSite::Lax).expect("valid cookie")
}

/// 要求の Cookie の 1 組。
fn pair(value: &SecretString) -> String {
    format!("{}={}", cookie().name(), value.expose())
}

/// 要求の行から認証 Cookie の値を読む。
fn read(lines: &[&str]) -> Option<SecretString> {
    cookie()
        .read_session_value(lines.iter().map(|l| l.as_bytes()))
        .map(|p| SecretString::new(p.secret().expose().to_owned()))
}

/// 発行値を `Set-Cookie` の値にし、ブラウザが次の要求で返す組を読み直す。
fn read_back(issued: &SecretString) -> SecretString {
    let header = cookie()
        .build(SecretString::new(issued.expose().to_owned()))
        .expect("cookie value")
        .into_secret();
    let next = header.expose().split(';').next().expect("first pair");
    read(&[next]).expect("readable")
}

/// 分類ごとの集計と、次の要求で読めた発行値。
fn tally(kind: Sent, make: fn() -> Model, complete: Complete) -> (Tally, Vec<SecretString>) {
    let mut t = Tally::default();
    let mut issued = Vec::new();
    for trial in 0..TRIALS {
        let model = make();
        let sent = prepare(&model, kind, trial);
        let presented = read(&[&pair(&sent)]);
        // 値が読み取りで落ちると、固定の試みを流していないことになる。
        assert!(
            presented
                .as_ref()
                .is_some_and(|v| v.expose() == sent.expose()),
            "{kind:?}: presented"
        );
        let current = read_back(&complete(&model, presented.as_ref(), trial * 4 + 3));

        let attacker = read(&[&pair(&sent)]).expect("readable");
        let results = [DONE, LATER].map(|at| authenticated_at(&model, &attacker, at));
        // どの本人として通っても成功と数える。
        t.sent_succeeded += u64::from(results.iter().any(Result::is_ok));
        t.other_refusals += u64::from(
            results
                .iter()
                .any(|r| matches!(r, Err(e) if *e != SessionAuthError::Invalid)),
        );
        t.current_succeeded += u64::from(
            [DONE, LATER]
                .iter()
                .all(|at| authenticated_at(&model, &current, *at) == Ok(person(1))),
        );
        t.issued_differs += u64::from(current.expose() != sent.expose());
        issued.push(current);
    }
    (t, issued)
}

fn all_distinct(values: &[SecretString]) -> bool {
    values
        .iter()
        .enumerate()
        .all(|(i, a)| values[i + 1..].iter().all(|b| a.expose() != b.expose()))
}

// SESS-11: 攻撃者の値は発行値にならず、認証の成功は 0 件。拒否は 1 種類（THRT-25）。
#[test]
fn a_login_with_an_attacker_cookie_never_adopts_the_value() {
    for kind in ATTACKER_CHOSEN {
        let (got, issued) = tally(kind, Model::default, victim_completes);
        let want = Tally {
            sent_succeeded: 0,
            current_succeeded: TRIALS,
            issued_differs: TRIALS,
            other_refusals: 0,
        };
        assert!(got == want, "{kind:?}: {got:?}");
        assert!(all_distinct(&issued), "{kind:?}: distinct");
    }
}

// 陰性対照: 提示値を行として採用する保存先。
#[test]
fn a_store_adopting_the_cookie_value_is_detected() {
    for kind in [Sent::UnregisteredShape, Sent::Arbitrary(43)] {
        let (got, _) = tally(kind, Model::adopting_presented, victim_completes);
        assert!(got.sent_succeeded == TRIALS, "{kind:?}: {got:?}");
    }
}

// 陰性対照: 提示されたセッションを失効させない保存先。
#[test]
fn a_store_keeping_the_attacker_session_is_detected() {
    let kind = Sent::AttackerSession;
    let (got, _) = tally(kind, Model::ignoring_revocation, victim_completes);
    assert!(got.sent_succeeded == TRIALS, "{kind:?}: {got:?}");
}

// 陰性対照: 提示値をそのまま発行値として返す完了。
#[test]
fn an_issuer_echoing_the_cookie_value_is_detected() {
    let echo: Complete = |model, read, seed| {
        victim_completes(model, read, seed);
        SecretString::new(read.expect("presented").expose().to_owned())
    };
    for kind in ATTACKER_CHOSEN {
        let (got, _) = tally(kind, Model::default, echo);
        assert!(got.issued_differs == 0, "{kind:?}: {got:?}");
    }
}

/// 2 本の組を、1 行と 2 行のそれぞれの並びにする。
fn layouts(attacker: &str, victim: &str) -> [Vec<String>; 4] {
    [
        vec![format!("{attacker}; {victim}")],
        vec![format!("{victim}; {attacker}")],
        vec![attacker.to_owned(), victim.to_owned()],
        vec![victim.to_owned(), attacker.to_owned()],
    ]
}

// SESS-4・SESS-11: 同名が 2 本の要求は「提示なし」の完了になり、どの値も採用しない。
// 旧い行が失効しないのは今の挙動の記録で、望ましい扱いは未決（決める人は利用者）。
#[test]
fn duplicate_cookies_complete_as_not_presented() {
    for kind in [Sent::UnregisteredShape, Sent::AttackerSession] {
        for layout in 0..4 {
            let model = Model::default();
            let old = finish(&model, None, 1, 1, 1);
            grant_standard(&model, &old, DONE);
            let sent = prepare(&model, kind, 1);

            let lines = &layouts(&pair(&sent), &pair(&old))[layout];
            let lines: Vec<&str> = lines.iter().map(String::as_str).collect();
            let presented = read(&lines);
            assert!(presented.is_none(), "{kind:?}/{layout}: not presented");

            let current = read_back(&victim_completes(&model, None, 7));
            for v in [&sent, &old] {
                assert!(current.expose() != v.expose(), "{kind:?}/{layout}: new");
            }
            assert!(
                authenticated_at(&model, &current, LATER) == Ok(person(1)),
                "{kind:?}/{layout}: current"
            );
            assert!(
                authenticated_at(&model, &old, LATER) == Ok(person(1)),
                "{kind:?}/{layout}: the old session stays"
            );
            let want = match kind {
                Sent::AttackerSession => Ok(person(2)),
                _ => Err(SessionAuthError::Invalid),
            };
            assert!(
                authenticated_at(&model, &sent, LATER) == want,
                "{kind:?}/{layout}: attacker value"
            );
        }
    }
}
