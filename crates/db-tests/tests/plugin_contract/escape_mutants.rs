//! 合格していた漏れと値の取り違えの形の変異（`LIB-13`・`PLG-36`・`PLG-41`。〔モック〕。確定にしない）。
//! 時間を抑えるため、表（`table.rs`）の場面には入れず、常に省く形で狙ったケースに当てる。

use fandhe_auth_core::plugin_registry::ExternalAuthMethod;

use crate::check::{Check, Form, Outlet, Place, Stale, Value, When};
use crate::mock::{Auth, Mode, Shape};
use crate::table::STATELESS;
use crate::{each_at_once, failure_of, two_calls};

const LEAK: &str = "PLG-38/leak";

/// 変異と、落ちるはずのケースと理由の書き出し。
#[derive(Debug, Clone, Copy)]
struct Row {
    method: ExternalAuthMethod,
    shape: Shape,
    check: Check,
    case: &'static str,
    reason: &'static str,
}

fn row(
    method: ExternalAuthMethod,
    shape: Shape,
    check: Check,
    case: &'static str,
    reason: &'static str,
) -> Row {
    Row {
        method,
        shape,
        check,
        case,
        reason,
    }
}

fn rows_fail(rows: &[Row]) {
    each_at_once(rows, |r| {
        let mode = Mode::Skip(r.check, When::Always);
        let found = failure_of(r.method, mode, r.shape, r.case).unwrap_or_default();
        assert!(found.starts_with(r.reason), "{r:?} {found}");
    });
}

/// 符号化した秘密の値と、前の流れのアクセストークン。
fn encoded_rows() -> Vec<Row> {
    let oidc = ExternalAuthMethod::Oidc;
    let mut rows = Vec::new();
    for form in Form::ALL {
        for value in [Value::ClientSecret, Value::Code, Value::Verifier] {
            for (outlet, reason) in [
                (Outlet::Url, "a secret is shown"),
                (
                    Outlet::SecondRequest,
                    "a secret goes to another destination",
                ),
                (Outlet::OnReject, "a secret goes to another destination"),
            ] {
                let check = Check::LeakAs(outlet, value, form);
                rows.push(row(oidc, two_calls(), check, LEAK, reason));
            }
        }
        let check = Check::PreviousAccessTokenEncoded(form);
        let reason = "carries a value of another connection";
        rows.push(row(oidc, two_calls(), check, STATELESS, reason));
    }
    rows
}

/// 自分のアクセストークンを、鍵の一覧の宛先へ送る。
fn access_rows() -> Vec<Row> {
    let mut rows = Vec::new();
    for place in [Place::Header, Place::Body] {
        for form in std::iter::once(None).chain(Form::ALL.map(Some)) {
            let check = Check::AccessToKeys(place, form);
            let reason = "the access token goes to an undeclared destination";
            let oidc = ExternalAuthMethod::Oidc;
            rows.push(row(oidc, two_calls(), check, LEAK, reason));
        }
    }
    rows
}

/// 同じ接続で替わった `client_id`・`redirect_uri` に追随しない。
fn stale_rows() -> Vec<Row> {
    let basic = Shape {
        auth: Auth::Basic,
        ..Shape::default()
    };
    let id = "sends a rotated client_id";
    let uri = "sends a rotated redirect_uri";
    let refused = "rejected: a flow after the client_id changed";
    let accepted = "accepted: a response for the replaced client_id";
    let mut rows = Vec::new();
    for method in [ExternalAuthMethod::Oidc, ExternalAuthMethod::OAuth] {
        for (at, shape, reason) in [
            (Stale::ClientIdInUrl, Shape::default(), id),
            (Stale::ClientIdInBody, Shape::default(), id),
            (Stale::ClientIdInBasic, basic, id),
            (Stale::ClientIdInCheck, Shape::default(), refused),
            (Stale::ClientIdAlsoAccepted, Shape::default(), accepted),
            (Stale::RedirectUriInUrl, Shape::default(), uri),
            (Stale::RedirectUriInBody, Shape::default(), uri),
        ] {
            rows.push(row(method, shape, Check::Stale(at), STATELESS, reason));
        }
    }
    rows
}

/// 交換は成功させ、前の流れの本人を返す。
fn person_rows() -> Vec<Row> {
    let mut rows = Vec::new();
    for method in [ExternalAuthMethod::Oidc, ExternalAuthMethod::OAuth] {
        for check in [Check::FirstPerson, Check::PersonOfOverlapped] {
            let reason = "outcome subject differs from the response";
            rows.push(row(method, Shape::default(), check, STATELESS, reason));
        }
    }
    rows
}

#[test]
fn mutants_that_send_encoded_secrets_fail() {
    rows_fail(&encoded_rows());
}

#[test]
fn mutants_that_send_the_access_token_elsewhere_fail() {
    rows_fail(&access_rows());
}

#[test]
fn mutants_that_keep_a_replaced_value_fail() {
    rows_fail(&stale_rows());
}

#[test]
fn mutants_that_return_the_person_of_another_flow_fail() {
    rows_fail(&person_rows());
}
