//! DGRT-1・2・3・22・30〜32: 成功と 3 種類の誤りの形の通しの試験（〔モック〕。TASK-411 8/8）。
//!
//! `DGRT-*` を確定にする根拠ではない（ACPT-7）。期限・間隔・コードの長さは `TASK-417` が宣言し
//! （`DGRT-21`）、ここでは試験用の仮の値を使う。要求が作られないことは `StartScoped` が得られない
//! 構造で見るため、`DeviceRequestStore` は使わない。誤りの応答のヘッダは `DGRT-39`（`TASK-419`）の担当。

use std::collections::BTreeSet;
use std::num::NonZeroU64;

use super::success::{START_SUCCESS_MEMBERS, StartSuccess};
use super::verification_uri::DeviceIssuer;
use super::*;
use crate::client_registry::unbound::load_registrations;
use crate::client_registry::{
    CommonLifetimeMax, FirstPartyRpLifetimeMax, LoadedRegistrations, RegistrationEntry,
    RegistrationValue as V, StatelessExceptionLifetimeMax,
};
use record::record_start_scope;

const FORM: Option<&str> = Some("application/x-www-form-urlencoded");
const ISSUER: &str = "https://issuer.example.test";
const ABSENT: AuthorizationHeader = AuthorizationHeader::Absent;

// SECR-26・27: 試験の秘密値も実行時に生成する。
fn random_code(prefix: &str) -> String {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut b = [0u8; 12];
    SystemRandom::new().fill(&mut b).unwrap();
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!("{prefix}{hex}")
}

fn t(s: &str) -> V {
    V::Text(s.to_owned())
}

fn l(items: &[&str]) -> V {
    V::TextList(items.iter().map(|s| (*s).to_owned()).collect())
}

fn entry(id: &str, ty: &str) -> RegistrationEntry {
    let mut items = vec![
        ("client_id", t(id)),
        ("client_name", t("n")),
        ("client_type", t(ty)),
        ("redirect_uris", l(&["https://x.example/cb"])),
        ("default_scopes", l(&["s:base"])),
        ("grantable_scopes", l(&["s:extra"])),
        ("token_lifetime_secs", V::Integer(11)),
        ("declared_max_lifetime_secs", V::Integer(22)),
        ("dpop_required", V::Flag(false)),
        ("first_party_rp", V::Flag(true)),
        ("stateless_verification_only", V::Flag(false)),
    ];
    if ty == "confidential" {
        items.push(("token_endpoint_auth_method", t("private_key_jwt")));
        items.push(("verification_keys", l(&["jwk"])));
    }
    RegistrationEntry::new(items.into_iter().map(|(n, v)| (n.to_owned(), v)).collect())
}

fn registrations() -> LoadedRegistrations {
    load_registrations(
        vec![entry("app-a", "public"), entry("conf-1", "confidential")],
        crate::provider_profile::ProviderProfile::Production,
        CommonLifetimeMax::new(u64::MAX),
        FirstPartyRpLifetimeMax::new(u64::MAX),
        StatelessExceptionLifetimeMax::new(u64::MAX),
    )
    .unwrap()
}

// 入口 → クライアント → scope の順に通す。
fn drive<'a>(
    ct: Option<&str>,
    body: &str,
    auth: AuthorizationHeader,
    regs: &'a LoadedRegistrations,
) -> Result<StartScoped<'a>, StartRejection> {
    let req = check_start_request(ct, body.as_bytes())?;
    let client = check_start_client(req, auth, regs)?;
    check_start_scope(client)
}

fn nz(n: u64) -> NonZeroU64 {
    NonZeroU64::new(n).unwrap()
}

fn success(scoped: &StartScoped<'_>) -> Option<StartSuccess> {
    StartSuccess::new(
        scoped,
        SecretString::new(random_code("dev-")),
        SecretString::new(random_code("usr-")),
        &DeviceIssuer::new(ISSUER)?,
        nz(77),
        nz(3),
    )
}

// DGRT-1・DGRT-2・DGRT-3・DGRT-22
#[test]
fn success_shape_through_all_checks() {
    let regs = registrations();
    let cases: [(&str, &[&str]); 2] = [
        ("client_id=app-a", &["s:base"]),
        ("client_id=app-a&scope=s%3Aextra", &["s:extra"]),
    ];
    let complete = ["verification_uri", "_complete"].concat();
    for (body, want_scope) in cases {
        let scoped = drive(FORM, body, ABSENT, &regs).expect("accepted");
        let ok = success(&scoped).expect("success");
        let members = ok.members();
        let names: Vec<&str> = members.iter().map(|(n, _)| *n).collect();
        assert_eq!(names, START_SUCCESS_MEMBERS, "{body}");
        assert!(!names.contains(&complete.as_str()));
        match &members[2].1 {
            super::success::StartSuccessValue::Text(u) => {
                assert_eq!(*u, format!("{ISSUER}/device"));
            }
            _ => panic!("verification_uri is text"),
        }
        assert_eq!(ok.headers(), [("Cache-Control", "no-store")]);
        let rec = record_start_scope(&scoped).expect("recorded");
        let got: Vec<&str> = rec.iter().collect();
        assert_eq!(got, want_scope, "{body}");
    }
}

fn error_cases() -> Vec<(
    Option<&'static str>,
    String,
    AuthorizationHeader,
    &'static str,
    u16,
)> {
    let p = AuthorizationHeader::Present;
    let json = Some("application/json");
    // SECR-26・27: 資格情報の欄に入れる値は実行時に生成する。
    let secret = random_code("cs-");
    let assertion = random_code("ca-");
    vec![
        (
            FORM,
            "scope=s%3Aextra".to_owned(),
            ABSENT,
            "invalid_request",
            400,
        ),
        (FORM, "".to_owned(), ABSENT, "invalid_request", 400),
        (
            FORM,
            "client_id=".to_owned(),
            ABSENT,
            "invalid_request",
            400,
        ),
        (
            FORM,
            "client_id=app-a&client_id=app-a".to_owned(),
            ABSENT,
            "invalid_request",
            400,
        ),
        (
            json,
            "{\"client_id\":\"app-a\"}".to_owned(),
            ABSENT,
            "invalid_request",
            400,
        ),
        (
            FORM,
            "{\"client_id\":\"app-a\"}".to_owned(),
            ABSENT,
            "invalid_request",
            400,
        ),
        (
            None,
            "client_id=app-a".to_owned(),
            ABSENT,
            "invalid_request",
            400,
        ),
        (
            FORM,
            "client_id=nope".to_owned(),
            ABSENT,
            "invalid_client",
            401,
        ),
        (
            FORM,
            format!("client_id=app-a&client_secret={secret}"),
            ABSENT,
            "invalid_client",
            401,
        ),
        (
            FORM,
            "client_id=app-a&client_secret=".to_owned(),
            ABSENT,
            "invalid_client",
            401,
        ),
        (
            FORM,
            format!("client_id=app-a&client_assertion={assertion}"),
            ABSENT,
            "invalid_client",
            401,
        ),
        (
            FORM,
            "client_id=app-a&client_assertion_type=x".to_owned(),
            ABSENT,
            "invalid_client",
            401,
        ),
        (FORM, "client_id=app-a".to_owned(), p, "invalid_client", 401),
        (
            FORM,
            "client_id=conf-1".to_owned(),
            ABSENT,
            "invalid_client",
            401,
        ),
        (
            FORM,
            "client_id=app-a&scope=s%3Aother".to_owned(),
            ABSENT,
            "invalid_scope",
            400,
        ),
        (
            FORM,
            "client_id=app-a&scope=s%3Aextra%20s%3Aother".to_owned(),
            ABSENT,
            "invalid_scope",
            400,
        ),
        (
            FORM,
            "client_id=app-a&scope=".to_owned(),
            ABSENT,
            "invalid_scope",
            400,
        ),
        (
            FORM,
            "client_id=app-a&scope=s%3Aextra%20%20s%3Abase".to_owned(),
            ABSENT,
            "invalid_scope",
            400,
        ),
    ]
}

// DGRT-30・DGRT-31・DGRT-32: 全ての拒否で StartScoped が得られず、成功応答も作れない。
#[test]
fn error_shapes_are_the_three_kinds() {
    let regs = registrations();
    let mut seen = BTreeSet::new();
    for (i, (ct, body, auth, error, status)) in error_cases().into_iter().enumerate() {
        // 本文は資格情報を含みうるため、失敗メッセージには出さず番号だけを示す。
        let Err(r) = drive(ct, &body, auth, &regs) else {
            panic!("not rejected: case {i}");
        };
        assert_eq!((r.oauth_error(), r.status()), (error, status), "case {i}");
        seen.insert((r.oauth_error(), r.status()));
    }
    let want: BTreeSet<_> = [
        ("invalid_request", 400),
        ("invalid_client", 401),
        ("invalid_scope", 400),
    ]
    .into_iter()
    .collect();
    assert_eq!(seen, want);
}

// DGRT-30〜32: 3 つの腕が固定の誤りと状態に対応し、誤りの値は互いに違う。
#[test]
fn rejection_kinds_map_to_fixed_error_and_status() {
    let regs = registrations();
    let get = |body: &str, auth| drive(FORM, body, auth, &regs).expect_err("rejected");
    let a = get("", ABSENT);
    let b = get("client_id=nope", ABSENT);
    let c = get("client_id=app-a&scope=x", ABSENT);
    assert!(matches!(a, StartRejection::InvalidRequest(_)));
    assert!(matches!(b, StartRejection::InvalidClient(_)));
    assert!(matches!(c, StartRejection::InvalidScope(_)));
    let errors = [a.oauth_error(), b.oauth_error(), c.oauth_error()];
    assert_eq!(
        errors,
        ["invalid_request", "invalid_client", "invalid_scope"]
    );
    assert_eq!([a.status(), b.status(), c.status()], [400, 401, 400]);
}

// 評価順は仮置きで人の確認待ち。重なった誤りは今の順で最初の種類になる。
#[test]
fn combined_defects_follow_current_order() {
    let regs = registrations();
    let kind = |body: &str, auth| drive(FORM, body, auth, &regs).err().unwrap().oauth_error();
    assert_eq!(
        kind("client_id=nope&client_id=nope", ABSENT),
        "invalid_request"
    );
    assert_eq!(kind("client_id=nope&scope=x", ABSENT), "invalid_client");
    assert_eq!(
        kind("client_id=app-a&scope=x", AuthorizationHeader::Present),
        "invalid_client"
    );
}

// SECR-11: 拒否は入力の値を運ばない。
#[test]
fn rejections_do_not_carry_input_values() {
    let regs = registrations();
    let mark = random_code("mk-");
    let bodies = [
        format!("client_id={mark}"),
        format!("client_id=app-a&client_secret={mark}"),
        format!("client_id=app-a&scope={mark}"),
        format!("client_id={mark}&client_id={mark}"),
    ];
    for body in &bodies {
        let r = drive(FORM, body, ABSENT, &regs).expect_err("rejected");
        for out in [
            format!("{r:?}"),
            format!("{r:#?}"),
            r.oauth_error().to_owned(),
        ] {
            assert!(!out.contains(&mark));
        }
    }
}
