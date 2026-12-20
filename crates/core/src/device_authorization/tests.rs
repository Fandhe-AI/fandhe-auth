//! DGRT-30: 入口の試験。

use super::*;

const FORM: Option<&str> = Some("application/x-www-form-urlencoded");

fn defect(ct: Option<&str>, body: &[u8]) -> StartRequestDefect {
    match check_start_request(ct, body) {
        Err(r @ StartRejection::InvalidRequest(d)) => {
            assert_eq!(r.oauth_error(), "invalid_request");
            assert_eq!(r.status(), 400);
            d
        }
        Err(StartRejection::InvalidClient(_)) => panic!("unexpected invalid_client"),
        Err(StartRejection::InvalidScope(_)) => panic!("unexpected invalid_scope"),
        Ok(_) => panic!("accepted: {body:?}"),
    }
}

#[test]
fn missing_client_id_is_rejected() {
    for body in [&b""[..], b"scope=x", b"client_id=", b"client_id", b"&"] {
        assert_eq!(
            defect(FORM, body),
            StartRequestDefect::ClientIdMissing,
            "{body:?}"
        );
    }
}

#[test]
fn duplicate_client_id_is_rejected() {
    for body in [
        &b"client_id=a&client_id=a"[..],
        b"client_id=a&client_id=b",
        b"client_id=&client_id=a",
        b"client%5Fid=a&client_id=a",
        b"client_id=a&scope=x&scope=y",
    ] {
        assert_eq!(
            defect(FORM, body),
            StartRequestDefect::DuplicateParameter,
            "{body:?}"
        );
    }
}

#[test]
fn json_is_rejected() {
    assert_eq!(
        defect(Some("application/json"), br#"{"client_id":"a"}"#),
        StartRequestDefect::ContentTypeNotForm
    );
    assert_eq!(
        defect(FORM, br#"{"client_id":"a"}"#),
        StartRequestDefect::ClientIdMissing
    );
}

#[test]
fn content_type_rules() {
    assert_eq!(
        defect(None, b"client_id=a"),
        StartRequestDefect::ContentTypeMissing
    );
    for ct in [
        "text/plain",
        "multipart/form-data",
        "application/x-www-form-urlencodedx",
        "application/x-www-form-urlencoded; charset=iso-8859-1",
    ] {
        assert_eq!(
            defect(Some(ct), b"client_id=a"),
            StartRequestDefect::ContentTypeNotForm,
            "{ct}"
        );
    }
    for ct in [
        "APPLICATION/X-WWW-FORM-URLENCODED",
        "application/x-www-form-urlencoded; charset=UTF-8",
        "application/x-www-form-urlencoded;charset=\"utf-8\"",
        " application/x-www-form-urlencoded ",
    ] {
        assert!(
            check_start_request(Some(ct), b"client_id=a").is_ok(),
            "{ct}"
        );
    }
}

#[test]
fn malformed_body_is_rejected() {
    for body in [
        &b"client_id=%"[..],
        b"client_id=a%2",
        b"client_id=%zz",
        b"client_id=%FF",
    ] {
        assert_eq!(
            defect(FORM, body),
            StartRequestDefect::MalformedBody,
            "{body:?}"
        );
    }
}

#[test]
fn valid_requests_are_accepted() {
    let r = check_start_request(FORM, b"client_id=abc").unwrap();
    assert_eq!(r.client_id(), "abc");
    let r = check_start_request(FORM, b"client_id=a%20b+c&scope=openid&x=1").unwrap();
    assert_eq!(r.client_id(), "a b c");
    assert_eq!(r.param("scope").map(SecretString::expose), Some("openid"));
    assert_eq!(r.param("x").map(SecretString::expose), Some("1"));
    assert!(r.param("nope").is_none());
    assert!(check_start_request(FORM, b"client_idx=a&client_id=b").is_ok());
}

#[test]
fn debug_does_not_leak_values() {
    let r = check_start_request(
        FORM,
        b"client_id=visible-marker&client_secret=hidden-marker",
    )
    .unwrap();
    let s = format!("{r:?}");
    assert!(
        !s.contains("visible-marker") && !s.contains("hidden-marker"),
        "{s}"
    );
    let e = format!(
        "{:?}",
        check_start_request(FORM, b"scope=leak-marker").unwrap_err()
    );
    assert!(!e.contains("leak-marker"));
}

#[test]
fn arbitrary_bytes_never_panic() {
    let alphabet = b"%&=+aZ09_fF\xff client_id";
    let mut seed: u64 = 0x2545_f491_4f6c_dd1d;
    for _ in 0..5000 {
        seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        let len = usize::try_from((seed >> 33) % 24).unwrap();
        let mut body = Vec::new();
        let mut s = seed;
        for _ in 0..len {
            s = s
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1442695040888963407);
            body.push(alphabet[usize::try_from((s >> 33) % alphabet.len() as u64).unwrap()]);
        }
        if let Ok(r) = check_start_request(FORM, &body) {
            assert!(!r.client_id().is_empty());
        }
    }
}

#[test]
fn debug_is_fixed_regardless_of_params() {
    let a = check_start_request(FORM, b"client_id=a").unwrap();
    let b = check_start_request(FORM, b"client_id=bbbb&x=1&y=2&client_secret=s").unwrap();
    assert_eq!(format!("{a:?}"), format!("{b:?}"));
}

#[test]
fn ambiguous_content_type_parameters_are_rejected() {
    for ct in [
        "application/x-www-form-urlencoded; charset",
        "application/x-www-form-urlencoded; charset=\"utf-8",
        "application/x-www-form-urlencoded; charset=utf-8\"",
        "application/x-www-form-urlencoded; charset=\"\"utf-8\"\"",
        "application/x-www-form-urlencoded;;",
        "application/x-www-form-urlencoded; =utf-8",
        "application/x-www-form-urlencoded; a",
        "application/x-www-form-urlencoded; char set=utf-8",
        "application/x-www-form-urlencoded; a=b=c",
        "application/x-www-form-urlencoded; a=b(c)",
    ] {
        assert!(!form_content_type(ct), "{ct}");
    }
    for ct in [
        "application/x-www-form-urlencoded",
        "application/x-www-form-urlencoded; charset=UTF-8",
        "application/x-www-form-urlencoded; charset=\"utf-8\"",
        "application/x-www-form-urlencoded; boundary=x",
    ] {
        assert!(form_content_type(ct), "{ct}");
    }
}
