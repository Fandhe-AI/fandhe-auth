//! 配送の形の単体の試験（`RVPG-10`。〔モック〕）。通っても確定にしない（ACPT-7）。
//! 期待値は本体の定数を参照せずに直書きする。

use super::*;

const TOKEN: &str = "aB0-_.cD9.eF";

fn delivery(token: &str) -> Result<LogoutDelivery, LogoutDeliveryError> {
    LogoutDelivery::new(&SecretString::new(token))
}

#[test]
fn request_is_a_form_post() {
    assert_eq!(LogoutDelivery::METHOD, "POST");
    assert_eq!(
        LogoutDelivery::CONTENT_TYPE,
        "application/x-www-form-urlencoded"
    );
}

#[test]
fn body_has_only_the_logout_token_field() {
    let built = delivery(TOKEN).expect("accepted");
    let body = built.body().expose();
    assert!(body == format!("logout_token={TOKEN}"), "body mismatch");
    assert_eq!(body.matches('&').count(), 0);
    assert_eq!(body.matches('=').count(), 1);
}

#[test]
fn empty_or_unsafe_characters_are_rejected() {
    let cases = [
        "", "a&b=c", "a&", "a=", "a+b", "a%41", "a b", "a\n", "a\r", "a\0", "a/b", "a#b", "a;b",
        "é", "ａ",
    ];
    for (i, case) in cases.into_iter().enumerate() {
        assert!(delivery(case).is_err(), "case {i} accepted");
    }
}

#[test]
fn only_200_is_delivered() {
    let delivered: Vec<u16> = (0..=u16::MAX).filter(|s| is_delivered(*s)).collect();
    assert_eq!(delivered, [200]);
}

#[test]
fn other_statuses_are_not_delivered() {
    for status in [201, 202, 204, 301, 302, 307, 400, 401, 404, 500, 503] {
        assert!(!is_delivered(status), "{status}");
    }
}

/// `SECR-11`・`SECR-23`: `Debug` にトークンの値が出ない。
#[test]
fn debug_output_hides_the_token() {
    let built = delivery(TOKEN).expect("accepted");
    let error = delivery("secret&value").expect_err("rejected");
    for shown in [format!("{built:?}"), format!("{built:#?}")] {
        assert!(!shown.contains(TOKEN), "token leaked");
    }
    assert_eq!(format!("{error:?}"), "LogoutDeliveryError");
}
