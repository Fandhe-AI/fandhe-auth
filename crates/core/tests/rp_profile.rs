//! `RpProfile` の文字列からの変換の試験（TASK-197 1/8。`PKEY-17`・`PKEY-18`・`PKEY-24`）。
//! 期待は実装の表から導かず、試験側のリテラルで持つ。

use fandhe_auth_core::rp_config::{RpProfile, UnknownRpProfile};

#[test]
fn accepts_the_two_spellings() {
    assert_eq!(
        "development".parse::<RpProfile>(),
        Ok(RpProfile::Development)
    );
    assert_eq!("production".parse::<RpProfile>(), Ok(RpProfile::Production));
}

#[test]
fn as_str_round_trips() {
    for p in [RpProfile::Development, RpProfile::Production] {
        assert_eq!(p.as_str().parse::<RpProfile>(), Ok(p));
    }
}

#[test]
fn rejects_every_other_spelling() {
    let bad = [
        "",
        " ",
        "production ",
        " production",
        "production\n",
        "development\0",
        "Production",
        "PRODUCTION",
        "Development",
        "dev",
        "prod",
        "staging",
        "test",
        "local",
        "ｐｒｏｄｕｃｔｉｏｎ",
        "development,production",
    ];
    for s in bad {
        assert!(s.parse::<RpProfile>().is_err(), "accepted: {s:?}");
    }
}

#[test]
fn error_does_not_echo_input() {
    let marker = "zzmarker-unlisted";
    let e = marker.parse::<RpProfile>().unwrap_err();
    assert_eq!(e.to_string(), "unknown rp profile");
    assert!(!format!("{e:?}").contains(marker));
    assert!(!e.to_string().contains(marker));
}

#[test]
fn error_implements_error_trait() {
    fn needs_error<E: core::error::Error>(_: &E) {}
    let e: UnknownRpProfile = "x".parse::<RpProfile>().unwrap_err();
    needs_error(&e);
}
