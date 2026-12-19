//! 表示名の検査の試験（`OCL-63`。TASK-296）。期待は実装から導かず、リテラルで持つ。

use super::{ITEM, RegistrationRejected, RejectionReason, check_client_name};
use crate::client_registry::tests::base;
use crate::client_registry::{
    CLIENT_REGISTRATION_ITEM_NAMES, ClientName, ClientRegistration, ClientType,
};

fn with_name(name: &str) -> ClientRegistration {
    let mut c = base("n", ClientType::Public);
    c.client_name = ClientName(name.to_owned());
    c
}

fn verdict(name: &str) -> Result<(), RejectionReason> {
    check_client_name(&with_name(name)).map_err(|e| e.reason())
}

fn rejected(name: &str, reason: RejectionReason) {
    assert_eq!(
        verdict(name),
        Err(reason),
        "input {:?}",
        name.escape_unicode().to_string()
    );
}

#[test]
fn default_fixture_is_accepted() {
    assert_eq!(check_client_name(&base("a", ClientType::Public)), Ok(()));
}

#[test]
fn length_bounds_in_scalar_values() {
    rejected("", RejectionReason::Length);
    assert_eq!(verdict("a"), Ok(()));
    assert_eq!(verdict(&"a".repeat(64)), Ok(()));
    rejected(&"a".repeat(65), RejectionReason::Length);
    // BMP の外の文字は 1 文字と数える（UTF-8 のバイト数・UTF-16 の単位では数えない）。
    assert_eq!(verdict(&"\u{20BB7}".repeat(64)), Ok(()));
    rejected(&"\u{20BB7}".repeat(65), RejectionReason::Length);
}

#[test]
fn rejected_code_points_anywhere() {
    for cp in [
        '\u{0000}', '\u{0009}', '\u{001F}', '\u{007F}', '\u{0085}', '\u{00AD}', '\u{061C}',
        '\u{200B}', '\u{200E}', '\u{202A}', '\u{202E}', '\u{2066}', '\u{2069}', '\u{FEFF}',
        '\u{2028}', '\u{2029}',
    ] {
        for s in [format!("{cp}ab"), format!("a{cp}b"), format!("ab{cp}")] {
            rejected(&s, RejectionReason::RejectedCodePoint);
        }
    }
}

#[test]
fn default_ignorable_code_points_are_rejected() {
    for cp in [
        '\u{034F}',
        '\u{115F}',
        '\u{17B4}',
        '\u{2065}',
        '\u{3164}',
        '\u{FE0F}',
        '\u{FFA0}',
        '\u{E0100}',
        '\u{E0FFF}',
    ] {
        rejected(&format!("a{cp}b"), RejectionReason::RejectedCodePoint);
    }
}

#[test]
fn rejection_is_not_wider_than_the_union() {
    // 点字の空白は Default_Ignorable ではない。中間の空白は前後でなければ拒否しない。
    assert_eq!(verdict("a\u{2800}b"), Ok(()));
    for sp in ['\u{0020}', '\u{00A0}', '\u{3000}'] {
        assert_eq!(verdict(&format!("a{sp}b")), Ok(()));
    }
}

#[test]
fn surrounding_white_space() {
    for sp in ['\u{0020}', '\u{00A0}', '\u{3000}'] {
        rejected(&format!("{sp}ab"), RejectionReason::SurroundingWhiteSpace);
        rejected(&format!("ab{sp}"), RejectionReason::SurroundingWhiteSpace);
        rejected(&sp.to_string(), RejectionReason::SurroundingWhiteSpace);
    }
    rejected("   ", RejectionReason::SurroundingWhiteSpace);
}

#[test]
fn nfc_rejections() {
    for s in [
        "e\u{0301}",
        "\u{212B}",
        "\u{0958}",
        "\u{304B}\u{3099}",
        "\u{1100}\u{1161}",
        "q\u{0307}\u{0323}",
    ] {
        rejected(s, RejectionReason::NotNfc);
    }
}

#[test]
fn nfc_acceptances() {
    for s in [
        "\u{00E9}",
        "\u{304C}",
        "\u{AC00}",
        "x\u{0301}",
        "q\u{0323}\u{0307}",
    ] {
        assert_eq!(
            verdict(s),
            Ok(()),
            "input {:?}",
            s.escape_unicode().to_string()
        );
    }
}

#[test]
fn rejection_does_not_leak_the_value() {
    let secret_like = "Zq\u{200B}Ypn";
    let c = with_name(secret_like);
    let e = check_client_name(&c).unwrap_err();
    for out in [
        format!("{e}"),
        format!("{e:?}"),
        format!("{c:?}"),
        format!("{c:#?}"),
    ] {
        assert!(
            !out.contains("Zq") && !out.contains("Ypn"),
            "output shows the value"
        );
    }
}

#[test]
fn rejected_item_name_is_listed() {
    let e: RegistrationRejected = check_client_name(&with_name("")).unwrap_err();
    assert_eq!(e.item(), "client_name");
    assert_eq!(ITEM, "client_name");
    assert!(CLIENT_REGISTRATION_ITEM_NAMES.contains(&e.item()));
    assert_eq!(
        e.to_string(),
        "client_name: length must be 1 to 64 characters"
    );
}

#[test]
fn value_is_read_back_unchanged() {
    let c = with_name("Acme\u{3000}Corp");
    assert_eq!(c.client_name().as_str(), "Acme\u{3000}Corp");
}
