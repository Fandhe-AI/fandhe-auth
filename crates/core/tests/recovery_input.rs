//! `recovery_input` の公開 API の負の試験（`UISF-16`・`UISF-17`。`TASK-775` の 4/8）。
//!
//! 違反を置いて、期待どおりの違反の種類で検知されることを確かめる。
//! 試験の合格は行を満たしたことにはならない（`ACPT-7`）。

use fandhe_auth_core::recovery_input::{InputFieldViolation, InputScreenClass, RecoveryInputField};

type Detected = Vec<(InputScreenClass, RecoveryInputField, InputFieldViolation)>;

/// 画面ごとの欄の並びを判定に通し、違反を全部集める（最初の 1 件で止めない）。
fn detect(layout: &[(InputScreenClass, &[RecoveryInputField])]) -> Detected {
    let mut found = Vec::new();
    for (screen, fields) in layout {
        for field in *fields {
            if let Err(v) = field.check_placement(*screen) {
                found.push((*screen, *field, v));
            }
        }
    }
    found
}

// UISF-16: 前提=登録の画面に復旧コードの欄、操作=判定、期待=復旧の画面の外として拒否
#[test]
fn uisf_16_neg_recovery_code_field_on_registration_screen_is_detected() {
    assert_eq!(
        RecoveryInputField::RecoveryCode.check_placement(InputScreenClass::Registration),
        Err(InputFieldViolation::RecoveryCodeOutsideRecoveryScreen)
    );
}

// UISF-16: 前提=復旧・登録の外の画面（ログイン・ホーム等）に復旧コードの欄、期待=拒否
#[test]
fn uisf_16_neg_recovery_code_field_on_login_or_home_screen_is_detected() {
    assert_eq!(
        RecoveryInputField::RecoveryCode.check_placement(InputScreenClass::Other),
        Err(InputFieldViolation::RecoveryCodeOutsideRecoveryScreen)
    );
}

// UISF-16: 前提=許される欄と並べて違反を先頭・末尾に置く、期待=違反だけがちょうど 1 件検知される
#[test]
fn uisf_16_neg_recovery_code_field_mixed_with_allowed_fields_is_detected() {
    use InputScreenClass::Other;
    use RecoveryInputField::{Contact, RecoveryCode};
    let expected = vec![(
        Other,
        RecoveryCode,
        InputFieldViolation::RecoveryCodeOutsideRecoveryScreen,
    )];
    assert_eq!(detect(&[(Other, &[RecoveryCode, Contact])]), expected);
    assert_eq!(detect(&[(Other, &[Contact, RecoveryCode])]), expected);
}

// UISF-16: 前提=複数の画面に種を入れた違反と正しい復旧の画面、期待=件数が一致し取りこぼし 0
#[test]
fn uisf_16_neg_every_seeded_violation_across_screens_is_detected() {
    use InputScreenClass::{Other, Recovery, Registration};
    use RecoveryInputField::RecoveryCode;
    let v = InputFieldViolation::RecoveryCodeOutsideRecoveryScreen;
    let found = detect(&[
        (Registration, &[RecoveryCode]),
        (Recovery, &[RecoveryCode]),
        (Other, &[RecoveryCode, RecoveryCode]),
    ]);
    assert_eq!(
        found,
        vec![
            (Registration, RecoveryCode, v),
            (Other, RecoveryCode, v),
            (Other, RecoveryCode, v),
        ]
    );
}

// UISF-17: 前提=登録の画面に連絡先の欄、期待=拒否
#[test]
fn uisf_17_neg_contact_field_on_registration_screen_is_detected() {
    assert_eq!(
        RecoveryInputField::Contact.check_placement(InputScreenClass::Registration),
        Err(InputFieldViolation::ContactFieldNotAllowed)
    );
}

// UISF-17: 前提=復旧の画面に連絡先の欄、期待=拒否
#[test]
fn uisf_17_neg_contact_field_on_recovery_screen_is_detected() {
    assert_eq!(
        RecoveryInputField::Contact.check_placement(InputScreenClass::Recovery),
        Err(InputFieldViolation::ContactFieldNotAllowed)
    );
}

// 陽性対照: 規則に沿う並びでは何も検知しない（常に検知する空振りの試験でないこと）
#[test]
fn compliant_layout_has_no_detection() {
    use InputScreenClass::{Other, Recovery};
    use RecoveryInputField::{Contact, RecoveryCode};
    assert!(detect(&[(Recovery, &[RecoveryCode]), (Other, &[Contact])]).is_empty());
}
