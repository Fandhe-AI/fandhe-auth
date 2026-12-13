//! 復旧と招待の画面の列挙の公開 API の試験（TASK-775 の 5/8。`UISF-15`・`UISF-16`・`UISF-17`）。
//! 通ってもそれらの行を満たしたことにはならない（`ACPT-7`）。

use fandhe_auth_core::recovery_input::RecoveryInputField;
use fandhe_auth_core::recovery_notice::RecoveryNotice;
use fandhe_auth_core::recovery_screen::RecoveryScreen;

// 陽性対照: 復旧コードの入力だけが復旧コードの欄を置ける。
#[test]
fn positive_control_recovery_code_entry_accepts_recovery_code() {
    assert!(
        RecoveryScreen::RecoveryCodeEntry
            .check_field(RecoveryInputField::RecoveryCode)
            .is_ok()
    );
}

// UISF-17: 前提=列挙の全画面、期待=連絡先の欄は拒否
#[test]
fn uisf_17_no_contact_field_on_any_listed_screen() {
    for s in RecoveryScreen::ALL {
        assert!(s.check_field(RecoveryInputField::Contact).is_err(), "{s:?}");
    }
}

// UISF-15: 前提=復旧の 3 段と再招待の受け取り、期待=注記を求める
#[test]
fn uisf_15_recovery_stages_and_reinvite_require_notice() {
    for s in [
        RecoveryScreen::RecoveryCodeEntry,
        RecoveryScreen::RecoverySessionPasskeyRegistration,
        RecoveryScreen::RecoveryComplete,
        RecoveryScreen::ReinviteReceive,
    ] {
        assert!(
            s.required_notices()
                .contains(&RecoveryNotice::VaultKeyNotRestored),
            "{s:?}"
        );
    }
}
