//! 画面の到達と登録の導線の規則の負の試験（TASK-770 6/8・#5791）。
//! 根拠: UISF-1・SESS-44・SESS-4・UISF-3・UISF-27・UISF-28・LIFE-5。公開 API だけで拒否の判定を固定する。
//! 範囲外: 契約テストと変異の検知（#5792）、使い方の文書（#5793）、出所を `None` に写す実行と画面の走査（組込み先）。
//! 限界: 〔仮想〕の確認で、UISF-3・UISF-27・UISF-28 を満たした根拠にならず確定にもしない（ACPT-7）。人のレビュー（TASK-83）の代わりにならない。

use fandhe_auth_core::screen_access::{
    AccessDecision, ExistingIdentityEntry, RegistrationEntry, RegistrationEntryDecision,
    RegistrationEntryRule, Screen, ScreenAccessRule, SessionState,
};

/// 期待の画面。実装の表から導かず、試験側のリテラルで持つ。
const SCREENS: [Screen; 3] = [Screen::Home, Screen::Passkeys, Screen::Sessions];

/// 描画に進めない 4 状態（UISF-1 の 5 状態から `Valid` を除く）。
const NON_VALID: [SessionState; 4] = [
    SessionState::NoCookie,
    SessionState::Revoked,
    SessionState::Expired,
    SessionState::Malformed,
];

fn assert_redirected_on_every_screen(state: SessionState) {
    for screen in SCREENS {
        assert_eq!(
            screen.access_rule().decide(state),
            AccessDecision::RedirectToLogin,
            "{screen:?} {state:?}"
        );
    }
    assert_eq!(
        ScreenAccessRule::RequiresSession.decide(state),
        AccessDecision::RedirectToLogin,
        "{state:?}"
    );
}

// UISF-1・SESS-4: Cookie なし。同名の Cookie が 2 つの要求も NoCookie に写る（判別は本体の外）。
#[test]
fn uisf_1_no_cookie_is_redirected_on_every_screen() {
    assert_redirected_on_every_screen(SessionState::NoCookie);
}

// SESS-44: 失効したセッション。
#[test]
fn sess_44_revoked_is_redirected_on_every_screen() {
    assert_redirected_on_every_screen(SessionState::Revoked);
}

// SESS-44: 期限切れ。絶対期限切れは SESS-4 の範囲で、24 時間・無操作は SESS-21（検討中）で確定の範囲の外。
#[test]
fn sess_44_expired_is_redirected_on_every_screen() {
    assert_redirected_on_every_screen(SessionState::Expired);
}

// UISF-1: 形の不正な値。
#[test]
fn uisf_1_malformed_is_redirected_on_every_screen() {
    assert_redirected_on_every_screen(SessionState::Malformed);
}

// UISF-3: ログイン画面は導線を示せない出所。出所を None に写すのは組込み先で、型は出所を制約しない。
#[test]
fn uisf_3_login_screen_origin_is_refused() {
    assert_eq!(
        RegistrationEntryRule::decide(None),
        RegistrationEntryDecision::Refuse
    );
}

// UISF-27: 承認画面の出所も None に写り、登録に進めない。
#[test]
fn uisf_27_approval_screen_origin_is_refused() {
    assert_eq!(
        RegistrationEntryRule::decide(None),
        RegistrationEntryDecision::Refuse
    );
}

// UISF-28: 復旧コードの入力画面・ホームの出所。
#[test]
fn uisf_28_recovery_code_input_and_home_origin_is_refused() {
    assert_eq!(
        RegistrationEntryRule::decide(None),
        RegistrationEntryDecision::Refuse
    );
}

// UISF-28: 外部 IdP・password・メールのリンクの出所。
#[test]
fn uisf_28_external_idp_password_email_link_origin_is_refused() {
    assert_eq!(
        RegistrationEntryRule::decide(None),
        RegistrationEntryDecision::Refuse
    );
}

// LIFE-5: 復旧・再招待は本人を作る判定（CreateIdentity）にならない。
#[test]
fn life_5_recovery_and_reinvite_never_create_identity() {
    assert_eq!(
        RegistrationEntryRule::decide(Some(RegistrationEntry::Recovery)),
        RegistrationEntryDecision::BindToExistingIdentity(ExistingIdentityEntry::Recovery)
    );
    assert_eq!(
        RegistrationEntryRule::decide(Some(RegistrationEntry::Reinvite)),
        RegistrationEntryDecision::BindToExistingIdentity(ExistingIdentityEntry::Reinvite)
    );
}

// TASK-770 6/8: 負の組を表に並べ、全行が拒否の列挙子と一致すること。
#[test]
fn task_770_negative_table_all_rejected() {
    // 一覧に画面が足されたらここで気づく。足したら期待を見直す。
    assert_eq!(Screen::ALL.len(), SCREENS.len());
    for screen in Screen::ALL {
        assert!(SCREENS.contains(&screen), "{screen:?}");
    }

    let mut rows = 0;
    let mut rendered = 0;
    for screen in SCREENS {
        for state in NON_VALID {
            rows += 1;
            let d = screen.access_rule().decide(state);
            assert_eq!(d, AccessDecision::RedirectToLogin, "{screen:?} {state:?}");
            if d == AccessDecision::Render {
                rendered += 1;
            }
        }
    }
    assert_eq!(rows, 12);
    assert_eq!(rendered, 0);

    let origins = [
        "login",
        "approval",
        "recovery_code_input_and_home",
        "external_idp_password_email_link",
    ];
    for origin in origins {
        rows += 1;
        assert_eq!(
            RegistrationEntryRule::decide(None),
            RegistrationEntryDecision::Refuse,
            "{origin}"
        );
    }
    assert!(rows >= 5);
}
