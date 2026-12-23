//! passkey の操作の開始の条件（`UISF-7`・`PKEY-1`）と、認可の途中の値が `Debug` に出ないこと（SECR-23）の試験。

use super::{ConditionalUi, PasskeyStart, PersonAction, decide};
use crate::db_contract::{
    AuthCodeClientId, AuthCodeRedirectUri, AuthCodeScope, HeldPendingAuthz, NewPendingAuthz,
    PendingAuthzKey, PendingAuthzNonce, PendingAuthzRequest, PendingAuthzState, PkceS256Challenge,
};
use crate::passkey_state::StateId;
use fandhe_auth_secret::SecretString;

type Decide = fn(Option<PersonAction>, ConditionalUi) -> PasskeyStart;

const UI: [ConditionalUi; 2] = [ConditionalUi::Unused, ConditionalUi::Used];

/// 判定表の全 6 通り。期待は試験側のリテラル。
const TABLE: [(Option<PersonAction>, ConditionalUi, PasskeyStart); 6] = {
    use ConditionalUi::{Unused, Used};
    use PasskeyStart::{DoNotStart, Start, WaitForCandidate};
    use PersonAction::{Button, ConditionalCandidate};
    [
        (None, Unused, DoNotStart),
        (None, Used, WaitForCandidate),
        (Some(Button), Unused, Start),
        (Some(Button), Used, Start),
        (Some(ConditionalCandidate), Unused, DoNotStart),
        (Some(ConditionalCandidate), Used, Start),
    ]
};

/// 表と食い違う入力を返す。
fn violations(f: Decide) -> Vec<(Option<PersonAction>, ConditionalUi)> {
    TABLE
        .iter()
        .filter(|(a, c, expected)| f(*a, *c) != *expected)
        .map(|(a, c, _)| (*a, *c))
        .collect()
}

#[test]
fn decision_table_holds() {
    assert_eq!(violations(decide), []);
}

// UISF-7: 本人の操作の前には始めない。
#[test]
fn nothing_starts_without_a_person_action() {
    for c in UI {
        assert_ne!(decide(None, c), PasskeyStart::Start);
    }
}

// PKEY-1: 通常のボタンは常に使える。
#[test]
fn button_always_starts() {
    for c in UI {
        assert_eq!(decide(Some(PersonAction::Button), c), PasskeyStart::Start);
    }
}

// 陰性対照: 緩めた実装を表の検査が違反にする。
#[test]
fn loosened_implementations_are_detected() {
    fn starts_on_open(a: Option<PersonAction>, c: ConditionalUi) -> PasskeyStart {
        match a {
            None => PasskeyStart::Start,
            Some(_) => decide(a, c),
        }
    }
    fn drops_button(a: Option<PersonAction>, c: ConditionalUi) -> PasskeyStart {
        match (a, c) {
            (Some(PersonAction::Button), ConditionalUi::Used) => PasskeyStart::DoNotStart,
            _ => decide(a, c),
        }
    }
    assert_eq!(
        violations(starts_on_open),
        [(None, ConditionalUi::Unused), (None, ConditionalUi::Used)]
    );
    assert_eq!(
        violations(drops_button),
        [(Some(PersonAction::Button), ConditionalUi::Used)]
    );
}

/// 実行ごとに変わる値。秘密値の型に固定の文字列を入れない（SECR-23）。
fn tag() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    std::collections::hash_map::RandomState::new()
        .build_hasher()
        .finish()
}

// 認可の途中で持つ値は、整形出力を含む `Debug` に出ない。
#[test]
fn in_flight_values_do_not_appear_in_debug() {
    let mark = |name: &str| format!("MARK-{name}-{:016x}", tag());
    let client = mark("client");
    let uri = format!("https://rp.example/{}", mark("uri"));
    let scope = mark("scope");
    let nonce = mark("nonce");
    let state = mark("state");
    let key = mark("key");
    let t = tag();
    let state_id = format!("{:08x}-0000-4000-8000-{:012x}", t >> 32, t & 0xffff_ffff);
    let request = PendingAuthzRequest::new(
        AuthCodeClientId::new(client.clone().into_bytes()).expect("client"),
        AuthCodeRedirectUri::new(uri.clone()).expect("uri"),
        PkceS256Challenge::new(&[7; 32]).expect("pkce"),
        AuthCodeScope::new([scope.clone()]).expect("scope"),
        PendingAuthzNonce::new(SecretString::new(nonce.clone())),
        PendingAuthzState::new(SecretString::new(state.clone())),
        None,
        None,
    );
    let held = HeldPendingAuthz::new(request.clone(), 1, 2).expect("held");
    let pending_key = PendingAuthzKey::new(SecretString::new(key.clone())).expect("key");
    let key_text = format!("{pending_key:?}{pending_key:#?}");
    let new = NewPendingAuthz::new(pending_key, request.clone(), 1, 2).expect("new");
    let id = StateId::parse(&state_id).expect("canonical v4");

    // 陽性対照: 目印が実際に入力へ入っている。
    assert_eq!(held.request().redirect_uri().as_str(), uri);
    assert_eq!(held.request().client().as_bytes(), client.as_bytes());
    assert!(held.request().scope().iter().eq([scope.as_str()]));

    let out =
        format!("{key_text}{request:?}{request:#?}{held:?}{held:#?}{new:?}{new:#?}{id:?}{id:#?}");
    // client は内部 ID が `Vec<u8>` の表示になる場合も検出する。
    let client_bytes = format!("{:?}", client.as_bytes());
    for secret in [
        &client,
        &client_bytes,
        &uri,
        &scope,
        &nonce,
        &state,
        &key,
        &state_id,
    ] {
        assert!(!out.contains(secret.as_str()), "{secret}");
    }
}
