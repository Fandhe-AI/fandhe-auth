//! state の本体の符号化の試験（TASK-190 2/8。`PKEY-9`・`PKEY-14`・SECR-23）。

use super::payload::{decode, encode};
use crate::db_contract::{PrincipalId, WebauthnStatePayload};
use crate::passkey_state::StateBinding;
use fandhe_auth_secret::SecretString;

/// 実行ごとに変わる試験用の値を作る（秘密値の形の本体を固定文字列でコミットしない。`secret-values.md`）。
fn random_text(tag: &str) -> String {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write(tag.as_bytes());
    format!("{tag}-{:016x}", h.finish())
}

fn pid() -> PrincipalId {
    PrincipalId::new(vec![9, 8, 7]).unwrap()
}

fn raw(bytes: &[u8]) -> WebauthnStatePayload {
    WebauthnStatePayload::new(bytes.to_vec()).unwrap()
}

#[test]
fn pkey14_roundtrip_all_kinds() {
    let body = SecretString::new(random_text("body"));
    for b in [
        StateBinding::Register,
        StateBinding::Login,
        StateBinding::Reauth(pid()),
        StateBinding::AddPasskey(pid()),
    ] {
        let d = decode(&encode(&b, &body).unwrap()).unwrap();
        assert_eq!(d.binding(), &b);
        assert_eq!(d.body().expose(), body.expose());
    }
}

#[test]
fn pkey9_encode_rejects_empty_body() {
    assert!(encode(&StateBinding::Login, &SecretString::new("")).is_none());
}

#[test]
fn pkey14_decode_rejects_malformed() {
    let cases: Vec<Vec<u8>> = vec![
        vec![1],
        vec![2, 2, b'x'],
        vec![1, 0, b'x'],
        vec![1, 5, b'x'],
        vec![1, 255, b'x'],
        vec![1, 1],
        vec![1, 2],
        vec![1, 3],
        vec![1, 3, 0, 0],
        vec![1, 3, 0, 0, 0, 1],
        vec![1, 3, 0, 0, 0, 1, 9],
        vec![1, 3, 0, 0, 0, 0, b'x'],
        vec![1, 3, 0, 0, 0, 9, 1, 2, b'x'],
        vec![1, 4, 0, 0, 0, 1, 9],
        vec![1, 4, 0, 0, 0, 0, b'x'],
        vec![1, 3, 0xff, 0xff, 0xff, 0xff, 1, 2],
        vec![1, 1, 0xff],
    ];
    for c in cases {
        assert!(decode(&raw(&c)).is_none(), "{c:?}");
    }
}

#[test]
fn secr23_decoded_debug_hides_values() {
    let text = random_text("body");
    let body = SecretString::new(text.clone());
    let d = decode(&encode(&StateBinding::Reauth(pid()), &body).unwrap()).unwrap();
    assert_eq!(format!("{d:?}"), "DecodedState(..)");
    assert!(!format!("{d:?}").contains(&text));
}
