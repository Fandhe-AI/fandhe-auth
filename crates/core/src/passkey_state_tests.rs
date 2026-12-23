//! state の種類と本人を持つ型の試験（TASK-190 1/8。`PKEY-9`・`PKEY-14`・`HOST-2`・SECR-23）。

use crate::db_contract::PrincipalId;
use crate::passkey_state::{ChallengeKind, StateBinding, StateId, store_id_from_text};
use crate::ports::fixed::FixedRng;
use crate::ports::{Rng, RngError};

struct Failing(RngError);

impl Rng for Failing {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        if let Some(f) = buf.first_mut() {
            *f = 0xAB;
        }
        Err(self.0)
    }
}

/// 正規形の文字列を 16 バイトに戻す（試験用。ハイフンを除いた 32 桁の 16 進）。
fn decode_bytes(t: &str) -> [u8; 16] {
    let h: Vec<u8> = t.bytes().filter(|c| *c != b'-').collect();
    assert_eq!(h.len(), 32);
    let mut out = [0u8; 16];
    for (i, o) in out.iter_mut().enumerate() {
        let s = std::str::from_utf8(&h[i * 2..i * 2 + 2]).unwrap();
        *o = u8::from_str_radix(s, 16).unwrap();
    }
    out
}

fn pid() -> PrincipalId {
    PrincipalId::new(vec![9, 8, 7]).unwrap()
}

fn id(seed: u64) -> StateId {
    StateId::generate(&FixedRng::new(seed)).unwrap()
}

#[test]
fn pkey14_four_kinds_are_distinct() {
    let all = [
        ChallengeKind::Register,
        ChallengeKind::Login,
        ChallengeKind::Reauth,
        ChallengeKind::AddPasskey,
    ];
    for (i, a) in all.iter().enumerate() {
        for (j, b) in all.iter().enumerate() {
            assert_eq!(a == b, i == j);
        }
    }
}

#[test]
fn pkey14_binding_kind_and_principal() {
    let p = pid();
    assert_eq!(StateBinding::Register.kind(), ChallengeKind::Register);
    assert_eq!(StateBinding::Login.kind(), ChallengeKind::Login);
    assert_eq!(
        StateBinding::Reauth(p.clone()).kind(),
        ChallengeKind::Reauth
    );
    assert_eq!(
        StateBinding::AddPasskey(p.clone()).kind(),
        ChallengeKind::AddPasskey
    );
    assert_eq!(StateBinding::Register.principal(), None);
    assert_eq!(StateBinding::Login.principal(), None);
    assert_eq!(StateBinding::Reauth(p.clone()).principal(), Some(&p));
    assert_eq!(StateBinding::AddPasskey(p.clone()).principal(), Some(&p));
}

#[test]
fn pkey9_generate_sets_version4_and_variant() {
    for seed in 0..64 {
        let b = decode_bytes(id(seed).expose());
        assert_eq!(b[6] >> 4, 4);
        assert_eq!(b[8] >> 6, 0b10);
    }
}

#[test]
fn host2_generate_propagates_rng_failure() {
    for e in [RngError::Unavailable, RngError::Timeout] {
        assert_eq!(StateId::generate(&Failing(e)).unwrap_err(), e);
    }
}

#[test]
fn pkey9_text_roundtrip_and_shape() {
    for seed in 0..64 {
        let a = id(seed);
        let t = a.expose();
        assert_eq!(t.len(), 36);
        for (i, c) in t.chars().enumerate() {
            if [8, 13, 18, 23].contains(&i) {
                assert_eq!(c, '-');
            } else {
                assert!(c.is_ascii_digit() || ('a'..='f').contains(&c));
            }
        }
        assert_eq!(StateId::parse(t).unwrap().expose(), t);
    }
}

#[test]
fn pkey9_parse_rejects_non_canonical() {
    let t = id(1).expose().to_owned();
    let cases = [
        t.to_uppercase(),
        format!("{{{t}}}"),
        format!("urn:uuid:{t}"),
        t.replace('-', ""),
        t[..35].to_string(),
        format!("{t}0"),
        String::new(),
        t.replacen(&t[0..1], "g", 1),
        t.replacen('-', "_", 1),
        // version 4 以外
        format!("{}1{}", &t[..14], &t[15..]),
        // variant の違い
        format!("{}c{}", &t[..19], &t[20..]),
        // 非 ASCII（36 バイトでも拒否しパニックしない）
        "あ".repeat(12),
        "é".repeat(18),
    ];
    for c in cases {
        assert!(StateId::parse(&c).is_none(), "{c}");
    }
}

#[test]
fn secr23_debug_hides_values() {
    let a = id(5);
    let dbg = format!("{a:?}");
    assert_eq!(dbg, "StateId(..)");
    let t = a.expose();
    assert!(!dbg.contains(&t[..8]));
    assert_eq!(format!("{a:#?}"), "StateId(..)");
    let b = format!("{:?}", StateBinding::Reauth(pid()));
    assert!(!b.contains("09") && !b.contains('7'));
}

#[test]
fn pkey9_to_store_id_is_16_bytes_and_stable() {
    for seed in 0..16 {
        let a = id(seed);
        let s = store_id_from_text(a.expose()).unwrap();
        assert_eq!(s.as_bytes(), &decode_bytes(a.expose()));
        let again = store_id_from_text(StateId::parse(a.expose()).unwrap().expose()).unwrap();
        assert_eq!(s, again);
    }
    assert_ne!(
        store_id_from_text(id(1).expose()).unwrap(),
        store_id_from_text(id(2).expose()).unwrap()
    );
}

#[test]
fn secr23_store_id_debug_hides_value() {
    assert_eq!(
        format!("{:?}", store_id_from_text(id(7).expose()).unwrap()),
        "WebauthnStateId(..)"
    );
}
