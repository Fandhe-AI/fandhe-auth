//! 確認コードの保存と照会の試験（`SECR-34`・`LIFE-16`。`TASK-504` 5/8）。
//!
//! 表は試験の中の模型で、契約ではない。本物の発行・検証は `TASK-251`、生成は `TASK-413`。
//! 値と鍵は実行時に作り、assert の出力に値・鍵・ダイジェストを出さない（`SECR-11`・`SECR-23`）。

use fandhe_auth_secret::SecretString;

use super::{
    FailingMac, LowEntropyHmac, LowEntropyHmacError, LowEntropyKind, LowEntropyMacPort, RingMac,
    contains, hex, secret,
};
use crate::ports::Rng;
use crate::ports::fixed::FixedRng;

use crate::device_authorization::user_code::USER_CODE_ALPHABET as ALPHABET;
const N: u64 = 1000;

/// `LIFE-16` の 20 文字の集合で 8 文字の代わりの値（本物の生成・正規化ではない）。
fn confirmation_code_like(seed: u64) -> String {
    let rng = FixedRng::new(seed);
    let mut b = [0u8; 8];
    rng.fill(&mut b).expect("fixed rng does not fail");
    b.iter()
        .map(|x| char::from(ALPHABET[usize::from(*x) % ALPHABET.len()]))
        .collect()
}

fn b64(data: &[u8], url_safe: bool, pad: bool) -> String {
    let std_a = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let url_a = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let a = if url_safe { url_a } else { std_a };
    let mut out = String::new();
    for c in data.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..=c.len() {
            out.push(char::from(a[((n >> (18 - 6 * i)) & 63) as usize]));
        }
        if pad {
            for _ in c.len()..3 {
                out.push('=');
            }
        }
    }
    out
}

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Match,
    Mismatch,
    NotFound,
    Unavailable,
}

/// ID（秘密でない連番）で引いてから定数時間で比べる表。ダイジェストは検索・一意の鍵にしない。
struct ConfirmationTable {
    rows: Vec<(u64, LowEntropyHmac)>,
}

impl ConfirmationTable {
    fn new() -> Self {
        Self { rows: Vec::new() }
    }

    fn store(
        &mut self,
        id: u64,
        code: &SecretString,
        port: &dyn LowEntropyMacPort,
    ) -> Result<(), LowEntropyHmacError> {
        let h = LowEntropyHmac::of(LowEntropyKind::Confirmation, code, port)?;
        self.rows.push((id, h));
        Ok(())
    }

    fn verify(&self, id: u64, presented: &SecretString, port: &dyn LowEntropyMacPort) -> Outcome {
        let Some((_, stored)) = self.rows.iter().find(|(i, _)| *i == id) else {
            return Outcome::NotFound;
        };
        match LowEntropyHmac::of(LowEntropyKind::Confirmation, presented, port) {
            Err(_) => Outcome::Unavailable,
            Ok(h) => {
                if h.matches_stored(stored.as_bytes()) {
                    Outcome::Match
                } else {
                    Outcome::Mismatch
                }
            }
        }
    }

    fn dump(&self) -> Vec<u8> {
        let mut v = Vec::new();
        for (id, h) in &self.rows {
            v.extend_from_slice(&id.to_be_bytes());
            v.extend_from_slice(h.as_bytes());
        }
        v
    }
}

fn filled(port: &dyn LowEntropyMacPort) -> (ConfirmationTable, Vec<String>) {
    let mut t = ConfirmationTable::new();
    let mut codes = Vec::new();
    for i in 0..N {
        let c = confirmation_code_like(10_000 + i);
        t.store(i, &secret(&c), port).expect("store");
        codes.push(c);
    }
    (t, codes)
}

#[test]
fn confirmation_codes_store_and_verify() {
    let (port, _) = RingMac::from_seed(1);
    let (t, codes) = filled(&port);
    let ok = codes
        .iter()
        .zip(0u64..)
        .filter(|(c, i)| t.verify(*i, &secret(c), &port) == Outcome::Match)
        .count();
    assert!(ok == codes.len(), "every correct code must match");
}

#[test]
fn wrong_code_is_rejected() {
    let (port, _) = RingMac::from_seed(2);
    let (t, codes) = filled(&port);
    let mut accepted = 0;
    for (i, c) in codes.iter().enumerate() {
        let id = i as u64;
        let other = &codes[(i + 1) % codes.len()];
        let mut chars: Vec<char> = c.chars().collect();
        let pos = ALPHABET.iter().position(|a| char::from(*a) == chars[0]);
        chars[0] = char::from(ALPHABET[(pos.expect("in alphabet") + 1) % ALPHABET.len()]);
        let one_off: String = chars.into_iter().collect();
        for wrong in [other.as_str(), one_off.as_str(), "x"] {
            if wrong == c {
                continue;
            }
            if t.verify(id, &secret(wrong), &port) != Outcome::Mismatch {
                accepted += 1;
            }
        }
    }
    assert!(accepted == 0, "a wrong code must never match");
}

#[test]
fn same_code_on_two_records_is_stored_and_verified_independently() {
    let (port, _) = RingMac::from_seed(3);
    let mut t = ConfirmationTable::new();
    let c = confirmation_code_like(77);
    let d = confirmation_code_like(78);
    t.store(1, &secret(&c), &port).expect("store");
    t.store(2, &secret(&c), &port).expect("store");
    assert!(t.verify(1, &secret(&c), &port) == Outcome::Match);
    assert!(t.verify(2, &secret(&c), &port) == Outcome::Match);
    assert!(c != d, "test values must differ");
    assert!(t.verify(1, &secret(&d), &port) == Outcome::Mismatch);
}

#[test]
fn user_code_digest_does_not_verify_as_confirmation() {
    let (port, _) = RingMac::from_seed(4);
    let c = confirmation_code_like(5);
    let mut t = ConfirmationTable::new();
    let h = LowEntropyHmac::of(LowEntropyKind::UserCode, &secret(&c), &port).expect("ok");
    t.rows.push((1, h));
    assert!(t.verify(1, &secret(&c), &port) == Outcome::Mismatch);
}

#[test]
fn other_key_does_not_verify() {
    let (port, _) = RingMac::from_seed(5);
    let (other, _) = RingMac::from_seed(6);
    let (t, codes) = filled(&port);
    let accepted = codes
        .iter()
        .zip(0u64..)
        .filter(|(c, i)| t.verify(*i, &secret(c), &other) == Outcome::Match)
        .count();
    assert!(accepted == 0, "another key must never match");
}

#[test]
fn unknown_record_is_not_found() {
    let (port, _) = RingMac::from_seed(7);
    let (t, codes) = filled(&port);
    assert!(t.verify(N + 1, &secret(&codes[0]), &port) == Outcome::NotFound);
}

#[test]
fn port_failure_fails_closed() {
    let (port, _) = RingMac::from_seed(8);
    let mut t = ConfirmationTable::new();
    let c = confirmation_code_like(9);
    assert!(t.store(1, &secret(&c), &FailingMac).is_err());
    assert!(t.rows.is_empty(), "failed store must add no row");
    t.store(1, &secret(&c), &port).expect("store");
    assert!(t.verify(1, &secret(&c), &FailingMac) == Outcome::Unavailable);
}

#[test]
fn stored_state_holds_no_plaintext() {
    let (port, key) = RingMac::from_seed(9);
    let (t, codes) = filled(&port);
    let dump = t.dump();
    let dump_hex = hex(&dump);
    let mut found = 0;
    let mut check = |needle: &[u8]| {
        if contains(&dump, needle) || contains(dump_hex.as_bytes(), needle) {
            found += 1;
        }
    };
    for c in &codes {
        let raw = c.as_bytes();
        let h = hex(raw);
        for n in [
            raw.to_vec(),
            h.to_uppercase().into_bytes(),
            h.into_bytes(),
            b64(raw, false, true).into_bytes(),
            b64(raw, false, false).into_bytes(),
            b64(raw, true, false).into_bytes(),
        ] {
            check(&n);
        }
    }
    check(&key);
    check(hex(&key).as_bytes());
    assert!(found == 0, "stored state must hold no plaintext or key");
}
