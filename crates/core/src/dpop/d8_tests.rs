//! D8 の試験（AGCR-18）。生成は決定的で、依存を足さない。
//!
//! 口は stub で暗号の計算をしない。合格は proof の受理でも〔実機〕の証拠でもない（ACPT-7）。
//! stub は、その proof の（鍵・署名入力・署名）に完全一致したときだけ D7 を通す。
//! `htm` を替えると署名入力が変わるので、替えた proof そのものを既知の組にする（署名は合成のバイト列）。

use std::collections::HashSet;

use super::compact::check_compact_jwt;
use super::method::check_htm;
use super::rejection::{DpopRejection, ProofPlace};
use super::signature::{
    Es256VerifyPort, SignatureRejected, SignedProof, UNCOMPRESSED_POINT_LEN, verify_proof_signature,
};
use super::test_support::{Proof, base, bytes};
use super::{DpopCheck, DpopError};

const MAX: usize = 4096;
const MAX_JTI: usize = 128;

struct Exact {
    key: [u8; UNCOMPRESSED_POINT_LEN],
    input: Vec<u8>,
    sig: Vec<u8>,
}

impl Es256VerifyPort for Exact {
    fn verify_es256(
        &self,
        public_key: &[u8; UNCOMPRESSED_POINT_LEN],
        signing_input: &[u8],
        signature: &[u8; 64],
    ) -> Result<(), SignatureRejected> {
        if *public_key == self.key && signing_input == self.input && signature[..] == self.sig[..] {
            Ok(())
        } else {
            Err(SignatureRejected)
        }
    }
}

/// `jwk` を差し替えない proof を D7 まで通す。
fn run_d7(p: &Proof) -> Result<SignedProof, DpopError> {
    let v = p.render();
    let mut key = [0u8; UNCOMPRESSED_POINT_LEN];
    key[0] = 0x04;
    key[1..33].copy_from_slice(&bytes(p.i, 0, 32));
    key[33..].copy_from_slice(&bytes(p.i, 1, 32));
    let dot = v.rfind('.').expect("dot");
    let port = Exact {
        key,
        input: v.as_bytes()[..dot].to_vec(),
        sig: p.sig.clone(),
    };
    let proof = check_compact_jwt(v.as_bytes(), MAX).expect("D2");
    verify_proof_signature(&proof, MAX_JTI, &port)
}

fn signed(p: &Proof) -> SignedProof {
    run_d7(p).expect("D7")
}

fn with_htm(i: usize, htm: &str) -> Proof {
    base(i).p("htm", &format!("\"{htm}\""))
}

const OTHERS: [&str; 6] = ["GET", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"];

/// 要求のメソッド `req` に対し、`i` ごとに異なる不一致の `htm` を作る。
fn mismatch(req: &str, i: usize) -> String {
    match i % 10 {
        0 => OTHERS[(i / 10) % OTHERS.len()].to_string(),
        1 => req.to_ascii_lowercase(),
        2 => format!(" {req}"),
        3 => format!("{req} "),
        4 => req[..req.len() - 1].to_string(),
        5 => format!("{req}X"),
        6 => String::new(),
        7 => "*".to_string(),
        8 => format!("{req},{req}"),
        _ => req.replace('O', "\u{ff2f}").replace('E', "\u{ff25}"),
    }
}

fn negative_100(req: &str, place: ProofPlace, want: DpopRejection) {
    let mut seen = HashSet::new();
    let mut passed = 0;
    for i in 0..100 {
        let htm = mismatch(req, i);
        // htm が要求と偶然一致する組は作らない（GET の要求で "GET" を返す 0 番など）。
        let htm = if htm == req { format!("{req}!") } else { htm };
        assert!(seen.insert(format!("{i}:{htm}")));
        let s = signed(&with_htm(i, &htm));
        match check_htm(&s, req) {
            Ok(()) => passed += 1,
            Err(e) => {
                assert_eq!(e, DpopError::Htm);
                assert_eq!(e.check(), DpopCheck::Htm);
                assert_eq!(e.rejection_at(place), want);
            }
        }
        // 陽性対照: 同じ i で一致する proof は通る。
        assert_eq!(check_htm(&signed(&with_htm(i, req)), req), Ok(()));
    }
    assert_eq!(passed, 0);
    assert_eq!(seen.len(), 100);
}

#[test]
fn agcr_18_token_endpoint_mismatch_is_rejected_100() {
    negative_100(
        "POST",
        ProofPlace::TokenEndpoint,
        DpopRejection::InvalidDpopProof,
    );
}

#[test]
fn agcr_18_resource_mismatch_is_rejected_100() {
    for req in ["GET", "PUT", "DELETE", "PATCH", "POST"] {
        negative_100(req, ProofPlace::Resource, DpopRejection::Unauthorized);
    }
}

#[test]
fn agcr_18_passes_d8_when_exactly_equal() {
    for req in ["POST", "GET", "PUT", "DELETE", "PATCH"] {
        for i in 0..100 {
            assert_eq!(check_htm(&signed(&with_htm(i, req)), req), Ok(()));
        }
    }
}

// 今の扱いの記録。エスケープを解いた後で比べる採否は人の確認待ち（TASK-431・AGCR-29）。
#[test]
fn agcr_18_compares_after_json_unescape() {
    let s = signed(&with_htm(0, "\\u0050OST"));
    assert_eq!(check_htm(&s, "POST"), Ok(()));
    assert_eq!(check_htm(&s, "\\u0050OST"), Err(DpopError::Htm));
}

#[test]
fn agcr_18_empty_on_both_sides_is_rejected() {
    let s = signed(&with_htm(0, ""));
    assert_eq!(check_htm(&s, ""), Err(DpopError::Htm));
}

#[test]
fn agcr_18_signature_failure_comes_first() {
    let mut p = with_htm(0, "GET");
    let mut sig = p.sig.clone();
    sig[0] ^= 1;
    let good = p.clone();
    p = p.sig(sig);
    let v = good.render();
    let dot = v.rfind('.').expect("dot");
    let mut key = [0u8; UNCOMPRESSED_POINT_LEN];
    key[0] = 0x04;
    key[1..33].copy_from_slice(&bytes(0, 0, 32));
    key[33..].copy_from_slice(&bytes(0, 1, 32));
    let port = Exact {
        key,
        input: v.as_bytes()[..dot].to_vec(),
        sig: good.sig.clone(),
    };
    let vp = p.render();
    let proof = check_compact_jwt(vp.as_bytes(), MAX).expect("D2");
    let r = verify_proof_signature(&proof, MAX_JTI, &port);
    assert_eq!(r.err(), Some(DpopError::Signature));
}

#[test]
fn agcr_18_rejection_kinds_for_all_checks() {
    let all = [
        DpopError::HeaderCount,
        DpopError::MalformedJwt,
        DpopError::RequiredClaims,
        DpopError::Typ,
        DpopError::Alg,
        DpopError::Jwk,
        DpopError::Signature,
        DpopError::Htm,
    ];
    for e in all {
        let t = e.rejection_at(ProofPlace::TokenEndpoint);
        assert_eq!(t, DpopRejection::InvalidDpopProof);
        assert_eq!(t.oauth_error(), Some("invalid_dpop_proof"));
        let r = e.rejection_at(ProofPlace::Resource);
        assert_eq!(r, DpopRejection::Unauthorized);
        assert_eq!(r.oauth_error(), None);
    }
}

#[test]
fn agcr_27_htm_error_text_is_fixed() {
    let s = signed(&with_htm(0, "SECRETMETHOD"));
    let e = check_htm(&s, "POST").unwrap_err();
    assert_eq!(e.to_string(), "dpop proof rejected (D8)");
    assert_eq!(format!("{e:?}"), "Htm");
}
