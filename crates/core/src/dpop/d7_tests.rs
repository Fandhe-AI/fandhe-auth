//! D7 の試験（AGCR-17）。生成は決定的で、依存を足さない。
//!
//! 口は stub で、暗号の計算をしない。ここで確かめるのは、core が正しいバイト列を口へ渡すこと、口の拒否が
//! D7 の拒否になること、拒否の後に先へ進めないことまで。stub の合格は実物の暗号での拒否
//! （曲線外の点・短い `r`/`s` など）の証拠ではなく、それは口の実装の試験が担う（ACPT-7）。
//! 土台は RFC 9449 4.1 の公開の例。長さの上限 4096 と `jti` の 128 は試験側の値で、本番の定数ではない（TASK-428）。

use core::cell::Cell;

use super::compact::{CompactProof, check_compact_jwt};
use super::d6_tests::{header_with, jwk_with, q};
use super::signature::{
    Es256VerifyPort, SignatureRejected, UNCOMPRESSED_POINT_LEN, verify_proof_signature,
};
use super::test_support::enc;
use super::{DpopCheck, DpopError};

const MAX: usize = 4096;
const MAX_JTI: usize = 128;
const X: &str = "l8tFrhx-34tV3hRICRDY9zCkDlpBhF42UQUfWVAWBFs";
const Y: &str = "9VE4jf_Ok_o64zbTTlcuNJajHmt6v9TDVrU0CdvGRDA";
const SIG: &str =
    "2-GxA6T8lP4vfrg8v-FdWP0A0zdrj8igiMLvqRMUvwnQg4PtFLbdLXiOSsX0x7NVY-FNyJK70nfbV37xRZT3Lg";
const PAYLOAD: &str = r#"{"jti":"-BwC3ESc6acc2lTc","htm":"POST","htu":"https://server.example.com/token","iat":1562262616}"#;

fn header(x: &str, y: &str) -> String {
    header_with(&jwk_with(0, &q("EC"), &q("P-256"), &q(x), &q(y), ""))
}

fn build(h: &str, p: &str, sig: &str) -> String {
    format!("{}.{}.{sig}", enc(h.as_bytes()), enc(p.as_bytes()))
}

fn good() -> String {
    build(&header(X, Y), PAYLOAD, SIG)
}

fn decode_sig(s: &str) -> Vec<u8> {
    super::base64url::decode(s.as_bytes()).expect("sig")
}

/// 既知の（公開鍵・署名入力・署名）の組に完全一致したときだけ通す。呼び出しを数える。
struct KnownTriple {
    key: [u8; UNCOMPRESSED_POINT_LEN],
    input: Vec<u8>,
    sig: Vec<u8>,
    calls: Cell<usize>,
    seen_key: Cell<Option<[u8; UNCOMPRESSED_POINT_LEN]>>,
}

impl KnownTriple {
    fn for_proof(v: &str) -> Self {
        let x = decode_sig(X);
        let y = decode_sig(Y);
        let mut key = [0u8; UNCOMPRESSED_POINT_LEN];
        key[0] = 0x04;
        key[1..33].copy_from_slice(&x);
        key[33..].copy_from_slice(&y);
        let dot = v.rfind('.').expect("dot");
        Self {
            key,
            input: v.as_bytes()[..dot].to_vec(),
            sig: decode_sig(SIG),
            calls: Cell::new(0),
            seen_key: Cell::new(None),
        }
    }
}

impl Es256VerifyPort for KnownTriple {
    fn verify_es256(
        &self,
        public_key: &[u8; UNCOMPRESSED_POINT_LEN],
        signing_input: &[u8],
        signature: &[u8; 64],
    ) -> Result<(), SignatureRejected> {
        self.calls.set(self.calls.get() + 1);
        self.seen_key.set(Some(*public_key));
        if *public_key == self.key && signing_input == self.input && signature[..] == self.sig[..] {
            Ok(())
        } else {
            Err(SignatureRejected)
        }
    }
}

/// 常に拒否する。呼び出し回数を数える。
struct AlwaysReject {
    calls: Cell<usize>,
}

impl AlwaysReject {
    fn new() -> Self {
        Self {
            calls: Cell::new(0),
        }
    }
}

impl Es256VerifyPort for AlwaysReject {
    fn verify_es256(
        &self,
        _: &[u8; UNCOMPRESSED_POINT_LEN],
        _: &[u8],
        _: &[u8; 64],
    ) -> Result<(), SignatureRejected> {
        self.calls.set(self.calls.get() + 1);
        Err(SignatureRejected)
    }
}

fn parse(v: &str) -> CompactProof<'_> {
    check_compact_jwt(v.as_bytes(), MAX).expect("D2")
}

/// 既知の組に照らして D7 まで流し、結果の拒否の区分を返す。
fn run(reference: &str, candidate: &str) -> (Result<(), DpopError>, usize) {
    let port = KnownTriple::for_proof(reference);
    let proof = parse(candidate);
    let r = verify_proof_signature(&proof, MAX_JTI, &port).map(|_| ());
    (r, port.calls.get())
}

fn assert_signature_reject(reference: &str, candidate: &str) {
    let (r, calls) = run(reference, candidate);
    assert_eq!(r, Err(DpopError::Signature));
    assert_eq!(calls, 1);
}

#[test]
fn agcr_17_positive_control_rfc_example_reaches_the_port_with_exact_bytes() {
    let v = good();
    let port = KnownTriple::for_proof(&v);
    let proof = parse(&v);
    let signed = verify_proof_signature(&proof, MAX_JTI, &port).expect("D7");
    assert_eq!(port.calls.get(), 1);
    let key = port.seen_key.get().expect("key");
    assert_eq!(key[0], 0x04);
    assert_eq!(&key[1..33], signed.key().x());
    assert_eq!(&key[33..], signed.key().y());
    assert_eq!(signed.claims().iat(), 1_562_262_616);
    assert_eq!(format!("{signed:?}"), "SignedProof(..)");
}

#[test]
fn agcr_17_flipped_signature_bits_are_rejected_at_many_positions() {
    let v = good();
    let sig = decode_sig(SIG);
    for pos in [0, 1, 17, 31, 32, 33, 48, 62, 63] {
        for bit in [0u8, 3, 7] {
            let mut s = sig.clone();
            s[pos] ^= 1 << bit;
            let cand = build(&header(X, Y), PAYLOAD, &enc(&s));
            assert_signature_reject(&v, &cand);
        }
    }
}

#[test]
fn agcr_17_signature_under_a_different_key_is_rejected() {
    let v = good();
    // 座標だけ別の値に替える。署名は元のまま。
    let other = enc(&[7u8; 32]);
    assert_signature_reject(&v, &build(&header(&other, Y), PAYLOAD, SIG));
    assert_signature_reject(&v, &build(&header(X, &other), PAYLOAD, SIG));
}

#[test]
fn agcr_17_tampered_claims_are_rejected_one_at_a_time() {
    let v = good();
    for tampered in [
        PAYLOAD.replace("-BwC3ESc6acc2lTc", "-BwC3ESc6acc2lTd"),
        PAYLOAD.replace("POST", "GET"),
        PAYLOAD.replace("server.example.com", "evil.example.com"),
        PAYLOAD.replace("1562262616", "1562262617"),
    ] {
        assert_signature_reject(&v, &build(&header(X, Y), &tampered, SIG));
    }
}

#[test]
fn agcr_17_whitespace_only_change_is_rejected_because_received_bytes_are_verified() {
    let v = good();
    let spaced = PAYLOAD.replace(',', ", ");
    assert_signature_reject(&v, &build(&header(X, Y), &spaced, SIG));
}

#[test]
fn agcr_17_point_off_the_curve_reaches_the_port_and_its_rejection_is_d7() {
    let v = good();
    let mut y = decode_sig(Y);
    y[31] ^= 1;
    assert_signature_reject(&v, &build(&header(X, &enc(&y)), PAYLOAD, SIG));
}

#[test]
fn agcr_15_short_signatures_stay_in_d5_and_never_reach_the_port() {
    let sig = decode_sig(SIG);
    for len in 1..64 {
        let cand = build(&header(X, Y), PAYLOAD, &enc(&sig[..len]));
        let port = AlwaysReject::new();
        let proof = parse(&cand);
        assert_eq!(
            verify_proof_signature(&proof, MAX_JTI, &port).map(|_| ()),
            Err(DpopError::Alg)
        );
        assert_eq!(port.calls.get(), 0);
    }
}

#[test]
fn agcr_17_earlier_checks_reject_before_the_port_is_called() {
    let base = header(X, Y);
    let cases: [(String, DpopCheck); 4] = [
        (
            build(&base.replace("dpop+jwt", "jwt"), PAYLOAD, SIG),
            DpopCheck::Typ,
        ),
        (
            build(&base.replace("ES256", "ES384"), PAYLOAD, SIG),
            DpopCheck::Alg,
        ),
        (
            build(
                &header_with(&jwk_with(0, &q("RSA"), &q("P-256"), &q(X), &q(Y), "")),
                PAYLOAD,
                SIG,
            ),
            DpopCheck::Jwk,
        ),
        (
            build(&base, &PAYLOAD.replace("\"htm\":\"POST\",", ""), SIG),
            DpopCheck::RequiredClaims,
        ),
    ];
    for (cand, check) in cases {
        let port = AlwaysReject::new();
        let proof = parse(&cand);
        let err = verify_proof_signature(&proof, MAX_JTI, &port)
            .map(|_| ())
            .unwrap_err();
        assert_eq!(err.check(), check);
        assert_eq!(port.calls.get(), 0);
    }
}

#[test]
fn agcr_17_signature_is_checked_regardless_of_claim_meaning() {
    // htm・htu・iat の意味がおかしくても正しくても、口が拒否すれば同じ D7 の拒否になる。
    let odd = PAYLOAD
        .replace("POST", "NOT-A-METHOD")
        .replace("https://server.example.com/token", "ftp://x")
        .replace("1562262616", "-1");
    for p in [PAYLOAD.to_string(), odd] {
        let cand = build(&header(X, Y), &p, SIG);
        let port = AlwaysReject::new();
        let proof = parse(&cand);
        assert_eq!(
            verify_proof_signature(&proof, MAX_JTI, &port).map(|_| ()),
            Err(DpopError::Signature)
        );
        assert_eq!(port.calls.get(), 1);
    }
}

#[test]
fn agcr_27_d7_rejection_carries_no_input() {
    assert_eq!(DpopError::Signature.to_string(), "dpop proof rejected (D7)");
    assert_eq!(DpopError::Signature.check().id(), "D7");
    assert_eq!(DpopError::Signature.check().behavior_id(), "AGCR-17");
    assert_eq!(format!("{:?}", DpopError::Signature), "Signature");
    assert_eq!(format!("{SignatureRejected:?}"), "SignatureRejected");
}
