//! RFC 9449 の本文の例（Figure 2・Figure 13）に対する既知解の試験（AGCR-24。TASK-428 6/8）。
//!
//! SHA-256 と ES256 の検証は、試験専用の `ring` で口を満たす。本番の実装の crate は人が選ぶ（DPOL-10・DPOL-11）。
//! 時計・保管・nonce の鍵・公開 URL は代替の口で、合格は〔仮想〕〔モック〕の範囲の確認である（ACPT-7）。
//! proof は 3 区画の定数に分けて持ち、1 行に JWT の形を置かない。失敗の文言に値を出さない（SECR-23・AGCR-27）。

use fandhe_auth_secret::SecretString;

use super::DpopError;
use super::compact::{check_compact_jwt, check_header_count};
use super::port_fakes::{
    ConfiguredNonceMac, ConfiguredPublicUrl, MemoryReplayStore, fresh_material,
};
use super::public_url::RequestPath;
use super::signature::{
    Es256VerifyPort, SignatureRejected, SignedProof, UNCOMPRESSED_POINT_LEN, verify_proof_signature,
};
use super::test_support::{MAX, MAX_JTI, limits, run, window};
use super::thumbprint::{Sha256Port, key_thumbprint};
use super::verifier::{DpopPorts, PortCheckError, ProofRequest, ProofSite};
use crate::ports::fixed::FixedClock;

// RFC 9449 の図 2 の公開の例（DPoP 証明。アクセストークンは含まない）。例外は spec の D-2026-12-14-1 の (3)(b)。
const PROOF_HEADER_SEG: &str = "\
    eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMjU2IiwiandrIjp7Imt0eSI6\
    IkVDIiwieCI6Imw4dEZyaHgtMzR0VjNoUklDUkRZOXpDa0RscEJoRjQyVVFV\
    ZldWQVdCRnMiLCJ5IjoiOVZFNGpmX09rX282NHpiVFRsY3VOSmFqSG10NnY5\
    VERWclUwQ2R2R1JEQSIsImNydiI6IlAtMjU2In19";
const FIG2_PAYLOAD_SEG: &str = "\
    eyJqdGkiOiItQndDM0VTYzZhY2MybFRjIiwiaHRtIjoiUE9TVCIsImh0dSI6\
    Imh0dHBzOi8vc2VydmVyLmV4YW1wbGUuY29tL3Rva2VuIiwiaWF0IjoxNTYy\
    MjYyNjE2fQ";
const FIG2_SIG_SEG: &str = "\
    2-GxA6T8lP4vfrg8v-FdWP0A0zdrj8igiMLvqRMUvwnQg4PtFLbdLXiOSsX0\
    x7NVY-FNyJK70nfbV37xRZT3Lg";
const FIG13_PAYLOAD_SEG: &str = "\
    eyJqdGkiOiJlMWozVl9iS2ljOC1MQUVCIiwiaHRtIjoiR0VUIiwiaHR1Ijoi\
    aHR0cHM6Ly9yZXNvdXJjZS5leGFtcGxlLm9yZy9wcm90ZWN0ZWRyZXNvdXJj\
    ZSIsImlhdCI6MTU2MjI2MjYxOCwiYXRoIjoiZlVIeU8ycjJaM0RaNTNFc05y\
    V0JiMHhXWG9hTnk1OUlpS0NBcWtzbVFFbyJ9";
const FIG13_SIG_SEG: &str = "\
    2oW9RP35yRqzhrtNP86L-Ey71EOptxRimPPToA1plemAgR6pxHF8y6-yqyVn\
    mcw6Fy1dqd-jfxSYoMxhAJpLjA";

// RFC 9449 の図 2・図 13 の公開の例の値（上の `FIG2_*`・`FIG13_*` と下の値）。秘密値ではない。
// 固定値で置く例外は spec の D-2026-12-14-1 の (3)(a)(b)（利用者の決定。範囲はこの試験ファイルの RFC の値）。
// 規約の記録は .claude/rules/secret-values.md の 2026-12-14 の追記。
const RFC_ACCESS_VALUE: &str = "Kz~8mXK1EalYznwH-LC-1fBAo.4Ljp~zsPE_NeO.gxU";
const RFC_JKT: &str = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I";
const FIG2_IAT_S: i64 = 1_562_262_616;
const FIG13_IAT_S: i64 = 1_562_262_618;

/// 試験専用の SHA-256（`ring`）。本番の実装の選びではない。
struct RingSha;

impl Sha256Port for RingSha {
    fn digest(&self, input: &[u8]) -> [u8; 32] {
        let d = ring::digest::digest(&ring::digest::SHA256, input);
        let mut out = [0u8; 32];
        out.copy_from_slice(d.as_ref());
        out
    }
}

/// 試験専用の ES256 の検証（`ring`）。本番の実装の選びではない。
struct RingEs256;

impl Es256VerifyPort for RingEs256 {
    fn verify_es256(
        &self,
        public_key: &[u8; UNCOMPRESSED_POINT_LEN],
        signing_input: &[u8],
        signature: &[u8; 64],
    ) -> Result<(), SignatureRejected> {
        ring::signature::UnparsedPublicKey::new(
            &ring::signature::ECDSA_P256_SHA256_FIXED,
            public_key,
        )
        .verify(signing_input, signature)
        .map_err(|_| SignatureRejected)
    }
}

fn fig2(sig: &str) -> String {
    [PROOF_HEADER_SEG, FIG2_PAYLOAD_SEG, sig].join(".")
}

fn fig13(sig: &str) -> String {
    [PROOF_HEADER_SEG, FIG13_PAYLOAD_SEG, sig].join(".")
}

/// D1・D2・D3〜D7 を本物の ES256 で通す。
fn verify(value: &str) -> Result<SignedProof, DpopError> {
    check_header_count(&[value.as_bytes()])?;
    let proof = check_compact_jwt(value.as_bytes(), MAX)?;
    verify_proof_signature(&proof, MAX_JTI, &RingEs256)
}

type Ports = DpopPorts<FixedClock, MemoryReplayStore, ConfiguredNonceMac, ConfiguredPublicUrl>;

fn ports(now_s: i64, base: &str, path: &str) -> Ports {
    DpopPorts::new(
        FixedClock::new(now_s * 1000),
        MemoryReplayStore::with_retention_ms(window().acceptance_span_ms()),
        ConfiguredNonceMac::present(fresh_material()),
        ConfiguredPublicUrl::new(base, &[path]),
    )
}

const TOKEN_URL: &str = "https://server.example.com";
const RESOURCE_URL: &str = "https://resource.example.org";

fn token_check(p: &Ports, s: &SignedProof) -> Result<(), PortCheckError> {
    let path = RequestPath::new("/token").unwrap();
    let req = ProofRequest {
        client_id: "client-a",
        method: "POST",
        path: &path,
        site: ProofSite::TokenEndpoint,
    };
    run(p.check_with_ports(s, &req, limits(), &RingSha)).map(|_| ())
}

fn resource_check(
    p: &Ports,
    s: &SignedProof,
    token: &str,
    jkt: &str,
) -> Result<(), PortCheckError> {
    let path = RequestPath::new("/protectedresource").unwrap();
    let access = SecretString::new(token.to_string());
    let req = ProofRequest {
        client_id: "client-a",
        method: "GET",
        path: &path,
        site: ProofSite::Resource {
            access_token: &access,
            cnf_jkt: Some(jkt),
        },
    };
    run(p.check_with_ports(s, &req, limits(), &RingSha)).map(|_| ())
}

#[test]
fn figure_2_passes_with_real_crypto() {
    let signed = verify(&fig2(FIG2_SIG_SEG)).expect("D1-D7");
    assert_eq!(signed.claims().jti(), "-BwC3ESc6acc2lTc");
    assert!(token_check(&ports(FIG2_IAT_S, TOKEN_URL, "/token"), &signed).is_ok());
}

#[test]
fn figure_13_passes_with_real_crypto() {
    let signed = verify(&fig13(FIG13_SIG_SEG)).expect("D1-D7");
    let p = ports(FIG13_IAT_S, RESOURCE_URL, "/protectedresource");
    assert!(resource_check(&p, &signed, RFC_ACCESS_VALUE, RFC_JKT).is_ok());
}

#[test]
fn thumbprint_matches_the_rfc_value() {
    for value in [fig2(FIG2_SIG_SEG), fig13(FIG13_SIG_SEG)] {
        let signed = verify(&value).expect("D1-D7");
        let t = key_thumbprint(signed.key(), &RingSha);
        assert_eq!(t.to_base64url(), RFC_JKT);
        assert!(t.matches_jkt(RFC_JKT));
    }
}

#[test]
fn wrong_access_token_is_refused_at_ath() {
    let signed = verify(&fig13(FIG13_SIG_SEG)).expect("D1-D7");
    let p = ports(FIG13_IAT_S, RESOURCE_URL, "/protectedresource");
    // 対照の値は RFC の値から実行時に作る（D-2026-12-14-1 の例外は RFC 9449 の値に限るため、別の固定値を置かない）。
    let other_token = format!("{RFC_ACCESS_VALUE}x");
    let r = resource_check(&p, &signed, &other_token, RFC_JKT);
    assert!(r == Err(PortCheckError::Proof(DpopError::Ath)));
}

#[test]
fn wrong_cnf_jkt_is_refused_at_d13() {
    let signed = verify(&fig13(FIG13_SIG_SEG)).expect("D1-D7");
    let p = ports(FIG13_IAT_S, RESOURCE_URL, "/protectedresource");
    // 先頭 1 文字だけ変えた jkt を実行時に作る（上と同じ理由で固定値を置かない）。
    assert!(!RFC_JKT.starts_with('1'));
    let mut other_jkt = String::from("1");
    other_jkt.push_str(&RFC_JKT[1..]);
    let r = resource_check(&p, &signed, RFC_ACCESS_VALUE, &other_jkt);
    assert!(r == Err(PortCheckError::Proof(DpopError::CnfJkt)));
}

#[test]
fn stale_clock_is_refused_at_iat() {
    let signed = verify(&fig2(FIG2_SIG_SEG)).expect("D1-D7");
    let r = token_check(&ports(FIG2_IAT_S + 3600, TOKEN_URL, "/token"), &signed);
    assert!(r == Err(PortCheckError::Proof(DpopError::Iat)));
}

#[test]
fn flipped_signature_is_refused_by_real_verification() {
    let mut flipped = String::from("3");
    flipped.push_str(&FIG2_SIG_SEG[1..]);
    assert!(matches!(verify(&fig2(&flipped)), Err(DpopError::Signature)));
}

#[test]
fn signature_of_another_proof_is_refused() {
    let mixed = [PROOF_HEADER_SEG, FIG13_PAYLOAD_SEG, FIG2_SIG_SEG].join(".");
    assert!(matches!(verify(&mixed), Err(DpopError::Signature)));
}

#[test]
fn replay_of_figure_2_is_refused() {
    let signed = verify(&fig2(FIG2_SIG_SEG)).expect("D1-D7");
    let p = ports(FIG2_IAT_S, TOKEN_URL, "/token");
    assert!(token_check(&p, &signed).is_ok());
    assert!(token_check(&p, &signed) == Err(PortCheckError::ReplayRefused));
}
