//! SIGN-53 / TASK-822 (1/2): `jsonwebtoken` が `Ed25519` を `alg` として読むかの観測の試験。
//!
//! 依存の振る舞いの観測であり、安全の要求値の試験ではない。〔仮想〕の確認で、spec の「確定」ではない（ACPT-7）。
//! 見るのは識別子を読むかだけで、署名と検証が相互に通るかは見ない（PoC の範囲）。
//! 版上げでこの試験が赤になったら、TASK-822 の確認を起こす合図である。期待を緩めて通さない（AUDB-6）。
//! 記録（`docs/records/task-822-ed25519-check.md`）に新しい観測を足し、利用者に伺う材料を作る。
//! 期待を観測に合わせて書き換えるのは、その記録と同じ PR で行う。
//! `crates/core` の許可リストの試験（`Ed25519` を拒む。SIGN-5・SIGN-8）とは別物で、書き換えない。
//! 鍵・秘密値は使わない。見出しは固定の base64url で、署名部に意味は無い。

use std::str::FromStr;

use jsonwebtoken::{Algorithm, decode_header};

/// `{"alg":"Ed25519","typ":"JWT"}` の base64url。
const HEADER_ED25519: &str = "eyJhbGciOiJFZDI1NTE5IiwidHlwIjoiSldUIn0";
/// `{"alg":"EdDSA","typ":"JWT"}` の base64url。
const HEADER_EDDSA: &str = "eyJhbGciOiJFZERTQSIsInR5cCI6IkpXVCJ9";
/// 意味の無い固定の署名部。
const SIG: &str = "AAAA";

#[test]
fn sign53_ed25519_is_not_parsed_as_algorithm() {
    assert!(Algorithm::from_str("Ed25519").is_err());
}

#[test]
fn sign53_header_with_ed25519_alg_is_rejected() {
    let token = format!("{HEADER_ED25519}.e30.{SIG}");
    assert!(decode_header(&token).is_err());
}

/// 陽性対照: `EdDSA` は読める（SIGN-53 の前提の観測）。
#[test]
fn sign53_eddsa_is_parsed_as_positive_control() {
    assert_eq!(Algorithm::from_str("EdDSA").ok(), Some(Algorithm::EdDSA));
    let token = format!("{HEADER_EDDSA}.e30.{SIG}");
    let header = decode_header(&token).expect("EdDSA header is readable");
    assert_eq!(header.alg, Algorithm::EdDSA);
}
