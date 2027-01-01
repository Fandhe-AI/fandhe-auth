//! core の発行経路の実署名のトークンを、core の `jws_verify` の全段へ通す試験（TASK-371 の 6/8。`SIGN-51`・`SIGN-48`）。
//!
//! - 検証の設定の方式・種別・`iss`・`aud` は発行側の値で固定し、トークンのヘッダから導かない（`SIGN-6`）。
//! - 下流の検証部と独立した Provider は通していないので、通っても `SIGN-48`・`SIGN-51` を満たさない（ACPT-7）。
//! - 失敗の表示は固定のラベルと件数だけで、トークンとクレームの値を出さない（SECR-23）。

use std::cell::Cell;
use std::collections::BTreeMap;

use aws_lc_rs::signature::{RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents};
use fandhe_auth_secret::SecretString;

use super::claims_stage::ClaimsChecked;
use super::logout_token_issue_tests::{ISSUED_NAMES, top_level_names};
use super::signature_stage::*;
use super::signature_stage_tests::{RingEs256Verify, key_set_from};
use super::*;
use crate::dpop::{SignatureRejected, base64url};
use crate::jws_issue::issued_tokens::{IssuedSet, IssuedToken, issue_provider_tokens};

/// 1 区画の件数。要件の値ではない。
const PER_CELL: usize = 100;
/// 生成器の期限の長さ（秒）。期限切れの対照の時刻に使う。
pub(super) const LIFETIME_SECS: u64 = 120;

/// `aws-lc-rs` で実際に検証する RS256 の口。呼び出しを数える。
struct AwsLcRs256Verify {
    calls: Cell<usize>,
}

impl Rs256VerifyPort for AwsLcRs256Verify {
    fn verify_rs256(
        &self,
        modulus: &[u8],
        exponent: &[u8],
        signing_input: &[u8],
        signature: &[u8],
    ) -> Result<(), SignatureRejected> {
        self.calls.set(self.calls.get() + 1);
        RsaPublicKeyComponents {
            n: modulus,
            e: exponent,
        }
        .verify(&RSA_PKCS1_2048_8192_SHA256, signing_input, signature)
        .map_err(|_| SignatureRejected)
    }
}

pub(super) struct Ports {
    es: RingEs256Verify,
    rs: AwsLcRs256Verify,
}

impl Ports {
    pub(super) fn new() -> Self {
        Self {
            es: RingEs256Verify::new(),
            rs: AwsLcRs256Verify {
                calls: Cell::new(0),
            },
        }
    }

    pub(super) fn verify_ports(&self) -> VerifyPorts<'_> {
        VerifyPorts {
            es256: &self.es,
            rs256: &self.rs,
        }
    }

    pub(super) fn calls(&self) -> (usize, usize) {
        (self.es.calls.get(), self.rs.calls.get())
    }
}

/// 種別ごとの期待する `aud`。
pub(super) fn audience(set: &IssuedSet, kind: TokenKind) -> &'static str {
    match kind {
        TokenKind::Access => set.api_audience,
        TokenKind::Id | TokenKind::Logout => set.client_id,
    }
}

/// 方式・種別・`iss`・`aud` を発行側の値で固定した検証の設定。
fn config(set: &IssuedSet, of: &IssuedToken, aud: &str) -> VerifierConfig {
    VerifierConfig::new(
        VerifyIssuer::new(set.iss.as_str()).expect("iss"),
        VerifyAudience::new(aud).expect("aud"),
        of.kind,
        of.alg,
    )
}

/// 署名の段だけを通す。受理ではなく、クレームの段は見ない。
pub(super) fn verify_signature<'t>(
    set: &IssuedSet,
    of: &IssuedToken,
    token: &'t str,
    aud: &str,
    keys: &VerifyKeySet,
    ports: &Ports,
) -> Result<SignatureChecked<'t>, VerifyRejection> {
    config(set, of, aud)
        .allowlist()
        .verify_compact(token, keys, &ports.verify_ports())
}

/// 署名の段を通ったものをクレームの段に通す。
pub(super) fn check_stage<'t>(
    set: &IssuedSet,
    of: &IssuedToken,
    aud: &str,
    checked: SignatureChecked<'t>,
    now_secs: u64,
) -> Result<ClaimsChecked<'t>, VerifyRejection> {
    let now_ms = i64::try_from(now_secs * 1000).expect("time");
    config(set, of, aud).check_claims(checked, now_ms)
}

pub(super) fn verify<'t>(
    set: &IssuedSet,
    of: &IssuedToken,
    token: &'t str,
    aud: &str,
    keys: &VerifyKeySet,
    ports: &Ports,
    now_secs: u64,
) -> Result<ClaimsChecked<'t>, VerifyRejection> {
    verify_signature(set, of, token, aud, keys, ports)
        .and_then(|c| check_stage(set, of, aud, c, now_secs))
}

pub(super) fn cell_label(t: &IssuedToken) -> (&'static str, &'static str) {
    let kind = match t.kind {
        TokenKind::Id => "id",
        TokenKind::Access => "access",
        TokenKind::Logout => "logout",
    };
    (kind, t.alg.header_name())
}

/// 受理の件数と、拒否の理由ごとの件数。
#[derive(Default)]
pub(super) struct Tally {
    pub(super) accepted: usize,
    pub(super) rejected: BTreeMap<&'static str, usize>,
}

impl Tally {
    pub(super) fn add(&mut self, result: Result<ClaimsChecked<'_>, VerifyRejection>) {
        match result {
            Ok(_) => self.accepted += 1,
            Err(e) => *self.rejected.entry(e.reason()).or_default() += 1,
        }
    }
}

#[test]
fn sign51_issued_tokens_pass_every_core_verify_stage() {
    let set = issue_provider_tokens(PER_CELL);
    let keys = key_set_from(&set.jwks);
    let ports = Ports::new();
    let mut cells: BTreeMap<(&str, &str), Tally> = BTreeMap::new();
    let mut alg_mismatch = 0;
    for t in &set.tokens {
        let aud = audience(&set, t.kind);
        let result = verify(&set, t, t.token.expose(), aud, &keys, &ports, set.issued_at);
        alg_mismatch += usize::from(result.as_ref().is_ok_and(|c| c.alg() != t.alg));
        cells.entry(cell_label(t)).or_default().add(result);
    }
    assert_eq!(cells.len(), 6, "cells");
    for (label, tally) in &cells {
        assert!(tally.rejected.is_empty(), "{label:?}: {:?}", tally.rejected);
        assert_eq!(tally.accepted, PER_CELL, "{label:?}");
    }
    assert_eq!(alg_mismatch, 0, "accepted alg");
    assert_eq!(ports.calls(), (3 * PER_CELL, 3 * PER_CELL), "port calls");
}

/// 検証を通った指定の種別の、方式と最上位のクレーム名。
fn verified_names(set: &IssuedSet, kind: TokenKind) -> Vec<(SigningAlg, Vec<String>)> {
    let keys = key_set_from(&set.jwks);
    let ports = Ports::new();
    let out: Vec<_> = set
        .tokens
        .iter()
        .filter(|t| t.kind == kind)
        .filter_map(|t| {
            let aud = audience(set, kind);
            let token = t.token.expose();
            verify(set, t, token, aud, &keys, &ports, set.issued_at)
                .ok()
                .map(|c| (t.alg, top_level_names(&c)))
        })
        .collect();
    assert_eq!(out.len(), 2 * PER_CELL, "verified count");
    out
}

/// 必須の欠けがある件数と、禁止の名前がある件数。
fn missing_and_forbidden(
    names: &[(SigningAlg, Vec<String>)],
    required: &[&str],
    forbidden: &[&str],
) -> (usize, usize) {
    let has = |all: &[String], want: &str| all.iter().any(|n| n == want);
    let missing = names
        .iter()
        .filter(|(_, all)| !required.iter().all(|r| has(all, r)))
        .count();
    let found = names
        .iter()
        .filter(|(_, all)| forbidden.iter().any(|f| has(all, f)))
        .count();
    (missing, found)
}

#[test]
fn sign11_verified_access_tokens_have_the_expected_claim_names() {
    let names = verified_names(&issue_provider_tokens(PER_CELL), TokenKind::Access);
    let required = [
        "iss",
        "sub",
        "aud",
        "exp",
        "iat",
        "jti",
        "client_id",
        "scope",
        "sid",
    ];
    let forbidden = ["events", "nonce", "at_hash"];
    assert_eq!(
        missing_and_forbidden(&names, &required, &forbidden),
        (0, 0),
        "missing, forbidden"
    );
    // 昇順。
    let exact = [
        "acr",
        "amr",
        "aud",
        "auth_time",
        "client_id",
        "exp",
        "https://issuer.example.test/claims/auth_event_id",
        "iat",
        "iss",
        "jti",
        "scope",
        "sid",
        "sub",
    ];
    let other = names.iter().filter(|(_, all)| *all != exact).count();
    assert_eq!(other, 0, "claim name set");
}

#[test]
fn sign12_verified_logout_tokens_have_the_expected_claim_names() {
    let names = verified_names(&issue_provider_tokens(PER_CELL), TokenKind::Logout);
    let required = ["iss", "aud", "exp", "iat", "jti", "events"];
    let forbidden = ["nonce", "scope", "at_hash", "client_id"];
    assert_eq!(
        missing_and_forbidden(&names, &required, &forbidden),
        (0, 0),
        "missing, forbidden"
    );
    let neither = names
        .iter()
        .filter(|(_, all)| !all.iter().any(|n| n == "sub" || n == "sid"))
        .count();
    assert_eq!(neither, 0, "sub or sid");
    let other = names.iter().filter(|(_, all)| *all != ISSUED_NAMES).count();
    assert_eq!(other, 0, "claim name set");
}

/// ID トークンのペイロードは試験側の組み立てなので照合は循環になり、`SIGN-12` の合格に数えない（TODO(TASK-284)）。
/// `nonce` の有無のどちらも受理されることも見る（`OPRV-38`）。
#[test]
fn sign12_verified_id_tokens_have_the_test_built_claim_names() {
    let names = verified_names(&issue_provider_tokens(PER_CELL), TokenKind::Id);
    let required = ["iss", "sub", "aud", "exp", "iat", "sid"];
    let forbidden = ["events", "scope", "client_id", "jti"];
    assert_eq!(
        missing_and_forbidden(&names, &required, &forbidden),
        (0, 0),
        "missing, forbidden"
    );
    for alg in SigningAlg::ALL {
        let with_nonce = names
            .iter()
            .filter(|(a, all)| *a == alg && all.iter().any(|n| n == "nonce"))
            .count();
        assert_eq!(with_nonce, PER_CELL / 2, "{alg:?} with nonce");
    }
}

/// 署名の部の先頭の 1 バイトを反転する。
pub(super) fn flip_signature_byte(token: &str) -> SecretString {
    let (head, sig) = token.rsplit_once('.').expect("signature part");
    let mut sig = base64url::decode(sig.as_bytes()).expect("b64");
    sig[0] ^= 0x01;
    SecretString::new(format!("{head}.{}", base64url::encode(&sig)))
}

/// 受理が 0 件で、拒否の理由が `reason` の 1 種類だけ。
fn assert_all_rejected(tally: &Tally, reason: &str, label: &str) {
    assert_eq!(tally.accepted, 0, "{label}: accepted");
    let want = BTreeMap::from([(reason, 6 * PER_CELL)]);
    assert!(tally.rejected == want, "{label}: {:?}", tally.rejected);
}

#[test]
fn sign51_verify_stages_reject_each_broken_condition() {
    let set = issue_provider_tokens(PER_CELL);
    let keys = key_set_from(&set.jwks);
    // `kid` が同じで鍵が違う公開鍵の集合。
    let other_keys = key_set_from(&issue_provider_tokens(1).jwks);
    let (flip_ports, other_ports, ports) = (Ports::new(), Ports::new(), Ports::new());
    let (mut flipped, mut other_key) = (Tally::default(), Tally::default());
    let (mut expired, mut wrong_aud) = (Tally::default(), Tally::default());
    for t in &set.tokens {
        let token = t.token.expose();
        let aud = audience(&set, t.kind);
        let swapped = match t.kind {
            TokenKind::Access => set.client_id,
            TokenKind::Id | TokenKind::Logout => set.api_audience,
        };
        let now = set.issued_at;
        let broken = flip_signature_byte(token);
        flipped.add(verify(
            &set,
            t,
            broken.expose(),
            aud,
            &keys,
            &flip_ports,
            now,
        ));
        other_key.add(verify(&set, t, token, aud, &other_keys, &other_ports, now));
        // `exp == now` は拒否（SIGN-17）。
        let exp = set.issued_at + LIFETIME_SECS;
        expired.add(verify(&set, t, token, aud, &keys, &ports, exp));
        wrong_aud.add(verify(&set, t, token, swapped, &keys, &ports, now));
    }
    assert_all_rejected(&flipped, "bad_signature", "flipped signature");
    assert_all_rejected(&other_key, "bad_signature", "other key");
    assert_all_rejected(&expired, "expired", "expired");
    assert_all_rejected(&wrong_aud, "aud_mismatch", "swapped aud");
    let per_alg = (3 * PER_CELL, 3 * PER_CELL);
    assert_eq!(flip_ports.calls(), per_alg, "flipped signature port calls");
    assert_eq!(other_ports.calls(), per_alg, "other key port calls");
}
