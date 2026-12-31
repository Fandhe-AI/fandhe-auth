//! 生成の指示で作った鍵で発行し、署名の段で検証する（`SIGN-1`・`SIGN-2`・`SIGN-41`。〔モック〕）。
//!
//! - 署名の段だけを見る。ペイロードは件ごとに違う最小の JSON で、クレームの段・`openidconnect`・PoC の検証部は通さない。
//!   通っても `SIGN-1`・`SIGN-2` を満たしたことにはならない（`ACPT-7`）。
//! - 検証の鍵の集合は公開鍵の成分から試験の側で組む。部品の公開鍵の集合ではない。
//! - 失敗の表示は固定のラベルと件数だけ（`SECR-23`）。

use std::rc::Rc;

use super::issued_tokens_acceptance_tests::Ports;
use super::signature_stage::*;
use super::*;
use crate::dpop::base64url;
use crate::jws_issue::test_support::RingEs256;
use crate::jws_issue::{IssueKey, IssueKeys, issue_for_client};
use crate::rs256_sign::{Rs256SigningKey, accept_rs256_key};
use crate::signing_key_management::generate::{GeneratedSigningKey, generate_signing_key};
use crate::signing_key_management::public_key::PublicKeyView;
use crate::signing_key_management::test_support::{CountingRs256, RingSha, TestKeyVault};

/// ES256 の 1 区画の件数（`SIGN-1` の操作の回数）。
const ES_PER_KIND: usize = 1000;
/// RS256 の 1 区画の件数。試験の時間のため `SIGN-2` の 1,000 回より少ない（TODO(TASK-348): 1,000 回は 5/8 #1186）。
const RS_PER_KIND: usize = 100;
const KINDS: [TokenKind; 3] = [TokenKind::Id, TokenKind::Access, TokenKind::Logout];
const ISS: &str = "https://issuer.example.test";
const AUD: &str = "client-value-a";

/// 生成した鍵と、参照から引いた署名の口。
struct Generated {
    es: GeneratedSigningKey,
    es_port: Rc<RingEs256>,
    rs: GeneratedSigningKey,
    rs_port: Rc<CountingRs256>,
}

impl Generated {
    fn new(vault: &TestKeyVault) -> Self {
        let es = generate_signing_key(SigningAlg::Es256, vault, &RingSha).expect("es");
        let rs = generate_signing_key(SigningAlg::Rs256, vault, &RingSha).expect("rs");
        let es_port = vault.es_signer(es.key_ref()).expect("es ref");
        let rs_port = vault.rs_signer(rs.key_ref()).expect("rs ref");
        Self {
            es,
            es_port,
            rs,
            rs_port,
        }
    }

    fn rs_key(&self) -> Rs256SigningKey<'_> {
        accept_rs256_key(&*self.rs_port).expect("modulus")
    }

    fn verify_keys(&self) -> VerifyKeySet {
        let keys = [&self.es, &self.rs].map(|k| {
            let kid = k.registration().kid().clone();
            match k.public_key().view() {
                PublicKeyView::Es256 { point } => VerifyKey::es256(kid, *point),
                PublicKeyView::Rs256 { modulus, exponent } => {
                    VerifyKey::rs256(kid, modulus.to_vec(), exponent.to_vec())
                }
            }
            .expect("verify key")
        });
        VerifyKeySet::new(keys.into()).expect("key set")
    }
}

fn issue_keys<'a>(
    es: &'a GeneratedSigningKey,
    es_port: &'a RingEs256,
    rs: &'a GeneratedSigningKey,
    rs_key: &'a Rs256SigningKey<'a>,
) -> IssueKeys<'a> {
    IssueKeys::new(
        IssueKey::es256(es.registration(), es_port).expect("es"),
        IssueKey::rs256(rs.registration(), rs_key).expect("rs"),
    )
    .expect("keys")
}

/// 署名の段の結果。拒否は理由のラベル。
fn check(
    kind: TokenKind,
    alg: SigningAlg,
    token: &str,
    keys: &VerifyKeySet,
    ports: &Ports,
) -> Result<SigningAlg, &'static str> {
    let config = VerifierConfig::new(
        VerifyIssuer::new(ISS).expect("iss"),
        VerifyAudience::new(AUD).expect("aud"),
        kind,
        alg,
    );
    config
        .allowlist()
        .verify_compact(token, keys, &ports.verify_ports())
        .map(|checked| checked.alg())
        .map_err(|e| e.reason())
}

/// 3 種類を `per_kind` 件ずつ発行して検証し、失敗・ヘッダの違い・署名の長さの違いの件数を返す。
fn issue_and_verify(
    generated: &Generated,
    registered: Option<SigningAlg>,
    alg: SigningAlg,
    signature_len: usize,
    per_kind: usize,
) -> (usize, usize, usize) {
    let rs_key = generated.rs_key();
    let keys = issue_keys(&generated.es, &generated.es_port, &generated.rs, &rs_key);
    let verify_keys = generated.verify_keys();
    let ports = Ports::new();
    let signing = match alg {
        SigningAlg::Es256 => &generated.es,
        SigningAlg::Rs256 => &generated.rs,
    };
    let kid = signing.registration().kid().as_str();
    let (mut failed, mut header, mut length) = (0, 0, 0);
    for kind in KINDS {
        for n in 0..per_kind {
            let payload = format!(r#"{{"n":{n}}}"#);
            let token =
                issue_for_client(kind, registered, &keys, payload.as_bytes()).expect("issue");
            let token = token.expose();
            let want = format!(
                r#"{{"alg":"{}","kid":"{kid}","typ":"{}"}}"#,
                alg.header_name(),
                kind.typ()
            );
            let head = token.split('.').next().unwrap_or_default();
            header += usize::from(base64url::decode(head.as_bytes()) != Some(want.into_bytes()));
            let sig = token.rsplit('.').next().unwrap_or_default();
            length += usize::from(
                base64url::decode(sig.as_bytes()).map(|s| s.len()) != Some(signature_len),
            );
            failed += usize::from(check(kind, alg, token, &verify_keys, &ports) != Ok(alg));
        }
    }
    (failed, header, length)
}

#[test]
fn sign1_generated_es256_key_issues_verifiable_tokens() {
    let vault = TestKeyVault::default();
    let generated = Generated::new(&vault);
    for registered in [None, Some(SigningAlg::Es256)] {
        let alg = SigningAlg::Es256;
        let result = issue_and_verify(&generated, registered, alg, 64, ES_PER_KIND);
        assert_eq!(result, (0, 0, 0), "failed, header, signature length");
    }
    let calls = (generated.es_port.calls.get(), generated.rs_port.calls.get());
    assert_eq!(calls, (2 * KINDS.len() * ES_PER_KIND, 0), "sign calls");
}

#[test]
fn sign2_generated_rs256_key_issues_verifiable_tokens() {
    let vault = TestKeyVault::default();
    let generated = Generated::new(&vault);
    let registered = Some(SigningAlg::Rs256);
    let alg = SigningAlg::Rs256;
    let result = issue_and_verify(&generated, registered, alg, 384, RS_PER_KIND);
    assert_eq!(result, (0, 0, 0), "failed, header, signature length");
    let calls = (generated.es_port.calls.get(), generated.rs_port.calls.get());
    assert_eq!(calls, (0, KINDS.len() * RS_PER_KIND), "sign calls");
}

/// 対照: 公開鍵の `kid` と署名の口が別の鍵なら、検証で拒否される。
#[test]
fn signature_from_another_generated_key_is_rejected() {
    let vault = TestKeyVault::default();
    let (published, other) = (Generated::new(&vault), Generated::new(&vault));
    let other_rs = other.rs_key();
    let keys = issue_keys(&published.es, &other.es_port, &published.rs, &other_rs);
    let verify_keys = published.verify_keys();
    let ports = Ports::new();
    for alg in SigningAlg::ALL {
        for kind in KINDS {
            let token = issue_for_client(kind, Some(alg), &keys, b"{}").expect("issue");
            let result = check(kind, alg, token.expose(), &verify_keys, &ports);
            assert_eq!(result, Err("bad_signature"), "{alg:?}");
        }
    }
}
