//! 保存して読み戻した鍵で発行し、読み戻す前の公開鍵の集合で署名の段を通す（`SIGN-21`。〔モック〕）。
//!
//! - 比べるのは型の集合で、JWKS の文書・HTTP・DB・実際の再起動は通していない。
//!   通っても `SIGN-21` を満たしたことにはならない（`ACPT-7`）。
//! - 失敗の表示は固定のラベルと件数だけ（`SECR-23`）。

use std::sync::Mutex;

use super::issued_tokens_acceptance_tests::Ports;
use super::signature_stage::*;
use super::*;
use crate::jws_issue::{IssueKey, IssueKeys, issue_for_client};
use crate::rs256_sign::accept_rs256_key;
use crate::signing_key_management::generate::generate_signing_key;
use crate::signing_key_management::lifecycle::SigningKeyRing;
use crate::signing_key_management::public_key::PublicKeyView;
use crate::signing_key_management::published::PublishedKeySet;
use crate::signing_key_management::store::{load_ring, save_ring};
use crate::signing_key_management::test_support::{
    MemoryRingPort, RingSha, TestKeyVault, block_on,
};

const ISS: &str = "https://issuer.example.test";
const AUD: &str = "client-value-a";

fn verify_keys(set: &PublishedKeySet) -> VerifyKeySet {
    let keys: Vec<_> = set
        .keys()
        .iter()
        .map(|k| {
            let kid = k.kid().clone();
            match k.public_key().view() {
                PublicKeyView::Es256 { point } => VerifyKey::es256(kid, *point),
                PublicKeyView::Rs256 { modulus, exponent } => {
                    VerifyKey::rs256(kid, modulus.to_vec(), exponent.to_vec())
                }
            }
            .expect("verify key")
        })
        .collect();
    VerifyKeySet::new(keys).expect("key set")
}

#[test]
fn sign21_tokens_signed_after_read_back_verify_with_keys_published_before() {
    let vault = TestKeyVault::default();
    let port = MemoryRingPort::default();
    // 元の集まりはこの塊で捨て、以後は保存値だけを使う。
    let before = {
        let es = generate_signing_key(SigningAlg::Es256, &vault, &RingSha).expect("es");
        let rs = generate_signing_key(SigningAlg::Rs256, &vault, &RingSha).expect("rs");
        let ring = SigningKeyRing::default()
            .publish(&es, 100)
            .and_then(|r| r.publish(&rs, 100))
            .and_then(|r| r.switch(es.registration().kid(), 110))
            .and_then(|r| r.switch(rs.registration().kid(), 110))
            .expect("ring");
        block_on(save_ring(&port, &SigningKeyRing::default(), &ring)).expect("save");
        PublishedKeySet::from_ring(&ring)
    };
    let restored = block_on(load_ring(&port, &RingSha)).expect("load");
    assert_eq!(before.keys().len(), 2, "published before");
    assert!(
        PublishedKeySet::from_ring(&restored) == before,
        "published set after reload"
    );

    let active = |alg| {
        let key = restored.active(alg).expect("active");
        let entry = restored.entry(key.kid()).expect("entry");
        (key, entry.key_ref())
    };
    let (es, es_ref) = active(SigningAlg::Es256);
    let (rs, rs_ref) = active(SigningAlg::Rs256);
    let es_port = vault.es_signer(es_ref).expect("es ref");
    let rs_port = vault.rs_signer(rs_ref).expect("rs ref");
    let rs_key = accept_rs256_key(&*rs_port).expect("modulus");
    let keys = IssueKeys::new(
        IssueKey::es256(es, &*es_port).expect("es"),
        IssueKey::rs256(rs, &rs_key).expect("rs"),
    )
    .expect("keys");

    let verify_keys = verify_keys(&before);
    let ports = Ports::new();
    let verified = SigningAlg::ALL.map(|alg| {
        let token = issue_for_client(TokenKind::Access, Some(alg), &keys, b"{}").expect("issue");
        VerifierConfig::new(
            VerifyIssuer::new(ISS).expect("iss"),
            VerifyAudience::new(AUD).expect("aud"),
            TokenKind::Access,
            alg,
        )
        .allowlist()
        .verify_compact(token.expose(), &verify_keys, &ports.verify_ports())
        .map(|checked| checked.alg())
        .map_err(|e| e.reason())
    });
    assert_eq!(verified, SigningAlg::ALL.map(Ok));

    // 対照: 保存値から 1 本を落とすと、集合の比較が食い違う。
    let mut records = port.records.into_inner().expect("records");
    records.pop();
    let port = MemoryRingPort {
        records: Mutex::new(records),
        fail: false,
    };
    let partial = block_on(load_ring(&port, &RingSha)).expect("load");
    assert!(PublishedKeySet::from_ring(&partial) != before, "control");
}
