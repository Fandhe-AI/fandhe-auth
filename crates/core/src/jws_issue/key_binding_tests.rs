//! SIGN-4・SIGN-6・AGCR-27: 登録の方式と鍵の取り違えが 0 件であることを〔モック〕の範囲で数える。
//! RS256 は合成の口で暗号の検証はしない（実鍵は `jws_verify::generated_key_tests`）。失敗の表示は件数だけで、トークン・鍵・署名の値は出さない。
//! この試験が通っても SIGN-4 を満たしたことにはならない（ACPT-7）。

use super::test_support::*;
use super::*;
use crate::rs256_sign::accept_rs256_key;

const PER_CELL: usize = 1000;

fn header_of(token: &SecretString) -> String {
    let h = token.expose().split('.').next().expect("header");
    String::from_utf8(base64url::decode(h.as_bytes()).expect("b64")).expect("utf8")
}

fn registered(kid_s: &str, alg: SigningAlg) -> NewSigningKey {
    NewSigningKey::new(kid(kid_s), alg)
}

#[test]
fn sign4_rs256_client_is_never_signed_with_es256_key() {
    let es = RingEs256::new();
    let rs = SyntheticRs256::new();
    let rs_key = accept_rs256_key(&rs).expect("3072 bit");
    let (es_reg, rs_reg) = (
        registered("es-test-key.1", SigningAlg::Es256),
        registered("rs-test-key.1", SigningAlg::Rs256),
    );
    let keys = IssueKeys::new(
        IssueKey::es256(&es_reg, &es).expect("es"),
        IssueKey::rs256(&rs_reg, &rs_key).expect("rs"),
    )
    .expect("keys");
    let jwks = test_jwks(&es, es_reg.kid(), rs_reg.kid());
    let (mut wrong, mut es_verified) = (0usize, 0usize);
    for kind in TokenKind::ALL {
        for n in 0..PER_CELL {
            let payload = format!("{{\"n\":{n}}}");
            let t = issue_for_client(kind, Some(SigningAlg::Rs256), &keys, payload.as_bytes())
                .expect("issue");
            let want = format!(
                "{{\"alg\":\"RS256\",\"kid\":\"rs-test-key.1\",\"typ\":\"{}\"}}",
                kind.typ()
            );
            if header_of(&t) != want {
                wrong += 1;
            }
            if verify_es256_with_jwks(&jwks, t.expose()) {
                es_verified += 1;
            }
        }
    }
    assert_eq!(wrong, 0, "header mismatches");
    assert_eq!(es_verified, 0, "verified by es256 key");
    assert_eq!(es.calls.get(), 0, "es256 port calls");
    assert_eq!(rs.calls.get(), 3000, "rs256 port calls");
}

#[test]
fn sign4_es256_and_default_clients_are_never_signed_with_rs256_key() {
    let es = RingEs256::new();
    let rs = SyntheticRs256::new();
    let rs_key = accept_rs256_key(&rs).expect("3072 bit");
    let (es_reg, rs_reg) = (
        registered("es-test-key.1", SigningAlg::Es256),
        registered("rs-test-key.1", SigningAlg::Rs256),
    );
    let keys = IssueKeys::new(
        IssueKey::es256(&es_reg, &es).expect("es"),
        IssueKey::rs256(&rs_reg, &rs_key).expect("rs"),
    )
    .expect("keys");
    let jwks = test_jwks(&es, es_reg.kid(), rs_reg.kid());
    let (mut wrong, mut unverified) = (0usize, 0usize);
    for registration in [None, Some(SigningAlg::Es256)] {
        for kind in TokenKind::ALL {
            for n in 0..PER_CELL {
                let payload = format!("{{\"n\":{n}}}");
                let t =
                    issue_for_client(kind, registration, &keys, payload.as_bytes()).expect("issue");
                let want = format!(
                    "{{\"alg\":\"ES256\",\"kid\":\"es-test-key.1\",\"typ\":\"{}\"}}",
                    kind.typ()
                );
                if header_of(&t) != want {
                    wrong += 1;
                }
                if !verify_es256_with_jwks(&jwks, t.expose()) {
                    unverified += 1;
                }
            }
        }
    }
    assert_eq!(wrong, 0, "header mismatches");
    assert_eq!(unverified, 0, "es256 verification failures");
    assert_eq!(rs.calls.get(), 0, "rs256 port calls");
    assert_eq!(es.calls.get(), 6000, "es256 port calls");
}

#[test]
fn mismatched_key_is_refused_before_the_port_is_called() {
    let es = RingEs256::new();
    let rs = SyntheticRs256::new();
    let rs_key = accept_rs256_key(&rs).expect("3072 bit");
    let (es_k, rs_k) = (kid("es-test-key.1"), kid("rs-test-key.1"));
    let es_key = IssueKey::Es256 {
        kid: &es_k,
        port: &es,
    };
    let rs_issue = IssueKey::Rs256 {
        kid: &rs_k,
        key: &rs_key,
    };
    for kind in TokenKind::ALL {
        assert_eq!(
            issue_for_alg(kind, SigningAlg::Rs256, &es_key, b"{}").err(),
            Some(JwsIssueError)
        );
        assert_eq!(
            issue_for_alg(kind, SigningAlg::Es256, &rs_issue, b"{}").err(),
            Some(JwsIssueError)
        );
    }
    assert_eq!(es.calls.get(), 0);
    assert_eq!(rs.calls.get(), 0);
}

#[test]
fn new_signing_key_alg_must_match_the_key_kind() {
    let es = RingEs256::new();
    let rs = SyntheticRs256::new();
    let rs_key = accept_rs256_key(&rs).expect("3072 bit");
    let es_reg = registered("es-test-key.1", SigningAlg::Es256);
    let rs_reg = registered("rs-test-key.1", SigningAlg::Rs256);
    assert_eq!(IssueKey::es256(&rs_reg, &es).err(), Some(KeyAlgMismatch));
    assert_eq!(
        IssueKey::rs256(&es_reg, &rs_key).err(),
        Some(KeyAlgMismatch)
    );
    let e = IssueKey::es256(&es_reg, &es).expect("es");
    assert_eq!(e.alg(), SigningAlg::Es256);
    assert_eq!(e.kid(), es_reg.kid());
    let r = IssueKey::rs256(&rs_reg, &rs_key).expect("rs");
    assert_eq!(r.alg(), SigningAlg::Rs256);
    assert_eq!(r.kid(), rs_reg.kid());
}

#[test]
fn key_set_rejects_swapped_keys_and_a_shared_kid() {
    let es = RingEs256::new();
    let rs = SyntheticRs256::new();
    let rs_key = accept_rs256_key(&rs).expect("3072 bit");
    let (a, b) = (kid("test-key.1"), kid("test-key.2"));
    let mk_es = |k| IssueKey::Es256 { kid: k, port: &es };
    let mk_rs = |k| IssueKey::Rs256 {
        kid: k,
        key: &rs_key,
    };
    assert!(IssueKeys::new(mk_es(&a), mk_rs(&b)).is_ok());
    assert_eq!(
        IssueKeys::new(mk_rs(&b), mk_es(&a)).err(),
        Some(KeyAlgMismatch)
    );
    assert_eq!(
        IssueKeys::new(mk_es(&a), mk_rs(&a)).err(),
        Some(KeyAlgMismatch)
    );
}

#[test]
fn for_alg_maps_each_alg_to_its_own_key() {
    let es = RingEs256::new();
    let rs = SyntheticRs256::new();
    let rs_key = accept_rs256_key(&rs).expect("3072 bit");
    let (a, b) = (kid("test-key.1"), kid("test-key.2"));
    let keys = IssueKeys::new(
        IssueKey::Es256 { kid: &a, port: &es },
        IssueKey::Rs256 {
            kid: &b,
            key: &rs_key,
        },
    )
    .expect("keys");
    for alg in SigningAlg::ALL {
        assert_eq!(keys.for_alg(alg).alg(), alg);
    }
}

#[test]
fn mismatch_errors_do_not_leak_in_debug() {
    assert_eq!(format!("{KeyAlgMismatch:?}"), "KeyAlgMismatch");
}
