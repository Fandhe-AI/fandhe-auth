//! SIGN-4: 発行した 6,000 件のヘッダ `(kid, alg)` を JWKS と照合し、食い違いを数える〔モック〕。
//! RS256 は合成の口、JWKS は試験用の形（TASK-356）。通っても SIGN-4 を満たしたことにはならない（ACPT-7）。
//! 失敗の表示は件数だけで、トークン・鍵・署名の値は出さない（SECR-23・AGCR-27）。

use std::collections::{BTreeMap, BTreeSet};

use super::test_support::*;
use super::*;
use crate::rs256_sign::accept_rs256_key;

const PER_CELL: usize = 1000;

/// 件数と公開の kid・alg・typ だけを持つ。
#[derive(Default, Debug)]
struct Tally {
    examined: usize,
    unparsed: usize,
    unknown_kid: usize,
    ambiguous_kid: usize,
    alg_mismatch: usize,
    multi_alg_kids: usize,
    per_pair: BTreeMap<(String, String), usize>,
    per_typ: BTreeMap<(String, String), usize>,
}

/// JWKS の引きは kid だけで行い、JWK の `alg` とヘッダの `alg` を比べる。
fn tally<'a>(tokens: impl Iterator<Item = &'a str>, jwks: &TestJwks) -> Tally {
    let mut t = Tally::default();
    let mut algs: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for token in tokens {
        t.examined += 1;
        let Some(h) = header_fields(token) else {
            t.unparsed += 1;
            continue;
        };
        let hits: Vec<&TestJwk> = jwks.keys.iter().filter(|k| k.kid == h.kid).collect();
        match hits.as_slice() {
            [] => t.unknown_kid += 1,
            [jwk] => {
                if jwk.alg != h.alg {
                    t.alg_mismatch += 1;
                }
            }
            _ => t.ambiguous_kid += 1,
        }
        algs.entry(h.kid.clone()).or_default().insert(h.alg.clone());
        *t.per_pair.entry((h.kid, h.alg.clone())).or_default() += 1;
        *t.per_typ.entry((h.alg, h.typ)).or_default() += 1;
    }
    t.multi_alg_kids = algs.values().filter(|s| s.len() >= 2).count();
    t
}

/// JWKS 自体の前提: kid の重複と、`kty` と `alg` の不対応の数。
fn jwks_faults(jwks: &TestJwks) -> usize {
    let kids: BTreeSet<&str> = jwks.keys.iter().map(|k| k.kid.as_str()).collect();
    let dup = jwks.keys.len() - kids.len();
    let bad = jwks
        .keys
        .iter()
        .filter(|k| !matches!((k.kty, k.alg), ("EC", "ES256") | ("RSA", "RS256")))
        .count();
    dup + bad
}

fn registered(kid_s: &str, alg: SigningAlg) -> NewSigningKey {
    NewSigningKey::new(kid(kid_s), alg)
}

/// 本番の選択の経路（登録の方式 → 鍵）で 3 種 × 2 方式 × 1,000 件を発行する。
fn issue_all(es: &RingEs256, rs: &SyntheticRs256) -> (Vec<SecretString>, TestJwks) {
    let rs_key = accept_rs256_key(rs).expect("3072 bit");
    let (es_reg, rs_reg) = (
        registered("es-test-key.1", SigningAlg::Es256),
        registered("rs-test-key.1", SigningAlg::Rs256),
    );
    let keys = IssueKeys::new(
        IssueKey::es256(&es_reg, es).expect("es"),
        IssueKey::rs256(&rs_reg, &rs_key).expect("rs"),
    )
    .expect("keys");
    let jwks = test_jwks(es, es_reg.kid(), rs_reg.kid());
    let mut out = Vec::with_capacity(6 * PER_CELL);
    for alg in SigningAlg::ALL {
        for kind in TokenKind::ALL {
            for n in 0..PER_CELL {
                let payload = format!("{{\"n\":{n}}}");
                out.push(
                    issue_for_client(kind, Some(alg), &keys, payload.as_bytes()).expect("issue"),
                );
            }
        }
    }
    (out, jwks)
}

fn run(tokens: &[SecretString], jwks: &TestJwks) -> Tally {
    tally(tokens.iter().map(|t| t.expose()), jwks)
}

fn pair(kid_s: &str, alg: &str) -> (String, String) {
    (kid_s.to_owned(), alg.to_owned())
}

#[test]
fn sign4_6000_headers_match_jwks() {
    let (es, rs) = (RingEs256::new(), SyntheticRs256::new());
    let (tokens, jwks) = issue_all(&es, &rs);
    let t = run(&tokens, &jwks);
    assert_eq!(t.examined, 6000, "examined");
    assert_eq!(t.unparsed, 0, "unparsed headers");
    assert_eq!(t.alg_mismatch, 0, "alg mismatches");
    assert_eq!(t.multi_alg_kids, 0, "kids used by two algs");
    assert_eq!(t.unknown_kid, 0, "kids missing from jwks");
    assert_eq!(t.ambiguous_kid, 0, "kids duplicated in jwks");
    assert_eq!(jwks_faults(&jwks), 0, "jwks faults");
    let want: BTreeMap<_, _> = [
        (pair("es-test-key.1", "ES256"), 3000),
        (pair("rs-test-key.1", "RS256"), 3000),
    ]
    .into();
    assert_eq!(t.per_pair, want, "denominator per (kid, alg)");
    let mut want_typ = BTreeMap::new();
    for alg in ["ES256", "RS256"] {
        for kind in TokenKind::ALL {
            want_typ.insert(pair(alg, kind.typ()), PER_CELL);
        }
    }
    assert_eq!(t.per_typ, want_typ, "denominator per (alg, typ)");
    assert_eq!(es.calls.get(), 3000, "es256 port calls");
    assert_eq!(rs.calls.get(), 3000, "rs256 port calls");
}

#[test]
fn control_unknown_kid_fires() {
    let (es, rs) = (RingEs256::new(), SyntheticRs256::new());
    let (tokens, jwks) = issue_all(&es, &rs);
    let t = run(&tokens, &jwks.without("es-test-key.1"));
    assert_eq!(t.unknown_kid, 3000);
    assert_eq!((t.alg_mismatch, t.ambiguous_kid, t.unparsed), (0, 0, 0));
}

#[test]
fn control_alg_mismatch_fires() {
    let (es, rs) = (RingEs256::new(), SyntheticRs256::new());
    let (tokens, mut jwks) = issue_all(&es, &rs);
    for k in &mut jwks.keys {
        k.alg = if k.alg == "ES256" { "RS256" } else { "ES256" };
    }
    let t = run(&tokens, &jwks);
    assert_eq!(t.alg_mismatch, 6000);
    assert_eq!((t.unknown_kid, t.multi_alg_kids), (0, 0));
    assert_eq!(jwks_faults(&jwks), 2, "kty/alg fault is also counted");
}

#[test]
fn control_ambiguous_kid_fires() {
    let (es, rs) = (RingEs256::new(), SyntheticRs256::new());
    let (tokens, mut jwks) = issue_all(&es, &rs);
    let dup = TestJwk {
        kid: "es-test-key.1".to_owned(),
        kty: "EC",
        alg: "ES256",
        params: Vec::new(),
    };
    jwks.keys.push(dup);
    let t = run(&tokens, &jwks);
    assert_eq!(t.ambiguous_kid, 3000);
    assert_eq!(jwks_faults(&jwks), 1, "duplicate kid is counted");
}

#[test]
fn control_multi_alg_kid_fires() {
    let (es, rs) = (RingEs256::new(), SyntheticRs256::new());
    let rs_key = accept_rs256_key(&rs).expect("3072 bit");
    let shared = kid("shared-key.1");
    let a = issue_compact(
        TokenKind::Id,
        &IssueKey::Es256 {
            kid: &shared,
            port: &es,
        },
        b"{}",
    )
    .expect("es");
    let b = issue_compact(
        TokenKind::Id,
        &IssueKey::Rs256 {
            kid: &shared,
            key: &rs_key,
        },
        b"{}",
    )
    .expect("rs");
    let jwks = TestJwks { keys: Vec::new() };
    let t = tally([a.expose(), b.expose()].into_iter(), &jwks);
    assert_eq!(t.multi_alg_kids, 1);
    assert_eq!(t.unknown_kid, 2);
}

#[test]
fn header_fields_accepts_canonical_and_rejects_others() {
    let enc = |s: &str| format!("{}.e30.c2ln", base64url::encode(s.as_bytes()));
    let ok = header_fields(&enc(
        "{\"alg\":\"ES256\",\"kid\":\"k.1\",\"typ\":\"at+jwt\"}",
    ));
    assert_eq!(
        ok,
        Some(HeaderFields {
            alg: "ES256".into(),
            kid: "k.1".into(),
            typ: "at+jwt".into()
        })
    );
    for bad in [
        "{\"kid\":\"k\",\"alg\":\"ES256\",\"typ\":\"JWT\"}",
        "{\"alg\":\"ES256\",\"kid\":\"k\",\"typ\":\"JWT\",\"x\":\"y\"}",
        "{\"alg\":\"ES256\",\"kid\":\"k\\\"q\",\"typ\":\"JWT\"}",
        "{\"alg\":\"ES256\",\"typ\":\"JWT\"}",
        "{\"alg\":\"ES256\",\"kid\":\"\",\"typ\":\"JWT\"}",
        "{\"alg\":\"ES256\",\"kid\":\"k\",\"typ\":\"JWT\"} ",
    ] {
        assert_eq!(header_fields(&enc(bad)), None);
    }
    assert_eq!(header_fields("!!!.e30.c2ln"), None);
    assert_eq!(header_fields("nodot"), None);
}
