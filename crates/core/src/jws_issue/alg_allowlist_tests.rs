//! SIGN-8: 発行した 6,000 件（SIGN-4 と同じ集計）のヘッダ `alg` のうち ES256・RS256 以外の件数を数える〔モック〕。
//! 許可の 2 つは本番の列挙から導かず、この試験に文字列で持つ（列挙子を足しても自動で通らないようにする）。
//! RS256 は合成の口（実鍵の検証はこの試験では行わず、`jws_verify::generated_key_tests`）。通っても SIGN-8 を満たしたことにはならない（ACPT-7）。
//! 失敗の表示は件数と公開の `alg` の綴りだけ（SECR-23・AGCR-27）。置き場と名前は提案で、人の確認待ち。

use std::collections::BTreeMap;

use super::test_support::*;
use super::*;

const ALLOWED: [&str; 2] = ["ES256", "RS256"];

/// 件数と公開の `alg` の綴りだけを持つ。
#[derive(Default, Debug)]
struct AlgTally {
    examined: usize,
    unparsed: usize,
    per_alg: BTreeMap<String, usize>,
    outside: usize,
    none: usize,
    hs: usize,
    es384: usize,
    eddsa: usize,
}

/// 戻せないヘッダも「ES256・RS256 のヘッダではない」側に数える（安全側）。
fn tally<'a>(tokens: impl Iterator<Item = &'a str>) -> AlgTally {
    let mut t = AlgTally::default();
    for token in tokens {
        t.examined += 1;
        let Some(h) = header_fields(token) else {
            t.unparsed += 1;
            t.outside += 1;
            continue;
        };
        if !ALLOWED.contains(&h.alg.as_str()) {
            t.outside += 1;
        }
        match h.alg.as_str() {
            "none" => t.none += 1,
            "ES384" => t.es384 += 1,
            "EdDSA" => t.eddsa += 1,
            a if a.starts_with("HS") => t.hs += 1,
            _ => {}
        }
        *t.per_alg.entry(h.alg).or_default() += 1;
    }
    t
}

fn assert_no_outside(t: &AlgTally) {
    assert_eq!(t.unparsed, 0, "unparsed headers");
    assert_eq!(t.outside, 0, "algs outside ES256/RS256");
    assert_eq!(
        (t.none, t.hs, t.es384, t.eddsa),
        (0, 0, 0, 0),
        "none/HS*/ES384/EdDSA"
    );
}

fn want_per_alg() -> BTreeMap<String, usize> {
    [("ES256".to_owned(), 3000), ("RS256".to_owned(), 3000)].into()
}

#[test]
fn sign8_6000_issued_headers_only_es256_rs256() {
    let (es, rs) = (RingEs256::new(), SyntheticRs256::new());
    let (tokens, _) = issue_all(&es, &rs);
    let t = tally(tokens.iter().map(|t| t.expose()));
    assert_eq!(t.examined, 6000, "examined");
    assert_no_outside(&t);
    assert_eq!(t.per_alg, want_per_alg(), "denominator per alg");
}

#[test]
fn sign8_issue_compact_matrix_only_es256_rs256() {
    let m = issue_matrix(PER_CELL);
    let t = tally(m.records.iter().map(|r| r.token.expose()));
    assert_eq!(t.examined, 6000, "examined");
    assert_no_outside(&t);
    assert_eq!(t.per_alg, want_per_alg(), "denominator per alg");
}

/// 実行時に正準の形のヘッダ JSON を base64url にし、ダミーのペイロード・署名を付ける。
fn forged(alg: &str) -> String {
    let json = format!("{{\"alg\":\"{alg}\",\"kid\":\"k.1\",\"typ\":\"JWT\"}}");
    format!("{}.e30.c2ln", base64url::encode(json.as_bytes()))
}

#[test]
fn control_foreign_algs_are_counted() {
    let algs = [
        "none", "HS256", "HS384", "HS512", "ES384", "EdDSA", "es256", "Ed25519",
    ];
    let tokens: Vec<String> = algs.iter().map(|a| forged(a)).collect();
    let t = tally(tokens.iter().map(String::as_str));
    assert_eq!(t.examined, 8, "examined");
    assert_eq!(t.unparsed, 0, "unparsed headers");
    assert_eq!(t.outside, 8, "outside");
    assert_eq!((t.none, t.hs, t.es384, t.eddsa), (1, 3, 1, 1));
    assert_eq!(t.per_alg.len(), 8, "distinct algs");
}

#[test]
fn control_allowed_algs_not_counted_and_unparsable_is() {
    let ok = [forged("ES256"), forged("RS256")];
    let t = tally(ok.iter().map(String::as_str));
    assert_eq!((t.examined, t.outside, t.unparsed), (2, 0, 0));
    let t = tally(["!!!.e30.c2ln"].into_iter());
    assert_eq!((t.examined, t.outside, t.unparsed), (1, 1, 1));
}
