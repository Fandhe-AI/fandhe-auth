//! SIGN-9: 発行したトークンのヘッダ `typ` を種別ごとに数え、定数の綴り以外が 0 件であることを確かめる〔モック〕（TASK-351 の 2/6）。
//! 期待の綴りは本番の `TokenKind::typ` から導かず、この試験に文字列で持つ（綴りを変えたら落ちる）。
//! RS256 は合成の口（実鍵の検証はこの試験では行わず、`jws_verify::generated_key_tests`）。通っても SIGN-9 を満たしたことにはならない（ACPT-7）。
//! 失敗の表示は件数と公開の `typ` の綴りだけで、トークン・鍵・署名の値は出さない（SECR-23・AGCR-27）。

use std::collections::BTreeMap;

use super::test_support::*;
use super::*;
use crate::rs256_sign::accept_rs256_key;

fn want(kind: TokenKind) -> &'static str {
    match kind {
        TokenKind::Id => "JWT",
        TokenKind::Access => "at+jwt",
        TokenKind::Logout => "logout+jwt",
    }
}

fn kind_name(kind: TokenKind) -> &'static str {
    match kind {
        TokenKind::Id => "Id",
        TokenKind::Access => "Access",
        TokenKind::Logout => "Logout",
    }
}

/// 件数と公開の綴りだけを持つ。種別は発行時に渡した値で、ヘッダからは導かない。
#[derive(Default, Debug)]
struct TypTally {
    examined: usize,
    unparsed: usize,
    outside: usize,
    per_kind: BTreeMap<(&'static str, String), usize>,
}

/// 戻せないヘッダは `unparsed` に数え、`outside` にも `per_kind` にも入れない（試験側で 0 を要求する）。
fn tally<'a>(items: impl Iterator<Item = (TokenKind, &'a str)>) -> TypTally {
    let mut t = TypTally::default();
    for (kind, token) in items {
        t.examined += 1;
        let Some(h) = header_fields(token) else {
            t.unparsed += 1;
            continue;
        };
        if h.typ != want(kind) {
            t.outside += 1;
        }
        *t.per_kind.entry((kind_name(kind), h.typ)).or_default() += 1;
    }
    t
}

fn expected_per_kind(n: usize) -> BTreeMap<(&'static str, String), usize> {
    BTreeMap::from([
        (("Id", "JWT".to_owned()), n),
        (("Access", "at+jwt".to_owned()), n),
        (("Logout", "logout+jwt".to_owned()), n),
    ])
}

#[test]
fn sign9_issue_for_client_typ_per_kind_is_constant_only() {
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
    let mut issued = Vec::new();
    for registration in [Some(SigningAlg::Es256), Some(SigningAlg::Rs256), None] {
        for kind in TokenKind::ALL {
            for n in 0..PER_CELL {
                let payload = format!("{{\"n\":{n}}}");
                let token =
                    issue_for_client(kind, registration, &keys, payload.as_bytes()).expect("issue");
                issued.push((kind, token));
            }
        }
    }
    let t = tally(issued.iter().map(|(k, s)| (*k, s.expose())));
    assert_eq!(t.examined, 9 * PER_CELL, "examined");
    assert_eq!(t.unparsed, 0, "unparsed headers");
    assert_eq!(t.outside, 0, "typ outside the constants");
    assert_eq!(t.per_kind, expected_per_kind(3 * PER_CELL));
}

#[test]
fn sign9_issue_compact_typ_per_kind_is_constant_only() {
    let m = issue_matrix(PER_CELL);
    let t = tally(m.records.iter().map(|r| (r.kind, r.token.expose())));
    assert_eq!(t.examined, 6 * PER_CELL, "examined");
    assert_eq!(t.unparsed, 0, "unparsed headers");
    assert_eq!(t.outside, 0, "typ outside the constants");
    assert_eq!(t.per_kind, expected_per_kind(2 * PER_CELL));
}

fn forged(typ: &str) -> String {
    let header = format!("{{\"alg\":\"ES256\",\"kid\":\"k.1\",\"typ\":\"{typ}\"}}");
    format!("{}.e30.c2ln", base64url::encode(header.as_bytes()))
}

/// 陽性対照: 集計が常に 0 を返す状態ではないことの証拠。
#[test]
fn control_other_spellings_are_counted() {
    let bad = [
        (TokenKind::Access, "at+JWT"),
        (TokenKind::Access, "application/at+jwt"),
        (TokenKind::Access, "JWT"),
        (TokenKind::Id, "jwt"),
        (TokenKind::Id, "at+jwt"),
        (TokenKind::Id, "application/jwt"),
        (TokenKind::Logout, "Logout+JWT"),
        (TokenKind::Logout, "JWT"),
    ];
    for (kind, typ) in bad {
        let token = forged(typ);
        let t = tally(std::iter::once((kind, token.as_str())));
        assert_eq!((t.examined, t.unparsed, t.outside), (1, 0, 1), "{typ}");
    }
    let good: Vec<_> = TokenKind::ALL
        .iter()
        .map(|k| (*k, forged(want(*k))))
        .collect();
    let t = tally(good.iter().map(|(k, s)| (*k, s.as_str())));
    assert_eq!((t.examined, t.unparsed, t.outside), (3, 0, 0));
    assert_eq!(t.per_kind, expected_per_kind(1));
}

#[test]
fn control_unparsable_headers_are_counted_apart() {
    let reordered = base64url::encode(br#"{"typ":"JWT","alg":"ES256","kid":"k.1"}"#);
    let extra = base64url::encode(br#"{"alg":"ES256","kid":"k.1","typ":"JWT","x":"1"}"#);
    for token in [
        format!("{reordered}.e30.c2ln"),
        format!("{extra}.e30.c2ln"),
        "!!!.e30.c2ln".to_owned(),
    ] {
        let t = tally(std::iter::once((TokenKind::Id, token.as_str())));
        assert_eq!((t.examined, t.unparsed, t.outside), (1, 1, 0));
        assert!(t.per_kind.is_empty());
    }
}
