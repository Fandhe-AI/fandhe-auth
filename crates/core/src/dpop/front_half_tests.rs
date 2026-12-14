//! D1〜D6 の通しの試験（AGCR-11〜AGCR-16）。生成は決定的で、依存を足さない。
//!
//! 土台は D1〜D6 を全て通る 1 本の proof で、1 か所だけ壊した入力が狙った区分だけで落ちることを見る。
//! 実行の順は spec に定めが無いので、D3〜D6 は同じ proof に独立に流して落ちた区分を集める。
//! 通ることは「D1〜D6 を通る」までで、署名の検証（D7・TASK-427）はしておらず、受理ではない（ACPT-7）。
//! 長さの上限 4096 と `jti` の 128 は試験側で渡す値で、本番の定数ではない（TASK-428）。
//! 秘密成分の値は短い仮の値で、実在の鍵ではない。

use std::collections::HashSet;

use super::DpopCheck;
use super::claims::check_required_claims;
use super::compact::{check_compact_jwt, check_header_count};
use super::d6_tests::q;
use super::header::{check_alg, check_typ};
use super::jwk::check_jwk;
use super::test_support::{Proof, base, enc, jwk_of};

const MAX: usize = 4096;
const MAX_JTI: usize = 128;

/// D1・D2 が落ちたらその区分だけを、通ったら D3〜D6 を独立に流して落ちた区分を返す。
fn failing_checks(values: &[&[u8]], max_len: usize) -> Vec<DpopCheck> {
    let Ok(value) = check_header_count(values) else {
        return vec![DpopCheck::HeaderCount];
    };
    let Ok(proof) = check_compact_jwt(value, max_len) else {
        return vec![DpopCheck::SingleJwt];
    };
    let mut out = Vec::new();
    if let Err(e) = check_required_claims(&proof, MAX_JTI) {
        out.push(e.check());
    }
    if let Err(e) = check_typ(&proof) {
        out.push(e.check());
    }
    if let Err(e) = check_alg(&proof) {
        out.push(e.check());
    }
    if let Err(e) = check_jwk(&proof) {
        out.push(e.check());
    }
    out
}

fn fails(v: &[u8]) -> Vec<DpopCheck> {
    failing_checks(&[v], MAX)
}

fn r(p: Proof) -> Vec<u8> {
    p.render().into_bytes()
}

/// 100 件を作り、土台は通り、壊した入力は互いに異なり、落ちる区分が `expected` の 1 つだけであることを見る。
fn run_class(expected: DpopCheck, mut make: impl FnMut(usize, Proof) -> Vec<u8>) {
    let mut seen = HashSet::new();
    for i in 0..100 {
        let ok = base(i);
        assert!(fails(&r(ok.clone())).is_empty(), "base i={i}");
        let v = make(i, ok);
        assert_eq!(fails(&v), vec![expected], "{expected:?} i={i}");
        seen.insert(v);
    }
    assert_eq!(seen.len(), 100, "{expected:?}");
}

// ---- 陽性対照 ----

#[test]
fn agcr_11_to_16_positive_control_passes_d1_to_d6_100_times() {
    for i in 0..100 {
        assert!(fails(&r(base(i))).is_empty(), "i={i}");
    }
}

#[test]
fn agcr_12_13_positive_control_at_the_length_boundaries() {
    let jti = "j".repeat(MAX_JTI);
    assert!(fails(&r(base(7).p("jti", &q(&jti)))).is_empty());
    assert_eq!(
        fails(&r(base(7).p("jti", &q(&"j".repeat(MAX_JTI + 1))))),
        vec![DpopCheck::RequiredClaims]
    );
    // 4096 文字ちょうどは、余白の刻みで届く i を探す。
    let exact = (0..100)
        .map(|i| base(i).render_at_least(MAX))
        .find(|s| s.len() == MAX)
        .expect("a proof of exactly the limit");
    assert!(fails(exact.as_bytes()).is_empty());
    assert_eq!(
        failing_checks(&[exact.as_bytes()], MAX - 1),
        vec![DpopCheck::SingleJwt]
    );
}

#[test]
fn agcr_11_to_16_positive_control_external_example_passes_d1_to_d6() {
    // RFC 9449 4.1 の公開の例（ES256）。署名の検証はしない（D7・TASK-427）。
    let h = r#"{"typ":"dpop+jwt","alg":"ES256","jwk":{"kty":"EC","x":"l8tFrhx-34tV3hRICRDY9zCkDlpBhF42UQUfWVAWBFs","y":"9VE4jf_Ok_o64zbTTlcuNJajHmt6v9TDVrU0CdvGRDA","crv":"P-256"}}"#;
    let p = r#"{"jti":"-BwC3ESc6acc2lTc","htm":"POST","htu":"https://server.example.com/token","iat":1562262616}"#;
    let s =
        "2-GxA6T8lP4vfrg8v-FdWP0A0zdrj8igiMLvqRMUvwnQg4PtFLbdLXiOSsX0x7NVY-FNyJK70nfbV37xRZT3Lg";
    let v = format!("{}.{}.{s}", enc(h.as_bytes()), enc(p.as_bytes()));
    assert!(fails(v.as_bytes()).is_empty());
}

// ---- D1 ----

#[test]
fn agcr_11_zero_headers_are_rejected_only_by_d1_100_times() {
    for _ in 0..100 {
        assert_eq!(failing_checks(&[], MAX), vec![DpopCheck::HeaderCount]);
    }
}

#[test]
fn agcr_11_exactly_two_headers_are_rejected_only_by_d1_100_times() {
    let mut seen = HashSet::new();
    for i in 0..100 {
        let a = r(base(i));
        let b = if i % 2 == 0 {
            a.clone()
        } else {
            r(base(i + 1000))
        };
        assert!(fails(&a).is_empty() && fails(&b).is_empty(), "i={i}");
        assert_eq!(
            failing_checks(&[&a, &b], MAX),
            vec![DpopCheck::HeaderCount],
            "i={i}"
        );
        seen.insert([a, b].concat());
    }
    assert_eq!(seen.len(), 100);
}

// ---- D2 ----

#[test]
fn agcr_12_wrong_part_count_is_rejected_only_by_d2_100_times() {
    run_class(DpopCheck::SingleJwt, |i, p| {
        let [h, pl, s] = p.segments();
        match i % 4 {
            0 => format!("{h}.{pl}"),
            1 => h,
            2 => format!("{h}.{pl}.{s}.x{i}"),
            _ => format!("{h}.{pl}.{s}."),
        }
        .into_bytes()
    });
}

#[test]
fn agcr_12_non_base64url_is_rejected_only_by_d2_100_times() {
    const BAD: [&str; 5] = ["=", "+", "/", " ", "é"];
    run_class(DpopCheck::SingleJwt, |i, p| {
        let mut seg = p.segments();
        let t = &mut seg[i % 3];
        let at = i % (t.len() + 1);
        t.insert_str(at, BAD[i % BAD.len()]);
        seg.join(".").into_bytes()
    });
}

#[test]
fn agcr_12_non_object_json_is_rejected_only_by_d2_100_times() {
    const TEXT: [&str; 8] = ["[]", "\"x\"", "1", "null", "true", "[{}]", "{", "{}{}"];
    run_class(DpopCheck::SingleJwt, |i, p| {
        let mut seg = p.segments();
        seg[i % 2] = enc(format!("{}{}", TEXT[i % TEXT.len()], " ".repeat(i)).as_bytes());
        seg.join(".").into_bytes()
    });
}

#[test]
fn agcr_12_over_the_length_limit_is_rejected_only_by_d2_100_times() {
    let mut seen = HashSet::new();
    for i in 0..100 {
        let v = base(i).render_at_least(MAX + 1 + i);
        assert!(v.len() > MAX);
        assert_eq!(fails(v.as_bytes()), vec![DpopCheck::SingleJwt], "i={i}");
        // 上限を実際の長さにすると通る。拒否の理由は長さだけ。
        assert!(failing_checks(&[v.as_bytes()], v.len()).is_empty(), "i={i}");
        seen.insert(v);
    }
    assert_eq!(seen.len(), 100);
}

#[test]
fn agcr_12_token68_violations_are_rejected_only_by_d2_100_times() {
    const INJECT: [&[u8]; 10] = [
        b" ",
        b",",
        b"\"",
        b"\t",
        b"\n",
        b"\0",
        b"\x7f",
        b"\xc3\xa9",
        b"\xff",
        b"\\",
    ];
    run_class(DpopCheck::SingleJwt, |i, p| {
        let base = r(p);
        let at = i % (base.len() + 1);
        let mut v = base[..at].to_vec();
        v.extend_from_slice(INJECT[i % INJECT.len()]);
        v.extend_from_slice(&base[at..]);
        v
    });
}

// ---- D3 ----

#[test]
fn agcr_13_missing_claims_are_rejected_only_by_d3_100_times() {
    for name in ["jti", "htm", "htu", "iat"] {
        run_class(DpopCheck::RequiredClaims, |_, p| r(p.p_del(name)));
    }
}

#[test]
fn agcr_13_wrong_type_claims_are_rejected_only_by_d3_100_times() {
    const STR: [&str; 6] = ["1", "null", "true", "[\"a\"]", "{\"a\":1}", "1.5"];
    const IAT: [&str; 9] = [
        "\"1700000000\"",
        "1.5",
        "1e9",
        "null",
        "true",
        "[1]",
        "{}",
        "-1.5",
        "99999999999999999999",
    ];
    for name in ["jti", "htm", "htu"] {
        run_class(DpopCheck::RequiredClaims, |i, p| {
            r(p.p(name, STR[i % STR.len()]))
        });
    }
    run_class(DpopCheck::RequiredClaims, |i, p| {
        r(p.p("iat", IAT[i % IAT.len()]))
    });
}

#[test]
fn agcr_13_over_long_jti_is_rejected_only_by_d3_100_times() {
    run_class(DpopCheck::RequiredClaims, |i, p| {
        r(p.p("jti", &q(&"x".repeat(MAX_JTI + 1 + i % 40))))
    });
}

// ---- D4 ----

#[test]
fn agcr_14_other_typ_values_are_rejected_only_by_d4_100_times() {
    const OTHER: [&str; 8] = [
        "\"JWT\"",
        "\"at+jwt\"",
        "\"dpop\"",
        "\"dpop+jwt \"",
        "\" dpop+jwt\"",
        "\"\"",
        "1",
        "null",
    ];
    run_class(DpopCheck::Typ, |i, p| r(p.h("typ", OTHER[i % OTHER.len()])));
}

#[test]
fn agcr_14_case_variants_are_rejected_only_by_d4_100_times() {
    const CASE: [&str; 5] = [
        "\"DPoP+JWT\"",
        "\"Dpop+jwt\"",
        "\"dpop+JWT\"",
        "\"DPOP+JWT\"",
        "\"dPoP+jWt\"",
    ];
    run_class(DpopCheck::Typ, |i, p| r(p.h("typ", CASE[i % CASE.len()])));
}

#[test]
fn agcr_14_missing_typ_is_rejected_only_by_d4_100_times() {
    run_class(DpopCheck::Typ, |_, p| r(p.h_del("typ")));
}

// ---- D5 ----

#[test]
fn agcr_15_other_algs_are_rejected_only_by_d5_100_times() {
    // 署名は 64 バイトのままで、方式だけが違う。
    for alg in ["none", "HS256", "RS256", "ES384", "es256", ""] {
        run_class(DpopCheck::Alg, |_, p| r(p.h("alg", &q(alg))));
    }
}

#[test]
fn agcr_15_missing_or_non_string_alg_is_rejected_only_by_d5_100_times() {
    run_class(DpopCheck::Alg, |i, p| {
        if i % 2 == 0 {
            r(p.h_del("alg"))
        } else {
            r(p.h("alg", ["1", "null", "[\"ES256\"]"][i % 3]))
        }
    });
}

#[test]
fn agcr_15_signature_other_than_64_bytes_is_rejected_only_by_d5_100_times() {
    run_class(DpopCheck::Alg, |i, p| {
        let len = if i < 63 { i + 1 } else { i + 2 };
        let sig = (0..len).map(|k| ((i + k * 5) % 256) as u8).collect();
        r(p.sig(sig))
    });
}

#[test]
fn agcr_15_none_with_an_empty_signature_stops_at_d2_100_times() {
    run_class(DpopCheck::SingleJwt, |_, p| {
        r(p.h("alg", &q("none")).sig(Vec::new()))
    });
}

// ---- D6 ----

#[test]
fn agcr_16_coordinate_length_is_rejected_only_by_d6_100_times() {
    let len = |i: usize| if i < 32 { i } else { i + 1 };
    run_class(DpopCheck::Jwk, |i, p| {
        let jwk = jwk_of(p.i, len(i), 32, "");
        r(p.h("jwk", &jwk))
    });
    run_class(DpopCheck::Jwk, |i, p| {
        let jwk = jwk_of(p.i, 32, len(i), "");
        r(p.h("jwk", &jwk))
    });
}

#[test]
fn agcr_16_secret_members_are_rejected_only_by_d6_100_times() {
    const VALUE: [&str; 6] = ["\"AQID\"", "1", "null", "{\"a\":1}", "[1]", "true"];
    for name in ["d", "p", "q", "dp", "dq", "qi", "oth", "k"] {
        run_class(DpopCheck::Jwk, |i, p| {
            let extra = format!("\"{name}\":{}", VALUE[i % VALUE.len()]);
            let jwk = jwk_of(p.i, 32, 32, &extra);
            r(p.h("jwk", &jwk))
        });
    }
}

#[test]
fn agcr_16_key_reference_headers_are_rejected_only_by_d6_100_times() {
    const VALUE: [&str; 5] = [
        "\"https://example.test/k\"",
        "[\"AQID\"]",
        "1",
        "null",
        "{}",
    ];
    for name in ["jku", "x5u", "x5c"] {
        run_class(DpopCheck::Jwk, |i, p| {
            let value = VALUE[i % VALUE.len()];
            if i % 2 == 0 {
                r(p.h(name, value))
            } else {
                let jwk = jwk_of(p.i, 32, 32, &format!("\"{name}\":{value}"));
                r(p.h("jwk", &jwk))
            }
        });
    }
}
