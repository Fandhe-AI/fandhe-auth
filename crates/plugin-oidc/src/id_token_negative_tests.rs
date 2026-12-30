//! ID トークンの攻撃入力の負の試験（`PLG-8`・`PLG-9`・`PLG-10`。`TASK-731` 9/10）。
//! 署名（本物の `ring` の ES256）から `iat`/`nbf` まで実際の関数をそのまま順に通し、1 点だけ変えた入力の拒否を確かめる。
//! 合格は `PLG-8`〜`PLG-10` を満たした証拠ではない（`ACPT-7`・`CG-2`）。
//! `alg`・`azp` は Plugin の照合までで、本体の照合は `TASK-743`（`D-2026-12-19-4`）。
//! 失敗の文言にはケースの番号だけを出し、トークン・ペイロード・鍵を出さない（`SECR-23`）。

use fandhe_auth_core::external_assertion::AssertionIssuer;
use fandhe_auth_core::external_login::{ConnectionId, PluginError};
use fandhe_auth_secret::SecretString;

use crate::claims::{
    IssuedAtVerified, verify_id_token_audience, verify_id_token_authorized_party,
    verify_id_token_expiry, verify_id_token_issued_at, verify_id_token_issuer,
};
use crate::id_token::{
    ClockSkewTolerance, ConnectionAlg, ConnectionClientId, ConnectionIssuer, IdToken,
    SignatureInput,
};
use crate::jose::base64url::encode;
use crate::jwks::ConnectionJwks;
use crate::signature::{Pair, RingEs256, jwks_of, verify_id_token_signature};

const ISS: &str = "https://idp.example.com";
const NOW_S: i64 = 1_700_000_000;
const NOW_MS: i64 = NOW_S * 1000;
const HEADER: &str = "{\"alg\":\"ES256\",\"kid\":\"k1\"}";

fn conn(s: &str) -> ConnectionId {
    ConnectionId::new(s).unwrap()
}

/// 全段を通す。接続は `conn-a`、方式は `ES256`、`client_id` は `client-a`。
fn verify_all(
    token: &str,
    jwks_conn: &str,
    jwks_body: &str,
    now_ms: i64,
    tol_secs: i64,
) -> Result<IssuedAtVerified, PluginError> {
    verify_all_with_alg("ES256", token, jwks_conn, jwks_body, now_ms, tol_secs)
}

fn verify_all_with_alg(
    alg: &str,
    token: &str,
    jwks_conn: &str,
    jwks_body: &str,
    now_ms: i64,
    tol_secs: i64,
) -> Result<IssuedAtVerified, PluginError> {
    let id = conn("conn-a");
    let alg = ConnectionAlg::new(id.clone(), alg).unwrap();
    let t = IdToken::new(SecretString::new(token)).unwrap();
    let jwks = ConnectionJwks::for_test(conn(jwks_conn), jwks_body);
    let issuer = ConnectionIssuer::new(id.clone(), AssertionIssuer::new(ISS).unwrap());
    let client = ConnectionClientId::new(id.clone(), "client-a").unwrap();
    let tol = ClockSkewTolerance::from_secs(tol_secs).unwrap();
    let v = verify_id_token_signature(&SignatureInput::new(&alg, &t), &jwks, &RingEs256)?;
    let v = verify_id_token_issuer(v, &issuer)?;
    let v = verify_id_token_audience(v, &client)?;
    let v = verify_id_token_authorized_party(v, &client)?;
    let v = verify_id_token_expiry(v, now_ms)?;
    verify_id_token_issued_at(v, now_ms, &tol)
}

/// 正しいペイロード。`sub` は件ごとに変える。
fn good_payload(n: i64) -> String {
    format!(
        "{{\"iss\":\"{ISS}\",\"aud\":\"client-a\",\"exp\":{},\"iat\":{},\"sub\":\"user-{n}\"}}",
        NOW_S + 3600,
        NOW_S - 10
    )
}

/// 正しい鍵で署名した、ほかは正しい 1 件の入力から 1 点だけ変えて全段に通す。
fn run_payload(
    p: &Pair,
    payload: &str,
    now_ms: i64,
    tol: i64,
) -> Result<IssuedAtVerified, PluginError> {
    let jwks = jwks_of(&[p.jwk("k1", "")]);
    verify_all(&p.sign(HEADER, payload), "conn-a", &jwks, now_ms, tol)
}

fn expect_err(
    r: Result<IssuedAtVerified, PluginError>,
    want: PluginError,
    n: impl std::fmt::Display,
) {
    match r {
        Ok(_) => panic!("case {n}: accepted"),
        Err(e) => assert_eq!(e, want, "case {n}"),
    }
}

#[test]
fn plg_8_valid_token_passes_full_chain_100() {
    let p = Pair::new();
    for n in 0..100 {
        let r = run_payload(&p, &good_payload(n), NOW_MS, 60);
        assert!(r.is_ok(), "case {n}");
    }
}

#[test]
fn plg_8_tampered_token_rejected_100() {
    let p = Pair::new();
    let jwks = jwks_of(&[p.jwk("k1", "")]);
    for n in 0..100_i64 {
        let token = p.sign(HEADER, &good_payload(n));
        let mut parts: Vec<String> = token.split('.').map(str::to_string).collect();
        let i = usize::try_from(n % 3).unwrap();
        let first = if parts[i].starts_with('A') { "B" } else { "A" };
        parts[i].replace_range(0..1, first);
        expect_err(
            verify_all(&parts.join("."), "conn-a", &jwks, NOW_MS, 60),
            PluginError::Signature,
            n,
        );
    }
}

#[test]
fn plg_8_alg_none_rejected_100() {
    let p = Pair::new();
    let jwks = jwks_of(&[p.jwk("k1", "")]);
    let algs = ["none", "None", "NONE", "nOnE"];
    for n in 0..100_i64 {
        let alg = algs[usize::try_from(n).unwrap() % algs.len()];
        let header = format!("{{\"alg\":\"{alg}\",\"kid\":\"k1\"}}");
        let payload = good_payload(n);
        // 署名部が空のものと、非空（本物の署名）のものの両方。
        let token = if n % 2 == 0 {
            format!(
                "{}.{}.",
                encode(header.as_bytes()),
                encode(payload.as_bytes())
            )
        } else {
            p.sign(&header, &payload)
        };
        expect_err(
            verify_all(&token, "conn-a", &jwks, NOW_MS, 60),
            PluginError::Signature,
            n,
        );
    }
}

#[test]
fn plg_8_swapped_alg_rejected_100() {
    let p = Pair::new();
    let jwks = jwks_of(&[p.jwk("k1", "")]);
    let algs = [
        "RS256", "HS256", "HS384", "HS512", "ES384", "ES512", "PS256", "es256", "ES256 ", "EdDSA",
    ];
    for n in 0..100_i64 {
        let alg = algs[usize::try_from(n).unwrap() % algs.len()];
        let header = format!("{{\"alg\":\"{alg}\",\"kid\":\"k1\"}}");
        let token = p.sign(&header, &good_payload(n));
        expect_err(
            verify_all(&token, "conn-a", &jwks, NOW_MS, 60),
            PluginError::Signature,
            n,
        );
    }
    // 接続の固定値が口と違えば、本物の ES256 のトークンでも拒否する。
    let token = p.sign(HEADER, &good_payload(0));
    for alg in ["RS256", "ES384", "PS256"] {
        let r = verify_all_with_alg(alg, &token, "conn-a", &jwks, NOW_MS, 60);
        expect_err(r, PluginError::Signature, alg);
    }
    // 鍵の種別の取り違え（kty が EC でない）と、JWK の alg が方式と違う場合。
    let oct = p.jwk("k1", "").replace("\"kty\":\"EC\"", "\"kty\":\"oct\"");
    let rsa = p.jwk("k1", "").replace("\"kty\":\"EC\"", "\"kty\":\"RSA\"");
    let jwk_alg = p.jwk("k1", ",\"alg\":\"RS256\"");
    for (i, body) in [jwks_of(&[oct]), jwks_of(&[rsa]), jwks_of(&[jwk_alg])]
        .iter()
        .enumerate()
    {
        expect_err(
            verify_all(&token, "conn-a", body, NOW_MS, 60),
            PluginError::Signature,
            i,
        );
    }
}

#[test]
fn plg_8_unknown_kid_rejected_100() {
    let p = Pair::new();
    let jwks = jwks_of(&[p.jwk("k1", ""), Pair::new().jwk("k2", "")]);
    for n in 0..100_i64 {
        let header = format!("{{\"alg\":\"ES256\",\"kid\":\"unknown-{n}\"}}");
        let token = p.sign(&header, &good_payload(n));
        expect_err(
            verify_all(&token, "conn-a", &jwks, NOW_MS, 60),
            PluginError::Signature,
            n,
        );
    }
}

#[test]
fn plg_8_other_connection_key_rejected_100() {
    let p = Pair::new();
    let jwks = jwks_of(&[p.jwk("k1", "")]);
    for n in 0..100_i64 {
        let foreign = Pair::new();
        // kid は正規の鍵を名乗るが、署名は別の鍵。
        let token = foreign.sign(HEADER, &good_payload(n));
        expect_err(
            verify_all(&token, "conn-a", &jwks, NOW_MS, 60),
            PluginError::Signature,
            n,
        );
        // 別の接続に結び付いた JWKS は、正しい署名でも `conn-a` の検証に使えない。
        let good = p.sign(HEADER, &good_payload(n));
        expect_err(
            verify_all(&good, "conn-b", &jwks, NOW_MS, 60),
            PluginError::Signature,
            n,
        );
    }
}

#[test]
fn plg_8_header_supplied_key_ignored_100() {
    let p = Pair::new();
    let jwks = jwks_of(&[p.jwk("k1", "")]);
    for n in 0..100_i64 {
        let attacker = Pair::new();
        let header = format!(
            "{{\"alg\":\"ES256\",\"kid\":\"k1\",\"jwk\":{},\"jku\":\"https://evil.example/{n}\",\"x5u\":\"https://evil.example/{n}\"}}",
            attacker.jwk("k1", "")
        );
        let token = attacker.sign(&header, &good_payload(n));
        expect_err(
            verify_all(&token, "conn-a", &jwks, NOW_MS, 60),
            PluginError::Signature,
            n,
        );
    }
}

#[test]
fn plg_9_foreign_issuer_rejected_100() {
    let p = Pair::new();
    for n in 0..100_i64 {
        let iss = [
            format!("{ISS}/"),
            "https://IDP.example.com".to_string(),
            format!("https://idp{n}.other.test"),
            format!("{ISS}.evil.test"),
            String::new(),
        ];
        for (i, v) in iss.iter().enumerate() {
            let payload = good_payload(n).replace(ISS, v);
            expect_err(
                run_payload(&p, &payload, NOW_MS, 60),
                PluginError::Issuer,
                format!("{n}/{i}"),
            );
        }
    }
}

#[test]
fn plg_9_foreign_audience_rejected_100() {
    let p = Pair::new();
    for n in 0..100_i64 {
        let auds = [
            format!("\"client-{n}\""),
            "\"Client-A\"".to_string(),
            format!("[\"client-{n}\",\"other\"]"),
            "[]".to_string(),
            "\"\"".to_string(),
            "null".to_string(),
            "1".to_string(),
        ];
        for (i, v) in auds.iter().enumerate() {
            let payload = good_payload(n).replace("\"client-a\"", v);
            expect_err(
                run_payload(&p, &payload, NOW_MS, 60),
                PluginError::Claim,
                format!("{n}/{i}"),
            );
        }
        // aud の欠落。
        let payload = good_payload(n).replace("\"aud\":\"client-a\",", "");
        expect_err(run_payload(&p, &payload, NOW_MS, 60), PluginError::Claim, n);
    }
}

#[test]
fn plg_9_multi_audience_azp_missing_or_mismatch_rejected_100() {
    let p = Pair::new();
    for n in 0..100_i64 {
        let multi = good_payload(n).replace("\"client-a\"", "[\"client-a\",\"other\"]");
        let variants = [
            multi.clone(),
            multi.replace("\"sub\"", "\"azp\":\"other\",\"sub\""),
            multi.replace("\"sub\"", "\"azp\":\"Client-A\",\"sub\""),
            multi.replace("\"sub\"", "\"azp\":1,\"sub\""),
            multi.replace("\"sub\"", "\"azp\":null,\"sub\""),
            multi.replace("\"sub\"", "\"azp\":[\"client-a\"],\"sub\""),
            good_payload(n).replace("\"sub\"", "\"azp\":\"other\",\"sub\""),
        ];
        for (i, payload) in variants.iter().enumerate() {
            expect_err(
                run_payload(&p, payload, NOW_MS, 60),
                PluginError::Claim,
                format!("{n}/{i}"),
            );
        }
        // 対照: azp が一致すれば通る。
        let ok = multi.replace("\"sub\"", "\"azp\":\"client-a\",\"sub\"");
        assert!(run_payload(&p, &ok, NOW_MS, 60).is_ok(), "control {n}");
    }
}

#[test]
fn plg_10_expired_token_rejected_100() {
    let p = Pair::new();
    for n in 0..100_i64 {
        let exp = NOW_S + n;
        let payload = good_payload(n).replace(
            &format!("\"exp\":{}", NOW_S + 3600),
            &format!("\"exp\":{exp}"),
        );
        let ms = exp * 1000;
        // 対照: 1 ms 前は通る。ちょうど・1 ms 後・ずっと後は拒否する（許容は exp に当てない）。
        assert!(
            run_payload(&p, &payload, ms - 1, 300).is_ok(),
            "control {n}"
        );
        for (i, now) in [ms, ms + 1, ms + 1_000_000].into_iter().enumerate() {
            expect_err(
                run_payload(&p, &payload, now, 300),
                PluginError::Claim,
                format!("{n}/{i}"),
            );
        }
    }
}

#[test]
fn plg_10_future_iat_or_nbf_rejected_100() {
    let p = Pair::new();
    for n in 0..100_i64 {
        for tol in [0_i64, 60, 300] {
            let iat = NOW_S + n;
            let now = iat * 1000 - tol * 1000;
            let by_iat = format!(
                "{{\"iss\":\"{ISS}\",\"aud\":\"client-a\",\"exp\":{},\"iat\":{iat}}}",
                iat + 3600
            );
            let by_nbf = format!(
                "{{\"iss\":\"{ISS}\",\"aud\":\"client-a\",\"exp\":{},\"iat\":1,\"nbf\":{iat}}}",
                iat + 3600
            );
            for (label, payload) in [("iat", by_iat), ("nbf", by_nbf)] {
                // 対照: 許容ちょうどは通る。1 ms でも越えれば拒否する。
                assert!(
                    run_payload(&p, &payload, now, tol).is_ok(),
                    "control {label}/{n}/{tol}"
                );
                expect_err(
                    run_payload(&p, &payload, now - 1, tol),
                    PluginError::Claim,
                    format!("{label}/{n}/{tol}"),
                );
            }
        }
    }
}

#[test]
fn plg_10_missing_exp_or_iat_rejected() {
    let p = Pair::new();
    let base = |exp: &str, iat: &str, extra: &str| {
        let mut s = format!("{{\"iss\":\"{ISS}\",\"aud\":\"client-a\"");
        if !exp.is_empty() {
            s.push_str(&format!(",\"exp\":{exp}"));
        }
        if !iat.is_empty() {
            s.push_str(&format!(",\"iat\":{iat}"));
        }
        s.push_str(extra);
        s.push('}');
        s
    };
    let exp = (NOW_S + 3600).to_string();
    let iat = (NOW_S - 10).to_string();
    let cases = [
        base("", &iat, ""),
        base(&format!("\"{exp}\""), &iat, ""),
        base("1.5", &iat, ""),
        base("null", &iat, ""),
        base("true", &iat, ""),
        base(&exp, "", ""),
        base(&exp, &format!("\"{iat}\""), ""),
        base(&exp, "1.5", ""),
        base(&exp, "null", ""),
        base(&exp, &iat, ",\"nbf\":null"),
        base(&exp, &iat, ",\"nbf\":\"1\""),
        base(&exp, &iat, ",\"nbf\":1.5"),
    ];
    for (i, payload) in cases.iter().enumerate() {
        expect_err(run_payload(&p, payload, NOW_MS, 60), PluginError::Claim, i);
    }
}

#[test]
fn plg_9_duplicate_claim_keys_rejected() {
    let p = Pair::new();
    let exp = NOW_S + 3600;
    let iat = NOW_S - 10;
    let cases = [
        format!(
            "{{\"iss\":\"https://evil.test\",\"iss\":\"{ISS}\",\"aud\":\"client-a\",\"exp\":{exp},\"iat\":{iat}}}"
        ),
        format!(
            "{{\"iss\":\"{ISS}\",\"iss\":\"https://evil.test\",\"aud\":\"client-a\",\"exp\":{exp},\"iat\":{iat}}}"
        ),
        format!(
            "{{\"iss\":\"{ISS}\",\"aud\":\"other\",\"aud\":\"client-a\",\"exp\":{exp},\"iat\":{iat}}}"
        ),
        format!("{{\"iss\":\"{ISS}\",\"aud\":\"client-a\",\"exp\":1,\"exp\":{exp},\"iat\":{iat}}}"),
        format!("{{\"iss\":\"{ISS}\",\"aud\":\"client-a\",\"exp\":{exp},\"exp\":1,\"iat\":{iat}}}"),
        format!(
            "{{\"iss\":\"{ISS}\",\"aud\":\"client-a\",\"exp\":{exp},\"iat\":{}, \"iat\":{iat}}}",
            NOW_S + 9999
        ),
        format!(
            "{{\"iss\":\"{ISS}\",\"aud\":[\"client-a\",\"x\"],\"azp\":\"x\",\"azp\":\"client-a\",\"exp\":{exp},\"iat\":{iat}}}"
        ),
        format!(
            "{{\"iss\":\"{ISS}\",\"\\u0069ss\":\"https://evil.test\",\"aud\":\"client-a\",\"exp\":{exp},\"iat\":{iat}}}"
        ),
    ];
    for (i, payload) in cases.iter().enumerate() {
        expect_err(
            run_payload(&p, payload, NOW_MS, 60),
            PluginError::InvalidResponse,
            i,
        );
    }
}

#[test]
fn negative_rejections_do_not_carry_values() {
    let p = Pair::new();
    let payload = format!(
        "{{\"iss\":\"{ISS}\",\"aud\":\"MARK-aud\",\"exp\":{},\"iat\":{},\"sub\":\"MARK-sub\"}}",
        NOW_S + 3600,
        NOW_S - 10
    );
    let e = run_payload(&p, &payload, NOW_MS, 60).expect_err("rejected");
    assert!(!format!("{e:?}{e}").contains("MARK"));
    let ok = run_payload(&p, &good_payload(0), NOW_MS, 60).unwrap();
    assert_eq!(format!("{ok:?}"), "IssuedAtVerified(<redacted>)");
}
