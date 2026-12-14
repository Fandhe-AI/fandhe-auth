//! D9 の試験（AGCR-19）。生成は決定的で、依存を足さない。
//!
//! 口は stub で暗号の計算をしない。合格は proof の受理でも〔実機〕の証拠でもない（ACPT-7）。
//! 区分ごとの 100 件の負の試験と公開 URL の決め方の試験は `d9_negative_tests`。

use super::compact::check_compact_jwt;
use super::htu::check_htu;
use super::rejection::{DpopRejection, ProofPlace};
use super::signature::{UNCOMPRESSED_POINT_LEN, verify_proof_signature};
use super::test_support::{Exact, MAX, MAX_JTI, base, bytes, run_d7, signed};
use super::{DpopCheck, DpopError};

const TRUSTED: &str = "https://example.test/t";

fn with_htu(i: usize, htu: &str) -> super::test_support::Proof {
    base(i).p("htu", &format!("\"{htu}\""))
}

fn ok(i: usize, htu: &str, trusted: &str) -> bool {
    check_htu(&signed(&with_htu(i, htu)), trusted).is_ok()
}

#[test]
fn agcr_19_positive_controls_100_each() {
    let cases: [(&str, &str, &str); 8] = [
        ("HTTPS://EXAMPLE.test/t", TRUSTED, "case"),
        ("https://example.test:443/t", TRUSTED, "default port https"),
        (
            "http://example.test:80/t",
            "http://example.test/t",
            "default port http",
        ),
        ("https://example.test/t?a=1&b=2", TRUSTED, "query"),
        ("https://example.test/t#frag", TRUSTED, "fragment"),
        (
            "https://example.test/t?q=1#frag",
            TRUSTED,
            "query and fragment",
        ),
        // 公開 URL の側が正規化前の形（両側を正規化する）。
        (
            "https://example.test/t",
            "HTTPS://Example.TEST:443/t?x=1#y",
            "trusted side",
        ),
        (TRUSTED, TRUSTED, "exact"),
    ];
    for (htu, trusted, label) in cases {
        let mut passed = 0;
        for i in 0..100 {
            if ok(i, htu, trusted) {
                passed += 1;
            }
        }
        assert_eq!(passed, 100, "{label}");
    }
}

#[test]
fn agcr_19_mismatches_are_rejected() {
    let bad = [
        "https://example.test/u",
        "https://example.test/t/",
        "https://example.test/T",
        "https://other.test/t",
        "https://example.test:8443/t",
        "http://example.test/t",
        "https://user@example.test/t",
        "https://example.test?@evil.test/t",
        "https://example.test/t/../t",
        "",
    ];
    for htu in bad {
        for i in 0..5 {
            let s = signed(&with_htu(i, htu));
            let e = check_htu(&s, TRUSTED).unwrap_err();
            assert_eq!(e, DpopError::Htu);
            assert_eq!(e.check(), DpopCheck::Htu);
            assert_eq!(
                e.rejection_at(ProofPlace::TokenEndpoint),
                DpopRejection::InvalidDpopProof
            );
            assert_eq!(
                e.rejection_at(ProofPlace::Resource),
                DpopRejection::Unauthorized
            );
        }
    }
}

#[test]
fn agcr_19_invalid_trusted_url_fails_closed() {
    let s = signed(&base(0));
    for t in [
        "",
        "https://u@example.test/t",
        "ftp://example.test/t",
        "example.test/t",
    ] {
        assert_eq!(check_htu(&s, t), Err(DpopError::Htu), "{t:?}");
    }
    // userinfo つきの htu は、公開 URL が同じ値でも拒否する。
    let s = signed(&with_htu(0, "https://u@example.test/t"));
    assert_eq!(
        check_htu(&s, "https://u@example.test/t"),
        Err(DpopError::Htu)
    );
}

// 今の扱いの記録。エスケープを解いた後で比べる採否は人の確認待ち（TASK-431・AGCR-29）。
#[test]
fn agcr_19_compares_after_json_unescape() {
    let s = signed(&with_htu(0, "\\u0068ttps://example.test/t"));
    assert_eq!(check_htu(&s, TRUSTED), Ok(()));
}

#[test]
fn agcr_19_signature_failure_comes_first() {
    let good = base(0);
    let v = good.render();
    let dot = v.rfind('.').expect("dot");
    let mut key = [0u8; UNCOMPRESSED_POINT_LEN];
    key[0] = 0x04;
    key[1..33].copy_from_slice(&bytes(0, 0, 32));
    key[33..].copy_from_slice(&bytes(0, 1, 32));
    let port = Exact {
        key,
        input: v.as_bytes()[..dot].to_vec(),
        sig: good.sig.clone(),
    };
    // htu が公開 URL と食い違い、かつ署名も合わない proof は D7 で落ちる。
    let mut sig = good.sig.clone();
    sig[0] ^= 1;
    let bad = with_htu(0, "https://other.test/t").sig(sig);
    let vp = bad.render();
    let proof = check_compact_jwt(vp.as_bytes(), MAX).expect("D2");
    assert_eq!(
        verify_proof_signature(&proof, MAX_JTI, &port).err(),
        Some(DpopError::Signature)
    );
    assert_eq!(run_d7(&good).map(|_| ()), Ok(()));
}

#[test]
fn agcr_27_htu_error_text_is_fixed() {
    let s = signed(&with_htu(0, "https://secret.test/x"));
    let e = check_htu(&s, TRUSTED).unwrap_err();
    assert_eq!(e.to_string(), "dpop proof rejected (D9)");
    assert_eq!(format!("{e:?}"), "Htu");
}
