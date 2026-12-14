//! D9 の区分ごとの負の試験と公開 URL の決め方の試験（AGCR-19）。生成は決定的で、依存を足さない。
//!
//! 合格は proof の受理でも〔実機〕の証拠でもない。本番の前段を通した公開 URL の確認は未実施（ACPT-7・ACPT-20）。
//! 公開 URL の値は組込み先が決める（CSRF-40・CSRF-48。移管済み。実行は組込み先）。core は渡された値と比べるだけである。
//! 空 path と `/` の区別などの今の扱いは記録で、採否は人の確認待ち（TASK-431・AGCR-29）。

use std::collections::HashSet;

use super::htu::{check_htu, normalize};
use super::rejection::{DpopRejection, ProofPlace};
use super::test_support::{base, signed};
use super::{DpopCheck, DpopError};

const TOKEN: &str = "https://example.test/token";
const RES: &str = "https://api.example.test/r/1";
const PORTED: &str = "https://example.test:8443/t";
const V6: &str = "https://[2001:db8::1]/t";
const TRUSTED_SET: [&str; 4] = [TOKEN, RES, PORTED, V6];

fn accepted(i: usize, htu: &str, trusted: &str) -> Result<(), DpopError> {
    let p = base(i).p("htu", &format!("\"{htu}\""));
    check_htu(&signed(&p), trusted)
}

fn assert_rejected(i: usize, htu: &str, trusted: &str) {
    let e = accepted(i, htu, trusted).expect_err(htu);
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

/// 区分ごとに 100 件（重複なし）を作り、全て拒否されることを確かめる。
/// `parsable` が真なら、拒否は「正規化できるが一致しない」ことによる。
fn run_class(label: &str, trusted: &str, parsable: bool, gen_case: impl Fn(usize) -> String) {
    let mut seen = HashSet::new();
    let mut passed = 0;
    for i in 0..100 {
        let htu = gen_case(i);
        assert!(seen.insert(htu.clone()), "{label}: duplicate {htu}");
        if parsable {
            let n = normalize(&htu);
            assert!(n.is_some(), "{label}: unparsable {htu}");
            assert!(n != normalize(trusted), "{label}: equal {htu}");
        } else {
            assert!(normalize(&htu).is_none(), "{label}: parsable {htu}");
        }
        if accepted(i, &htu, trusted).is_ok() {
            passed += 1;
        }
        assert_rejected(i, &htu, trusted);
    }
    assert_eq!(seen.len(), 100, "{label}");
    assert_eq!(passed, 0, "{label}");
}

#[test]
fn agcr_19_path_mismatch_rejected_100() {
    run_class("path", TOKEN, true, |i| match i % 10 {
        0 => format!("https://example.test/token{i}"),
        1 => format!("https://example.test/toke/{i}"),
        2 => format!("https://example.test/token/x{i}"),
        3 => format!("https://example.test/{i}"),
        4 => format!("https://example.test/to{i}"),
        5 => format!("https://example.test/Token{i}"),
        6 => format!("https://example.test/./token/{i}"),
        7 => format!("https://example.test/x{i}/../token"),
        8 => format!("https://example.test/%74oken{i}"),
        _ => format!("https://example.test/tokens{i}"),
    });
}

#[test]
fn agcr_19_host_mismatch_rejected_100() {
    run_class("host", TOKEN, true, |i| match i % 10 {
        0 => format!("https://other{i}.test/token"),
        1 => format!("https://example.test.evil{i}.test/token"),
        2 => format!("https://evilexample{i}.test/token"),
        3 => format!("https://x{i}example.test/token"),
        4 => format!("https://sub{i}.example.test/token"),
        5 => format!("https://example{i}.test/token"),
        6 => format!("https://192.0.2.{}/token", i % 250 + 1),
        7 => format!("https://[2001:db8::{:x}]/token", i + 1),
        8 => format!("https://example.test{i}/token"),
        _ => format!("https://test{i}/token"),
    });
}

#[test]
fn agcr_19_port_mismatch_rejected_100() {
    run_class("port", TOKEN, true, |i| {
        format!("https://example.test:{}/token", 1000 + i * 7)
    });
    run_class("port-vs-ported", PORTED, true, |i| match i % 3 {
        0 => format!("https://example.test/t?i={i}"),
        1 => format!("https://example.test:{}/t", 9000 + i),
        _ => format!("https://example.test:{}/t", 20000 + i),
    });
    // 既定ポートを別の scheme に当てた形。
    run_class("port-cross-default", TOKEN, true, |i| {
        if i % 2 == 0 {
            format!("https://example.test:80/token?i={i}")
        } else {
            format!("http://example.test:443/token?i={i}")
        }
    });
    run_class("port-http80-on-https", TOKEN, true, |i| {
        format!("http://example.test:80/token?i={i}")
    });
}

#[test]
fn agcr_19_scheme_mismatch_rejected_100() {
    run_class("scheme https->http", TOKEN, true, |i| {
        format!("http://example.test/token?i={i}#f{i}")
    });
    run_class("scheme http->https", "http://example.test/t", true, |i| {
        format!("https://example.test/t?i={i}")
    });
    run_class("scheme mixed", PORTED, true, |i| {
        format!("http://example.test:8443/t?i={i}")
    });
    run_class("scheme upper", TOKEN, true, |i| {
        format!("HTTP://EXAMPLE.test/token?i={i}")
    });
}

#[test]
fn agcr_19_trailing_slash_mismatch_rejected_100() {
    run_class("slash added", TOKEN, true, |i| {
        format!("https://example.test/token/{}", "/".repeat(i % 5)) + &format!("?i={i}")
    });
    run_class("slash removed", "https://example.test/t/", true, |i| {
        format!("https://example.test/t?i={i}")
    });
    run_class("slash doubled", "https://example.test/t/", true, |i| {
        format!("https://example.test/t//{}?i={i}", "/".repeat(i % 7))
    });
    // 空 path と `/` は区別する今の扱いの記録（TASK-431・AGCR-29）。
    run_class("host only", "https://example.test", true, |i| {
        format!("https://example.test/?i={i}")
    });
}

#[test]
fn agcr_19_userinfo_rejected_100() {
    let mk = |i: usize| match i % 4 {
        0 => format!("https://u{i}@example.test/token"),
        1 => format!("https://u{i}{}p@example.test/token", ":"),
        2 => format!("{}{i}{}", "https://example.test", "@evil.test/token"),
        _ => format!(
            "https://{}@example.test:443/token?i={i}",
            concat!("us", "er", ":", "pw")
        ),
    };
    // 一致するはずの host と path でも、userinfo つきは受理しない。
    let mut seen = HashSet::new();
    for i in 0..100 {
        let htu = mk(i);
        assert!(seen.insert(htu.clone()));
        // authority 内に `@` を持つ形も含め、全件が userinfo つきとして拒否される。
        assert!(normalize(&htu).is_none(), "{htu}");
        assert_rejected(i, &htu, TOKEN);
        // 公開 URL の側が同じ userinfo でも拒否する。
        assert_rejected(i, &htu, &htu);
    }
    assert_eq!(seen.len(), 100);
}

#[test]
fn agcr_19_at_in_path_is_not_userinfo() {
    // path 側の `@` は userinfo ではない。正規化はできるが、信頼値とは別資源なので拒否される。
    for i in 0..100 {
        let htu = format!("https://example.test/token@{i}");
        assert!(normalize(&htu).is_some(), "{htu}");
        assert_rejected(i, &htu, TOKEN);
    }
}

#[test]
fn agcr_19_other_resource_rejected_100() {
    let others = [
        "/authorize",
        "/userinfo",
        "/revoke",
        "/introspect",
        "/r/2",
        "/r/10",
        "/r",
        "/token",
    ];
    for trusted in [TOKEN, RES] {
        let host = if trusted == RES {
            "api.example.test"
        } else {
            "example.test"
        };
        // 信頼値と同じ資源になる要素は除き、残りの 100 件全てが拒否されることを確かめる。
        let diff: Vec<&str> = others
            .iter()
            .copied()
            .filter(|o| normalize(&format!("https://{host}{o}")) != normalize(trusted))
            .collect();
        assert!(!diff.is_empty());
        let mut seen = HashSet::new();
        for i in 0..100 {
            let htu = format!("https://{host}{}?i={i}", diff[i % diff.len()]);
            assert!(seen.insert(htu.clone()));
            assert_rejected(i, &htu, trusted);
        }
        assert_eq!(seen.len(), 100);
    }
    // token エンドポイント用の htu を資源に、資源用の htu を token エンドポイントに当てる。
    for i in 0..100 {
        assert_rejected(i, TOKEN, RES);
        assert_rejected(i, RES, TOKEN);
    }
}

#[test]
fn agcr_19_comparison_target_is_only_the_given_value() {
    // 攻撃者が選べる host（要求の `Host` に入れられる値）を htu に入れても、信頼値が別なら受理しない。
    for t in TRUSTED_SET {
        for i in 0..100 {
            let htu = format!("https://evil{i}.test/token");
            assert_rejected(i, &htu, t);
        }
    }
    // 同じ htu を信頼値として渡したときだけ通る。比較先は引数だけで決まる。
    for i in 0..100 {
        let htu = format!("https://evil{i}.test/token");
        assert_eq!(accepted(i, &htu, &htu), Ok(()));
    }
}

#[test]
fn agcr_19_inner_urls_are_not_the_public_url() {
    let public = "https://example.test/t";
    let mut seen = HashSet::new();
    for i in 0..100 {
        let htu = match i % 4 {
            0 => format!("http://example.test/t?i={i}"),
            1 => format!("https://backend{i}.test/t"),
            2 => format!("https://example.test:{}/t", 8000 + i),
            _ => format!("https://192.0.2.{}/t", i + 1),
        };
        assert!(seen.insert(htu.clone()));
        assert_rejected(i, &htu, public);
        // 組込み先が内側の URL を信頼値として渡す誤りでも、公開 URL の htu は通らない。
        assert_rejected(i, public, &htu);
    }
}

#[test]
fn agcr_19_invalid_trusted_value_fails_closed_100() {
    let bad = [
        "",
        " ",
        "https://example.test/t ",
        " https://example.test/t",
        "https://u@example.test/t",
        "ftp://example.test/t",
        "file:///t",
        "javascript:alert(1)",
        "/t",
        "//example.test/t",
        "example.test/t",
        "example.test",
        "https:example.test/t",
        "https://",
        "https:///t",
    ];
    for t in bad {
        for i in 0..100 {
            let htu = ["https://example.test/t", "", t][i % 3];
            assert_eq!(accepted(i, htu, t), Err(DpopError::Htu), "{t:?} {htu:?}");
        }
    }
}

// 発見的な走査で、人のレビュー（TASK-83）の代わりにならない。
#[test]
fn agcr_19_no_forwarded_header_reading_in_source() {
    for src in [include_str!("htu.rs"), include_str!("method.rs")] {
        let body = src.split("#[cfg(test)]").next().expect("src");
        let body = body.to_ascii_lowercase();
        for word in [
            "forwarded",
            "x-real-ip",
            "x-original",
            "\"host\"",
            "header_value",
        ] {
            assert!(!body.contains(word), "{word}");
        }
    }
}
