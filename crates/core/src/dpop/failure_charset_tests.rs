//! 失敗応答の説明の文字集合の検査の試験（TASK-430 4/4・AGCR-27・SECR-11）。合格は AGCR-27 を満たした証拠ではない（ACPT-7）。

use std::panic::{AssertUnwindSafe, catch_unwind};

use fandhe_auth_secret::SecretString;

use super::DpopCheck;
use super::DpopError;
use super::compact::check_header_count;
use super::failure_charset::{
    DescShape, Violation, assert_charset_clean, charset_findings, check_description,
};
use super::failure_record::{
    IssuedKind, RecordedFailure, d6_proof_string, issued, issued_secrets, render_failure,
    render_failure_with, run_negative_cases,
};
use super::rejection::ProofPlace;
use super::response_word::is_fixed_word;
use super::test_support::base;

fn all_checks() -> Vec<DpopCheck> {
    DpopCheck::FRONT_HALF
        .into_iter()
        .chain(DpopCheck::BACK_HALF)
        .collect()
}

fn d1_error() -> DpopError {
    check_header_count(&[]).expect_err("D1")
}

fn kinds(records: &[RecordedFailure]) -> Vec<Violation> {
    charset_findings(records)
        .0
        .iter()
        .map(|f| f.violation)
        .collect()
}

fn panic_text(f: impl FnOnce()) -> Option<String> {
    let err = catch_unwind(AssertUnwindSafe(f)).err()?;
    err.downcast_ref::<String>()
        .cloned()
        .or_else(|| err.downcast_ref::<&str>().map(|s| (*s).to_string()))
}

const PLACES: [ProofPlace; 2] = [ProofPlace::StartRequest, ProofPlace::Resource];

#[test]
fn agcr_27_failure_descriptions_stay_inside_the_fixed_charset() {
    for extra in [0, 1, 2, 7] {
        let reg = issued_secrets(extra);
        let log = run_negative_cases(&reg);
        let covered = log.checks_covered();
        for c in all_checks() {
            assert!(covered.contains(&c), "no record for {}", c.id());
        }
        let (findings, checked) = charset_findings(&log.records);
        assert!(checked >= log.records.len());
        assert!(findings.is_empty(), "{findings:?}");
        assert!(log.records.iter().any(|r| !r.body.is_empty()));
        assert!(log.records.iter().any(|r| !r.headers.is_empty()));
        for r in &log.records {
            assert!(
                r.response_texts()
                    .iter()
                    .any(|t| t.contains(r.check.response_word()))
            );
            assert!(is_fixed_word(r.check.response_word()));
        }
        assert_charset_clean("recorded failures", &log.records);
    }
}

#[test]
fn agcr_27_copied_proof_value_is_caught_by_the_charset_check() {
    let reg = issued_secrets(0);
    let leaks = [
        base(1).render(),
        d6_proof_string(1, &reg),
        issued(&reg, IssuedKind::UserCode).expose().to_string(),
        "Marker-Q9z".to_string(),
    ];
    let err = d1_error();
    for leak in &leaks {
        for place in PLACES {
            let desc = format!("{}-{leak}", err.response_word());
            let rec = vec![render_failure_with(err, place, &desc)];
            let (findings, _) = charset_findings(&rec);
            let f = findings
                .iter()
                .find(|f| f.violation == Violation::OutsideCharset)
                .expect("finding");
            assert_eq!(
                (f.record, f.check, f.place),
                (0, DpopCheck::HeaderCount, place)
            );
            // SECR-11: 説明の長さも Debug と失敗の文言へ出さない。
            let len_text = desc.len().to_string();
            let dbg = format!("{f:?}");
            assert!(!dbg.contains(&len_text) && !dbg.contains("len"));
            let msg = panic_text(|| assert_charset_clean("copied", &rec)).expect("panic");
            assert!(!msg.contains(&len_text) && !msg.contains(desc.as_str()));
            assert_eq!(
                f.shape,
                if place == ProofPlace::Resource {
                    DescShape::Header
                } else {
                    DescShape::Body
                }
            );
            assert!(panic_text(|| assert_charset_clean("copied", &rec)).is_some());
        }
    }
}

#[test]
fn agcr_27_charset_check_flags_unparseable_and_overlong() {
    let err = d1_error();
    let word = err.response_word();
    let one = |place, desc: &str| vec![render_failure_with(err, place, desc)];
    // 説明に `"` が入っても切り詰めず、集合の外として数える。
    let r = one(ProofPlace::StartRequest, &format!("{word}\"x"));
    assert!(kinds(&r).contains(&Violation::OutsideCharset));
    let r = one(ProofPlace::Resource, &format!("{word}\"x"));
    assert!(kinds(&r).contains(&Violation::OutsideCharset));
    // 長さ超過・空。
    let long = format!("{word}-{}", "a".repeat(64));
    assert!(kinds(&one(ProofPlace::StartRequest, &long)).contains(&Violation::BadLength));
    assert!(kinds(&one(ProofPlace::StartRequest, "")).contains(&Violation::BadLength));
    // 検査 ID の欠け。
    let r = one(ProofPlace::StartRequest, "dpop-typ");
    assert_eq!(kinds(&r), vec![Violation::MissingCheckId]);
    // 型板の破れ。
    let mut r = one(ProofPlace::StartRequest, word);
    r[0].body = r[0].body.replace("error_description", "desc");
    assert_eq!(kinds(&r), vec![Violation::Unparseable]);
    let mut r = one(ProofPlace::Resource, word);
    r[0].headers[0].0 = "X-Other";
    assert_eq!(kinds(&r), vec![Violation::Unparseable]);
    let mut r = one(ProofPlace::StartRequest, word);
    r[0].body.clear();
    assert_eq!(kinds(&r), vec![Violation::Unparseable]);
    let mut r = one(ProofPlace::StartRequest, word);
    r[0].body = r[0].body.replacen("\"error\":\"", "\"error\":\"x", 1);
    assert_eq!(kinds(&r), vec![Violation::Unparseable]);
    // 説明の面が 1 つも無い。
    let mut r = one(ProofPlace::Resource, word);
    r[0].headers.clear();
    assert_eq!(kinds(&r), vec![Violation::Unparseable]);
}

// `DPoP-Nonce` の規則の陰性対照: 欠け・2 個・形の違い・ほかの種類での出現。
#[test]
fn agcr_27_charset_check_flags_a_broken_nonce_header() {
    let good = "A".repeat(43);
    let record = |err: DpopError, values: &[&str]| {
        let mut r = render_failure(err, ProofPlace::TokenEndpoint);
        for v in values {
            r.nonces.push(SecretString::new(*v));
        }
        vec![r]
    };
    assert!(kinds(&record(DpopError::Nonce, &[&good])).is_empty());
    let short = "A".repeat(42);
    let outside = format!("{short}=");
    let bad: [&[&str]; 4] = [&[], &[&good, &good], &[&short], &[&outside]];
    for (n, values) in bad.into_iter().enumerate() {
        let found = kinds(&record(DpopError::Nonce, values));
        assert_eq!(found, vec![Violation::NonceHeader], "case {n}");
    }
    let found = kinds(&record(d1_error(), &[&good]));
    assert_eq!(found, vec![Violation::NonceHeader]);
}

#[test]
fn agcr_27_empty_record_set_is_not_clean() {
    let text = panic_text(|| assert_charset_clean("empty", &[])).expect("panic");
    assert!(text.contains("no description was checked"));
}

#[test]
fn agcr_27_charset_check_agrees_with_the_fixed_word_shape() {
    for c in all_checks() {
        assert!(check_description(c, c.response_word()).is_empty());
        assert!(is_fixed_word(c.response_word()));
    }
    for s in ["", "Dpop-d1", "a.b", "d1 x", "dpop\"d1"] {
        assert!(!is_fixed_word(s));
        assert!(!check_description(DpopCheck::HeaderCount, s).is_empty());
    }
}

#[test]
fn secr_11_charset_output_carries_no_described_value() {
    let reg = issued_secrets(0);
    let leaks = [
        base(1).render(),
        d6_proof_string(1, &reg),
        issued(&reg, IssuedKind::UserCode).expose().to_string(),
    ];
    let err = d1_error();
    let mut shown = String::new();
    for leak in &leaks {
        for place in PLACES {
            let desc = format!("{}-{leak}", err.response_word());
            let rec = vec![render_failure_with(err, place, &desc)];
            let (findings, _) = charset_findings(&rec);
            shown += &format!("{findings:?}{findings:#?}");
            shown += &panic_text(|| assert_charset_clean("copied", &rec)).expect("panic");
        }
    }
    assert!(!shown.is_empty());
    let secrets = reg.iter().map(|(_, s)| s.expose().to_string());
    for v in leaks.iter().cloned().chain(secrets) {
        assert!(!shown.contains(&v));
    }
    let _ = render_failure(err, ProofPlace::StartRequest);
}
