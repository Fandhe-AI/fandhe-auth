//! 秘密値の 4 形式での走査の試験（TASK-430 3/4・AGCR-27）。合格は AGCR-27 を満たした証拠ではない（ACPT-7）。

use std::panic::{AssertUnwindSafe, catch_unwind};

use super::DpopCheck;
use super::DpopError;
use super::base64url;
use super::compact::check_header_count;
use super::failure_record::{
    IssuedKind, IssuedSecrets, d6_proof_string, issued, issued_kinds, issued_secrets, random_bytes,
    run_negative_cases,
};
use super::failure_scan::{
    Finding, Form, Needle, Surface, assert_clean, hex, needles, record_surfaces, scan, shifted,
    std_b64,
};

const URL_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const STD_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn all_checks() -> Vec<DpopCheck> {
    DpopCheck::FRONT_HALF
        .into_iter()
        .chain(DpopCheck::BACK_HALF)
        .collect()
}

fn filler() -> String {
    hex(&random_bytes(4), false)
}

#[test]
fn agcr_27_failure_responses_contain_no_issued_secret_in_four_forms() {
    for extra in [0, 1, 2, 7] {
        let reg = issued_secrets(extra);
        let log = run_negative_cases(&reg);
        assert!(!log.records.is_empty());
        let covered = log.checks_covered();
        for c in all_checks() {
            assert!(covered.contains(&c), "no record for {}", c.id());
        }
        for k in IssuedKind::ALL {
            assert!(log.sent.contains(&k));
        }
        assert_eq!(issued_kinds(&reg), IssuedKind::ALL);
        let surfaces = record_surfaces(&log);
        for class in [Surface::Response, Surface::Internal] {
            assert!(surfaces.iter().any(|(c, _)| *c == class));
        }
        assert!(needles(&reg).len() >= 4 * 6 + 4 * 6);
        assert_clean("recorded failures", &surfaces, &reg);
    }
}

fn has(f: &[Finding], idx: usize, class: Surface, n: &Needle) -> bool {
    f.iter().any(|x| {
        x.surface == idx
            && x.class == class
            && x.kind == n.kind
            && x.form == n.form
            && x.basis == n.basis
            && x.shift == n.shift
            && x.partial == n.partial
            && x.count >= 1
    })
}

#[test]
fn agcr_27_scan_detects_every_needle_on_every_surface_class() {
    let reg = issued_secrets(0);
    let base = record_surfaces(&run_negative_cases(&reg));
    let body = base
        .iter()
        .position(|(c, t)| *c == Surface::Response && t.starts_with('{'))
        .expect("body surface");
    let header = base
        .iter()
        .position(|(c, t)| *c == Surface::Response && t.starts_with("WWW-Authenticate"))
        .expect("header surface");
    let internal = base
        .iter()
        .position(|(c, _)| *c == Surface::Internal)
        .expect("internal surface");
    let mut seen: Vec<(IssuedKind, Form)> = vec![];
    for n in needles(&reg) {
        for (idx, class) in [
            (body, Surface::Response),
            (header, Surface::Response),
            (internal, Surface::Internal),
        ] {
            let mut surfaces = base.clone();
            surfaces[idx].1 = format!("{} {}{}{}", surfaces[idx].1, filler(), n.text(), filler());
            let f = scan(&surfaces, &reg);
            assert!(has(&f, idx, class, &n), "missed {n:?} at {idx}");
        }
        seen.push((n.kind, n.form));
    }
    for kind in IssuedKind::ALL {
        for form in Form::VALUE_FORMS {
            assert!(seen.contains(&(kind, form)), "no needle {kind:?} {form:?}");
        }
    }
}

fn leaky(leak: &str) -> Vec<(Surface, String)> {
    let err: DpopError = check_header_count(&[]).expect_err("negative");
    let word = err.response_word();
    let body =
        format!("{{\"error\":\"invalid_dpop_proof\",\"error_description\":\"{word}: {leak}\"}}");
    vec![(Surface::Response, body)]
}

fn kinds_found(f: &[Finding]) -> Vec<IssuedKind> {
    IssuedKind::ALL
        .into_iter()
        .filter(|k| f.iter().any(|x| x.kind == *k))
        .collect()
}

#[test]
fn agcr_27_scan_detects_a_leaky_renderer() {
    let reg = issued_secrets(0);
    let raw = issued(&reg, IssuedKind::DeviceCode).expose().to_string();
    let f = scan(&leaky(&raw), &reg);
    assert!(
        f.iter()
            .any(|x| x.kind == IssuedKind::DeviceCode && x.form == Form::Raw)
    );
    let f = scan(&leaky(&d6_proof_string(1, &reg)), &reg);
    let found = kinds_found(&f);
    for k in [
        IssuedKind::DeviceCode,
        IssuedKind::UserCode,
        IssuedKind::DpopPrivateKey,
    ] {
        assert!(found.contains(&k), "proof leak not caught: {k:?}");
    }
}

#[test]
#[should_panic(expected = "scan: empty registry or empty value")]
fn agcr_27_scan_refuses_empty_registry() {
    let reg: IssuedSecrets = vec![];
    let _ = scan(&[(Surface::Response, "x".into())], &reg);
}

#[test]
#[should_panic(expected = "scan: empty registry or empty value")]
fn agcr_27_scan_refuses_empty_value() {
    let reg: IssuedSecrets = vec![(
        IssuedKind::DeviceCode,
        fandhe_auth_secret::SecretString::new(String::new()),
    )];
    let _ = scan(&[(Surface::Response, "x".into())], &reg);
}

#[test]
#[should_panic(expected = "scan: no surfaces")]
fn agcr_27_scan_refuses_no_surfaces() {
    let _ = scan(&[], &issued_secrets(0));
}

#[test]
fn secr_11_scan_output_carries_no_secret_value() {
    let reg = issued_secrets(0);
    let ns = needles(&reg);
    let leak = d6_proof_string(1, &reg);
    let surfaces = leaky(&leak);
    let f = scan(&surfaces, &reg);
    assert!(!f.is_empty());
    let mut shown = format!("{f:?}{f:#?}{ns:?}{ns:#?}");
    let r = catch_unwind(AssertUnwindSafe(|| assert_clean("leaky", &surfaces, &reg)));
    let payload = r.expect_err("must fail");
    let msg = payload
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_string()))
        .expect("panic message");
    shown.push_str(&msg);
    for (_, s) in &reg {
        assert!(!shown.contains(s.expose()));
    }
    for n in &ns {
        assert!(!shown.contains(n.text()));
    }
}

#[test]
fn agcr_27_encoders_match_rfc_4648_vectors() {
    let v: [(&[u8], &str); 7] = [
        (b"", ""),
        (b"f", "Zg=="),
        (b"fo", "Zm8="),
        (b"foo", "Zm9v"),
        (b"foob", "Zm9vYg=="),
        (b"fooba", "Zm9vYmE="),
        (b"foobar", "Zm9vYmFy"),
    ];
    for (data, want) in v {
        assert_eq!(std_b64(data, true), want);
        assert_eq!(std_b64(data, false), want.trim_end_matches('='));
    }
    assert_eq!(hex(b"foobar", false), "666f6f626172");
    assert_eq!(hex(b"foobar", true), "666F6F626172");
    let data = random_bytes(33);
    assert_eq!(
        super::failure_scan::b64(URL_ALPHABET, &data, false),
        base64url::encode(&data)
    );
}

#[test]
fn agcr_27_shifted_needles_sit_inside_every_surrounding() {
    let value = random_bytes(32);
    for s in 0..=2usize {
        let url = shifted(URL_ALPHABET, &value, s);
        let std = shifted(STD_ALPHABET, &value, s);
        for k in 0..=2usize {
            let mut all = random_bytes(s);
            all.extend_from_slice(&value);
            all.extend(random_bytes(k));
            assert!(base64url::encode(&all).contains(&url));
            assert!(std_b64(&all, true).contains(&std));
        }
    }
}
