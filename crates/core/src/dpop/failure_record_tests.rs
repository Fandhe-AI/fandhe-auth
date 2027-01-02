//! 失敗応答の記録の試験（TASK-430 2/4・AGCR-27）。模型は組込み先の応答の形ではなく、合格は AGCR-27 を満たした証拠ではない（ACPT-7）。

use super::DpopCheck;
use super::DpopError;
use super::ath::check_ath;
use super::base64url;
use super::failure_record::{
    FailureLog, IssuedKind, d6_proof_string, issued, issued_kinds, issued_secrets,
    run_negative_cases,
};
use super::rejection::DpopRejection;
use super::rejection::ProofPlace;
use super::test_support::{Recording, signed};

fn all_checks() -> Vec<DpopCheck> {
    DpopCheck::FRONT_HALF
        .into_iter()
        .chain(DpopCheck::BACK_HALF)
        .collect()
}

#[test]
fn agcr_27_every_check_records_body_and_headers() {
    let reg = issued_secrets(0);
    let log = run_negative_cases(&reg);
    assert!(!log.records.is_empty());
    let covered = log.checks_covered();
    for c in all_checks() {
        assert!(covered.contains(&c), "no record for {}", c.id());
    }
    for r in &log.records {
        let want = match (r.check, r.place) {
            (_, ProofPlace::Resource) => DpopRejection::Unauthorized,
            (DpopCheck::Nonce, _) => DpopRejection::UseDpopNonce,
            _ => DpopRejection::InvalidDpopProof,
        };
        assert_eq!(r.kind, want);
        let word = r.check.response_word();
        let in_body = r.body.matches(word).count();
        let in_headers: usize = r.headers.iter().map(|(_, v)| v.matches(word).count()).sum();
        assert_eq!(in_body + in_headers, 1, "{}", r.check.id());
        if let Some(e) = r.kind.oauth_error() {
            assert!(r.body.contains(e));
        } else {
            assert!(r.body.is_empty());
            assert_eq!(r.headers.len(), 1);
        }
    }
}

#[test]
fn agcr_27_d12_d13_are_recorded_only_at_resource() {
    let log = run_negative_cases(&issued_secrets(0));
    for r in &log.records {
        if matches!(r.check, DpopCheck::Ath | DpopCheck::CnfJkt) {
            assert_eq!(r.place, ProofPlace::Resource);
        }
    }
}

#[test]
fn agcr_27_fourteen_checks_include_d10() {
    assert_eq!(all_checks().len(), 14);
    assert!(all_checks().iter().any(|c| c.id() == "D10"));
    let log = run_negative_cases(&issued_secrets(0));
    let d10 = log.records.iter().filter(|r| r.check == DpopCheck::Nonce);
    assert_eq!(d10.count(), 2);
}

#[test]
fn agcr_27_issued_secrets_lists_four_kinds() {
    let a = issued_secrets(0);
    let b = issued_secrets(7);
    assert_eq!(issued_kinds(&a), IssuedKind::ALL.to_vec());
    for kind in IssuedKind::ALL {
        let (x, y) = (issued(&a, kind).expose(), issued(&b, kind).expose());
        assert!(!x.is_empty() && !y.is_empty(), "{kind:?}");
        assert!(x != y, "{kind:?}");
        if kind != IssuedKind::DpopPrivateKey {
            assert!(y.len() > x.len(), "{kind:?}");
        }
    }
    for (i, (_, v)) in a.iter().enumerate() {
        for (_, w) in a.iter().skip(i + 1) {
            assert!(v.expose() != w.expose(), "issued secrets collide");
        }
    }
}

#[test]
fn agcr_27_issued_secrets_are_sent_in_the_cases() {
    let reg = issued_secrets(0);
    let log = run_negative_cases(&reg);
    let mut sent = log.sent.clone();
    sent.sort_by_key(|k| *k as u8);
    assert_eq!(sent, IssuedKind::ALL.to_vec());
    // 秘密鍵は D6 の proof のヘッダに、コードは payload に実際に入っている。
    let s = d6_proof_string(1, &reg);
    let parts: Vec<&str> = s.split('.').collect();
    let header =
        String::from_utf8(base64url::decode(parts[0].as_bytes()).expect("header")).expect("utf8");
    let payload =
        String::from_utf8(base64url::decode(parts[1].as_bytes()).expect("payload")).expect("utf8");
    assert!(
        header.contains(issued(&reg, IssuedKind::DpopPrivateKey).expose()),
        "private key not sent"
    );
    assert!(
        payload.contains(issued(&reg, IssuedKind::DeviceCode).expose()),
        "device code not sent"
    );
    assert!(
        payload.contains(issued(&reg, IssuedKind::UserCode).expose()),
        "user code not sent"
    );
    // アクセストークンは D12 の digest の入力になる。
    let probe = Recording(std::sync::Mutex::new(vec![]));
    let _ = check_ath(
        &signed(&super::test_support::base(1)),
        issued(&reg, IssuedKind::AccessToken),
        &probe,
    );
    let seen = probe.0.lock().unwrap();
    assert!(
        seen.iter()
            .any(|v| v == issued(&reg, IssuedKind::AccessToken).expose().as_bytes())
    );
}

#[test]
fn secr_11_issued_secrets_debug_shows_no_value() {
    let reg = issued_secrets(0);
    for text in [format!("{reg:?}"), format!("{reg:#?}")] {
        for (_, v) in &reg {
            assert!(!text.contains(v.expose()));
        }
    }
}

#[test]
#[should_panic(expected = "negative case passed")]
fn agcr_27_record_rejects_a_passing_case() {
    let mut log = FailureLog::default();
    log.record(
        DpopCheck::Typ,
        ProofPlace::Resource,
        Ok::<(), DpopError>(()),
    );
}

#[test]
fn agcr_27_surfaces_extend_response_texts_with_internal_forms() {
    let log = run_negative_cases(&issued_secrets(0));
    for r in &log.records {
        let texts = r.response_texts();
        assert_eq!(texts.len(), 1 + r.headers.len() + r.nonces.len());
        let all = r.surfaces();
        assert_eq!(all.len(), texts.len() + r.internal.len());
        assert!(r.internal.len() == 3 && r.internal.iter().all(|s| !s.is_empty()));
    }
}
