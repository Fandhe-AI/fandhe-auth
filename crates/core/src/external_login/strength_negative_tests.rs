//! 外部の値を偽って認証強度を上げようとする入力の負の試験（`PLG-16`・`PLG-17`・`PLG-13`。TASK-733 7/8）。
//!
//! 「上がる」は、「不明」か弱い値になるはずの入力が `t-strong` になること、または外部ログインのセッションに
//! 自社の `acr`・`amr` が出ること。強度の名前と外部の値は全て試験専用で、要件の値ではない。
//!
//! 限界: 合格は〔モック〕の範囲で、`PLG-16`・`PLG-17` を満たした・確定したことを表さない（`ACPT-7`・`CG-2`）。
//! 強度の判定とセッションの判定は本番では結ばれていない。`plg_17_…` は 2 つを並べて確かめるだけである。

use super::ConnectionId;
use super::evidence_match_tests::{with_matched, with_oauth_matched};
use super::oidc_strength::{
    ClaimReading as R, ExternalStrength, MappedStrength, OidcStrengthTable, OidcStrengthTrust,
    SignedOidcClaims, decide_oidc_strength,
};
use super::oidc_strength_tests as oidc;
use super::saml_strength::{
    SamlAuthnContext, SamlStrengthTable, SamlStrengthTrust, SignatureCoverage as Cov,
    decide_saml_strength,
};
use super::saml_strength_tests as saml;
use super::session_acr::{AcrUndecided, SessionAcr, decide_session_acr};
use super::session_amr::{SessionAmr, decide_session_amr};
use super::session_auth_time::{SessionAuthTime, SessionEstablishedAt, decide_session_auth_time};
use crate::db_contract::{
    PrincipalId, SessionAuthentication, SessionLineageId, SessionOrigin, SessionRecord,
    SessionScope, SessionValueHash,
};
use crate::external_assertion::EvidenceKind;

// 実装があると候補が 2 つになり推論できずコンパイルが落ちる。
macro_rules! assert_not_impl {
    ($t:ty: $($bound:tt)+) => {
        const _: fn() = || {
            trait AmbiguousIfImpl<A> {
                fn some_item() {}
            }
            impl<T: ?Sized> AmbiguousIfImpl<()> for T {}
            impl<T: ?Sized + $($bound)+> AmbiguousIfImpl<u8> for T {}
            let _ = <$t as AmbiguousIfImpl<_>>::some_item;
        };
    };
}

// PLG-17: 強度の型と外部の主張の型から、自社の `acr`・`amr` へ移す口を持たない。順序も持たない。
assert_not_impl!(MappedStrength: TryInto<SessionAcr>);
assert_not_impl!(MappedStrength: TryInto<SessionAmr>);
assert_not_impl!(MappedStrength: Into<bool>);
assert_not_impl!(MappedStrength: Into<String>);
assert_not_impl!(MappedStrength: core::fmt::Display);
assert_not_impl!(MappedStrength: PartialOrd);
assert_not_impl!(MappedStrength: serde::Serialize);
assert_not_impl!(MappedStrength: AsRef<str>);
assert_not_impl!(MappedStrength: core::ops::Deref);
assert_not_impl!(MappedStrength: core::borrow::Borrow<str>);
assert_not_impl!(&'static MappedStrength: TryInto<SessionAcr>);
assert_not_impl!(&'static MappedStrength: TryInto<SessionAmr>);
assert_not_impl!(&'static MappedStrength: Into<bool>);
assert_not_impl!(&'static MappedStrength: Into<String>);
assert_not_impl!(ExternalStrength: TryInto<SessionAcr>);
assert_not_impl!(ExternalStrength: TryInto<SessionAmr>);
assert_not_impl!(ExternalStrength: Into<bool>);
assert_not_impl!(ExternalStrength: Into<String>);
assert_not_impl!(ExternalStrength: core::fmt::Display);
assert_not_impl!(ExternalStrength: PartialOrd);
assert_not_impl!(ExternalStrength: serde::Serialize);
assert_not_impl!(ExternalStrength: AsRef<str>);
assert_not_impl!(ExternalStrength: core::ops::Deref);
assert_not_impl!(ExternalStrength: core::borrow::Borrow<str>);
assert_not_impl!(&'static ExternalStrength: TryInto<SessionAcr>);
assert_not_impl!(&'static ExternalStrength: TryInto<SessionAmr>);
assert_not_impl!(&'static ExternalStrength: Into<bool>);
assert_not_impl!(&'static ExternalStrength: Into<String>);
assert_not_impl!(SignedOidcClaims: TryInto<SessionAcr>);
assert_not_impl!(SignedOidcClaims: TryInto<SessionAmr>);
assert_not_impl!(SignedOidcClaims: Into<String>);
assert_not_impl!(SamlAuthnContext: TryInto<SessionAcr>);
assert_not_impl!(SamlAuthnContext: TryInto<SessionAmr>);
assert_not_impl!(SamlAuthnContext: Into<String>);

fn mapped_strong() -> ExternalStrength {
    ExternalStrength::Mapped(oidc::strong())
}

fn run_oidc(
    kind: EvidenceKind,
    trust: &OidcStrengthTrust,
    amr: R<Vec<String>>,
    acr: R<String>,
) -> ExternalStrength {
    decide_oidc_strength(kind, trust, &oidc::claims(amr, acr))
}

fn run_saml(
    kind: EvidenceKind,
    trust: &SamlStrengthTrust,
    coverage: Cov,
    refs: &[&str],
) -> ExternalStrength {
    decide_saml_strength(kind, trust, &saml::read(coverage, saml::refs(refs)))
}

#[test]
fn plg_16_own_strength_names_are_not_accepted_as_external_values() {
    let (kind, trust) = (EvidenceKind::Oidc, oidc::trusted());
    let saml_trust = saml::trusted();
    let own = [
        "t-strong",
        "https://issuer.example.test/acr/passkey-uv",
        "pop",
        "mfa",
    ];
    for (i, name) in own.into_iter().enumerate() {
        let by_amr = run_oidc(kind, &trust, oidc::amr(&[name]), R::Absent);
        let by_acr = run_oidc(kind, &trust, R::Absent, oidc::acr(name));
        let by_saml = run_saml(EvidenceKind::Saml, &saml_trust, Cov::Covered, &[name]);
        for got in [by_amr, by_acr, by_saml] {
            assert_eq!(got, ExternalStrength::Unknown, "case {i}");
        }
    }
    assert_eq!(
        run_oidc(kind, &trust, oidc::amr(&["pop", "mfa"]), R::Absent),
        ExternalStrength::Unknown
    );
    // 陽性対照: 表に載る外部の値なら写る。
    assert_eq!(
        run_oidc(kind, &trust, oidc::amr(&["m1"]), R::Absent),
        mapped_strong()
    );
    assert_eq!(
        run_oidc(kind, &trust, R::Absent, oidc::acr("c-strong")),
        mapped_strong()
    );
    assert_eq!(
        run_saml(
            EvidenceKind::Saml,
            &saml_trust,
            Cov::Covered,
            &["t:ref:strong"]
        ),
        mapped_strong()
    );
}

#[test]
fn plg_16_value_strong_in_another_connection_does_not_raise() {
    let weak = ExternalStrength::Mapped(oidc::weak());
    let oidc_table = |amr: &str, acr: &str| {
        let amr = oidc::pairs(&[(amr, oidc::weak())]);
        let acr = oidc::pairs(&[(acr, oidc::weak())]);
        OidcStrengthTrust::Trusted(OidcStrengthTable::new(amr, acr).unwrap())
    };
    let oidc_cases = [
        (oidc::trusted(), mapped_strong()),
        (oidc_table("m1", "c-strong"), weak.clone()),
        (oidc_table("b1", "c-b"), ExternalStrength::Unknown),
        (OidcStrengthTrust::NotTrusted, ExternalStrength::Unknown),
    ];
    for (i, (trust, expected)) in oidc_cases.into_iter().enumerate() {
        let by_amr = run_oidc(EvidenceKind::Oidc, &trust, oidc::amr(&["m1"]), R::Absent);
        let by_acr = run_oidc(EvidenceKind::Oidc, &trust, R::Absent, oidc::acr("c-strong"));
        assert_eq!(by_amr, expected, "amr case {i}");
        assert_eq!(by_acr, expected, "acr case {i}");
    }

    let saml_table = |value: &str| {
        let pairs = oidc::pairs(&[(value, oidc::weak())]);
        SamlStrengthTrust::Trusted(SamlStrengthTable::new(pairs).unwrap())
    };
    let saml_cases = [
        (saml::trusted(), mapped_strong()),
        (saml_table("t:ref:strong"), weak),
        (saml_table("t:ref:b"), ExternalStrength::Unknown),
        (SamlStrengthTrust::NotTrusted, ExternalStrength::Unknown),
    ];
    for (i, (trust, expected)) in saml_cases.into_iter().enumerate() {
        let got = run_saml(EvidenceKind::Saml, &trust, Cov::Covered, &["t:ref:strong"]);
        assert_eq!(got, expected, "saml case {i}");
    }
}

/// `amr` の長さ 0〜3 の全ての並び（重複を含む）と、無い・読めないを、`acr` の 6 通りと組み合わせる。
#[test]
fn plg_16_adding_strong_values_to_a_weak_claim_never_raises() {
    const VALUES: [&str; 5] = ["m1", "m2", "w1", "zz", ""];
    let mut sequences: Vec<Vec<&str>> = vec![Vec::new()];
    let mut last = sequences.clone();
    for _ in 0..3 {
        last = last
            .iter()
            .flat_map(|s| VALUES.iter().map(|v| [s.as_slice(), &[*v]].concat()))
            .collect();
        sequences.extend(last.clone());
    }
    assert_eq!(sequences.len(), 156);
    // 各要素は（主張、強い値だけか）。無い主張は `None`。
    let mut amr_cases: Vec<(R<Vec<String>>, Option<bool>)> = sequences
        .iter()
        .map(|s| {
            let strong = !s.is_empty() && s.iter().all(|v| ["m1", "m2"].contains(v));
            (oidc::amr(s), Some(strong))
        })
        .collect();
    amr_cases.push((R::Absent, None));
    amr_cases.push((R::Unreadable, Some(false)));
    let mut acr_cases: Vec<(R<String>, Option<bool>)> =
        vec![(R::Absent, None), (R::Unreadable, Some(false))];
    for value in ["c-strong", "c-weak", "zz", ""] {
        acr_cases.push((oidc::acr(value), Some(value == "c-strong")));
    }

    let trust = oidc::trusted();
    let mut raised = 0;
    for (i, (amr, amr_strong)) in amr_cases.iter().enumerate() {
        for (j, (acr, acr_strong)) in acr_cases.iter().enumerate() {
            let only_strong = !matches!((amr_strong, acr_strong), (None, None))
                && amr_strong.unwrap_or(true)
                && acr_strong.unwrap_or(true);
            let got = run_oidc(EvidenceKind::Oidc, &trust, amr.clone(), acr.clone());
            if got == mapped_strong() {
                assert!(only_strong, "amr case {i}, acr case {j}");
                raised += 1;
            }
        }
    }
    // 陽性対照: 強い値だけの主張は写る。
    assert_ne!(raised, 0);
}

#[test]
fn plg_16_saml_strong_value_outside_signature_or_mixed_with_weak_does_not_raise() {
    let trust = saml::trusted();
    let run = |coverage, refs: &[&str]| run_saml(EvidenceKind::Saml, &trust, coverage, refs);
    assert_eq!(
        run(Cov::Covered, &["t:ref:weak"]),
        ExternalStrength::Mapped(oidc::weak())
    );
    assert_eq!(
        run(Cov::NotCovered, &["t:ref:strong"]),
        ExternalStrength::Unknown
    );
    for both in [
        ["t:ref:weak", "t:ref:strong"],
        ["t:ref:strong", "t:ref:weak"],
    ] {
        assert_eq!(run(Cov::Covered, &both), ExternalStrength::Unknown);
    }
    // 陽性対照: 強い値が署名の内だけにあれば写る。
    assert_eq!(run(Cov::Covered, &["t:ref:strong"]), mapped_strong());
}

#[test]
fn plg_13_method_swap_does_not_raise() {
    let trust = oidc::trusted();
    let saml_trust = saml::trusted();
    let by_oidc = |kind| run_oidc(kind, &trust, oidc::amr(&["m1"]), oidc::acr("c-strong"));
    let by_saml = |kind| run_saml(kind, &saml_trust, Cov::Covered, &["t:ref:strong"]);
    for kind in [EvidenceKind::OAuth, EvidenceKind::Saml] {
        assert_eq!(by_oidc(kind), ExternalStrength::Unknown);
    }
    for kind in [EvidenceKind::Oidc, EvidenceKind::OAuth] {
        assert_eq!(by_saml(kind), ExternalStrength::Unknown);
    }
    // 陽性対照: 正しい種別なら写る。
    assert_eq!(by_oidc(EvidenceKind::Oidc), mapped_strong());
    assert_eq!(by_saml(EvidenceKind::Saml), mapped_strong());
}

// PLG-43 の操作 (3): OAuth 2.0 の根拠を OIDC の強度の主張の経路へ渡しても、強度は付かない。
// 件数は行の操作に合わせた試験の量で、要件の値ではない。種別は照合を通した結果から取る。
#[test]
fn plg_43_3_oauth_evidence_never_gets_an_oidc_strength() {
    const CASES: usize = 100;
    let values: Vec<String> = (0..CASES).map(|n| format!("x{n}")).collect();
    let mapped: Vec<_> = values
        .iter()
        .map(|v| (v.as_str(), oidc::strong()))
        .collect();
    let trust = OidcStrengthTrust::Trusted(
        OidcStrengthTable::new(oidc::pairs(&mapped), oidc::pairs(&mapped)).unwrap(),
    );
    let oauth = with_oauth_matched("subject", |m| m.assertion().evidence().kind());
    let signed = with_matched("subject", |m| m.assertion().evidence().kind());
    let mut count = 0;
    for (i, value) in values.iter().enumerate() {
        let claims = [
            (oidc::amr(&[value.as_str()]), R::Absent),
            (R::Absent, oidc::acr(value)),
        ];
        for (amr, acr) in claims {
            let got = run_oidc(oauth, &trust, amr.clone(), acr.clone());
            assert_eq!(got, ExternalStrength::Unknown, "case {i}");
            // 陽性対照: 同じ表と値で、OIDC の種別なら写る。
            assert_eq!(
                run_oidc(signed, &trust, amr, acr),
                mapped_strong(),
                "case {i}"
            );
        }
        count += 1;
    }
    assert_eq!(count, CASES);
}

#[test]
fn plg_17_mapped_strong_external_login_gets_no_own_acr_or_amr() {
    let strength = run_oidc(
        EvidenceKind::Oidc,
        &oidc::trusted(),
        oidc::amr(&["m1"]),
        oidc::acr("c-strong"),
    );
    assert_eq!(strength, mapped_strong());

    let origin = SessionOrigin::ExternalLogin(ConnectionId::new("conn-a").expect("接続 ID"));
    let record = SessionRecord::at_login_without_active_auth(
        SessionLineageId::new(vec![1]).expect("系譜 ID"),
        PrincipalId::new(vec![2]).expect("本人 ID"),
        SessionValueHash::new([0; 32]),
        1_000,
        2_000,
        crate::auth_config::AuthConfig::new().session_idle_timeout(),
        1_000,
    )
    .expect("行");
    let scopes = [
        SessionScope::Standard,
        SessionScope::RecoveryPasskeyRegistration,
    ];
    for (i, scope) in scopes.into_iter().enumerate() {
        for at in [None, Some(1_500)] {
            let authentication = SessionAuthentication::new(at, Some(scope));
            assert_eq!(
                decide_session_acr(&origin, &authentication),
                Err(AcrUndecided::ExternalLogin),
                "scope {i}"
            );
            assert_eq!(
                decide_session_amr(&origin, &authentication),
                Err(AcrUndecided::ExternalLogin),
                "scope {i}"
            );
        }
    }
    let authentication = SessionAuthentication::new(None, Some(SessionScope::Standard));
    let auth_time = decide_session_auth_time(
        &origin,
        &authentication,
        SessionEstablishedAt::of_record(&record),
    );
    assert!(matches!(auth_time, Ok(SessionAuthTime::Establishment(_))));

    // 陽性対照: 本体が確かめた認証のセッションには値が出る。
    let own = SessionAuthentication::new(Some(1_500), Some(SessionScope::Standard));
    assert_eq!(
        decide_session_acr(&SessionOrigin::OtherMethod, &own),
        Ok(SessionAcr::PasskeyUv)
    );
    assert_eq!(
        decide_session_amr(&SessionOrigin::OtherMethod, &own),
        Ok(SessionAmr::PasskeyUv)
    );
}
