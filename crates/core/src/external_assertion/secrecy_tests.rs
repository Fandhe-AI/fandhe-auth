//! 外部ログインの型と誤りの表示に秘密値と外部の応答が出ないことの試験（TASK-732 7/8）。
//!
//! 根拠: `PLG-11`・`PLG-12`・`PLG-15`・`PLG-38`・`IDLK-18`・`SECR-11`・`SECR-23`・`SECR-26`・`AAUD-30`・`AAUD-31`・
//! `D-2026-12-19-4`。core はログを持たない（`DPOL-1`）ので、組込み先が戻り値をそのまま書く行を表示の文字列で模す〔モック〕。
//! `secrecy_scan` の登録簿に掛けて検出 0 件と値・長さへの非依存を見る。値は実行時に作り、失敗の文言に出さない。
//! 限界: `tracing`・`log` の実経路と実環境のログは見ない。走査はここに並べた型だけを見る。
//! 単体の `AssertionIssuer`・`ConnectionId` の `Debug` は、出してよいかが規約に無いため対象外。
//! 合格しても上の行を確定にしない（ACPT-7・CG-2）。

use std::collections::BTreeSet;

use fandhe_auth_secret::SecretString;

use super::verified_evidence::{OidcEvidence, VerifiedEvidence};
use super::{
    AssertionIssuer, AuthEvidence, ConnectionId, EmptyValueError, EvidenceKind, ExternalAssertion,
    ExternalIdentityKey, ExternalSubject, UntrustedExternalInput, UntrustedInputKind,
    VerificationScope,
};
use crate::external_login::secrecy_scan::{
    Kind, Registry, assert_clean, assert_value_independent, dumps, error_surface, get, registry,
    scan, value_independent,
};
use crate::external_login::{IdentifierError, PluginId};
use crate::plugin_registry::{
    ExternalAuthMethod, PluginContractVersion, PluginDescriptor, PluginRegisterError,
    PluginRegistry, SubjectSource,
};

// 走査の部品の種類を借りる。出れば検出されるので、値ごとに別の種類を使う。
const SUBJECT: Kind = Kind::Probe;
const ISSUER: Kind = Kind::Verifier;
const CONNECTION: Kind = Kind::State;
const SIGNATURE: Kind = Kind::Binding;

const INPUT_KINDS: [UntrustedInputKind; 4] = [
    UntrustedInputKind::IdToken,
    UntrustedInputKind::AccessToken,
    UntrustedInputKind::UserInfo,
    UntrustedInputKind::SamlResponse,
];

const EVIDENCE_KINDS: [EvidenceKind; 3] =
    [EvidenceKind::Oidc, EvidenceKind::OAuth, EvidenceKind::Saml];

fn value(reg: &Registry, kind: Kind) -> String {
    get(reg, kind).expose().to_owned()
}

/// 外部 IdP の応答の代わり。列挙子が増えたらここがコンパイルできなくなる。
fn response(reg: &Registry, kind: UntrustedInputKind) -> String {
    match kind {
        UntrustedInputKind::IdToken => value(reg, Kind::IdToken),
        UntrustedInputKind::AccessToken => value(reg, Kind::AccessToken),
        UntrustedInputKind::UserInfo => format!(
            r#"{{"sub":"{}","access_token":"{}"}}"#,
            value(reg, SUBJECT),
            value(reg, Kind::AccessToken)
        ),
        UntrustedInputKind::SamlResponse => format!(
            "<Response><Subject>{}</Subject><SignatureValue>{}</SignatureValue></Response>",
            value(reg, SUBJECT),
            value(reg, SIGNATURE)
        ),
    }
}

fn input(reg: &Registry, kind: UntrustedInputKind) -> UntrustedExternalInput {
    UntrustedExternalInput::new(kind, SecretString::new(response(reg, kind)))
}

fn connection_id(reg: &Registry) -> ConnectionId {
    ConnectionId::new(value(reg, CONNECTION)).expect("non-empty")
}

fn issuer(reg: &Registry) -> AssertionIssuer {
    AssertionIssuer::new(value(reg, ISSUER)).expect("non-empty")
}

fn subject(reg: &Registry, kind: Kind) -> ExternalSubject {
    ExternalSubject::new(value(reg, kind)).expect("non-empty")
}

fn assertion(reg: &Registry, kind: EvidenceKind) -> ExternalAssertion {
    // 列挙子が増えたら `EVIDENCE_KINDS` への追加を促す。
    match kind {
        EvidenceKind::Oidc | EvidenceKind::OAuth | EvidenceKind::Saml => {}
    }
    ExternalAssertion::new(
        &VerificationScope::new(),
        connection_id(reg),
        issuer(reg),
        subject(reg, SUBJECT),
        AuthEvidence::new(kind),
    )
}

fn check(label: &str, render: impl Fn(&Registry) -> Vec<String>) {
    let reg = registry();
    assert_clean(label, &render(&reg), &reg);
    assert_value_independent(label, render);
}

fn detected(outputs: &[String], reg: &Registry, surface: usize, kind: Kind) -> bool {
    scan(outputs, reg)
        .iter()
        .any(|f| f.surface == surface && f.kind == Some(kind))
}

#[test]
fn secr_23_untrusted_input_outputs_are_clean() {
    for kind in INPUT_KINDS {
        check("untrusted_input", |reg| dumps(&input(reg, kind)).to_vec());
    }
}

#[test]
fn idlk_18_subject_outputs_are_clean() {
    // トークンを誤って subject に入れた場合も表示に出ない。
    for kind in [SUBJECT, Kind::IdToken, Kind::AccessToken] {
        check("subject", |reg| dumps(&subject(reg, kind)).to_vec());
    }
}

#[test]
fn plg_11_assertion_outputs_are_clean() {
    for kind in EVIDENCE_KINDS {
        check("assertion", |reg| dumps(&assertion(reg, kind)).to_vec());
    }
}

#[test]
fn plg_43_verified_evidence_outputs_are_clean() {
    check("verified_evidence", |reg| {
        let evidence = AuthEvidence::with_verified(VerifiedEvidence::Oidc(OidcEvidence::new(
            &VerificationScope::new(),
            Some(value(reg, ISSUER)),
            vec![value(reg, CONNECTION)],
            Some(value(reg, SUBJECT)),
            Some(value(reg, SIGNATURE)),
            Some(SecretString::new(value(reg, Kind::Nonce))),
            None,
        )));
        let mut outputs = dumps(&evidence.verified()).to_vec();
        outputs.extend(dumps(&evidence));
        outputs
    });
}

#[test]
fn idlk_18_identity_key_outputs_are_clean() {
    check("identity_key_new", |reg| {
        let key = ExternalIdentityKey::new(connection_id(reg), issuer(reg), subject(reg, SUBJECT));
        dumps(&key).to_vec()
    });
    for kind in EVIDENCE_KINDS {
        check("identity_key_from_assertion", |reg| {
            dumps(&assertion(reg, kind).identity_key()).to_vec()
        });
    }
}

/// 所有する文字列や借用の原因を持てないことをコンパイル時に固定する。
fn fixed<T: std::error::Error + Copy + Send + Sync + 'static>() {}

fn descriptor(
    reg: &Registry,
    method: ExternalAuthMethod,
    version: PluginContractVersion,
    source: SubjectSource,
) -> PluginDescriptor {
    PluginDescriptor::new_with_subject_source(
        PluginId::new(value(reg, SUBJECT)).expect("non-empty"),
        method,
        version,
        BTreeSet::new(),
        source,
    )
}

/// `register` の拒否を 4 種とも起こす。識別子は登録簿の値。
fn register_errors(reg: &Registry) -> [PluginRegisterError; 4] {
    use ExternalAuthMethod::{Oidc, Saml};
    use SubjectSource::{OauthStableId, OidcSub};
    let current = PluginContractVersion::CURRENT;
    let other_major = PluginContractVersion::new(current.major() + 1, 0);
    let mut registry = PluginRegistry::new();
    registry
        .register(descriptor(reg, Oidc, current, OidcSub))
        .expect("first registration");
    let mut reject = |method, version, source| {
        registry
            .register(descriptor(reg, method, version, source))
            .expect_err("rejected")
    };
    [
        reject(Oidc, current, OidcSub),
        reject(Oidc, other_major, OidcSub),
        reject(Saml, current, OidcSub),
        reject(Oidc, current, OauthStableId),
    ]
}

/// 空文字の拒否で得る誤り。この 2 型はほかの経路で出ない。
fn empty_value_errors() -> [EmptyValueError; 2] {
    [
        AssertionIssuer::new("").expect_err("empty issuer"),
        ExternalSubject::new("").expect_err("empty subject"),
    ]
}

fn identifier_errors() -> [IdentifierError; 2] {
    [
        ConnectionId::new("").expect_err("empty connection id"),
        PluginId::new("").expect_err("empty plugin id"),
    ]
}

#[test]
fn plg_38_error_types_carry_no_external_response() {
    fixed::<EmptyValueError>();
    fixed::<IdentifierError>();
    fixed::<PluginRegisterError>();

    let mut seen = [false; 4];
    for e in register_errors(&registry()) {
        assert!(std::error::Error::source(&e).is_none());
        let index = match e {
            PluginRegisterError::DuplicatePluginId => 0,
            PluginRegisterError::UnsupportedContractVersion => 1,
            PluginRegisterError::MethodNotRegistrable => 2,
            PluginRegisterError::SubjectSourceNotAllowed => 3,
        };
        seen[index] = true;
    }
    assert!(seen == [true; 4], "not every variant was raised");
    for e in empty_value_errors() {
        let EmptyValueError = e;
        assert!(std::error::Error::source(&e).is_none());
    }
    for e in identifier_errors() {
        let IdentifierError = e;
        assert!(std::error::Error::source(&e).is_none());
    }

    check("register_error", |reg| {
        register_errors(reg)
            .iter()
            .flat_map(error_surface)
            .collect()
    });
    check("empty_value_error", |_| {
        empty_value_errors()
            .iter()
            .flat_map(error_surface)
            .collect()
    });
    check("identifier_error", |_| {
        identifier_errors().iter().flat_map(error_surface).collect()
    });
}

#[test]
fn aaud_31_raw_string_swap_is_detected() {
    let reg = registry();
    let raw = (
        value(&reg, CONNECTION),
        value(&reg, ISSUER),
        value(&reg, SUBJECT),
    );
    let outputs = dumps(&raw);
    for surface in 0..outputs.len() {
        for kind in [CONNECTION, ISSUER, SUBJECT] {
            assert!(detected(&outputs, &reg, surface, kind), "{kind:?}");
        }
    }
}

#[test]
fn aaud_31_exposed_input_is_detected() {
    let reg = registry();
    for (kind, expected) in [
        (UntrustedInputKind::IdToken, Kind::IdToken),
        (UntrustedInputKind::AccessToken, Kind::AccessToken),
        (UntrustedInputKind::UserInfo, SUBJECT),
        (UntrustedInputKind::UserInfo, Kind::AccessToken),
        (UntrustedInputKind::SamlResponse, SUBJECT),
        (UntrustedInputKind::SamlResponse, SIGNATURE),
    ] {
        let line = [input(&reg, kind).expose_for_verification().to_owned()];
        assert!(detected(&line, &reg, 0, expected), "{kind:?}");
    }
}

#[test]
fn aaud_31_response_in_error_message_is_detected() {
    let reg = registry();
    for kind in INPUT_KINDS {
        let outputs = error_surface(&std::io::Error::other(response(&reg, kind)));
        let expected = match kind {
            UntrustedInputKind::IdToken => Kind::IdToken,
            UntrustedInputKind::AccessToken => Kind::AccessToken,
            UntrustedInputKind::UserInfo | UntrustedInputKind::SamlResponse => SUBJECT,
        };
        // 面 0 は `Display`、面 1 は `Debug`。
        for surface in [0, 1] {
            assert!(detected(&outputs, &reg, surface, expected), "{kind:?}");
        }
    }
}

#[test]
fn aaud_31_partial_and_length_leaks_are_detected() {
    assert!(!value_independent(|reg| {
        vec![value(reg, SUBJECT).chars().take(12).collect()]
    }));
    assert!(!value_independent(|reg| {
        vec![value(reg, SUBJECT).len().to_string()]
    }));
}
