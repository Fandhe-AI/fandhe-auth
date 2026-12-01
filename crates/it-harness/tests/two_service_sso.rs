//! TASK-662 (1/4): 2 サービスの SSO の構成の型の試験（DPOL-6）。Docker・ネットワークなし。
//! 値は試験の中だけの仮の値。発行者の実体（TASK-716）は未達で、Fake を達成に数えない（ACPT-7）。

use std::time::Duration;

use fandhe_auth_console_stub::config::ConsoleStubConfig;
use fandhe_auth_it_harness::{
    ComponentKind, Database, DatabaseConfig, Harness, HarnessConfig, HarnessErrorKind,
    IdentitySource, IssuerInstance, ServiceClient, SsoCompositionError,
    SsoCompositionErrorKind as K, TwoServiceSso,
};

const ISS: &str = "https://iss-mark.example.test";
const CID_A: &str = "client-a-mark.test";
const CID_B: &str = "client-b-mark.test";

fn svc(ids: &[&str]) -> Vec<ServiceClient> {
    ids.iter().map(|i| ServiceClient::new(*i)).collect()
}

fn kind(r: Result<TwoServiceSso, SsoCompositionError>) -> K {
    r.err().unwrap().kind()
}

#[test]
fn one_issuer_two_services_is_accepted() {
    let c = TwoServiceSso::new(ISS, svc(&[CID_A, CID_B])).unwrap();
    assert_eq!(c.issuer(), ISS);
    assert_eq!(c.services().len(), 2);
    assert_eq!(c.services()[0].client_id(), CID_A);
    assert_eq!(c.identity_source(), IdentitySource::Issuer);
    assert_eq!(c.issuer_instance(), IssuerInstance::NotStarted);
}

#[test]
fn three_services_are_accepted() {
    assert!(TwoServiceSso::new(ISS, svc(&[CID_A, CID_B, "c.test"])).is_ok());
}

#[test]
fn fewer_than_two_services_are_rejected() {
    assert_eq!(kind(TwoServiceSso::new(ISS, svc(&[]))), K::TooFewServices);
    assert_eq!(
        kind(TwoServiceSso::new(ISS, svc(&[CID_A]))),
        K::TooFewServices
    );
}

#[test]
fn duplicate_client_id_is_rejected() {
    assert_eq!(
        kind(TwoServiceSso::new(ISS, svc(&[CID_A, CID_A]))),
        K::DuplicateClientId
    );
}

#[test]
fn empty_values_are_rejected() {
    assert_eq!(
        kind(TwoServiceSso::new("", svc(&[CID_A, CID_B]))),
        K::EmptyIssuer
    );
    assert_eq!(
        kind(TwoServiceSso::new(ISS, svc(&[CID_A, ""]))),
        K::EmptyClientId
    );
}

#[test]
fn control_characters_are_rejected() {
    assert_eq!(
        kind(TwoServiceSso::new(
            "https://a.test\nfake: row",
            svc(&[CID_A, CID_B])
        )),
        K::ControlCharacter
    );
    assert_eq!(
        kind(TwoServiceSso::new(ISS, svc(&[CID_A, "b\r.test"]))),
        K::ControlCharacter
    );
}

#[test]
fn same_issuer_is_distributed_to_stub_configs() {
    let c = TwoServiceSso::new(ISS, svc(&[CID_A, CID_B])).unwrap();
    assert_eq!(
        c.presentation_expectations("aud.test".to_owned()).issuer,
        c.issuer()
    );
    let console = ConsoleStubConfig {
        issuer: ISS.to_owned(),
        audience: "aud.test".to_owned(),
        client_id: CID_A.to_owned(),
        introspection_endpoint: "https://console.example.test/introspect".to_owned(),
        validity_endpoint: "https://console.example.test/validity".to_owned(),
        delivery_window_max: Duration::from_secs(30),
    };
    assert!(c.check_issuer(&console.issuer).is_ok());
    assert_eq!(
        c.check_issuer("https://other.example.test")
            .unwrap_err()
            .kind(),
        K::IssuerMismatch
    );
}

#[test]
fn debug_and_display_do_not_leak_values() {
    let c = TwoServiceSso::new(ISS, svc(&[CID_A, CID_B])).unwrap();
    let e = TwoServiceSso::new(ISS, svc(&[CID_A, CID_A])).unwrap_err();
    let out = format!("{c:?} {:?} {e} {e:?}", ServiceClient::new(CID_A));
    assert!(!out.contains("iss-mark") && !out.contains("client-a-mark"));
}

#[test]
fn second_database_is_rejected_so_services_share_no_own_db() {
    let cfg = HarnessConfig::new()
        .with(Box::new(Database::new(DatabaseConfig::new())))
        .with(Box::new(Database::new(DatabaseConfig::new())));
    let err = Harness::start(cfg).err().unwrap();
    assert_eq!(err.kind(), HarnessErrorKind::Duplicate);
    assert_eq!(err.component(), ComponentKind::Database);
}
