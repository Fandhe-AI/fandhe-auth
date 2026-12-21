//! client secret を使う登録の判定の試験（`SECR-8`・`OCL-18`。TASK-507 1/4・2/4）。期待は実装から導かず、リテラルで持つ。

use fandhe_auth_secret::SecretString;

use super::{
    ClientSecretFormReason as R, check_client_secret_storage, phc_fixture, uses_client_secret,
};
use crate::client_registry::credentials::check_credentials;
use crate::client_registry::tests::base;
use crate::client_registry::{
    ClientRegistration, ClientType, TokenEndpointAuthMethod, VerificationKey,
};

use ClientType::{Confidential as C, Public as PUB};
use TokenEndpointAuthMethod::{ClientSecretBasic as B, PrivateKeyJwt as J};

fn reg(
    ty: ClientType,
    m: Option<TokenEndpointAuthMethod>,
    keys: bool,
    secret: bool,
) -> ClientRegistration {
    let mut c = base("a", ty);
    c.token_endpoint_auth_method = m;
    if keys {
        c.verification_keys = vec![VerificationKey("jwk".to_owned())];
    }
    if secret {
        // SECR-23: 値は実行時に組み立てる。
        c.client_secret_hash = Some(SecretString::new("x".repeat(12)));
    }
    c
}

#[test]
fn secr8_judgement_table() {
    let table: [(ClientType, Option<TokenEndpointAuthMethod>, bool); 6] = [
        (PUB, None, false),
        (PUB, Some(J), false),
        (PUB, Some(B), false),
        (C, None, false),
        (C, Some(J), false),
        (C, Some(B), true),
    ];
    for (ty, m, want) in table {
        assert_eq!(uses_client_secret(&reg(ty, m, false, false)), want);
    }
}

#[test]
fn secr8_judgement_ignores_secret_presence() {
    for (ty, m) in [
        (PUB, None),
        (PUB, Some(J)),
        (PUB, Some(B)),
        (C, None),
        (C, Some(J)),
        (C, Some(B)),
    ] {
        let without = uses_client_secret(&reg(ty, m, false, false));
        let with = uses_client_secret(&reg(ty, m, false, true));
        assert!(without == with, "judgement must not depend on the secret");
    }
}

#[test]
fn secr8_accepted_combinations_agree_with_secret_presence() {
    let mut accepted = 0;
    for ty in [PUB, C] {
        for m in [None, Some(J), Some(B)] {
            for keys in [false, true] {
                for secret in [false, true] {
                    let r = reg(ty, m, keys, secret);
                    if check_credentials(&r).is_ok() {
                        accepted += 1;
                        assert!(
                            uses_client_secret(&r) == r.client_secret_hash().is_some(),
                            "a registration that does not use a client secret must have an empty secret field"
                        );
                    }
                }
            }
        }
    }
    assert_eq!(accepted, 3);
}

fn basic_with(secret: Option<&str>) -> ClientRegistration {
    let mut c = base("a", C);
    c.token_endpoint_auth_method = Some(B);
    c.client_secret_hash = secret.map(SecretString::new);
    c
}

fn form(v: &str) -> Result<(), R> {
    check_client_secret_storage(&basic_with(Some(v))).map_err(|e| e.reason())
}

const P: &str = "$argon2id$v=19$m=19456,t=2,p=1$";

fn phc(params: &str, salt: &str, hash: &str) -> String {
    format!("$argon2id$v=19${params}${salt}${hash}")
}

#[test]
fn secr8_ocl18_accepts_phc_forms() {
    assert_eq!(form(&phc_fixture(3)), Ok(()));
    // 境界: salt 11・hash 6・t=1・p=1・m=8
    assert_eq!(
        form(&phc("m=8,t=1,p=1", &"A".repeat(11), &"B".repeat(6))),
        Ok(())
    );
    // 境界: salt 64・hash 86・p の上限
    assert_eq!(
        form(&phc(
            "m=134217728,t=4294967295,p=16777215",
            &"A".repeat(64),
            &"/".repeat(86)
        )),
        Ok(())
    );
    assert!(matches!(
        check_client_secret_storage(&basic_with(None)).map_err(|e| e.reason()),
        Err(R::Missing)
    ));
}

#[test]
fn secr8_ocl18_rejects_non_phc_values() {
    let salt = "A".repeat(22);
    let hash = "B".repeat(43);
    let ok = phc_fixture(1);
    let bad: Vec<String> = vec![
        String::new(),
        "plain-looking-secret".to_owned(),
        " ".to_owned() + &ok,
        ok.clone() + " ",
        ok.clone() + "\n",
        ok.clone() + "$",
        ok.replacen("argon2id", "argon2i", 1),
        ok.replacen("argon2id", "argon2d", 1),
        ok.replacen("argon2id", "ARGON2ID", 1),
        ok.replacen("$v=19", "", 1),
        ok.replacen("v=19", "v=16", 1),
        format!("$argon2id$v=19$t=2,m=19456,p=1${salt}${hash}"),
        phc("m=19456,t=2", &salt, &hash),
        phc("m=19456,t=2,p=1,keyid=AAAA", &salt, &hash),
        phc("m=19456,t=2,p=1,data=AAAA", &salt, &hash),
        phc("m=019456,t=2,p=1", &salt, &hash),
        phc("m=+19456,t=2,p=1", &salt, &hash),
        phc("m=,t=2,p=1", &salt, &hash),
        phc("m=4294967296,t=2,p=1", &salt, &hash),
        phc("m=19456,t=0,p=1", &salt, &hash),
        phc("m=19456,t=2,p=0", &salt, &hash),
        phc("m=7,t=2,p=1", &salt, &hash),
        phc("m=19456,t=2,p=16777216", &salt, &hash),
        phc("m=19456,t=2,p=1", "A-A-A-A-A-A-", &hash),
        phc("m=19456,t=2,p=1", &"A".repeat(21), &hash),
        phc("m=19456,t=2,p=1", &"A=".repeat(8), &hash),
        phc("m=19456,t=2,p=1", &"A".repeat(10), &hash),
        phc("m=19456,t=2,p=1", &"A".repeat(65), &hash),
        phc("m=19456,t=2,p=1", &salt, &"B".repeat(5)),
        phc("m=19456,t=2,p=1", &salt, &"B".repeat(9)),
        phc("m=19456,t=2,p=1", &salt, &"B".repeat(87)),
        phc("m=19456,t=2,p=1", &salt, "B B B B"),
        phc("m=19456,t=2,p=1", &salt, "BBBBB_"),
        "$argon2id$v=19$m=19456,t=2,p=1$onlysaltonlysaltAAAA".to_owned(),
        format!("{P}{}${}", "A".repeat(300), hash),
    ];
    for v in &bad {
        assert!(form(v).is_err(), "a non-PHC value was accepted");
    }
    assert_eq!(form(""), Err(R::Empty));
    assert_eq!(form("plain"), Err(R::NotPhcForm));
}

#[test]
fn secr8_unused_registration_with_secret_is_rejected_directly() {
    let mut c = reg(C, Some(J), true, false);
    assert!(check_client_secret_storage(&c).is_ok());
    c.client_secret_hash = Some(SecretString::new(phc_fixture(1)));
    assert_eq!(
        check_client_secret_storage(&c).map_err(|e| e.reason()),
        Err(R::NotUsed)
    );
    let mut p = reg(PUB, None, false, false);
    assert!(check_client_secret_storage(&p).is_ok());
    p.client_secret_hash = Some(SecretString::new(phc_fixture(1)));
    assert!(check_client_secret_storage(&p).is_err());
}

#[test]
fn secr11_secr13_rejection_text_has_no_value() {
    let v = "plain-looking-secret";
    let e = check_client_secret_storage(&basic_with(Some(v))).unwrap_err();
    for o in [format!("{e:?}"), format!("{e}")] {
        assert!(!o.contains(v), "output shows a secret value");
    }
    assert_eq!(e.item(), "client_secret_hash");
    assert_eq!(
        e.to_string(),
        "client_secret_hash: must be an argon2id PHC string"
    );
}
