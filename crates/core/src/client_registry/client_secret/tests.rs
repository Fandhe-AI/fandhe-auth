//! client secret を使う登録の判定の試験（`SECR-8`・`OCL-18`。TASK-507 1/4）。期待は実装から導かず、リテラルで持つ。

use fandhe_auth_secret::SecretString;

use super::uses_client_secret;
use crate::client_registry::credentials::check_credentials;
use crate::client_registry::tests::base;
use crate::client_registry::{
    ClientRegistration, ClientType, TokenEndpointAuthMethod, VerificationKey,
};

use ClientType::{Confidential as C, Public as P};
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
        (P, None, false),
        (P, Some(J), false),
        (P, Some(B), false),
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
        (P, None),
        (P, Some(J)),
        (P, Some(B)),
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
    for ty in [P, C] {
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
