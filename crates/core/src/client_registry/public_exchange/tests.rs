//! public の交換の判定の試験（`OCL-5`・`OPRV-32`・`OPRV-33`。TASK-296 の #423）。期待は実装から導かず、リテラルで持つ。

use super::PresentedCredentials::{Absent, Present};
use super::PublicExchangeRejection::{self as R, CredentialsPresented, NotPublic, PkceMissing};
use super::check_public_code_exchange;
use crate::client_registry::ClientType::{self, Confidential, Public};
use crate::client_registry::tests::base;
use crate::db_contract::{
    AuthCodeBinding, AuthCodeClientId, AuthCodeGrant, AuthCodeGrantId, AuthCodeRedirectUri,
    AuthCodeScope, PkceS256Challenge,
};

fn challenge(b: u8) -> PkceS256Challenge {
    PkceS256Challenge::new(&[b; 32]).unwrap()
}

fn run(ty: ClientType, cred: super::PresentedCredentials, pkce: bool) -> Result<(), R> {
    let reg = base("a", ty);
    let c = challenge(1);
    check_public_code_exchange(&reg, cred, pkce.then_some(&c))
}

#[test]
fn ocl5_public_without_credentials_and_with_pkce_is_accepted() {
    assert_eq!(run(Public, Absent, true), Ok(()));
}

#[test]
fn ocl5_public_without_pkce_is_rejected() {
    assert_eq!(run(Public, Absent, false), Err(PkceMissing));
}

#[test]
fn all_eight_combinations_match_the_table() {
    let table = [
        (Public, Absent, true, Ok(())),
        (Public, Absent, false, Err(PkceMissing)),
        (Public, Present, true, Err(CredentialsPresented)),
        (Public, Present, false, Err(CredentialsPresented)),
        (Confidential, Absent, true, Err(NotPublic)),
        (Confidential, Absent, false, Err(NotPublic)),
        (Confidential, Present, true, Err(NotPublic)),
        (Confidential, Present, false, Err(NotPublic)),
    ];
    let mut accepted = 0;
    for (ty, cred, pkce, want) in table {
        let got = run(ty, cred, pkce);
        assert_eq!(got, want, "{ty:?} {cred:?} pkce={pkce}");
        accepted += usize::from(got.is_ok());
    }
    assert_eq!(accepted, 1);
}

#[test]
fn only_missing_pkce_invalidates_the_code() {
    assert!(PkceMissing.invalidates_code());
    assert!(!NotPublic.invalidates_code());
    assert!(!CredentialsPresented.invalidates_code());
}

#[test]
fn ok_does_not_mean_the_pkce_matches() {
    let id = AuthCodeClientId::new(b"a".to_vec()).unwrap();
    let uri = AuthCodeRedirectUri::new("https://a.example/cb".to_owned()).unwrap();
    let scope = AuthCodeScope::new(["openid".to_owned()]).unwrap();
    let grant = AuthCodeGrant::new(
        AuthCodeGrantId::new(vec![9; 8]).unwrap(),
        id.clone(),
        uri.clone(),
        challenge(1),
        scope,
        0,
    );
    let reg = base("a", Public);
    let other = challenge(2);
    // 別の challenge でもこの判定は通るが、契約の照合は偽（照合は exchange_auth_code の担当）。
    assert_eq!(
        check_public_code_exchange(&reg, Absent, Some(&other)),
        Ok(())
    );
    let wrong = AuthCodeBinding::new(id.clone(), Some(uri.clone()), Some(other));
    assert!(!grant.matches(&wrong));
    // 提示なし（None）は不一致。
    let none = AuthCodeBinding::new(id.clone(), Some(uri.clone()), None);
    assert!(!grant.matches(&none));
    let good = AuthCodeBinding::new(id, Some(uri), Some(challenge(1)));
    assert!(grant.matches(&good));
}
