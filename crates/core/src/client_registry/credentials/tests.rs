//! 組み合わせの検査の試験（`OCL-5`。TASK-296）。期待は実装から導かず、リテラルで持つ。

use fandhe_auth_secret::SecretString;

use super::CombinationReason::{
    NotAllowedForPublic as Pub, NotUsedByAuthMethod as Unused, RequiredByAuthMethod as ByMethod,
    RequiredForConfidential as ForConf,
};
use super::{CombinationReason, check_credentials};
use crate::client_registry::tests::base;
use crate::client_registry::{ClientType, TokenEndpointAuthMethod, VerificationKey};

type Verdict = Result<(), (&'static str, CombinationReason)>;

const A: &str = "token_endpoint_auth_method";
const K: &str = "verification_keys";
const S: &str = "client_secret_hash";

fn run(ty: ClientType, m: Option<TokenEndpointAuthMethod>, keys: bool, secret: bool) -> Verdict {
    let mut c = base("a", ty);
    c.token_endpoint_auth_method = m;
    if keys {
        c.verification_keys = vec![VerificationKey("jwk".to_owned())];
    }
    if secret {
        c.client_secret_hash = Some(SecretString::new("x".repeat(12)));
    }
    check_credentials(&c).map_err(|e| (e.item(), e.reason()))
}

#[test]
fn all_24_combinations_match_the_table() {
    use ClientType::{Confidential as C, Public as P};
    use TokenEndpointAuthMethod::{ClientSecretBasic as B, PrivateKeyJwt as J};
    let ok: Verdict = Ok(());
    // (種別, 方式, 鍵, secret, 期待)
    let table: [(
        ClientType,
        Option<TokenEndpointAuthMethod>,
        bool,
        bool,
        Verdict,
    ); 24] = [
        (P, None, false, false, ok),
        (P, None, true, false, Err((K, Pub))),
        (P, None, false, true, Err((S, Pub))),
        (P, None, true, true, Err((K, Pub))),
        (P, Some(J), false, false, Err((A, Pub))),
        (P, Some(J), true, false, Err((A, Pub))),
        (P, Some(J), false, true, Err((A, Pub))),
        (P, Some(J), true, true, Err((A, Pub))),
        (P, Some(B), false, false, Err((A, Pub))),
        (P, Some(B), true, false, Err((A, Pub))),
        (P, Some(B), false, true, Err((A, Pub))),
        (P, Some(B), true, true, Err((A, Pub))),
        (C, None, false, false, Err((A, ForConf))),
        (C, None, true, false, Err((A, ForConf))),
        (C, None, false, true, Err((A, ForConf))),
        (C, None, true, true, Err((A, ForConf))),
        (C, Some(J), false, false, Err((K, ByMethod))),
        (C, Some(J), true, false, ok),
        (C, Some(J), false, true, Err((K, ByMethod))),
        (C, Some(J), true, true, Err((S, Unused))),
        (C, Some(B), false, false, Err((S, ByMethod))),
        (C, Some(B), true, false, Err((S, ByMethod))),
        (C, Some(B), false, true, ok),
        (C, Some(B), true, true, Err((K, Unused))),
    ];
    for (ty, m, keys, secret, want) in table {
        assert_eq!(
            run(ty, m, keys, secret),
            want,
            "{ty:?} {m:?} keys={keys} secret={secret}"
        );
    }
}

#[test]
fn exactly_three_combinations_are_accepted() {
    let tys = [ClientType::Public, ClientType::Confidential];
    let ms = [
        None,
        Some(TokenEndpointAuthMethod::PrivateKeyJwt),
        Some(TokenEndpointAuthMethod::ClientSecretBasic),
    ];
    let mut n = 0;
    for ty in tys {
        for m in ms {
            for keys in [false, true] {
                for secret in [false, true] {
                    if run(ty, m, keys, secret).is_ok() {
                        n += 1;
                    }
                }
            }
        }
    }
    assert_eq!(n, 3);
}
