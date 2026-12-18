//! #452（TASK-327 7/8）: core の直列化の出力（fixture）を署名して stub の受け口へ提示する〔モック〕。
//! 実物の RP での 9 クレームの集合の照合と追加クレームの受理は組込み先の側に残る。
//! この合格で CLM-1・CLM-2・CLM-26 を確定にしない（ACPT-7）。鍵は実行時に作り、assert に値を出さない（SECR-23）。

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use fandhe_auth_rp_stub::presentation::{
    IdentityTokenReceiver, PresentationExpectations, PresentationRejection, VerificationKey,
};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use serde_json::{Map, Value, json};

const FIXTURE: &str =
    include_str!("../../core/src/access_claims/fixtures/rp_presentation_payload.json");
const NINE: [&str; 9] = [
    "iss",
    "sub",
    "aud",
    "iat",
    "exp",
    "jti",
    "sid",
    "client_id",
    "scope",
];

fn fixture() -> Map<String, Value> {
    match serde_json::from_str::<Value>(FIXTURE).unwrap() {
        Value::Object(m) => m,
        _ => panic!("fixture is not an object"),
    }
}

fn extra_names(c: &Map<String, Value>) -> Vec<String> {
    c.keys()
        .filter(|k| !NINE.contains(&k.as_str()))
        .cloned()
        .collect()
}

fn new_key() -> EcdsaKeyPair {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap()
}

fn sign(key: &EcdsaKeyPair, claims: &Map<String, Value>) -> String {
    sign_raw(
        key,
        &serde_json::to_vec(&Value::Object(claims.clone())).unwrap(),
    )
}

/// ペイロードの生バイト列をそのまま署名入力に載せる（再直列化しない）。
fn sign_raw(key: &EcdsaKeyPair, payload: &[u8]) -> String {
    let header = json!({"alg": "ES256", "typ": "at+jwt", "kid": "k1"});
    let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
    let input = format!("{h}.{}", URL_SAFE_NO_PAD.encode(payload));
    let sig = key.sign(&SystemRandom::new(), input.as_bytes()).unwrap();
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
}

fn receiver(key: &EcdsaKeyPair, c: &Map<String, Value>) -> IdentityTokenReceiver {
    IdentityTokenReceiver::new(
        vec![VerificationKey::es256("k1", key.public_key().as_ref())],
        PresentationExpectations {
            issuer: c["iss"].as_str().unwrap().to_owned(),
            audience: c["aud"][0].as_str().unwrap().to_owned(),
        },
    )
}

fn now(c: &Map<String, Value>) -> u64 {
    c["iat"].as_u64().unwrap()
}

/// CLM-1・CLM-2・CLM-17: fixture をそのまま提示すると受理され、9 + 4 の値が一致する。
#[test]
fn accepts_core_payload_with_nine_plus_four() {
    let c = fixture();
    let key = new_key();
    let mut r = receiver(&key, &c);
    let raw = FIXTURE
        .strip_suffix('\n')
        .expect("fixture ends with newline");
    let got = r.present(&sign_raw(&key, raw.as_bytes()), now(&c)).unwrap();
    let s = |k: &str| c[k].as_str().unwrap().to_owned();
    assert_eq!((got.iss.clone(), got.sub.clone()), (s("iss"), s("sub")));
    assert_eq!(got.aud, vec![c["aud"][0].as_str().unwrap().to_owned()]);
    assert_eq!(
        (got.iat, got.exp),
        (c["iat"].as_u64().unwrap(), c["exp"].as_u64().unwrap())
    );
    assert_eq!(
        (
            got.jti.clone(),
            got.sid.clone(),
            got.client_id.clone(),
            got.scope.clone()
        ),
        (s("jti"), s("sid"), s("client_id"), s("scope"))
    );
    assert_eq!(got.auth_time, c["auth_time"].as_u64());
    assert_eq!(got.acr.as_deref(), Some(s("acr").as_str()));
    assert_eq!(
        got.amr,
        Some(vec![c["amr"][0].as_str().unwrap().to_owned()])
    );
    let evt = format!("{}/claims/auth_event_id", c["iss"].as_str().unwrap());
    assert_eq!(got.auth_event_id.as_deref(), Some(s(&evt).as_str()));
    assert_eq!(r.received().len(), 1);
}

/// CLM-1: fixture のキーは 9 + 4 で、9 つを 1 つずつ除くと全て拒否され、記録は変わらない。
#[test]
fn stub_requires_exactly_the_nine() {
    let c = fixture();
    assert_eq!(c.len(), 13);
    assert!(NINE.iter().all(|k| c.contains_key(*k)));
    assert_eq!(extra_names(&c).len(), 4);
    let key = new_key();
    for k in NINE {
        let mut m = c.clone();
        m.remove(k);
        let mut r = receiver(&key, &c);
        assert_eq!(
            r.present(&sign(&key, &m), now(&c)),
            Err(PresentationRejection::MissingClaim),
            "removing one of the nine must be rejected"
        );
        assert!(r.received().is_empty());
    }
}

/// CLM-2: 追加の 4 つはどれを除いても受理され、未知の名前を足しても拒否されない。
#[test]
fn additional_claims_never_cause_rejection() {
    let c = fixture();
    let key = new_key();
    for k in extra_names(&c) {
        let mut m = c.clone();
        m.remove(&k);
        let mut r = receiver(&key, &c);
        assert!(r.present(&sign(&key, &m), now(&c)).is_ok());
    }
    let nine_only: Map<String, Value> = c
        .iter()
        .filter(|(k, _)| NINE.contains(&k.as_str()))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    assert!(
        receiver(&key, &c)
            .present(&sign(&key, &nine_only), now(&c))
            .is_ok()
    );
    let mut unknown = c.clone();
    unknown.insert("unknown_claim_x1".to_owned(), json!("v"));
    assert!(
        receiver(&key, &c)
            .present(&sign(&key, &unknown), now(&c))
            .is_ok()
    );
}
