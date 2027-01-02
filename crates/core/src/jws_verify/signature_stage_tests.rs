//! 署名の段の単体試験（SIGN-5・SIGN-6。TASK-353 の 4/8）。〔モック〕〔仮想〕で、通っても SIGN-5 を満たしたことにはならない（ACPT-7）。
//! 失敗の表示にトークン・鍵の値を出さない（SECR-23）。

use std::cell::{Cell, RefCell};

use ring::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};

use super::signature_stage::*;
use super::*;
use crate::dpop::base64url;
use crate::dpop::{Es256VerifyPort, SignatureRejected, UNCOMPRESSED_POINT_LEN};
use crate::es256_sign::ES256_SIGNATURE_LEN;
use crate::jws_issue::test_support::{SyntheticRs256, TestJwks, kid as mk_kid};

/// 試験専用 `ring` で実際に検証する ES256 の口。呼び出しを数える。
pub(super) struct RingEs256Verify {
    pub(super) calls: Cell<usize>,
}

impl RingEs256Verify {
    pub(super) fn new() -> Self {
        Self {
            calls: Cell::new(0),
        }
    }
}

impl Es256VerifyPort for RingEs256Verify {
    fn verify_es256(
        &self,
        public_key: &[u8; UNCOMPRESSED_POINT_LEN],
        signing_input: &[u8],
        signature: &[u8; ES256_SIGNATURE_LEN],
    ) -> Result<(), SignatureRejected> {
        self.calls.set(self.calls.get() + 1);
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, public_key)
            .verify(signing_input, signature)
            .map_err(|_| SignatureRejected)
    }
}

pub(super) type Triple = (Vec<u8>, Vec<u8>, Vec<u8>);

/// (modulus, 署名の入力, 署名) の既知の組に完全一致したときだけ `Ok` を返す偽の口〔モック〕。
pub(super) struct ExactRs256Verify {
    pub(super) known: Vec<Triple>,
    pub(super) calls: Cell<usize>,
    pub(super) seen: RefCell<Vec<Triple>>,
}

impl ExactRs256Verify {
    pub(super) fn new(known: Vec<Triple>) -> Self {
        Self {
            known,
            calls: Cell::new(0),
            seen: RefCell::new(Vec::new()),
        }
    }
}

impl Rs256VerifyPort for ExactRs256Verify {
    fn verify_rs256(
        &self,
        modulus: &[u8],
        exponent: &[u8],
        signing_input: &[u8],
        signature: &[u8],
    ) -> Result<(), SignatureRejected> {
        self.calls.set(self.calls.get() + 1);
        self.seen
            .borrow_mut()
            .push((modulus.to_vec(), exponent.to_vec(), signing_input.to_vec()));
        let hit = self
            .known
            .iter()
            .any(|(m, i, s)| m == modulus && i == signing_input && s == signature);
        if hit { Ok(()) } else { Err(SignatureRejected) }
    }
}

/// `TestJwks` から鍵の集合を作る（EC は `0x04‖x‖y`、RSA は `n`・`e`）。
pub(super) fn key_set_from(jwks: &TestJwks) -> VerifyKeySet {
    let keys = jwks
        .keys
        .iter()
        .map(|k| {
            let get = |name: &str| {
                let v = &k.params.iter().find(|(n, _)| *n == name).expect("param").1;
                base64url::decode(v.as_bytes()).expect("b64")
            };
            let kid = mk_kid(&k.kid);
            if k.kty == "EC" {
                let mut p = vec![0x04];
                p.extend(get("x"));
                p.extend(get("y"));
                VerifyKey::es256(kid, p.try_into().expect("65 bytes")).expect("point")
            } else {
                VerifyKey::rs256(kid, get("n"), get("e")).expect("rsa")
            }
        })
        .collect();
    VerifyKeySet::new(keys).expect("key set")
}

fn config(alg: SigningAlg) -> AlgAllowlist {
    VerifierConfig::new(
        VerifyIssuer::new("https://issuer.example").unwrap(),
        VerifyAudience::new("svc-a").unwrap(),
        TokenKind::ALL[0],
        alg,
    )
    .allowlist()
}

fn token_with(header_json: &str, payload: &str, sig: &[u8]) -> String {
    format!(
        "{}.{}.{}",
        base64url::encode(header_json.as_bytes()),
        base64url::encode(payload.as_bytes()),
        base64url::encode(sig)
    )
}

fn es_point(byte: u8) -> [u8; UNCOMPRESSED_POINT_LEN] {
    let mut p = [byte; UNCOMPRESSED_POINT_LEN];
    p[0] = 0x04;
    p
}

fn rs_modulus() -> Vec<u8> {
    SyntheticRs256::modulus()
}

fn sets() -> VerifyKeySet {
    VerifyKeySet::new(vec![
        VerifyKey::es256(mk_kid("es-1"), es_point(1)).unwrap(),
        VerifyKey::rs256(mk_kid("rs-1"), rs_modulus(), vec![1, 0, 1]).unwrap(),
    ])
    .unwrap()
}

struct Fakes {
    es: RingEs256Verify,
    rs: ExactRs256Verify,
}

impl Fakes {
    fn new(known: Vec<Triple>) -> Self {
        Self {
            es: RingEs256Verify::new(),
            rs: ExactRs256Verify::new(known),
        }
    }

    fn ports(&self) -> VerifyPorts<'_> {
        VerifyPorts {
            es256: &self.es,
            rs256: &self.rs,
        }
    }

    fn calls(&self) -> usize {
        self.es.calls.get() + self.rs.calls.get()
    }
}

fn run(alg: SigningAlg, token: &str, f: &Fakes) -> Result<SigningAlg, VerifyRejection> {
    config(alg)
        .verify_compact(token, &sets(), &f.ports())
        .map(|c| c.alg())
}

/// ヘッダの JSON に、設定の種別の `typ` を `alg` の直前へ足す（SIGN-10。`typ` の照合の試験は `typ_match_tests`）。
fn with_typ(header_json: &str) -> String {
    let typ = TokenKind::ALL[0].typ();
    header_json.replacen("\"alg\"", &format!("\"typ\":\"{typ}\",\"alg\""), 1)
}

fn rs_header(kid: &str) -> String {
    with_typ(&format!("{{\"alg\":\"RS256\",\"kid\":\"{kid}\"}}"))
}

#[test]
fn kid_missing_or_invalid_is_unknown_kid() {
    let f = Fakes::new(vec![]);
    for h in [
        "{\"alg\":\"RS256\"}",
        "{\"alg\":\"RS256\",\"kid\":null}",
        "{\"alg\":\"RS256\",\"kid\":1}",
        "{\"alg\":\"RS256\",\"kid\":\"\"}",
        "{\"alg\":\"RS256\",\"kid\":\"RS-1\"}",
        "{\"alg\":\"RS256\",\"kid\":\" rs-1\"}",
        "{\"alg\":\"RS256\",\"kid\":\"rs-1 \"}",
    ] {
        let t = token_with(&with_typ(h), "{}", &[0x5a; 384]);
        assert_eq!(
            run(SigningAlg::Rs256, &t, &f),
            Err(VerifyRejection::UnknownKid)
        );
    }
    assert_eq!(f.calls(), 0);
}

#[test]
fn duplicate_kid_member_is_malformed() {
    let f = Fakes::new(vec![]);
    let t = token_with(
        &with_typ("{\"alg\":\"RS256\",\"kid\":\"rs-1\",\"kid\":\"rs-1\"}"),
        "{}",
        &[0x5a; 384],
    );
    assert_eq!(
        run(SigningAlg::Rs256, &t, &f),
        Err(VerifyRejection::Malformed)
    );
}

#[test]
fn signature_part_shape() {
    let f = Fakes::new(vec![]);
    let h = base64url::encode(rs_header("rs-1").as_bytes());
    let p = base64url::encode(b"{}");
    for bad in ["+AAA", "AA/A", "AAA="] {
        let t = format!("{h}.{p}.{bad}");
        assert_eq!(
            run(SigningAlg::Rs256, &t, &f),
            Err(VerifyRejection::Malformed)
        );
    }
    let t = format!("{h}.{p}.");
    assert_eq!(
        run(SigningAlg::Rs256, &t, &f),
        Err(VerifyRejection::BadSignature)
    );
    assert_eq!(f.calls(), 0);
}

#[test]
fn wrong_signature_length_never_reaches_port() {
    let f = Fakes::new(vec![]);
    let es_h = &with_typ("{\"alg\":\"ES256\",\"kid\":\"es-1\"}");
    for n in [0usize, 63, 65] {
        let t = token_with(es_h, "{}", &vec![7; n]);
        assert_eq!(
            run(SigningAlg::Es256, &t, &f),
            Err(VerifyRejection::BadSignature)
        );
    }
    for n in [1usize, 383, 385] {
        let t = token_with(&rs_header("rs-1"), "{}", &vec![7; n]);
        assert_eq!(
            run(SigningAlg::Rs256, &t, &f),
            Err(VerifyRejection::BadSignature)
        );
    }
    assert_eq!(f.calls(), 0);
}

#[test]
fn port_receives_received_bytes_and_selected_key() {
    let t = token_with(&rs_header("rs-1"), "{\"n\":1}", &[0x5a; 384]);
    let (input, _) = t.rsplit_once('.').unwrap();
    let f = Fakes::new(vec![(
        rs_modulus(),
        input.as_bytes().to_vec(),
        vec![0x5a; 384],
    )]);
    assert_eq!(run(SigningAlg::Rs256, &t, &f), Ok(SigningAlg::Rs256));
    assert_eq!(f.rs.calls.get(), 1);
    assert_eq!(f.es.calls.get(), 0);
    let seen = f.rs.seen.borrow();
    assert_eq!(seen[0].0, rs_modulus());
    assert_eq!(seen[0].1, vec![1, 0, 1]);
    assert_eq!(seen[0].2, input.as_bytes());
}

#[test]
fn port_rejection_is_bad_signature() {
    let f = Fakes::new(vec![]);
    let t = token_with(&rs_header("rs-1"), "{}", &[0x5a; 384]);
    assert_eq!(
        run(SigningAlg::Rs256, &t, &f),
        Err(VerifyRejection::BadSignature)
    );
    assert_eq!(f.rs.calls.get(), 1);
}

#[test]
fn key_alg_mismatch_precedes_signature_check() {
    let f = Fakes::new(vec![]);
    let t = token_with(&rs_header("es-1"), "{}", &[0x5a; 384]);
    assert_eq!(
        run(SigningAlg::Rs256, &t, &f),
        Err(VerifyRejection::KeyAlgMismatch)
    );
    assert_eq!(f.calls(), 0);
}

#[test]
fn key_construction_rejections() {
    let k = |s: &str| mk_kid(s);
    assert_eq!(
        VerifyKeySet::new(vec![]).err(),
        Some(VerifyKeyRejected::EmptySet)
    );
    let dup = vec![
        VerifyKey::es256(k("a"), es_point(1)).unwrap(),
        VerifyKey::es256(k("a"), es_point(2)).unwrap(),
    ];
    assert_eq!(
        VerifyKeySet::new(dup).err(),
        Some(VerifyKeyRejected::DuplicateKid)
    );
    let mut p = es_point(1);
    p[0] = 0x02;
    assert_eq!(
        VerifyKey::es256(k("a"), p).err(),
        Some(VerifyKeyRejected::PointInvalid)
    );
    let short = {
        let mut v = vec![0x7f];
        v.extend(vec![0xff; 383]);
        v
    };
    assert_eq!(
        VerifyKey::rs256(k("a"), short, vec![1]).err(),
        Some(VerifyKeyRejected::ModulusInvalid)
    );
    let mut lead = rs_modulus();
    lead[0] = 0;
    assert_eq!(
        VerifyKey::rs256(k("a"), lead, vec![1]).err(),
        Some(VerifyKeyRejected::ModulusInvalid)
    );
    assert_eq!(
        VerifyKey::rs256(k("a"), vec![], vec![1]).err(),
        Some(VerifyKeyRejected::ModulusInvalid)
    );
    assert_eq!(
        VerifyKey::rs256(k("a"), rs_modulus(), vec![]).err(),
        Some(VerifyKeyRejected::ExponentInvalid)
    );
    assert_eq!(
        VerifyKey::rs256(k("a"), rs_modulus(), vec![0, 1, 0, 1]).err(),
        Some(VerifyKeyRejected::ExponentInvalid)
    );
}

#[test]
fn debug_outputs_carry_no_values() {
    let token = token_with(&rs_header("rs-1"), "{\"secretish\":1}", &[0x5a; 384]);
    let (input, _) = token.rsplit_once('.').unwrap();
    let f = Fakes::new(vec![(
        rs_modulus(),
        input.as_bytes().to_vec(),
        vec![0x5a; 384],
    )]);
    let checked = config(SigningAlg::Rs256)
        .verify_compact(&token, &sets(), &f.ports())
        .unwrap();
    assert_eq!(checked.payload_part(), token.split('.').nth(1).unwrap());
    let key = VerifyKey::rs256(mk_kid("rs-1"), rs_modulus(), vec![1, 0, 1]).unwrap();
    let outs = [
        format!("{checked:?}"),
        format!("{:?}", sets()),
        format!("{key:?}"),
        format!("{:?}", VerifyKeyRejected::DuplicateKid),
    ];
    let payload = token.split('.').nth(1).unwrap();
    for o in outs {
        assert!(!o.contains("rs-1") && !o.contains(payload) && !o.contains("secretish"));
    }
}

#[test]
fn new_reasons_use_sign5_spellings() {
    assert_eq!(VerifyRejection::UnknownKid.reason(), "unknown_kid");
    assert_eq!(VerifyRejection::KeyAlgMismatch.reason(), "key_alg_mismatch");
    assert_eq!(VerifyRejection::BadSignature.reason(), "bad_signature");
}
