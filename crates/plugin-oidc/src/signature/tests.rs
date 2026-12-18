//! 署名の検証の試験（`PLG-8` の (1)(2)(5)(6)）。ES256 の合否は本物の `ring` で確かめる。
//! stub の口の合格は実物の暗号の拒否の証拠ではない（`ACPT-7`）。RS256 の経路と `alg` の照合は #5467・`TASK-743`・#5473。

use fandhe_auth_core::external_login::{ConnectionId, PluginError};
use fandhe_auth_secret::SecretString;
use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
    UnparsedPublicKey,
};

use super::{JwsVerifyPort, SelectedJwk, SignatureRejected, verify_id_token_signature};
use crate::id_token::{IdToken, SignatureInput};
use crate::jose::base64url::encode;
use crate::jwks::ConnectionJwks;

/// ES256 に固定した口。`kty`・`crv` が合わない鍵は拒否する。
struct RingEs256;

impl JwsVerifyPort for RingEs256 {
    fn verify(
        &self,
        key: &SelectedJwk<'_>,
        signing_input: &[u8],
        signature: &[u8],
    ) -> Result<(), SignatureRejected> {
        if key.member("kty") != Some("EC") || key.member("crv") != Some("P-256") {
            return Err(SignatureRejected);
        }
        let x = key.member_bytes("x").ok_or(SignatureRejected)?;
        let y = key.member_bytes("y").ok_or(SignatureRejected)?;
        if x.len() != 32 || y.len() != 32 {
            return Err(SignatureRejected);
        }
        let mut point = vec![4u8];
        point.extend_from_slice(&x);
        point.extend_from_slice(&y);
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
            .verify(signing_input, signature)
            .map_err(|_| SignatureRejected)
    }
}

/// 呼ばれたら失敗させる口。入口で拒否される入力が口まで届かないことを確かめる。
struct MustNotBeCalled;

impl JwsVerifyPort for MustNotBeCalled {
    fn verify(&self, _: &SelectedJwk<'_>, _: &[u8], _: &[u8]) -> Result<(), SignatureRejected> {
        panic!("the port must not be called");
    }
}

/// 常に受け入れる試験用の口。入口の検査だけで拒否されることの対照に使う。
struct AcceptAll;

impl JwsVerifyPort for AcceptAll {
    fn verify(&self, _: &SelectedJwk<'_>, _: &[u8], _: &[u8]) -> Result<(), SignatureRejected> {
        Ok(())
    }
}

struct Pair {
    kp: EcdsaKeyPair,
}

impl Pair {
    fn new() -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        Self { kp }
    }

    fn jwk(&self, kid: &str, extra: &str) -> String {
        let p = self.kp.public_key().as_ref();
        format!(
            "{{\"kty\":\"EC\",\"crv\":\"P-256\",\"kid\":\"{kid}\",\"x\":\"{}\",\"y\":\"{}\"{extra}}}",
            encode(&p[1..33]),
            encode(&p[33..65])
        )
    }

    fn sign(&self, header: &str, payload: &str) -> String {
        let input = format!(
            "{}.{}",
            encode(header.as_bytes()),
            encode(payload.as_bytes())
        );
        let sig = self
            .kp
            .sign(&SystemRandom::new(), input.as_bytes())
            .unwrap();
        format!("{input}.{}", encode(sig.as_ref()))
    }
}

const HEADER: &str = "{\"alg\":\"ES256\",\"kid\":\"k1\"}";
const PAYLOAD: &str = "{\"sub\":\"u1\"}";

fn conn(s: &str) -> ConnectionId {
    ConnectionId::new(s).unwrap()
}

fn run<P: JwsVerifyPort>(
    token: &str,
    jwks_body: &str,
    port: &P,
) -> Result<super::VerifiedSignature, PluginError> {
    let id = conn("conn-a");
    let t = IdToken::new(SecretString::new(token)).unwrap();
    let jwks = ConnectionJwks::for_test(id.clone(), jwks_body);
    verify_id_token_signature(&SignatureInput::new(&id, &t), &jwks, port)
}

fn jwks_of(keys: &[String]) -> String {
    format!("{{\"keys\":[{}]}}", keys.join(","))
}

#[test]
fn plg_8_valid_es256_signature_is_accepted() {
    let p = Pair::new();
    let token = p.sign(HEADER, PAYLOAD);
    let v = run(&token, &jwks_of(&[p.jwk("k1", "")]), &RingEs256).unwrap();
    assert_eq!(v.payload().expose(), PAYLOAD);
}

#[test]
fn plg_8_tampered_or_foreign_signature_is_rejected() {
    let p = Pair::new();
    let jwks = jwks_of(&[p.jwk("k1", ""), Pair::new().jwk("k2", "")]);
    let token = p.sign(HEADER, PAYLOAD);
    let parts: Vec<&str> = token.split('.').collect();
    // 署名・ペイロード・ヘッダを 1 文字ずつ変える（正準な形を保つため先頭の文字を差し替える）。
    for i in 0..3 {
        let mut v: Vec<String> = parts.iter().map(|s| (*s).to_string()).collect();
        let first = if v[i].starts_with('A') { "B" } else { "A" };
        v[i].replace_range(0..1, first);
        let r = run(&v.join("."), &jwks, &RingEs256);
        assert!(r.is_err(), "part {i}");
    }
    // 別の鍵で署名したもの（kid は k1 を名乗る）。
    let other = Pair::new().sign(HEADER, PAYLOAD);
    assert_eq!(
        run(&other, &jwks, &RingEs256).unwrap_err(),
        PluginError::Signature
    );
}

#[test]
fn plg_8_token_header_keys_never_supply_the_key() {
    let p = Pair::new();
    let attacker = Pair::new();
    let hdr = format!(
        "{{\"alg\":\"ES256\",\"kid\":\"k1\",\"jwk\":{},\"jku\":\"https://evil.example/\",\"x5u\":\"https://evil.example/\",\"x5c\":[\"AAAA\"]}}",
        attacker.jwk("k1", "")
    );
    let token = attacker.sign(&hdr, PAYLOAD);
    let r = run(&token, &jwks_of(&[p.jwk("k1", "")]), &RingEs256);
    assert_eq!(r.unwrap_err(), PluginError::Signature);
}

#[test]
fn plg_8_malformed_tokens_and_kid_cases_never_reach_the_port() {
    let p = Pair::new();
    let good = jwks_of(&[p.jwk("k1", "")]);
    let t = p.sign(HEADER, PAYLOAD);
    let (input, sig) = t.rsplit_once('.').unwrap();
    let h = encode(HEADER.as_bytes());
    let pl = encode(PAYLOAD.as_bytes());
    let cases = [
        // 3 部でない・署名が空・パディング付き・空の部
        input.to_string(),
        format!("{t}.AAAA"),
        format!("{input}."),
        format!("{input}.{sig}="),
        format!(".{pl}.{sig}"),
        format!("{h}..{sig}"),
        // 未知の kid・kid 無し・kid が文字列でない・crit あり
        p.sign("{\"alg\":\"ES256\",\"kid\":\"zz\"}", PAYLOAD),
        p.sign("{\"alg\":\"ES256\"}", PAYLOAD),
        p.sign("{\"alg\":\"ES256\",\"kid\":1}", PAYLOAD),
        p.sign(
            "{\"alg\":\"ES256\",\"kid\":\"k1\",\"crit\":[\"x\"],\"x\":1}",
            PAYLOAD,
        ),
        // typ の不一致・typ が文字列でない・b64・alg 無し・alg が文字列でない（SIGN-6）
        p.sign(
            "{\"alg\":\"ES256\",\"kid\":\"k1\",\"typ\":\"at+jwt\"}",
            PAYLOAD,
        ),
        p.sign("{\"alg\":\"ES256\",\"kid\":\"k1\",\"typ\":1}", PAYLOAD),
        p.sign("{\"alg\":\"ES256\",\"kid\":\"k1\",\"b64\":false}", PAYLOAD),
        p.sign("{\"alg\":\"ES256\",\"kid\":\"k1\",\"b64\":true}", PAYLOAD),
        p.sign("{\"kid\":\"k1\"}", PAYLOAD),
        p.sign("{\"alg\":1,\"kid\":\"k1\"}", PAYLOAD),
        // 重複したメンバー・object でないヘッダ
        p.sign("{\"kid\":\"k1\",\"kid\":\"k1\"}", PAYLOAD),
        p.sign("[]", PAYLOAD),
    ];
    for (i, token) in cases.iter().enumerate() {
        // 常に受け入れる口でも拒否される（入口の検査で落ちる）。かつ、口は呼ばれない。
        // SECR-23: 失敗メッセージにトークンを出さない（ケース番号だけ）。
        assert_eq!(
            run(token, &good, &AcceptAll).unwrap_err(),
            PluginError::Signature,
            "case {i}"
        );
        assert!(run(token, &good, &MustNotBeCalled).is_err(), "case {i}");
    }
    // 対照: 正しい形のトークンは、口が受け入れれば通る。
    assert!(run(&t, &good, &AcceptAll).is_ok());
    // typ が JWT（大文字小文字を問わない）なら通り、alg はヘッダの値が結果に残る。
    let t2 = p.sign(
        "{\"alg\":\"ES256\",\"kid\":\"k1\",\"typ\":\"jwt\"}",
        PAYLOAD,
    );
    let v = run(&t2, &good, &AcceptAll).unwrap();
    assert_eq!(v.alg(), "ES256");
}

#[test]
fn plg_8_jwks_shape_errors_and_key_selection() {
    let p = Pair::new();
    let t = p.sign(HEADER, PAYLOAD);
    let bad_jwks = [
        "".to_string(),
        "[]".to_string(),
        "{}".to_string(),
        "{\"keys\":[]}".to_string(),
        "{\"keys\":{}}".to_string(),
        "{\"keys\":[1]}".to_string(),
        jwks_of(&[p.jwk("k1", ""), p.jwk("k1", "")]),
        format!("{{\"keys\":[{}],\"keys\":[]}}", p.jwk("k1", "")),
    ];
    for body in &bad_jwks {
        assert_eq!(
            run(&t, body, &MustNotBeCalled).unwrap_err(),
            PluginError::InvalidResponse,
            "{body}"
        );
    }
    // use が sig でない鍵は選ばない。
    let enc_only = jwks_of(&[p.jwk("k1", ",\"use\":\"enc\"")]);
    assert_eq!(
        run(&t, &enc_only, &RingEs256).unwrap_err(),
        PluginError::Signature
    );
    let sig_use = jwks_of(&[p.jwk("k1", ",\"use\":\"sig\"")]);
    assert!(run(&t, &sig_use, &RingEs256).is_ok());
}

#[test]
fn plg_8_connection_mismatch_is_rejected_without_calling_the_port() {
    let p = Pair::new();
    let t = IdToken::new(SecretString::new(p.sign(HEADER, PAYLOAD))).unwrap();
    let jwks = ConnectionJwks::for_test(conn("conn-b"), &jwks_of(&[p.jwk("k1", "")]));
    let id = conn("conn-a");
    let r = verify_id_token_signature(&SignatureInput::new(&id, &t), &jwks, &MustNotBeCalled);
    assert_eq!(r.unwrap_err(), PluginError::Signature);
}

#[test]
fn plg_8_debug_output_hides_token_payload_and_key() {
    let p = Pair::new();
    let token = p.sign(HEADER, "{\"sub\":\"secret-subject\"}");
    let body = jwks_of(&[p.jwk("k1", "")]);
    let v = run(&token, &body, &RingEs256).unwrap();
    let shown = format!("{v:?}");
    assert_eq!(shown, "VerifiedSignature(<redacted>)");
    let jwk = SelectedJwk {
        members: &[("x".to_string(), "value".to_string())],
    };
    assert_eq!(format!("{jwk:?}"), "SelectedJwk(<redacted>)");
    let err = format!("{:?}", run("a.b.c", &body, &RingEs256).unwrap_err());
    assert!(!err.contains("a.b.c"));
}
