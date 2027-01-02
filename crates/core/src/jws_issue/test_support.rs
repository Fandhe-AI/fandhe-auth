//! 試験専用の口・JWKS・生成器（5/8〜7/8 が使い回す）。
//! ES256 は試験専用の `ring`（本番の依存の木に入らない。DPOL-10・K7）で実署名する。鍵は実行時に作り、固定値を置かない。
//! このファイルの RS256 は合成の値（暗号として正しい署名ではない〔モック〕）。実鍵の口は `issued_tokens`、本番の口は TODO(#1192)。
//! JWKS の形は試験用で、本番の形の決定ではない（TASK-356）。

use std::cell::Cell;

use fandhe_auth_secret::SecretString;
use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
    UnparsedPublicKey,
};

use super::*;
use crate::es256_sign::{ES256_SIGNATURE_LEN, Es256SignPortFailed};
use crate::rs256_sign::{Rs256SignPort, Rs256SignPortFailed, accept_rs256_key};

pub(crate) struct RingEs256 {
    pair: EcdsaKeyPair,
    rng: SystemRandom,
    pub(crate) calls: Cell<usize>,
}

impl RingEs256 {
    pub(crate) fn new() -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .expect("generate key");
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
            .expect("load key");
        Self {
            pair,
            rng,
            calls: Cell::new(0),
        }
    }

    /// 0x04‖x‖y。
    pub(crate) fn public(&self) -> Vec<u8> {
        self.pair.public_key().as_ref().to_vec()
    }
}

impl Es256SignPort for RingEs256 {
    fn sign_es256(&self, input: &[u8]) -> Result<[u8; ES256_SIGNATURE_LEN], Es256SignPortFailed> {
        self.calls.set(self.calls.get() + 1);
        let sig = self
            .pair
            .sign(&self.rng, input)
            .map_err(|_| Es256SignPortFailed)?;
        sig.as_ref().try_into().map_err(|_| Es256SignPortFailed)
    }
}

pub(crate) const RS_LEN: usize = 384;

/// 合成の RS256 の口（秘密ではない並び。暗号として正しい署名ではない）。
pub(crate) struct SyntheticRs256 {
    pub(crate) sig_len: usize,
    pub(crate) calls: Cell<usize>,
}

impl SyntheticRs256 {
    pub(crate) fn new() -> Self {
        Self {
            sig_len: RS_LEN,
            calls: Cell::new(0),
        }
    }

    pub(crate) fn modulus() -> Vec<u8> {
        let mut v = vec![0x80];
        v.extend(std::iter::repeat_n(0xa5, RS_LEN - 1));
        v
    }
}

impl Rs256SignPort for SyntheticRs256 {
    fn public_modulus(&self) -> Result<Vec<u8>, Rs256SignPortFailed> {
        Ok(Self::modulus())
    }

    fn sign_rs256(&self, _: &[u8]) -> Result<Vec<u8>, Rs256SignPortFailed> {
        self.calls.set(self.calls.get() + 1);
        Ok(vec![0x5a; self.sig_len])
    }
}

/// `SyntheticRs256` とは modulus も署名の並びも違う、2 本目の合成の RS256 の口（別の鍵による署名の試験用。〔モック〕）。
pub(crate) struct AltSyntheticRs256;

impl AltSyntheticRs256 {
    pub(crate) fn modulus() -> Vec<u8> {
        let mut v = vec![0x80];
        v.extend(std::iter::repeat_n(0x5c, RS_LEN - 1));
        v
    }

    pub(crate) fn signature() -> Vec<u8> {
        vec![0x3c; RS_LEN]
    }
}

impl Rs256SignPort for AltSyntheticRs256 {
    fn public_modulus(&self) -> Result<Vec<u8>, Rs256SignPortFailed> {
        Ok(Self::modulus())
    }

    fn sign_rs256(&self, _: &[u8]) -> Result<Vec<u8>, Rs256SignPortFailed> {
        Ok(Self::signature())
    }
}

pub(crate) struct TestJwk {
    pub(crate) kid: String,
    pub(crate) kty: &'static str,
    pub(crate) alg: &'static str,
    /// EC は `x`・`y`、RSA は `n`・`e`（base64url）。
    pub(crate) params: Vec<(&'static str, String)>,
}

pub(crate) struct TestJwks {
    pub(crate) keys: Vec<TestJwk>,
}

impl TestJwks {
    fn find(&self, kid: &str, alg: &str) -> Option<&TestJwk> {
        self.keys.iter().find(|k| k.kid == kid && k.alg == alg)
    }

    pub(crate) fn without(&self, kid: &str) -> TestJwks {
        TestJwks {
            keys: self
                .keys
                .iter()
                .filter(|k| k.kid != kid)
                .map(|k| TestJwk {
                    kid: k.kid.clone(),
                    kty: k.kty,
                    alg: k.alg,
                    params: k.params.clone(),
                })
                .collect(),
        }
    }
}

pub(crate) struct IssuedRecord {
    pub(crate) kind: TokenKind,
    pub(crate) alg: SigningAlg,
    pub(crate) kid: String,
    pub(crate) header_json: String,
    pub(crate) token: SecretString,
}

pub(crate) struct Matrix {
    pub(crate) jwks: TestJwks,
    pub(crate) es_kid: String,
    pub(crate) rs_kid: String,
    pub(crate) records: Vec<IssuedRecord>,
}

pub(crate) fn kid(s: &str) -> SigningKeyId {
    SigningKeyId::new(s.to_owned()).expect("non-empty kid")
}

pub(crate) fn test_jwks(es: &RingEs256, es_kid: &SigningKeyId, rs_kid: &SigningKeyId) -> TestJwks {
    test_jwks_with_modulus(es, es_kid, rs_kid, &SyntheticRs256::modulus())
}

/// RSA の公開の modulus を引数で受ける形。指数は 65537。
pub(crate) fn test_jwks_with_modulus(
    es: &RingEs256,
    es_kid: &SigningKeyId,
    rs_kid: &SigningKeyId,
    modulus: &[u8],
) -> TestJwks {
    let pubkey = es.public();
    TestJwks {
        keys: vec![
            TestJwk {
                kid: es_kid.as_str().to_owned(),
                kty: "EC",
                alg: "ES256",
                params: vec![
                    ("crv", "P-256".to_owned()),
                    ("x", base64url::encode(&pubkey[1..33])),
                    ("y", base64url::encode(&pubkey[33..65])),
                ],
            },
            TestJwk {
                kid: rs_kid.as_str().to_owned(),
                kty: "RSA",
                alg: "RS256",
                params: vec![("n", base64url::encode(modulus)), ("e", "AQAB".to_owned())],
            },
        ],
    }
}

/// 3 種 × 2 方式 × `per_cell` 件を作る。`payload` は件ごとに違う、秘密でない最小の JSON（本物のクレームではない）。
pub(crate) fn issue_matrix(per_cell: usize) -> Matrix {
    let build = |_: TokenKind, n: usize| format!("{{\"n\":{n}}}");
    let (jwks, es_kid, rs_kid, mut sets) = issue_matrix_payloads(per_cell, &[&build]);
    Matrix {
        jwks,
        es_kid,
        rs_kid,
        records: sets.remove(0),
    }
}

/// 同じ鍵で、呼び出し側のペイロードの組み立て関数ごとに 3 種 × 2 方式 × `per_cell` 件を作る。
/// 戻りは (JWKS, ES256 の kid, RS256 の kid, 関数ごとの記録)。
pub(crate) fn issue_matrix_payloads(
    per_cell: usize,
    builders: &[&dyn Fn(TokenKind, usize) -> String],
) -> (TestJwks, String, String, Vec<Vec<IssuedRecord>>) {
    let es = RingEs256::new();
    let rs = SyntheticRs256::new();
    let rs_key = accept_rs256_key(&rs).expect("3072 bit modulus");
    let es_kid = kid("es-test-key.1");
    let rs_kid = kid("rs-test-key.1");
    let jwks = test_jwks(&es, &es_kid, &rs_kid);
    let keys = [
        IssueKey::Es256 {
            kid: &es_kid,
            port: &es,
        },
        IssueKey::Rs256 {
            kid: &rs_kid,
            key: &rs_key,
        },
    ];
    let mut sets = Vec::with_capacity(builders.len());
    for build in builders {
        let mut records = Vec::with_capacity(per_cell * 6);
        for kind in TokenKind::ALL {
            for n in 0..per_cell {
                let payload = build(kind, n);
                for key in &keys {
                    let token = issue_compact(kind, key, payload.as_bytes()).expect("issue");
                    let header_b64 = token.expose().split('.').next().expect("header");
                    let header_json =
                        String::from_utf8(base64url::decode(header_b64.as_bytes()).expect("b64"))
                            .expect("utf8");
                    records.push(IssuedRecord {
                        kind,
                        alg: key.alg(),
                        kid: key.kid().as_str().to_owned(),
                        header_json,
                        token,
                    });
                }
            }
        }
        sets.push(records);
    }
    (
        jwks,
        es_kid.as_str().to_owned(),
        rs_kid.as_str().to_owned(),
        sets,
    )
}

/// 署名の経路とは独立の ES256 の検証器。JSON 解析器を足さないため、ヘッダは正準の形との完全一致で、
/// JWKS の ES256 の鍵と 3 種の `typ` の組のうちちょうど 1 つに一致したときだけ進む。
pub(crate) fn verify_es256_with_jwks(jwks: &TestJwks, token: &str) -> bool {
    let parts: Vec<&str> = token.split('.').collect();
    let [h, p, s] = parts[..] else {
        return false;
    };
    let Some(header) = base64url::decode(h.as_bytes()) else {
        return false;
    };
    let mut matched = Vec::new();
    for jwk in jwks
        .keys
        .iter()
        .filter(|k| k.alg == "ES256" && k.kty == "EC")
    {
        for kind in TokenKind::ALL {
            let canon = format!(
                "{{\"alg\":\"ES256\",\"kid\":\"{}\",\"typ\":\"{}\"}}",
                jwk.kid,
                kind.typ()
            );
            if canon.as_bytes() == header.as_slice() {
                matched.push(jwk);
            }
        }
    }
    let [jwk] = matched[..] else {
        return false;
    };
    if jwks.find(&jwk.kid, "ES256").is_none() {
        return false;
    }
    let coord = |name: &str| {
        jwk.params
            .iter()
            .find(|(k, _)| *k == name)
            .and_then(|(_, v)| base64url::decode(v.as_bytes()))
    };
    let (Some(x), Some(y), Some(sig)) = (coord("x"), coord("y"), base64url::decode(s.as_bytes()))
    else {
        return false;
    };
    if x.len() != 32 || y.len() != 32 || sig.len() != ES256_SIGNATURE_LEN || p.is_empty() {
        return false;
    }
    let mut point = vec![0x04];
    point.extend(x);
    point.extend(y);
    let signing_input = format!("{h}.{p}");
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
        .verify(signing_input.as_bytes(), &sig)
        .is_ok()
}

/// 発行したトークンのヘッダから戻した公開の値（鍵から写した値ではない）。
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct HeaderFields {
    pub(crate) alg: String,
    pub(crate) kid: String,
    pub(crate) typ: String,
}

/// 先頭の部分を base64url で戻し、`{"alg":"…","kid":"…","typ":"…"}` の正準の形に完全一致するときだけ値を返す。
/// 値に `"`・`\`・制御文字を含む、欄の順・数が違う、余計な欄がある形は `None`。期待値とは照合しない。
pub(crate) fn header_fields(token: &str) -> Option<HeaderFields> {
    let (h, _) = token.split_once('.')?;
    let json = String::from_utf8(base64url::decode(h.as_bytes())?).ok()?;
    let rest = json.strip_prefix("{\"alg\":\"")?;
    let (alg, rest) = rest.split_once("\",\"kid\":\"")?;
    let (kid, rest) = rest.split_once("\",\"typ\":\"")?;
    let typ = rest.strip_suffix("\"}")?;
    let plain =
        |s: &str| !s.is_empty() && !s.chars().any(|c| c == '"' || c == '\\' || c.is_control());
    if !(plain(alg) && plain(kid) && plain(typ)) {
        return None;
    }
    Some(HeaderFields {
        alg: alg.to_owned(),
        kid: kid.to_owned(),
        typ: typ.to_owned(),
    })
}

/// 1 つの（種類, 方式）の組あたりの件数。
pub(crate) const PER_CELL: usize = 1000;

pub(crate) fn registered(kid_s: &str, alg: SigningAlg) -> NewSigningKey {
    NewSigningKey::new(kid(kid_s), alg)
}

/// 本番の選択の経路（登録の方式 → 鍵）で 3 種 × 2 方式 × 1,000 件を発行する。
pub(crate) fn issue_all(es: &RingEs256, rs: &SyntheticRs256) -> (Vec<SecretString>, TestJwks) {
    let rs_key = accept_rs256_key(rs).expect("3072 bit");
    let (es_reg, rs_reg) = (
        registered("es-test-key.1", SigningAlg::Es256),
        registered("rs-test-key.1", SigningAlg::Rs256),
    );
    let keys = IssueKeys::new(
        IssueKey::es256(&es_reg, es).expect("es"),
        IssueKey::rs256(&rs_reg, &rs_key).expect("rs"),
    )
    .expect("keys");
    let jwks = test_jwks(es, es_reg.kid(), rs_reg.kid());
    let mut out = Vec::with_capacity(6 * PER_CELL);
    for alg in SigningAlg::ALL {
        for kind in TokenKind::ALL {
            for n in 0..PER_CELL {
                let payload = format!("{{\"n\":{n}}}");
                out.push(
                    issue_for_client(kind, Some(alg), &keys, payload.as_bytes()).expect("issue"),
                );
            }
        }
    }
    (out, jwks)
}
