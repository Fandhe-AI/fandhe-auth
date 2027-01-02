//! core の発行経路で、ES256・RS256 の実署名のトークンを試験の中で作る（TASK-371 の 5/8。`SIGN-51`）。
//!
//! - 署名の口は試験専用（本番の口の実装は無い。TODO(#1192)）。鍵は実行時に作り、書き出さない。
//! - アクセスと Logout のペイロードは本番の組み立て、ID は試験側の組み立て。署名はどれも本番の発行経路を通す。
//! - 独立した Provider は無いので、これがあっても `SIGN-51` を満たしたことにはならない（ACPT-7）。
//! - 値は全て合成。鍵とトークンを持つ型は `Debug` を実装しない（SECR-23・SECR-32）。

use std::time::Duration;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::KeySize;
use aws_lc_rs::signature::{
    KeyPair, RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_SHA256, RsaKeyPair, RsaPublicKeyComponents,
};
use fandhe_auth_secret::SecretString;
use ring::digest;

use super::test_support::{RS_LEN, RingEs256, TestJwks, registered, test_jwks_with_modulus};
use super::*;
use crate::access_claims::AccessTokenClaims;
use crate::access_claims::draft::AccessTokenClaimsDraft;
use crate::access_claims::jti::new_access_jti;
use crate::access_claims::payload::write_json_string;
use crate::access_claims::sid::constancy_tests::{KeyMaterial, RingSidMac};
use crate::access_claims::sid::{SidLineageId, derive_sid};
use crate::access_claims::sub::issuance_tests::RingSubMac;
use crate::access_claims::sub::{SubjectSector, derive_sub};
use crate::auth_config::AuthConfig;
use crate::db_contract::{OutboxJti, PrincipalId};
use crate::issuer::Issuer;
use crate::logout_token::{
    LogoutTokenClaimParts, LogoutTokenClaims, LogoutTokenLifetime, issue_logout_token,
};
use crate::ports::fixed::FixedRng;
use crate::rs256_sign::{Rs256SignPort, Rs256SignPortFailed, accept_rs256_key};

pub(crate) const ES_KID: &str = "es-test-key.1";
pub(crate) const RS_KID: &str = "rs-test-key.1";
const ISS: &str = "https://issuer.example.test";
const CLIENT_ID: &str = "client-value-a";
const API_AUDIENCE: &str = "rs-value-a";
/// 固定の発行時刻と期限の長さ（秒）。合成の値で、要求値でも既定値でもない。
const ISSUED_AT: u64 = 1_700_000_000;
const LIFETIME_SECS: u32 = 120;

/// 3072 bit の公開鍵の DER（RSAPublicKey）の、modulus の前後。公開指数は 65537。
const DER_PREFIX: [u8; 9] = [0x30, 0x82, 0x01, 0x8a, 0x02, 0x82, 0x01, 0x81, 0x00];
const DER_SUFFIX: [u8; 5] = [0x02, 0x03, 0x01, 0x00, 0x01];

/// 実鍵の RS256 の口。
pub(crate) struct AwsLcRs256(RsaKeyPair);

impl AwsLcRs256 {
    pub(crate) fn new() -> Self {
        Self(RsaKeyPair::generate(KeySize::Rsa3072).expect("generate key"))
    }
}

impl Rs256SignPort for AwsLcRs256 {
    /// DER の形が想定と違えば失敗にする。
    fn public_modulus(&self) -> Result<Vec<u8>, Rs256SignPortFailed> {
        self.0
            .public_key()
            .as_ref()
            .strip_prefix(&DER_PREFIX)
            .and_then(|rest| rest.strip_suffix(&DER_SUFFIX))
            .filter(|n| n.len() == RS_LEN)
            .map(<[u8]>::to_vec)
            .ok_or(Rs256SignPortFailed)
    }

    fn sign_rs256(&self, input: &[u8]) -> Result<Vec<u8>, Rs256SignPortFailed> {
        let mut sig = vec![0; self.0.public_modulus_len()];
        self.0
            .sign(&RSA_PKCS1_SHA256, &SystemRandom::new(), input, &mut sig)
            .map_err(|_| Rs256SignPortFailed)?;
        Ok(sig)
    }
}

/// 発行した 1 件。`alg` は意図した方式で、ヘッダから戻した値ではない。
pub(crate) struct IssuedToken {
    pub(crate) kind: TokenKind,
    pub(crate) alg: SigningAlg,
    pub(crate) token: SecretString,
}

/// 発行した束と、検証の設定に使う値。
pub(crate) struct IssuedSet {
    pub(crate) jwks: TestJwks,
    pub(crate) iss: String,
    /// アクセストークンの `aud`。
    pub(crate) api_audience: &'static str,
    /// ID トークンと Logout Token の `aud`。
    pub(crate) client_id: &'static str,
    pub(crate) issued_at: u64,
    pub(crate) tokens: Vec<IssuedToken>,
}

/// 固定の発行時刻で [`issue_provider_tokens_at`] を呼ぶ。
pub(crate) fn issue_provider_tokens(per_cell: usize) -> IssuedSet {
    issue_provider_tokens_at(per_cell, ISSUED_AT)
}

/// 固定の発行者（`ISS`）で [`issue_provider_tokens_for`] を呼ぶ。
pub(crate) fn issue_provider_tokens_at(per_cell: usize, issued_at: u64) -> IssuedSet {
    let issuer = Issuer::parse(ISS).expect("issuer");
    issue_provider_tokens_for(&issuer, per_cell, issued_at)
}

/// 3 種 × 2 方式 × `per_cell` 件を、登録の方式で鍵を選ぶ経路（ES256 は指定なし）で発行する。
/// `iss` は `issuer` の値。`issued_at` は秒で、トークン内の時刻と期限はすべてここから作る。
/// 鍵は呼ぶたびに同じ `kid` で作り直す。
pub(crate) fn issue_provider_tokens_for(
    issuer: &Issuer,
    per_cell: usize,
    issued_at: u64,
) -> IssuedSet {
    let es = RingEs256::new();
    let rs = AwsLcRs256::new();
    let rs_key = accept_rs256_key(&rs).expect("3072 bit modulus");
    let es_reg = registered(ES_KID, SigningAlg::Es256);
    let rs_reg = registered(RS_KID, SigningAlg::Rs256);
    let keys = IssueKeys::new(
        IssueKey::es256(&es_reg, &es).expect("es"),
        IssueKey::rs256(&rs_reg, &rs_key).expect("rs"),
    )
    .expect("keys");
    let jwks = test_jwks_with_modulus(&es, es_reg.kid(), rs_reg.kid(), rs_key.public_modulus());

    let sub_mac = RingSubMac::random();
    let sid_mac = RingSidMac::new(&KeyMaterial::random());
    let rng = FixedRng::new(1);
    // 既定の許容幅のまま、アクセス・ID の `exp` と同じ長さにする。
    let config =
        AuthConfig::new().with_logout_token_lifetime(Duration::from_secs(u64::from(LIFETIME_SECS)));
    let lifetime = LogoutTokenLifetime::from_config(&config).expect("accepted");
    let exp = issued_at
        .checked_add(u64::from(LIFETIME_SECS))
        .expect("time");
    let now_ms = issued_at
        .checked_mul(1000)
        .and_then(|ms| i64::try_from(ms).ok())
        .expect("time");

    let mut tokens = Vec::with_capacity(per_cell * 6);
    for (registration, alg) in [
        (None, SigningAlg::Es256),
        (Some(SigningAlg::Rs256), SigningAlg::Rs256),
    ] {
        for n in 0..per_cell {
            // RS256 の署名は決定的なので、件ごとにペイロードを変える。
            let principal =
                PrincipalId::new(format!("principal-{n}").into_bytes()).expect("principal");
            let sub = derive_sub(
                &principal,
                &SubjectSector::ClientIdDeemed(CLIENT_ID),
                &sub_mac,
            )
            .expect("sub");
            let lineage = SidLineageId::new(format!("lineage-{n}").into_bytes()).expect("lineage");
            let sid = derive_sid(&lineage, CLIENT_ID, &sid_mac).expect("sid");
            let jti = new_access_jti(&rng).expect("rng");
            let claims = AccessTokenClaims::from_draft(AccessTokenClaimsDraft {
                iss: Some(issuer.as_str()),
                sub: Some(sub.as_str()),
                aud: Some(&[API_AUDIENCE]),
                iat: Some(issued_at),
                exp: Some(exp),
                jti: Some(jti.as_str()),
                sid: Some(sid.as_str()),
                client_id: Some(CLIENT_ID),
                scope: Some("scope-value-a"),
                auth_time: issued_at,
                acr: "acr-value-a",
                amr: &["amr-value-a"],
                auth_event_id: "event-value-a",
            })
            .expect("claims");
            let access = issue_for_client(
                TokenKind::Access,
                registration,
                &keys,
                claims.to_json_payload().expose().as_bytes(),
            )
            .expect("access");

            // TODO(TASK-284): ID トークンは本番の組み立てではない。
            let id_payload = id_token_payload(&claims, (n % 2 == 0).then_some(n), &access);
            let id = issue_for_client(
                TokenKind::Id,
                registration,
                &keys,
                id_payload.expose().as_bytes(),
            )
            .expect("id");

            let logout_jti = OutboxJti::new(format!("logout-jti-{n}").into_bytes()).expect("jti");
            let logout_claims = LogoutTokenClaims::new(LogoutTokenClaimParts {
                iss: issuer.as_str(),
                sub: sub.as_str(),
                aud: CLIENT_ID,
                jti: &logout_jti,
                sid: sid.as_str(),
            })
            .expect("logout claims");
            let logout = issue_logout_token(&logout_claims, now_ms, lifetime, registration, &keys)
                .expect("logout");

            for (kind, token) in [
                (TokenKind::Access, access),
                (TokenKind::Id, id),
                (TokenKind::Logout, logout),
            ] {
                tokens.push(IssuedToken { kind, alg, token });
            }
        }
    }
    IssuedSet {
        jwks,
        iss: issuer.as_str().to_owned(),
        api_audience: API_AUDIENCE,
        client_id: CLIENT_ID,
        issued_at,
        tokens,
    }
}

/// 同じ発行のアクセストークンから ID トークンのペイロードを組む。`nonce` は渡した件だけに載せる。
fn id_token_payload(
    claims: &AccessTokenClaims,
    nonce: Option<usize>,
    access: &SecretString,
) -> SecretString {
    let authn = claims.id_token_authn();
    let hash = digest::digest(&digest::SHA256, access.expose().as_bytes());
    let at_hash = base64url::encode(&hash.as_ref()[..16]);
    let mut out = String::from("{");
    for (name, value) in [
        ("iss", claims.iss()),
        ("sub", claims.sub()),
        ("aud", claims.client_id()),
        ("sid", claims.sid()),
        ("acr", authn.acr()),
        ("at_hash", at_hash.as_str()),
    ] {
        write_json_string(&mut out, name);
        out.push(':');
        write_json_string(&mut out, value);
        out.push(',');
    }
    if let Some(n) = nonce {
        write_json_string(&mut out, "nonce");
        out.push(':');
        write_json_string(&mut out, &format!("nonce-value-{n}"));
        out.push(',');
    }
    out.push_str(&format!(
        "\"iat\":{},\"exp\":{},\"auth_time\":{},\"amr\":[",
        claims.iat(),
        claims.exp(),
        authn.auth_time()
    ));
    for (i, method) in authn.amr().iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        write_json_string(&mut out, method);
    }
    out.push_str("]}");
    SecretString::new(out)
}

/// `verify_es256_with_jwks` と対の RS256 の検証。ヘッダは正準の形との完全一致で、
/// JWKS の RS256 の鍵と 3 種の `typ` の組のうちちょうど 1 つに一致したときだけ進む。
pub(crate) fn verify_rs256_with_jwks(jwks: &TestJwks, token: &str) -> bool {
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
        .filter(|k| k.alg == "RS256" && k.kty == "RSA")
    {
        for kind in TokenKind::ALL {
            let canon = format!(
                "{{\"alg\":\"RS256\",\"kid\":\"{}\",\"typ\":\"{}\"}}",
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
    let param = |name: &str| {
        jwk.params
            .iter()
            .find(|(k, _)| *k == name)
            .and_then(|(_, v)| base64url::decode(v.as_bytes()))
    };
    let (Some(n), Some(e), Some(sig)) = (param("n"), param("e"), base64url::decode(s.as_bytes()))
    else {
        return false;
    };
    if p.is_empty() {
        return false;
    }
    RsaPublicKeyComponents { n, e }
        .verify(
            &RSA_PKCS1_2048_8192_SHA256,
            format!("{h}.{p}").as_bytes(),
            &sig,
        )
        .is_ok()
}
