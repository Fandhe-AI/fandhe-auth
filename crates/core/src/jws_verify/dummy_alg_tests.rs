//! ダミーの署名方式を足しても ES256・RS256 の署名・検証が変わらないことの試験（`SIGN-53`・`SIGN-4`・`SIGN-5`・`SIGN-6`・`SIGN-9`。TASK-374 の 5/6）。
//!
//! 方式は試験の中のモデルだけに足し、本番の列挙・公開 API・feature には足さない。既存の方式は本番の関数へそのまま渡す。
//! ダミーの署名は固定の合成の値で、検証は発行した署名の入力の SHA-256 との一致だけ〔モック〕。暗号ではない（DPOL-47・LIB-21）。
//!
//! 限界（通っても `SIGN-53` を満たしたことにはならない。ACPT-7）:
//! - 本番の型に方式を足したときの影響は見ていない（`docs/records/task-374-nonce-sign-52.md` の 16 章の箇所は対象外）。
//! - client の検証部にはダミーを通していない。
//! - 本番の `VerifyKeySet` にダミーの鍵は渡らない。混ぜた JWKS から集合を作る選別（`existing_keys`）は試験の側のモデルで、
//!   `kid` が別なら選別後の集合は足す前と同じになる。全段の検証の差 0 件が言えるのは、この選別を置いた範囲だけ。
//! - 実際に方式を足すには、同記録の 14 章の人の記録と 15 章の手順が要る。
//!
//! 失敗の表示はラベルと件数だけにする（SECR-23）。

use std::cell::{Cell, RefCell};
use std::collections::HashSet;

use fandhe_auth_secret::SecretString;
use ring::digest;

use super::issued_tokens_acceptance_tests::{
    LIFETIME_SECS, Ports, audience, flip_signature_byte, verify,
};
use super::signature_stage::VerifyKeySet;
use super::signature_stage_tests::key_set_from;
use super::*;
use crate::db_contract::NewSigningKey;
use crate::dpop::base64url;
use crate::jws_issue::issued_tokens::{
    AwsLcRs256, ES_KID, IssuedSet, IssuedToken, RS_KID, issue_provider_tokens,
    verify_rs256_with_jwks,
};
use crate::jws_issue::test_support::{
    RingEs256, TestJwk, TestJwks, header_fields, registered, test_jwks_with_modulus,
    verify_es256_with_jwks,
};
use crate::jws_issue::{IssueKey, IssueKeys, issue_for_client};
use crate::rs256_sign::{Rs256SignPort, Rs256SignPortFailed, accept_rs256_key};

/// 1 区画の件数。要件の値ではない。
const PER_CELL: usize = 100;
const DUMMY_ALG: &str = "X-DUMMY-TEST";
const DUMMY_KID: &str = "dummy-test-key.1";
const DUMMY_SIGNATURE: [u8; 64] = [0x44; 64];
/// JWKS の中でダミーの鍵を挟む位置（先頭・中間・末尾）。
const POSITIONS: [usize; 3] = [0, 1, 2];
/// 種別と `typ` の期待（SIGN-9）。
const TYPS: [(TokenKind, &str); 3] = [
    (TokenKind::Id, "JWT"),
    (TokenKind::Access, "at+jwt"),
    (TokenKind::Logout, "logout+jwt"),
];

#[derive(Clone, Copy)]
enum Method {
    /// 値は登録の指定（指定なしを含む）。
    Existing(Option<SigningAlg>),
    Dummy,
}

/// 発行した署名の入力の SHA-256 だけを持つ、ダミーの方式の口〔モック〕。
#[derive(Default)]
struct DummyPort {
    signed: RefCell<HashSet<Vec<u8>>>,
}

impl DummyPort {
    fn sign(&self, input: &[u8]) -> [u8; 64] {
        let hash = digest::digest(&digest::SHA256, input);
        self.signed.borrow_mut().insert(hash.as_ref().to_vec());
        DUMMY_SIGNATURE
    }

    fn verify(&self, input: &[u8], signature: &[u8]) -> bool {
        let hash = digest::digest(&digest::SHA256, input);
        signature == DUMMY_SIGNATURE && self.signed.borrow().contains(hash.as_ref())
    }
}

#[derive(Debug)]
struct SharedKid;

/// 本番の 2 本の鍵に、ダミーの鍵を足した構成。
struct ExtKeys<'a> {
    keys: IssueKeys<'a>,
    dummy_kid: &'a str,
    dummy: &'a DummyPort,
}

impl<'a> ExtKeys<'a> {
    /// ダミーの `kid` が既存の鍵と同じなら拒む（SIGN-4）。
    fn new(
        keys: IssueKeys<'a>,
        dummy_kid: &'a str,
        dummy: &'a DummyPort,
    ) -> Result<Self, SharedKid> {
        let shared = SigningAlg::ALL.iter().any(|alg| {
            let (IssueKey::Es256 { kid, .. } | IssueKey::Rs256 { kid, .. }) = keys.for_alg(*alg);
            kid.as_str() == dummy_kid
        });
        if shared {
            return Err(SharedKid);
        }
        Ok(Self {
            keys,
            dummy_kid,
            dummy,
        })
    }

    /// 方式は呼び出し側の登録の値で選ぶ（SIGN-6）。
    fn issue(&self, method: Method, kind: TokenKind, payload: &[u8]) -> SecretString {
        match method {
            Method::Existing(registration) => {
                issue_for_client(kind, registration, &self.keys, payload).expect("issue")
            }
            Method::Dummy => {
                let header = format!(
                    "{{\"alg\":\"{DUMMY_ALG}\",\"kid\":\"{}\",\"typ\":\"{}\"}}",
                    self.dummy_kid,
                    kind.typ()
                );
                let input = format!(
                    "{}.{}",
                    base64url::encode(header.as_bytes()),
                    base64url::encode(payload)
                );
                let sig = self.dummy.sign(input.as_bytes());
                SecretString::new(format!("{input}.{}", base64url::encode(&sig)))
            }
        }
    }
}

/// ダミーの方式の検証。許可は 1 方式で、`alg` → `typ` → `kid` → 署名の順に見る。
fn dummy_verify(port: &DummyPort, kind: TokenKind, token: &str) -> Result<(), VerifyRejection> {
    let header = header_fields(token).ok_or(VerifyRejection::Malformed)?;
    if header.alg != DUMMY_ALG {
        return Err(VerifyRejection::AlgNotAllowed);
    }
    if header.typ != kind.typ() {
        return Err(VerifyRejection::TypMismatch);
    }
    if header.kid != DUMMY_KID {
        return Err(VerifyRejection::UnknownKid);
    }
    let (input, sig) = token.rsplit_once('.').ok_or(VerifyRejection::Malformed)?;
    let sig = base64url::decode(sig.as_bytes()).ok_or(VerifyRejection::Malformed)?;
    if port.verify(input.as_bytes(), &sig) {
        Ok(())
    } else {
        Err(VerifyRejection::BadSignature)
    }
}

/// 既存の JWKS の指定の位置にダミーの鍵を挟んだ複製。
fn with_dummy(jwks: &TestJwks, pos: usize, dummy_kid: &str) -> TestJwks {
    // 空の `kid` を持つ鍵は無いので、`without("")` は全件の複製になる。
    let mut out = jwks.without("");
    out.keys.insert(
        pos,
        TestJwk {
            kid: dummy_kid.to_owned(),
            kty: "X-DUMMY",
            alg: DUMMY_ALG,
            params: Vec::new(),
        },
    );
    out
}

/// ダミーを足した JWKS から、既存の検証部が使う鍵の集合を作る（試験の側の選別）。
/// 同じ `kid` は先に現れた鍵を採り、そのあと既存の方式の `kty`・`alg` の鍵だけを残す。
/// ダミーが既存の `kid` を使って前に並ぶと、その既存の鍵は集合から落ちる。
fn existing_keys(jwks: &TestJwks, pos: usize, dummy_kid: &str) -> VerifyKeySet {
    let mut seen = HashSet::new();
    let keys = with_dummy(jwks, pos, dummy_kid)
        .keys
        .into_iter()
        .filter(|k| seen.insert(k.kid.clone()))
        .filter(|k| matches!((k.kty, k.alg), ("EC", "ES256") | ("RSA", "RS256")))
        .collect();
    key_set_from(&TestJwks { keys })
}

type Outcome = Result<(), &'static str>;

/// 判定（受理か拒否の理由）が変わった件数。
fn changed(before: &[Outcome], after: &[Outcome]) -> usize {
    assert_eq!(before.len(), after.len(), "outcome count");
    before.iter().zip(after).filter(|(b, a)| b != a).count()
}

/// 件数が `n` で、全件の判定が `want`。
fn all_are(outcomes: &[Outcome], n: usize, want: Outcome) -> bool {
    outcomes.len() == n && outcomes.iter().all(|o| *o == want)
}

fn existing_outcome(
    set: &IssuedSet,
    of: &IssuedToken,
    token: &str,
    aud: &str,
    keys: &VerifyKeySet,
    ports: &Ports,
    now: u64,
) -> Outcome {
    verify(set, of, token, aud, keys, ports, now)
        .map(|_| ())
        .map_err(VerifyRejection::reason)
}

fn payload_of(token: &str) -> Vec<u8> {
    let part = token.split('.').nth(1).expect("payload part");
    base64url::decode(part.as_bytes()).expect("b64")
}

/// 実鍵の RS256 の口の呼び出しを数える。
struct CountingRs256 {
    inner: AwsLcRs256,
    calls: Cell<usize>,
}

impl Rs256SignPort for CountingRs256 {
    fn public_modulus(&self) -> Result<Vec<u8>, Rs256SignPortFailed> {
        self.inner.public_modulus()
    }

    fn sign_rs256(&self, input: &[u8]) -> Result<Vec<u8>, Rs256SignPortFailed> {
        self.calls.set(self.calls.get() + 1);
        self.inner.sign_rs256(input)
    }
}

fn issue_keys<'a>(
    es_reg: &'a NewSigningKey,
    es: &'a RingEs256,
    rs_reg: &'a NewSigningKey,
    rs_key: &'a crate::rs256_sign::Rs256SigningKey<'a>,
) -> IssueKeys<'a> {
    IssueKeys::new(
        IssueKey::es256(es_reg, es).expect("es"),
        IssueKey::rs256(rs_reg, rs_key).expect("rs"),
    )
    .expect("keys")
}

#[test]
fn sign53_existing_issuance_is_unchanged_by_the_dummy_method() {
    let es = RingEs256::new();
    let rs = CountingRs256 {
        inner: AwsLcRs256::new(),
        calls: Cell::new(0),
    };
    let rs_key = accept_rs256_key(&rs).expect("3072 bit modulus");
    let es_reg = registered(ES_KID, SigningAlg::Es256);
    let rs_reg = registered(RS_KID, SigningAlg::Rs256);
    let jwks = test_jwks_with_modulus(&es, es_reg.kid(), rs_reg.kid(), rs_key.public_modulus());
    // (登録の指定, 期待する方式, 期待する kid)。
    let registrations = [
        (None, "ES256", "es-test-key.1"),
        (Some(SigningAlg::Es256), "ES256", "es-test-key.1"),
        (Some(SigningAlg::Rs256), "RS256", "rs-test-key.1"),
    ];
    let cases: Vec<_> = registrations
        .iter()
        .flat_map(|r| TYPS.iter().map(move |t| (*r, *t)))
        .flat_map(|(r, t)| (0..PER_CELL).map(move |n| (r, t, format!("{{\"n\":{n}}}"))))
        .collect();

    let plain = issue_keys(&es_reg, &es, &rs_reg, &rs_key);
    let before: Vec<SecretString> = cases
        .iter()
        .map(|((reg, ..), (kind, _), payload)| {
            issue_for_client(*kind, *reg, &plain, payload.as_bytes()).expect("issue")
        })
        .collect();
    let calls_before = (es.calls.get(), rs.calls.get());

    let dummy = DummyPort::default();
    let ext = ExtKeys::new(
        issue_keys(&es_reg, &es, &rs_reg, &rs_key),
        DUMMY_KID,
        &dummy,
    )
    .expect("distinct kid");
    let after: Vec<SecretString> = cases
        .iter()
        .map(|((reg, ..), (kind, _), payload)| {
            ext.issue(Method::Dummy, *kind, payload.as_bytes());
            ext.issue(Method::Existing(*reg), *kind, payload.as_bytes())
        })
        .collect();

    let (es_count, rs_count) = (6 * PER_CELL, 3 * PER_CELL);
    assert_eq!(calls_before, (es_count, rs_count), "calls before");
    assert_eq!(
        (es.calls.get(), rs.calls.get()),
        (2 * es_count, 2 * rs_count),
        "calls after"
    );

    let (mut wrong_header, mut differs, mut failed) = (0, 0, 0);
    for (((_, alg, kid), (_, typ), _), (b, a)) in cases.iter().zip(before.iter().zip(&after)) {
        let header = format!("{{\"alg\":\"{alg}\",\"kid\":\"{kid}\",\"typ\":\"{typ}\"}}");
        let head = format!("{}.", base64url::encode(header.as_bytes()));
        wrong_header += usize::from(!a.expose().starts_with(&head));
        // ES256 の署名は毎回変わるので、ヘッダとペイロードだけを比べる。
        differs += usize::from(if *alg == "RS256" {
            a.expose() != b.expose()
        } else {
            a.expose().rsplit_once('.').map(|p| p.0) != b.expose().rsplit_once('.').map(|p| p.0)
        });
        for pos in POSITIONS {
            let mixed = with_dummy(&jwks, pos, DUMMY_KID);
            let ok = if *alg == "RS256" {
                verify_rs256_with_jwks(&mixed, a.expose())
            } else {
                verify_es256_with_jwks(&mixed, a.expose())
            };
            failed += usize::from(!ok);
        }
    }
    assert_eq!(after.len(), 9 * PER_CELL, "issued");
    assert_eq!(
        (wrong_header, differs, failed),
        (0, 0, 0),
        "header, difference, verification failure"
    );
}

#[test]
fn sign53_existing_verification_is_unchanged_by_the_dummy_method() {
    let set = issue_provider_tokens(PER_CELL);
    let total = 6 * PER_CELL;
    let dummy = DummyPort::default();
    // 発行はダミーの口だけを使うので、本番の 2 本の鍵は構成を作るためのもの。
    let es = RingEs256::new();
    let rs = AwsLcRs256::new();
    let rs_key = accept_rs256_key(&rs).expect("3072 bit modulus");
    let es_reg = registered(ES_KID, SigningAlg::Es256);
    let rs_reg = registered(RS_KID, SigningAlg::Rs256);
    let ext = ExtKeys::new(
        issue_keys(&es_reg, &es, &rs_reg, &rs_key),
        DUMMY_KID,
        &dummy,
    )
    .expect("distinct kid");

    let conditions = [
        ("valid", Ok(())),
        ("flipped signature", Err("bad_signature")),
        ("expired", Err("expired")),
        ("swapped aud", Err("aud_mismatch")),
    ];
    for (label, want) in conditions {
        let input = |t: &IssuedToken| {
            let token = if label == "flipped signature" {
                flip_signature_byte(t.token.expose())
            } else {
                SecretString::new(t.token.expose().to_owned())
            };
            let aud = match (label, t.kind) {
                ("swapped aud", TokenKind::Access) => set.client_id,
                ("swapped aud", _) => set.api_audience,
                _ => audience(&set, t.kind),
            };
            let elapsed = if label == "expired" { LIFETIME_SECS } else { 0 };
            (token, aud, set.issued_at + elapsed)
        };
        let keys = key_set_from(&set.jwks);
        let before_ports = Ports::new();
        let before: Vec<Outcome> = set
            .tokens
            .iter()
            .map(|t| {
                let (token, aud, now) = input(t);
                existing_outcome(&set, t, token.expose(), aud, &keys, &before_ports, now)
            })
            .collect();
        assert!(all_are(&before, total, want), "{label}: before");

        for pos in POSITIONS {
            let keys = existing_keys(&set.jwks, pos, DUMMY_KID);
            let after_ports = Ports::new();
            let mut dummy_accepted = 0;
            let after: Vec<Outcome> = set
                .tokens
                .iter()
                .map(|t| {
                    let other = ext.issue(Method::Dummy, t.kind, &payload_of(t.token.expose()));
                    dummy_accepted +=
                        usize::from(dummy_verify(&dummy, t.kind, other.expose()).is_ok());
                    let (token, aud, now) = input(t);
                    existing_outcome(&set, t, token.expose(), aud, &keys, &after_ports, now)
                })
                .collect();
            assert_eq!(changed(&before, &after), 0, "{label} {pos}: changed");
            assert_eq!(before_ports.calls(), after_ports.calls(), "{label} {pos}");
            assert_eq!(dummy_accepted, total, "{label} {pos}: dummy accepted");
        }
        assert_eq!(before_ports.calls(), (total / 2, total / 2), "{label}");
    }
}

/// 既存の発行の束と、そのペイロードをダミーの方式で署名し直したトークン。
struct Fixture {
    set: IssuedSet,
    dummy: DummyPort,
    tokens: Vec<(TokenKind, SecretString)>,
}

fn fixture() -> Fixture {
    let set = issue_provider_tokens(PER_CELL);
    let dummy = DummyPort::default();
    let es = RingEs256::new();
    let rs = AwsLcRs256::new();
    let rs_key = accept_rs256_key(&rs).expect("3072 bit modulus");
    let es_reg = registered(ES_KID, SigningAlg::Es256);
    let rs_reg = registered(RS_KID, SigningAlg::Rs256);
    let ext = ExtKeys::new(
        issue_keys(&es_reg, &es, &rs_reg, &rs_key),
        DUMMY_KID,
        &dummy,
    )
    .expect("distinct kid");
    let tokens = set
        .tokens
        .iter()
        .filter(|t| t.alg == SigningAlg::Es256)
        .map(|t| {
            let payload = payload_of(t.token.expose());
            (t.kind, ext.issue(Method::Dummy, t.kind, &payload))
        })
        .collect();
    Fixture { set, dummy, tokens }
}

/// ヘッダを既存の方式の名前と `kid` に書き換え、ペイロードと署名は残す。
fn rewrite_header(token: &str, alg: SigningAlg, kid: &str, kind: TokenKind) -> IssuedToken {
    let (_, rest) = token.split_once('.').expect("header part");
    let header = format!(
        "{{\"alg\":\"{}\",\"kid\":\"{kid}\",\"typ\":\"{}\"}}",
        alg.header_name(),
        kind.typ()
    );
    IssuedToken {
        kind,
        alg,
        token: SecretString::new(format!("{}.{rest}", base64url::encode(header.as_bytes()))),
    }
}

#[test]
fn sign4_dummy_key_is_not_shared_with_existing_methods() {
    let es = RingEs256::new();
    let rs = AwsLcRs256::new();
    let rs_key = accept_rs256_key(&rs).expect("3072 bit modulus");
    let es_reg = registered(ES_KID, SigningAlg::Es256);
    let rs_reg = registered(RS_KID, SigningAlg::Rs256);
    let port = DummyPort::default();
    for kid in ["es-test-key.1", "rs-test-key.1"] {
        let keys = issue_keys(&es_reg, &es, &rs_reg, &rs_key);
        assert!(ExtKeys::new(keys, kid, &port).is_err(), "{kid}");
    }

    let f = fixture();
    let total = 3 * PER_CELL;
    let keys = existing_keys(&f.set.jwks, 1, DUMMY_KID);
    for (alg, own_kid) in [(SigningAlg::Es256, ES_KID), (SigningAlg::Rs256, RS_KID)] {
        for (kid, want) in [
            (DUMMY_KID, Err("unknown_kid")),
            (own_kid, Err("bad_signature")),
        ] {
            let ports = Ports::new();
            let got: Vec<Outcome> = f
                .tokens
                .iter()
                .map(|(kind, token)| {
                    let t = rewrite_header(token.expose(), alg, kid, *kind);
                    let aud = audience(&f.set, t.kind);
                    let now = f.set.issued_at;
                    existing_outcome(&f.set, &t, t.token.expose(), aud, &keys, &ports, now)
                })
                .collect();
            assert!(all_are(&got, total, want), "{alg:?} {kid}");
        }
    }

    let reverse: Vec<Outcome> = f
        .set
        .tokens
        .iter()
        .map(|t| dummy_verify(&f.dummy, t.kind, t.token.expose()).map_err(VerifyRejection::reason))
        .collect();
    assert!(
        all_are(&reverse, 6 * PER_CELL, Err("alg_not_allowed")),
        "existing tokens in dummy verification"
    );
}

#[test]
fn sign5_sign6_registered_methods_reject_the_dummy_method() {
    let f = fixture();
    let keys = existing_keys(&f.set.jwks, 1, DUMMY_KID);
    for alg in SigningAlg::ALL {
        let ports = Ports::new();
        let got: Vec<Outcome> = f
            .tokens
            .iter()
            .map(|(kind, token)| {
                let of = IssuedToken {
                    kind: *kind,
                    alg,
                    token: SecretString::new(token.expose().to_owned()),
                };
                let aud = audience(&f.set, of.kind);
                let now = f.set.issued_at;
                existing_outcome(&f.set, &of, of.token.expose(), aud, &keys, &ports, now)
            })
            .collect();
        assert!(
            all_are(&got, 3 * PER_CELL, Err("alg_not_allowed")),
            "{alg:?}"
        );
        assert_eq!(ports.calls(), (0, 0), "{alg:?} port calls");
    }
}

#[test]
fn sign9_dummy_method_keeps_the_typ_rule() {
    let f = fixture();
    let (mut wrong_typ, mut cross_accepted) = (0, 0);
    for (kind, token) in &f.tokens {
        let want = TYPS.iter().find(|(k, _)| k == kind).expect("kind").1;
        let typ = header_fields(token.expose()).map(|h| h.typ);
        wrong_typ += usize::from(typ.as_deref() != Some(want));
        for (other, _) in TYPS.iter().filter(|(k, _)| k != kind) {
            cross_accepted += usize::from(dummy_verify(&f.dummy, *other, token.expose()).is_ok());
        }
    }
    assert_eq!(f.tokens.len(), 3 * PER_CELL, "tokens");
    assert_eq!((wrong_typ, cross_accepted), (0, 0), "typ, cross kind");
}

/// 陽性対照（誤った足し方 (a)）: ダミーが ES256 の `kid` を使う。ES256 の鍵より前に並ぶと集合から押し出し、
/// 後ろに並ぶと押し出さない（`existing_keys` の先勝ち）。
#[test]
fn sign4_control_shared_kid_changes_existing_verification() {
    let set = issue_provider_tokens(PER_CELL);
    let outcomes = |keys: &VerifyKeySet, alg: SigningAlg| -> Vec<Outcome> {
        let ports = Ports::new();
        set.tokens
            .iter()
            .filter(|t| t.alg == alg)
            .map(|t| {
                let aud = audience(&set, t.kind);
                let token = t.token.expose();
                existing_outcome(&set, t, token, aud, keys, &ports, set.issued_at)
            })
            .collect()
    };
    let before = key_set_from(&set.jwks);
    // JWKS の並びは ES256・RS256 の順なので、ES256 の鍵より前に入るのは先頭だけ。
    for pos in POSITIONS {
        let broken = existing_keys(&set.jwks, pos, ES_KID);
        let es_want = if pos == 0 { 3 * PER_CELL } else { 0 };
        for (alg, want) in [(SigningAlg::Es256, es_want), (SigningAlg::Rs256, 0)] {
            let diff = changed(&outcomes(&before, alg), &outcomes(&broken, alg));
            assert_eq!(diff, want, "{alg:?} {pos}");
        }
    }
}

/// 陽性対照（誤った足し方 (b)）: ヘッダの `alg` から検証の方式を選ぶと、ES256 の登録でダミーと ES256 の両方が通る。
#[test]
fn sign6_control_header_selected_method_accepts_the_dummy() {
    let f = fixture();
    let keys = existing_keys(&f.set.jwks, 1, DUMMY_KID);
    let ports = Ports::new();
    let existing = f
        .set
        .tokens
        .iter()
        .filter(|t| t.alg == SigningAlg::Es256)
        .map(|t| (t.kind, &t.token));
    let dummies = f.tokens.iter().map(|(kind, token)| (*kind, token));
    let (mut dummy_accepted, mut es_accepted) = (0, 0);
    for (kind, token) in dummies.chain(existing) {
        if header_fields(token.expose()).is_some_and(|h| h.alg == DUMMY_ALG) {
            dummy_accepted += usize::from(dummy_verify(&f.dummy, kind, token.expose()).is_ok());
            continue;
        }
        let of = IssuedToken {
            kind,
            alg: SigningAlg::Es256,
            token: SecretString::new(token.expose().to_owned()),
        };
        let aud = audience(&f.set, of.kind);
        let now = f.set.issued_at;
        let got = existing_outcome(&f.set, &of, of.token.expose(), aud, &keys, &ports, now);
        es_accepted += usize::from(got.is_ok());
    }
    assert_eq!(
        (dummy_accepted, es_accepted),
        (3 * PER_CELL, 3 * PER_CELL),
        "dummy, ES256 accepted under ES256 registration"
    );
}
