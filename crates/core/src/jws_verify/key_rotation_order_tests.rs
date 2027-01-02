//! 署名鍵の更新の順序（事前公開 → 検証側の取得 → 切替 → 猶予 → 退役）を部品だけで流す（`SIGN-29`・`SIGN-41`。〔モック〕）。
//!
//! - 保存値だけを正とし、毎回読み戻した有効な鍵で発行する。HTTP・JWKS の文書・DB は通さない。
//! - 時刻は合成の値で、期間の要求値ではない。実時間は待たない。
//! - 通っても `SIGN-29`・`SIGN-41` を満たしたことにはならない（`ACPT-7`）。
//! - 失敗の表示は固定のラベルと件数だけで、トークンと `kid` を出さない（`SECR-23`）。

use fandhe_auth_secret::SecretString;

use super::claim_sets::ACCESS_FILL;
use super::issued_tokens_acceptance_tests::Ports;
use super::reloaded_key_tests::verify_keys;
use super::signature_stage::*;
use super::*;
use crate::db_contract::SigningKeyId;
use crate::dpop::base64url;
use crate::jws_issue::{IssueKey, IssueKeys, issue_for_client};
use crate::rs256_sign::accept_rs256_key;
use crate::signing_key_management::generate::generate_signing_key;
use crate::signing_key_management::lifecycle::{SigningKeyRing, SigningKeyTransitionRejected};
use crate::signing_key_management::published::PublishedKeySet;
use crate::signing_key_management::store::{load_ring, save_ring};
use crate::signing_key_management::test_support::{
    MemoryRingPort, RingSha, TestKeyVault, block_on,
};

const ISS: &str = "https://issuer.example.test";
const AUD: &str = "client-value-a";
/// 合成の開始時刻（ミリ秒）と、トークンの期限の長さ（秒）。
const START_MS: i64 = 1_700_000_000_000;
const LIFETIME_SECS: i64 = 100;
/// 1 回の更新の場面が使う時刻の幅（ミリ秒）。場面どうしを重ねない。
const SCENE_MS: i64 = 1_000_000;

/// 発行したアクセストークン。`Debug` は実装しない。
struct Issued {
    alg: SigningAlg,
    token: SecretString,
    exp_secs: i64,
}

impl Issued {
    fn signed_by(&self, kid: &SigningKeyId) -> bool {
        let head = self.token.expose().split('.').next().unwrap_or_default();
        let want = format!(r#""kid":"{}""#, kid.as_str());
        base64url::decode(head.as_bytes())
            .is_some_and(|h| String::from_utf8_lossy(&h).contains(&want))
    }
}

/// 鍵の保管と保存の口。集まりは持ち回らず、操作のたびに読み戻す。`Debug` は実装しない。
struct Rotation {
    vault: TestKeyVault,
    port: MemoryRingPort,
}

impl Rotation {
    /// 方式ごとに有効な鍵が 1 本ある状態。
    fn new() -> Self {
        let rotation = Self {
            vault: TestKeyVault::default(),
            port: MemoryRingPort::default(),
        };
        for alg in SigningAlg::ALL {
            let kid = rotation.publish(alg, START_MS - 2);
            rotation.switch(&kid, START_MS - 1);
        }
        rotation
    }

    fn load(&self) -> SigningKeyRing {
        block_on(load_ring(&self.port, &RingSha)).expect("load")
    }

    fn update(
        &self,
        step: impl FnOnce(&SigningKeyRing) -> Result<SigningKeyRing, SigningKeyTransitionRejected>,
    ) {
        let before = self.load();
        let after = step(&before).expect("transition");
        block_on(save_ring(&self.port, &before, &after)).expect("save");
    }

    /// 鍵を生成して事前公開する。
    fn publish(&self, alg: SigningAlg, now_ms: i64) -> SigningKeyId {
        let key = generate_signing_key(alg, &self.vault, &RingSha).expect("generate");
        self.update(|ring| ring.publish(&key, now_ms));
        key.registration().kid().clone()
    }

    fn switch(&self, kid: &SigningKeyId, now_ms: i64) {
        self.update(|ring| ring.switch(kid, now_ms));
    }

    fn retire(&self, kid: &SigningKeyId, now_ms: i64) {
        self.update(|ring| ring.retire(kid, now_ms));
    }

    fn active_kid(&self, alg: SigningAlg) -> SigningKeyId {
        self.load().active(alg).expect("active").kid().clone()
    }

    /// 検証側が今取得すると得る鍵の集合。
    fn fetch(&self) -> VerifyKeySet {
        verify_keys(&PublishedKeySet::from_ring(&self.load()))
    }

    fn is_published(&self, kid: &SigningKeyId) -> bool {
        PublishedKeySet::from_ring(&self.load())
            .keys()
            .iter()
            .any(|k| k.kid() == kid)
    }

    /// `kid` の鍵の署名の口が呼ばれた回数。
    fn sign_calls(&self, kid: &SigningKeyId) -> usize {
        let ring = self.load();
        let entry = ring.entry(kid).expect("entry");
        match entry.public_key().alg() {
            SigningAlg::Es256 => {
                let port = self.vault.es_signer(entry.key_ref()).expect("es ref");
                port.calls.get()
            }
            SigningAlg::Rs256 => {
                let port = self.vault.rs_signer(entry.key_ref()).expect("rs ref");
                port.calls.get()
            }
        }
    }

    /// 読み戻した有効な鍵で、`alg` のアクセストークンを発行する。
    fn issue(&self, alg: SigningAlg, now_ms: i64) -> Issued {
        let ring = self.load();
        let active = |alg| {
            let key = ring.active(alg).expect("active");
            (key, ring.entry(key.kid()).expect("entry").key_ref())
        };
        let (es, es_ref) = active(SigningAlg::Es256);
        let (rs, rs_ref) = active(SigningAlg::Rs256);
        let es_port = self.vault.es_signer(es_ref).expect("es ref");
        let rs_port = self.vault.rs_signer(rs_ref).expect("rs ref");
        let rs_key = accept_rs256_key(&*rs_port).expect("modulus");
        let keys = IssueKeys::new(
            IssueKey::es256(es, &*es_port).expect("es"),
            IssueKey::rs256(rs, &rs_key).expect("rs"),
        )
        .expect("keys");
        let exp_secs = now_ms / 1000 + LIFETIME_SECS;
        let payload = format!(r#"{{"iss":"{ISS}","aud":"{AUD}","exp":{exp_secs}{ACCESS_FILL}}}"#);
        let token = issue_for_client(TokenKind::Access, Some(alg), &keys, payload.as_bytes())
            .expect("issue");
        Issued {
            alg,
            token,
            exp_secs,
        }
    }
}

/// 署名の段とクレームの段を通し、拒否は理由のラベルで返す。
/// 期限まで見るのは、正しい退役と早すぎる退役を分けるため。
fn verify<const N: usize>(
    tokens: [&Issued; N],
    keys: &VerifyKeySet,
    now_ms: i64,
) -> [Result<(), &'static str>; N] {
    let ports = Ports::new();
    tokens.map(|t| {
        let config = VerifierConfig::new(
            VerifyIssuer::new(ISS).expect("iss"),
            VerifyAudience::new(AUD).expect("aud"),
            TokenKind::Access,
            t.alg,
        );
        config
            .allowlist()
            .verify_compact(t.token.expose(), keys, &ports.verify_ports())
            .and_then(|checked| config.check_claims(checked, now_ms))
            .map(|_| ())
            .map_err(|e| e.reason())
    })
}

fn other_alg(alg: SigningAlg) -> SigningAlg {
    match alg {
        SigningAlg::Es256 => SigningAlg::Rs256,
        SigningAlg::Rs256 => SigningAlg::Es256,
    }
}

/// `alg` の鍵を正しい順序で 1 回更新する。`t` は場面の開始時刻（ミリ秒）。
fn rotate_in_order(rotation: &Rotation, alg: SigningAlg, t: i64) {
    let other = other_alg(alg);
    let k1 = rotation.active_kid(alg);
    let other_kid = rotation.active_kid(other);

    // 1: 更新の前。
    let first = rotation.issue(alg, t);
    let other_first = rotation.issue(other, t);
    let cache = rotation.fetch();
    let got = verify([&first, &other_first], &cache, t + 1_000);
    assert_eq!(got, [Ok(()); 2], "before rotation: {alg:?}");

    // 2: 事前公開。署名は K1 のまま。
    let k2 = rotation.publish(alg, t + 10_000);
    assert!(rotation.is_published(&k2), "standby is published");
    assert!(rotation.active_kid(alg) == k1, "active after publish");
    let last = rotation.issue(alg, t + 12_000);
    assert!(last.signed_by(&k1), "signer after publish");
    assert_eq!(rotation.sign_calls(&k2), 0, "standby sign calls");
    for (keys, label) in [(&cache, "cached"), (&rotation.fetch(), "latest")] {
        let got = verify([&last, &other_first], keys, t + 13_000);
        assert_eq!(got, [Ok(()); 2], "after publish: {alg:?} {label}");
    }

    // 3: 検証側が取り直す。
    let fetched = rotation.fetch();
    let got = verify([&first, &last, &other_first], &fetched, t + 20_000);
    assert_eq!(got, [Ok(()); 3], "after fetch: {alg:?}");

    // 4: 切替。切替の前に取った集合でも通る。
    let k1_calls = rotation.sign_calls(&k1);
    rotation.switch(&k2, t + 30_000);
    let new = rotation.issue(alg, t + 31_000);
    let other_new = rotation.issue(other, t + 31_000);
    assert!(new.signed_by(&k2), "signer after switch");
    assert_eq!(rotation.sign_calls(&k1), k1_calls, "old key sign calls");
    for (keys, label) in [(&fetched, "cached"), (&rotation.fetch(), "latest")] {
        let got = verify([&last, &new, &other_new], keys, t + 32_000);
        assert_eq!(got, [Ok(()); 3], "after switch: {alg:?} {label}");
    }

    // 5: 猶予の間。K1 の最後のトークンの期限の直前。
    let expired_at = last.exp_secs * 1000;
    let got = verify([&last, &new, &other_new], &rotation.fetch(), expired_at - 1);
    assert_eq!(got, [Ok(()); 3], "grace: {alg:?}");

    // 6: K1 の期限が全て切れた後に退役。
    let before_retire = rotation.fetch();
    rotation.retire(&k1, expired_at);
    assert!(!rotation.is_published(&k1), "retired is not published");
    let after_retire = rotation.fetch();
    let got = verify([&first, &last], &before_retire, expired_at);
    assert_eq!(got, [Err("expired"); 2], "old set: {alg:?}");
    let got = verify([&first, &last], &after_retire, expired_at);
    assert_eq!(got, [Err("unknown_kid"); 2], "new set: {alg:?}");
    let latest = rotation.issue(alg, expired_at);
    let other_latest = rotation.issue(other, expired_at);
    assert!(latest.signed_by(&k2), "signer after retire");
    for (keys, label) in [(&before_retire, "cached"), (&after_retire, "latest")] {
        let got = verify([&latest, &other_latest], keys, expired_at + 1_000);
        assert_eq!(got, [Ok(()); 2], "after retire: {alg:?} {label}");
    }
    assert!(
        rotation.active_kid(other) == other_kid,
        "other algorithm's active key"
    );
}

#[test]
fn sign29_rotation_in_order_has_no_verification_failures() {
    let rotation = Rotation::new();
    rotate_in_order(&rotation, SigningAlg::Es256, START_MS);
    rotate_in_order(&rotation, SigningAlg::Rs256, START_MS + SCENE_MS);
}

/// 対照: 取得を待たない切替と、早すぎる退役は、検証の失敗として現れる。
#[test]
fn sign29_control_skipped_fetch_and_early_retirement_are_detected() {
    let rotation = Rotation::new();
    for (alg, t) in [
        (SigningAlg::Es256, START_MS),
        (SigningAlg::Rs256, START_MS + SCENE_MS),
    ] {
        let k1 = rotation.active_kid(alg);
        let old = rotation.issue(alg, t);
        let other = rotation.issue(other_alg(alg), t);
        let stale = rotation.fetch();
        let k2 = rotation.publish(alg, t + 10_000);
        rotation.switch(&k2, t + 20_000);
        let new = rotation.issue(alg, t + 21_000);

        let got = verify([&old, &new, &other], &stale, t + 22_000);
        assert_eq!(
            got,
            [Ok(()), Err("unknown_kid"), Ok(())],
            "no fetch: {alg:?}"
        );

        // 部品は今は猶予を検査しないので作れる。TASK-360・TASK-361 が検査を足すときは作り方を直す。
        let before_retire = rotation.fetch();
        rotation.retire(&k1, t + 30_000);
        let got = verify([&old, &new, &other], &rotation.fetch(), t + 31_000);
        assert_eq!(
            got,
            [Err("unknown_kid"), Ok(()), Ok(())],
            "early retirement: {alg:?}"
        );
        let got = verify([&old, &new, &other], &before_retire, t + 31_000);
        assert_eq!(got, [Ok(()); 3], "before early retirement: {alg:?}");
    }
}
