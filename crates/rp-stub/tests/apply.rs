//! TASK-380 (2/4): 失効の適用の模擬が、push と pull を通して `jti` ごとに 1 回だけ適用することの確認（RVPG-8）。
//! 鍵は実行時に生成し、コミットしない。値は予約 TLD `.test` の仮の値。失敗の表示に `jti`・トークンを出さない。

use std::collections::{HashSet, VecDeque};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use fandhe_auth_rp_stub::apply::{
    AppliedRevocation, ApplyOutcome, NoticePath, RevocationApplier, duplicate_applications,
};
use fandhe_auth_rp_stub::assertion::{
    AssertionRequest, AssertionSigningKey, AssertionTarget, RpAssertionCaller,
};
use fandhe_auth_rp_stub::config::{RpStubConfig, StubValue};
use fandhe_auth_rp_stub::fault::{CallWindow, FaultRule, Refusal, RpFaultConfig, RpFaultInjector};
use fandhe_auth_rp_stub::feed::{ChangeFeedFetcher, ChangeFeedPort, FeedResponse, FetchError};
use fandhe_auth_rp_stub::logout::{LogoutExpectations, LogoutTokenReceiver};
use fandhe_auth_rp_stub::presentation::VerificationKey;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use serde_json::{Value, json};

const ISS: &str = "https://auth.example.test";
const CLIENT_ID: &str = "rp-client.test";
const EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";
const MIN: u64 = 5;
const T0: u64 = 1_000;

fn config() -> RpStubConfig {
    RpStubConfig {
        client_id: StubValue::test(CLIENT_ID.to_owned()),
        public_host: StubValue::test("rp.example.test".to_owned()),
        jwks_uri: StubValue::test("https://rp.example.test/jwks".to_owned()),
        logout_receiver_uri: StubValue::test("https://rp.example.test/logout".to_owned()),
        jwks_max_age: StubValue::test(Duration::from_secs(1)),
        jwks_fetch_min_interval: StubValue::test(Duration::from_secs(2)),
        jwks_cache_max: StubValue::test(Duration::from_secs(3)),
        jwks_stale_max: StubValue::test(Duration::from_secs(6)),
        assertion_max_lifetime: StubValue::test(Duration::from_secs(300)),
        feed_fetch_min_interval: StubValue::test(Duration::from_secs(MIN)),
        heartbeat_loss_threshold: StubValue::test(Duration::from_secs(10)),
    }
}

fn new_key() -> EcdsaKeyPair {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap()
}

/// `now` に署名し直した通知。再送は同じ `jti` で `iat`・`exp` だけが変わる。
fn logout_token(key: &EcdsaKeyPair, jti: &str, now: u64) -> String {
    let header = json!({"alg": "ES256", "typ": "logout+jwt", "kid": "k1"});
    let claims = json!({
        "iss": ISS, "sub": "user-1", "aud": CLIENT_ID, "iat": now, "exp": now + 60,
        "jti": jti, "sid": format!("sid-of-{jti}"), "events": {EVENT: {}}
    });
    let enc = |v: &Value| URL_SAFE_NO_PAD.encode(serde_json::to_vec(v).unwrap());
    let input = format!("{}.{}", enc(&header), enc(&claims));
    let sig = key.sign(&SystemRandom::new(), input.as_bytes()).unwrap();
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
}

fn receiver(key: &EcdsaKeyPair) -> LogoutTokenReceiver {
    LogoutTokenReceiver::new(
        vec![VerificationKey::es256("k1", key.public_key().as_ref())],
        LogoutExpectations {
            issuer: ISS.to_owned(),
            audience: CLIENT_ID.to_owned(),
        },
    )
}

/// 決めた応答を順に返す偽の口。
struct FakePort(VecDeque<FeedResponse>);

impl ChangeFeedPort for FakePort {
    fn fetch(&mut self, _request: &AssertionRequest) -> FeedResponse {
        self.0.pop_front().expect("unexpected fetch")
    }
}

fn session_item(jti: &str) -> Value {
    json!({"jti": jti, "sid": format!("sid-of-{jti}")})
}

fn page(items: Vec<Value>) -> FeedResponse {
    FeedResponse::Items {
        items,
        next_cursor: None,
    }
}

/// push と pull の両方を持つ RP 側。時刻は呼ぶたびに取得間隔の下限より先へ進める。
struct Rp {
    key: EcdsaKeyPair,
    receiver: LogoutTokenReceiver,
    fetcher: ChangeFeedFetcher,
    caller: RpAssertionCaller,
    applier: RevocationApplier,
    now: u64,
    fetches: u32,
}

impl Rp {
    fn new() -> Self {
        let key = new_key();
        let receiver = receiver(&key);
        let target = AssertionTarget {
            issuer: ISS.to_owned(),
        };
        let signing = AssertionSigningKey::generate("k1").unwrap();
        Self {
            key,
            receiver,
            fetcher: ChangeFeedFetcher::new(&config()),
            caller: RpAssertionCaller::new(&config(), target, signing),
            applier: RevocationApplier::new(),
            now: T0,
            fetches: 0,
        }
    }

    fn push(&mut self, jti: &str) -> ApplyOutcome {
        self.now += 1;
        let token = logout_token(&self.key, jti, self.now);
        let receipt = self.receiver.receive(&token, self.now).unwrap();
        self.applier.apply_push(&receipt)
    }

    fn pull(&mut self, response: FeedResponse) -> Result<(), FetchError> {
        self.now += MIN;
        self.fetches += 1;
        self.applier
            .fetch_and_apply(
                &mut self.fetcher,
                &self.caller,
                &mut FakePort(VecDeque::from([response])),
                &format!("assertion-{}", self.fetches),
                self.now,
            )
            .map(|_| ())
    }

    fn paths(&self) -> Vec<NoticePath> {
        self.applier.log().iter().map(|a| a.path).collect()
    }
}

/// RVPG-8・RVPG-28: 同じ `jti` の push の再送は、受信を全て記録し、適用は 1 回。
/// 応答が届かなかった後の再送を作り分けてはいない（docs/stubs/rp-stub.md §3.7）。
#[test]
fn resent_push_is_applied_once() {
    let mut rp = Rp::new();
    assert_eq!(rp.push("j1"), ApplyOutcome::Applied);
    for _ in 0..4 {
        assert_eq!(rp.push("j1"), ApplyOutcome::AlreadyApplied);
    }
    assert_eq!(rp.receiver.received().len(), 5);
    assert_eq!(rp.paths(), vec![NoticePath::Push]);
}

/// RVPG-8・RVPG-38: 同じ応答の中の重複も、別の取得の重複も適用は 1 回。
#[test]
fn repeated_pull_is_applied_once() {
    let mut rp = Rp::new();
    rp.pull(page(vec![session_item("j1"), session_item("j1")]))
        .unwrap();
    rp.pull(page(vec![session_item("j1")])).unwrap();
    assert_eq!(rp.fetcher.entries().len(), 3);
    assert_eq!(rp.paths(), vec![NoticePath::Pull]);
}

/// RVPG-8: push の後の pull は適用しない。
#[test]
fn pull_after_push_is_not_applied_again() {
    let mut rp = Rp::new();
    rp.push("j1");
    rp.pull(page(vec![session_item("j1")])).unwrap();
    assert_eq!(rp.paths(), vec![NoticePath::Push]);
}

/// RVPG-8: pull の後の push は適用しない。
#[test]
fn push_after_pull_is_not_applied_again() {
    let mut rp = Rp::new();
    rp.pull(page(vec![session_item("j1")])).unwrap();
    assert_eq!(rp.push("j1"), ApplyOutcome::AlreadyApplied);
    assert_eq!(rp.paths(), vec![NoticePath::Pull]);
}

/// RVPG-8: 重複を混ぜて push・pull で送っても、取りこぼしも二重の適用も無い。
#[test]
fn mixed_notices_apply_each_jti_exactly_once() {
    let mut rp = Rp::new();
    rp.push("j1");
    rp.push("j2");
    rp.pull(page(vec![session_item("j2"), session_item("j3")]))
        .unwrap();
    rp.push("j3");
    rp.push("j4");
    rp.pull(page(vec![session_item("j5"), session_item("j1")]))
        .unwrap();
    rp.push("j4");
    let applied: HashSet<&str> = rp.applier.log().iter().map(|a| a.jti.as_str()).collect();
    assert!(applied == HashSet::from(["j1", "j2", "j3", "j4", "j5"]));
    assert_eq!(rp.applier.log().len(), 5);
    assert_eq!(duplicate_applications(rp.applier.log()), 0);
}

/// 検証で拒否した偽の通知は冪等キーを登録せず、後の正しい通知を握りつぶさない。
#[test]
fn rejected_forgery_does_not_register_the_key() {
    let mut rp = Rp::new();
    let forged = logout_token(&new_key(), "j1", T0);
    assert!(rp.receiver.receive(&forged, T0).is_err());
    assert!(rp.applier.log().is_empty());
    assert_eq!(rp.push("j1"), ApplyOutcome::Applied);
}

/// RVPG-28: 拒否を注入した間は適用せず、再送で 1 回適用する。
#[test]
fn refused_delivery_is_applied_on_resend() {
    let mut rp = Rp::new();
    let mut faults = RpFaultConfig::baseline();
    faults.logout.push(FaultRule {
        calls: CallWindow {
            first: 1,
            last: Some(1),
        },
        delay: None,
        refusal: Some(Refusal::Unreachable),
    });
    let mut injector = RpFaultInjector::new(faults, |_: Duration| {});
    let first = logout_token(&rp.key, "j1", T0);
    assert!(
        injector
            .receive_logout(&mut rp.receiver, &first, T0)
            .is_err()
    );
    assert!(rp.applier.log().is_empty());
    let resent = logout_token(&rp.key, "j1", T0 + 1);
    let receipt = injector
        .receive_logout(&mut rp.receiver, &resent, T0 + 1)
        .unwrap()
        .unwrap();
    assert_eq!(rp.applier.apply_push(&receipt), ApplyOutcome::Applied);
    assert_eq!(rp.applier.log().len(), 1);
}

/// 失敗した取得はログもキーも変えず、後の正しい取得で適用する。
#[test]
fn failed_fetch_leaves_log_and_keys_unchanged() {
    let mut rp = Rp::new();
    assert_eq!(
        rp.pull(FeedResponse::Rejected { status: 401 }),
        Err(FetchError::Rejected { status: 401 })
    );
    assert_eq!(
        rp.pull(page(vec![session_item("j1"), json!("broken")])),
        Err(FetchError::Malformed)
    );
    assert!(rp.applier.log().is_empty());
    rp.pull(page(vec![session_item("j1")])).unwrap();
    assert_eq!(rp.paths(), vec![NoticePath::Pull]);
}

/// RVPG-41: 本人単位の項目は `jti` を持っても適用の対象外で、キーも登録しない。
#[test]
fn principal_entry_is_not_applied() {
    let mut rp = Rp::new();
    rp.pull(page(vec![json!({"jti": "j1", "sub": "user-1"})]))
        .unwrap();
    assert!(rp.applier.log().is_empty());
    assert_eq!(rp.push("j1"), ApplyOutcome::Applied);
}

/// 二重の適用を持つログは件数として数える。
#[test]
fn duplicate_applications_counts_repeats() {
    let entry = |path| AppliedRevocation {
        jti: "j1".to_owned(),
        path,
    };
    let log = [entry(NoticePath::Push), entry(NoticePath::Pull)];
    assert_eq!(duplicate_applications(&log), 1);
}

/// RVPG-8: `default` は冪等のまま。対照だけが同じ `jti` を毎回適用する。
#[test]
fn only_control_applies_same_jti_again() {
    let mut rp = Rp::new();
    rp.applier = RevocationApplier::default();
    rp.push("j1");
    assert_eq!(rp.push("j1"), ApplyOutcome::AlreadyApplied);

    let mut rp = Rp::new();
    rp.applier = RevocationApplier::without_idempotency_key();
    rp.push("j1");
    assert_eq!(rp.push("j1"), ApplyOutcome::Applied);
    assert_eq!(rp.applier.log().len(), 2);
}

/// SECR-23〜27: `Debug` に `jti` の値が出ない。
#[test]
fn debug_output_does_not_contain_jti() {
    let mut rp = Rp::new();
    rp.push("jti-marker-1");
    let all = format!("{:?} {:?}", rp.applier, rp.applier.log());
    assert!(!all.contains("jti-marker-1"));
}
