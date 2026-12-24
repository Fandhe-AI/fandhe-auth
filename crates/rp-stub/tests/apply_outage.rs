//! TASK-380 (3/4・4/4): 分断の 3 場面で、再送・push・pull が重なっても、失効の取りこぼしと同じ `jti` の
//! 重複の適用が無いことを数える（RVPG-8・RVPG-28）。
//! 冪等キーを使わない対照を同じ条件で流し、重複の適用が数えられることも確かめる。
//!
//! 〔モック〕。時刻は 1 秒刻みの論理時刻で、実際には待たない。送信器・outbox・フィードの口は試験側の模擬。
//! この合格は RVPG-8 の確定の範囲を広げない（ACPT-7・A-2026-10-28-9）。
//! 周期・間隔・読み直しの幅は試験用の仮の値で、要件の値ではない（A-2026-10-28-1）。
//! 鍵は実行時に生成し、失敗の表示に `jti`・トークンを出さない。実物との差は `docs/stubs/rp-stub.md`。

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use fandhe_auth_rp_stub::apply::{NoticePath, RevocationApplier, duplicate_applications};
use fandhe_auth_rp_stub::assertion::{
    AssertionRequest, AssertionSigningKey, AssertionTarget, RpAssertionCaller,
};
use fandhe_auth_rp_stub::config::{RpStubConfig, StubValue};
use fandhe_auth_rp_stub::fault::{CallWindow, FaultRule, Refusal, RpFaultConfig, RpFaultInjector};
use fandhe_auth_rp_stub::feed::{ChangeFeedFetcher, ChangeFeedPort, FeedResponse};
use fandhe_auth_rp_stub::logout::{LogoutExpectations, LogoutTokenReceiver};
use fandhe_auth_rp_stub::presentation::VerificationKey;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use serde_json::{Value, json};

const ISS: &str = "https://auth.example.test";
const CLIENT_ID: &str = "rp-client.test";
const EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";
const T0: u64 = 1_000;

/// 1 場面の試行の回数と、1 試行の失効の件数（RVPG-8）。
const TRIALS: u64 = 20;
const NOTICES: u64 = 50;
/// 停止を解いた後の観察の窓（RVPG-28）。
const WINDOW_SECS: u64 = 45;
/// 以下は試験用の仮の値。pull の周期は取得間隔の下限と同じにする。
const PULL_PERIOD_SECS: u64 = 5;
/// 再送は固定の間隔で、窓の中では打ち切らない（RVPG-30）。
const RESEND_SECS: u64 = 7;
/// フィードの口がカーソルの手前から読み直す件数。pull の重複を作る（RVPG-42）。
const REREAD_ITEMS: usize = 3;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stopped {
    Rp,
    Sender,
}

#[derive(Clone, Copy)]
struct Scene {
    stopped: Stopped,
    secs: u64,
}

/// 送信 outbox の 1 行の模擬。`jti` は失効の時に 1 回だけ決め、push とフィードが同じ値を使う。
struct Notice {
    jti: String,
    next_send_at: u64,
    delivered: bool,
    /// 最初の受理の応答を送信器が受け取れない（受理後の再送を作る）。
    lose_first_ack: bool,
}

/// 変更のフィードの口の模擬。カーソルは読み終えた件数。
struct FeedPort {
    items: Vec<Value>,
}

impl ChangeFeedPort for FeedPort {
    fn fetch(&mut self, request: &AssertionRequest) -> FeedResponse {
        let read: usize = request
            .param("cursor")
            .map_or(0, |c| c.parse().expect("cursor is not a count"));
        let from = read.saturating_sub(REREAD_ITEMS);
        FeedResponse::Items {
            items: self.items[from..].to_vec(),
            next_cursor: Some(self.items.len().to_string()),
        }
    }
}

/// 件数だけの集計。
#[derive(Debug, Default)]
struct Tally {
    expected: usize,
    missing: usize,
    unexpected: usize,
    duplicates: usize,
    delivered_once_or_less: usize,
    refused: usize,
    sent_while_stopped: usize,
    by_push: usize,
    by_pull: usize,
    /// 受け口が同じ `jti` を 2 回目以降に受けた件数（受理後の再送）。
    resent: usize,
    /// 取得側が同じ `jti` を 2 回目以降に取り込んだ件数（pull の読み直し）。
    reread: usize,
    /// 打ち切りまでに push が 1 回も受け口へ届かなかった件数。
    not_pushed: usize,
    /// 受信の件数と取り込みの件数の和（適用ログからは作らない）。
    deliveries: usize,
    /// push と pull の両方で届いた `jti` の件数。
    crossed: usize,
}

impl Tally {
    fn add(&mut self, other: &Tally) {
        self.expected += other.expected;
        self.missing += other.missing;
        self.unexpected += other.unexpected;
        self.duplicates += other.duplicates;
        self.delivered_once_or_less += other.delivered_once_or_less;
        self.refused += other.refused;
        self.sent_while_stopped += other.sent_while_stopped;
        self.by_push += other.by_push;
        self.by_pull += other.by_pull;
        self.resent += other.resent;
        self.reread += other.reread;
        self.not_pushed += other.not_pushed;
        self.deliveries += other.deliveries;
        self.crossed += other.crossed;
    }
}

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
        feed_fetch_min_interval: StubValue::test(Duration::from_secs(PULL_PERIOD_SECS)),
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

/// 停止中の RP。失効の通知を全て拒否する。
fn rp_down() -> RpFaultConfig {
    let mut faults = RpFaultConfig::baseline();
    faults.logout.push(FaultRule {
        calls: CallWindow {
            first: 1,
            last: None,
        },
        delay: None,
        refusal: Some(Refusal::Unreachable),
    });
    faults
}

/// 1 試行。決めた時刻で必ず終え、その時点で適用されていない失効を取りこぼしに数える。
/// 受け口と適用側は停止の前後で同じもの（冪等キーが残る受け手の模擬）。
fn run_trial(
    key: &EcdsaKeyPair,
    scene: Scene,
    trial: u64,
    window_secs: u64,
    mut applier: RevocationApplier,
) -> Tally {
    let mut receiver = receiver(key);
    let target = AssertionTarget {
        issuer: ISS.to_owned(),
    };
    let signing = AssertionSigningKey::generate("k1").unwrap();
    let caller = RpAssertionCaller::new(&config(), target, signing);
    let mut fetcher = ChangeFeedFetcher::new(&config());
    let faults = match scene.stopped {
        Stopped::Rp => rp_down(),
        Stopped::Sender => RpFaultConfig::baseline(),
    };
    let mut injector = RpFaultInjector::new(faults, |_: Duration| {});
    let mut feed = FeedPort { items: Vec::new() };
    let mut outbox: Vec<Notice> = Vec::new();
    let mut tally = Tally::default();

    // 失効は全て停止の間に起きる。
    let schedule: Vec<u64> = (0..NOTICES)
        .map(|i| T0 + (i * scene.secs / NOTICES + trial) % scene.secs)
        .collect();
    let resume_at = T0 + scene.secs;

    for now in T0..resume_at + window_secs {
        let stopped = now < resume_at;
        if now == resume_at && scene.stopped == Stopped::Rp {
            injector.set_faults(RpFaultConfig::baseline());
        }
        for (i, &at) in (0..NOTICES).zip(&schedule) {
            if at != now {
                continue;
            }
            let jti = format!("j-{trial}-{i}");
            feed.items
                .push(json!({"jti": jti, "sid": format!("sid-of-{jti}")}));
            outbox.push(Notice {
                jti,
                next_send_at: now,
                delivered: false,
                lose_first_ack: (i + trial).is_multiple_of(2),
            });
        }

        let sender_up = !(scene.stopped == Stopped::Sender && stopped);
        let rp_up = !(scene.stopped == Stopped::Rp && stopped);
        let mut push = |applier: &mut RevocationApplier, outbox: &mut Vec<Notice>| {
            if !sender_up {
                return;
            }
            for notice in outbox
                .iter_mut()
                .filter(|n| !n.delivered && n.next_send_at <= now)
            {
                let token = logout_token(key, &notice.jti, now);
                notice.next_send_at = now + RESEND_SECS;
                match injector.receive_logout(&mut receiver, &token, now) {
                    Err(_) => tally.refused += 1,
                    Ok(received) => {
                        let receipt = received.expect("receiver rejected a valid notice");
                        applier.apply_push(&receipt);
                        // 応答が届かなかった分は未配達のまま残り、再送する。
                        notice.delivered = !std::mem::take(&mut notice.lose_first_ack);
                    }
                }
            }
        };
        let mut pull = |applier: &mut RevocationApplier, feed: &mut FeedPort| {
            if !rp_up || !(now + trial).is_multiple_of(PULL_PERIOD_SECS) {
                return;
            }
            applier
                .fetch_and_apply(
                    &mut fetcher,
                    &caller,
                    feed,
                    &format!("assertion-{trial}-{now}"),
                    now,
                )
                .expect("feed fetch failed");
        };
        // 同じ秒の順は試行ごとに入れ替え、push が先・pull が先の両方を作る。
        if trial.is_multiple_of(2) {
            push(&mut applier, &mut outbox);
            pull(&mut applier, &mut feed);
        } else {
            pull(&mut applier, &mut feed);
            push(&mut applier, &mut outbox);
        }
    }

    // 期待する集合は発行した側から作り、受信の記録からは作らない。
    let expected: HashSet<&str> = outbox.iter().map(|n| n.jti.as_str()).collect();
    let applied: HashSet<&str> = applier.log().iter().map(|a| a.jti.as_str()).collect();
    let mut deliveries: HashMap<&str, usize> = HashMap::new();
    let pushed = receiver.received().iter().map(|r| r.jti.as_str());
    let pulled = fetcher.entries().iter().filter_map(|e| e.jti.as_deref());
    for jti in pushed.chain(pulled) {
        *deliveries.entry(jti).or_default() += 1;
    }
    tally.expected = expected.len();
    tally.missing = expected.difference(&applied).count();
    tally.unexpected = applied.difference(&expected).count();
    tally.duplicates = duplicate_applications(applier.log());
    tally.delivered_once_or_less = expected
        .iter()
        .filter(|&&jti| deliveries.get(jti).copied().unwrap_or(0) < 2)
        .count();
    tally.resent = receiver.received().iter().filter(|r| r.duplicate).count();
    tally.reread = fetcher.entries().iter().filter(|e| e.duplicate).count();
    let received: HashSet<&str> = receiver.received().iter().map(|r| r.jti.as_str()).collect();
    tally.not_pushed = expected.difference(&received).count();
    tally.deliveries = receiver.received().len() + fetcher.entries().len();
    let fetched: HashSet<&str> = fetcher
        .entries()
        .iter()
        .filter_map(|e| e.jti.as_deref())
        .collect();
    tally.crossed = received.intersection(&fetched).count();
    tally.sent_while_stopped = injector
        .log()
        .records()
        .iter()
        .filter(|r| r.at < resume_at)
        .count();
    let by = |path| applier.log().iter().filter(|a| a.path == path).count();
    tally.by_push = by(NoticePath::Push);
    tally.by_pull = by(NoticePath::Pull);
    tally
}

/// 20 試行を流して合計し、3 場面に共通の期待を確かめる。
fn run_scene(scene: Scene) -> Tally {
    let key = new_key();
    let mut total = Tally::default();
    for trial in 0..TRIALS {
        let applier = RevocationApplier::new();
        total.add(&run_trial(&key, scene, trial, WINDOW_SECS, applier));
    }
    assert_eq!(total.expected, 1_000, "{total:?}");
    assert_eq!(total.missing, 0, "{total:?}");
    assert_eq!(total.unexpected, 0, "{total:?}");
    assert_eq!(total.duplicates, 0, "{total:?}");
    // 全件が 2 回以上届いている（重複が起きないまま合格しないことの確認）。
    assert_eq!(total.delivered_once_or_less, 0, "{total:?}");
    // 合算では push と pull の 1 回ずつでも満たせるため、重複を作る経路ごとにも確かめる（RVPG-8）。
    assert!(total.resent > 0, "{total:?}");
    assert!(total.reread > 0, "{total:?}");
    total
}

/// 同じ場面・同じ件数を冪等キーを使わない適用側で流し、届いた余分が重複として数えられることを確かめる。
fn run_control(scene: Scene) {
    let key = new_key();
    let mut total = Tally::default();
    for trial in 0..TRIALS {
        let applier = RevocationApplier::without_idempotency_key();
        total.add(&run_trial(&key, scene, trial, WINDOW_SECS, applier));
    }
    assert_eq!(total.expected, 1_000, "{total:?}");
    assert_eq!(total.missing, 0, "{total:?}");
    assert_eq!(total.unexpected, 0, "{total:?}");
    assert!(total.duplicates > 0, "{total:?}");
    assert_eq!(
        total.duplicates,
        total.deliveries - total.expected,
        "{total:?}"
    );
    // 重複の 3 つの原因（受理後の再送・pull の読み直し・経路またぎ）がどれも数えられる。
    assert!(
        total.resent > 0 && total.reread > 0 && total.crossed > 0,
        "{total:?}"
    );
    assert_eq!(
        total.duplicates,
        total.resent + total.reread + total.crossed,
        "{total:?}"
    );
}

fn assert_rp_outage(secs: u64) {
    let total = run_scene(Scene {
        stopped: Stopped::Rp,
        secs,
    });
    assert!(total.refused > 0, "{total:?}");
    assert!(total.by_push > 0 && total.by_pull > 0, "{total:?}");
}

/// RVPG-8・RVPG-28: RP の停止 30 秒。
#[test]
fn rp_stopped_30s_loses_and_repeats_nothing() {
    assert_rp_outage(30);
}

/// RVPG-8・RVPG-28: RP の停止 120 秒。
#[test]
fn rp_stopped_120s_loses_and_repeats_nothing() {
    assert_rp_outage(120);
}

/// RVPG-8・RVPG-28: 送信の停止 60 秒。pull は続き、再開後に溜まった分を送る。
#[test]
fn sender_stopped_60s_loses_and_repeats_nothing() {
    let total = run_scene(Scene {
        stopped: Stopped::Sender,
        secs: 60,
    });
    assert_eq!(total.sent_while_stopped, 0, "{total:?}");
    assert_eq!(total.refused, 0, "{total:?}");
    assert!(total.by_pull > 0, "{total:?}");
    // 停止中の分は先に pull で適用されるため、再開後の push は受信の記録で確かめる。
    assert_eq!(total.not_pushed, 0, "{total:?}");
}

/// RVPG-8: 回復の前に打ち切れば、取りこぼしとして数える（数え方の検出力）。
#[test]
fn missing_is_counted_when_not_recovered() {
    let scene = Scene {
        stopped: Stopped::Rp,
        secs: 30,
    };
    let tally = run_trial(&new_key(), scene, 0, 0, RevocationApplier::new());
    assert_eq!(tally.expected, 50, "{tally:?}");
    assert_eq!(tally.missing, 50, "{tally:?}");
}

/// RVPG-8: 対照（RP の停止 30 秒）。
#[test]
fn control_without_key_repeats_when_rp_stopped_30s() {
    run_control(Scene {
        stopped: Stopped::Rp,
        secs: 30,
    });
}

/// RVPG-8: 対照（RP の停止 120 秒）。
#[test]
fn control_without_key_repeats_when_rp_stopped_120s() {
    run_control(Scene {
        stopped: Stopped::Rp,
        secs: 120,
    });
}

/// RVPG-8: 対照（送信の停止 60 秒）。
#[test]
fn control_without_key_repeats_when_sender_stopped_60s() {
    run_control(Scene {
        stopped: Stopped::Sender,
        secs: 60,
    });
}
