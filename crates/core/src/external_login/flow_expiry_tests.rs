//! 進行中の状態の期限切れの試験（TASK-729 7/10）。根拠: PLG-4・PLG-5・PLG-32・THRT-25・SECR-11・SECR-23。
//! 時刻と期間の数値は要件の値ではない。時計は固定値で、OS の時刻を読まない。

use std::sync::Mutex;
use std::time::Duration;

use fandhe_auth_secret::SecretString;

use super::binding::verify_browser_binding;
use super::binding_tests::MapPort;
use super::complete_error::CompleteRejectReason;
use super::flow_store::{
    ConsumeOutcome, FlowStateStore, FlowStoreError, StateKeyPort, consume_flow_state,
};
use super::flow_store_tests::{Broken, IgnoresExpiry, KeyMap, one, presented, run, store_checked};
use super::flow_ttl::FlowTtl;
use super::memory_flow_store::MemoryFlowStateStore;
use super::state_tests::Seq;
use super::{BeginOutcome, BeginPorts, BrowserBinding, ConnectionId, FlowPurpose, pin_begin_flow};
use crate::auth_config::AuthConfig;
use crate::external_login::BeginRequest;
use crate::ports::Clock;
use crate::ports::fixed::FixedClock;

const TTL_MS: i64 = 1_000;
/// 負・1970 年・過去の固定値・遠い未来の各時刻帯。
const STARTS: [i64; 4] = [-5_000_000, 0, 1_700_000_000_000, 4_102_444_800_000];

/// 設定 → 期限 → 開始の経路で、`start` に始めた状態を作る。期限は `start + TTL_MS`。
fn begin_at(start: i64, binding: &str, port: &MapPort) -> BeginOutcome {
    let cfg = AuthConfig::new().with_external_login_flow_ttl(Duration::from_millis(TTL_MS as u64));
    let expiry = FlowTtl::from_config(&cfg)
        .unwrap()
        .expires_at(FixedClock::new(start).now())
        .unwrap();
    let req = BeginRequest::new(
        ConnectionId::new("corp-idp").unwrap(),
        FlowPurpose::Login,
        BrowserBinding::new(SecretString::new(binding.to_string())),
    );
    pin_begin_flow(
        &req,
        &one(),
        &super::plugin_check_tests::registry_of(&["plugin-a"]),
        expiry,
        BeginPorts {
            rng: &Seq::new(),

            binding: port,

            digest: &super::pkce_tests::NullDigest,
            cipher: &super::pkce_tests::MapCipher::new(),
            nonce: &super::nonce_tests::MapNoncePort::new(),
        },
    )
    .unwrap()
}

fn expired_reason<S: FlowStateStore>(
    start: i64,
    now: i64,
    store: &S,
) -> Option<CompleteRejectReason> {
    let (keys, port) = (KeyMap::default(), MapPort::new());
    let out = begin_at(start, "b-1", &port);
    run(store_checked(&out, &keys, store)).unwrap();
    match run(consume_flow_state(
        &presented(&out),
        now,
        &keys,
        &super::pkce_tests::MapCipher::new(),
        store,
    )) {
        Ok(_) => None,
        Err(e) => Some(e.reason()),
    }
}

#[test]
fn plg4_boundary_holds_in_every_time_band_and_for_both_paths() {
    for start in STARTS {
        let exp = start + TTL_MS;
        for (now, ok) in [
            (start, true),
            (exp - 1, true),
            (exp, false),
            (exp + 1, false),
        ] {
            let want = (!ok).then_some(CompleteRejectReason::StateExpired);
            // 保存先が期限を見る経路と、見ずに本体の再確認で落とす経路。
            assert_eq!(
                expired_reason(start, now, &MemoryFlowStateStore::default()),
                want,
                "memory start={start} now={now}"
            );
            assert_eq!(
                expired_reason(start, now, &IgnoresExpiry(Mutex::new(None))),
                want,
                "ignores start={start} now={now}"
            );
        }
    }
}

#[test]
fn plg4_expired_state_is_never_accepted_on_repeat() {
    let (keys, port) = (KeyMap::default(), MapPort::new());
    let store = MemoryFlowStateStore::default();
    let out = begin_at(0, "b-1", &port);
    run(store_checked(&out, &keys, &store)).unwrap();
    let accepted = (0..100)
        .filter(|_| {
            run(consume_flow_state(
                &presented(&out),
                TTL_MS,
                &keys,
                &super::pkce_tests::MapCipher::new(),
                &store,
            ))
            .is_ok()
        })
        .count();
    assert_eq!(accepted, 0);
}

fn surface<E: std::error::Error>(e: &E) -> Vec<String> {
    super::secrecy_scan::error_surface(e)
}

#[test]
fn plg32_expired_looks_the_same_as_other_rejections_outside() {
    let (keys, port) = (KeyMap::default(), MapPort::new());
    let out = begin_at(0, "b-1", &port);
    let p = presented(&out);

    let store = MemoryFlowStateStore::default();
    run(store_checked(&out, &keys, &store)).unwrap();
    let expired = run(consume_flow_state(
        &p,
        TTL_MS,
        &keys,
        &super::pkce_tests::MapCipher::new(),
        &store,
    ))
    .unwrap_err();
    assert_eq!(expired.reason(), CompleteRejectReason::StateExpired);

    let ignoring = IgnoresExpiry(Mutex::new(None));
    run(store_checked(&out, &keys, &ignoring)).unwrap();
    let expired_core = run(consume_flow_state(
        &p,
        TTL_MS,
        &keys,
        &super::pkce_tests::MapCipher::new(),
        &ignoring,
    ))
    .unwrap_err();

    let used = MemoryFlowStateStore::default();
    run(store_checked(&out, &keys, &used)).unwrap();
    run(consume_flow_state(
        &p,
        1,
        &keys,
        &super::pkce_tests::MapCipher::new(),
        &used,
    ))
    .unwrap();
    let consumed = run(consume_flow_state(
        &p,
        1,
        &keys,
        &super::pkce_tests::MapCipher::new(),
        &used,
    ))
    .unwrap_err();
    let missing = run(consume_flow_state(
        &SecretString::new("x"),
        1,
        &keys,
        &super::pkce_tests::MapCipher::new(),
        &store,
    ))
    .unwrap_err();
    let down = run(consume_flow_state(
        &p,
        1,
        &keys,
        &super::pkce_tests::MapCipher::new(),
        &Broken(FlowStoreError::Unknown),
    ))
    .unwrap_err();

    let fresh = MemoryFlowStateStore::default();
    run(store_checked(&out, &keys, &fresh)).unwrap();
    let live = run(consume_flow_state(
        &p,
        1,
        &keys,
        &super::pkce_tests::MapCipher::new(),
        &fresh,
    ))
    .unwrap();
    let mismatch = verify_browser_binding(
        &live,
        Some(&BrowserBinding::new(SecretString::new("other".to_string()))),
        &port,
    )
    .unwrap_err();

    // 内部の分類は経路ごとに正しく、外向きの面は全て等しい。
    assert_eq!(mismatch.reason(), CompleteRejectReason::BindingMismatch);
    assert_eq!(expired_core.reason(), CompleteRejectReason::StateExpired);
    let want = surface(&expired);
    for e in [&expired_core, &consumed, &missing, &down, &mismatch] {
        assert_eq!(surface(e), want);
    }
}

#[test]
fn plg32_expired_output_does_not_depend_on_time_or_expiry() {
    let mut seen = Vec::new();
    for start in STARTS {
        for over in [0, 1, 777] {
            let (keys, port) = (KeyMap::default(), MapPort::new());
            let store = MemoryFlowStateStore::default();
            let out = begin_at(start, "b-1", &port);
            run(store_checked(&out, &keys, &store)).unwrap();
            let now = start + TTL_MS + over;
            let e = run(consume_flow_state(
                &presented(&out),
                now,
                &keys,
                &super::pkce_tests::MapCipher::new(),
                &store,
            ))
            .unwrap_err();
            seen.push(surface(&e));
        }
    }
    assert!(seen.windows(2).all(|w| w[0] == w[1]));
}

#[test]
fn plg5_expired_path_leaves_no_state_or_binding_value() {
    let (keys, port) = (KeyMap::default(), MapPort::new());
    let store = MemoryFlowStateStore::default();
    let out = begin_at(0, "bind-secret-1", &port);
    run(store_checked(&out, &keys, &store)).unwrap();
    let p = presented(&out);
    let err = run(consume_flow_state(
        &p,
        TTL_MS,
        &keys,
        &super::pkce_tests::MapCipher::new(),
        &store,
    ))
    .unwrap_err();
    let key = keys.derive(&p).unwrap();
    let outcome = run(store.consume_once(&key, TTL_MS)).unwrap();
    // 期限切れの消費は中身を消して消費済みにする。
    assert!(matches!(outcome, ConsumeOutcome::AlreadyConsumed));
    let mut shown = surface(&err);
    shown.push(format!("{outcome:?}"));
    shown.push(format!("{key:?}"));
    let v = out.state().expose().to_string();
    for s in shown {
        assert!(!s.contains(&v), "state leaked");
        assert!(!s.contains("bind-secret-1"), "binding leaked");
        assert!(!s.contains("key0"), "key leaked");
    }
}
