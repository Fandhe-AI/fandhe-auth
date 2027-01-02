//! 複数インスタンスへの再送の受理を件数で数える試験（AGCR-23・AGCR-26。TASK-428 5/8）。
//!
//! 〔モック〕の代替の口による形の確認で、AUDB-71 の契約テストの代わりではない（AUDB-6）。
//! 窓の値は PoC の値で要件の値ではない（初期値は `limits` が宣言）。合格は AGCR-23・AGCR-26 を満たした証拠ではない（ACPT-7）。
//! 失敗の文言には件数と添字だけを出し、proof・jti・鍵の値は出さない（SECR-23）。

use std::sync::Barrier;

use std::sync::LazyLock;

use fandhe_auth_secret::SecretString;

use super::DpopError;
use super::d6_tests::q;
use super::htu::check_htu;
use super::iat::check_iat;
use super::method::check_htm;
use super::port_fakes::{
    ConfiguredNonceMac, ConfiguredPublicUrl, MemoryReplayStore, SharedReplayStore, fresh_material,
};
use super::public_url::RequestPath;
use super::rejection::ProofPlace;
use super::replay::check_jti_once;
use super::signature::SignedProof;
use super::test_support::{Proof, WF, base, limits, rec, run, signed, window, with_nonce};
use super::verifier::{DpopPorts, PortCheckError, ProofRequest, ProofSite};
use super::verifier_tests::StubSha;
use crate::ports::fixed::FixedClock;

const T_S: i64 = 1_700_000_000;
const N: usize = 100;
const INSTANCES: usize = 3;

static MATERIAL: LazyLock<SecretString> = LazyLock::new(fresh_material);

type Ports = DpopPorts<FixedClock, SharedReplayStore, ConfiguredNonceMac, ConfiguredPublicUrl>;

fn span() -> u64 {
    window().acceptance_span_ms()
}

fn shared() -> SharedReplayStore {
    SharedReplayStore::new(MemoryReplayStore::with_retention_ms(span()))
}

fn instance(now_ms: i64, store: &SharedReplayStore) -> Ports {
    DpopPorts::new(
        FixedClock::new(now_ms),
        store.clone(),
        // 全インスタンスで同じ nonce の鍵（AGCR-25）。
        ConfiguredNonceMac::present(MATERIAL.clone()),
        ConfiguredPublicUrl::new("https://example.test", &["/t"]),
    )
}

/// `iat = T + Wf` に固定した proof `i`（nonce なし）。全インスタンスの時計が窓に入る範囲で選ぶ。
fn unsigned(i: usize) -> Proof {
    base(i).p("iat", &(T_S + i64::from(WF)).to_string())
}

fn check(p: &Ports, proof: &SignedProof) -> Result<(), PortCheckError> {
    let path = RequestPath::new("/t").unwrap();
    let req = ProofRequest {
        client_id: "client-a",
        method: "POST",
        path: &path,
        site: ProofSite::TokenEndpoint,
    };
    run(p.check_with_ports(proof, &req, limits(), &StubSha)).map(|_| ())
}

/// proof `i` を `/token` として出す。
fn submit(p: &Ports, i: usize) -> Result<(), PortCheckError> {
    with_nonce(&unsigned(i), |s| check(p, s))
}

fn accepted<E>(results: &[Result<(), E>]) -> usize {
    results.iter().filter(|r| r.is_ok()).count()
}

fn all_replay_refused(results: &[Result<(), PortCheckError>]) -> bool {
    results
        .iter()
        .all(|r| matches!(r, Err(PortCheckError::ReplayRefused)))
}

/// 時計を窓の内側でずらした 3 つのインスタンス（T、T+1s、T+30s）。
fn three(store: &SharedReplayStore) -> [Ports; INSTANCES] {
    [0, 1_000, 30_000].map(|d| instance(T_S * 1000 + d, store))
}

#[test]
fn agcr_26_token_replay_to_other_instances_accepts_0_of_100() {
    let inner = MemoryReplayStore::with_retention_ms(span());
    let recorded = inner.recorded();
    let store = SharedReplayStore::new(inner);
    let [a, b, c] = three(&store);
    let first: Vec<_> = (0..N).map(|i| submit(&a, i)).collect();
    assert_eq!(accepted(&first), N, "positive control");
    let replays: Vec<_> = (0..N)
        .flat_map(|i| [submit(&b, i), submit(&c, i)])
        .collect();
    assert_eq!(replays.len(), 2 * N);
    assert!(all_replay_refused(&replays), "refusal kind");
    assert_eq!(accepted(&replays), 0, "replays accepted");
    assert_eq!(super::port_fakes::calls(&recorded), N, "recorded count");
}

#[test]
fn agcr_26_token_replay_round_robin_accepts_0() {
    let store = shared();
    let inst = three(&store);
    let first: Vec<_> = (0..N).map(|i| submit(&inst[i % INSTANCES], i)).collect();
    assert_eq!(accepted(&first), N, "positive control");
    let replays: Vec<_> = (0..N)
        .flat_map(|i| {
            let origin = i % INSTANCES;
            let inst = &inst;
            (0..INSTANCES)
                .filter(move |k| *k != origin)
                .map(move |k| submit(&inst[k], i))
        })
        .collect();
    assert_eq!(replays.len(), N * (INSTANCES - 1));
    assert!(all_replay_refused(&replays), "refusal kind");
    assert_eq!(accepted(&replays), 0, "replays accepted");
}

/// 陰性対照: 記録を共有しない構成では同じ計数が 100 × (インスタンス数 - 1) になる。数える仕組みが失敗を検知できることを示す。
#[test]
fn agcr_26_negative_control_unshared_stores_counter_fires() {
    let stores: Vec<_> = (0..INSTANCES).map(|_| shared()).collect();
    let inst: Vec<_> = stores
        .iter()
        .enumerate()
        .map(|(k, s)| instance(T_S * 1000 + 1_000 * k as i64, s))
        .collect();
    // 向きを変えて 2 方向（A→B・B→A）を含める。
    let first_a: Vec<_> = (0..N / 2).map(|i| submit(&inst[0], i)).collect();
    let first_b: Vec<_> = (N / 2..N).map(|i| submit(&inst[1], i)).collect();
    assert_eq!(accepted(&first_a) + accepted(&first_b), N);
    let mut replays: Vec<_> = (0..N / 2).map(|i| submit(&inst[1], i)).collect();
    replays.extend((N / 2..N).map(|i| submit(&inst[0], i)));
    replays.extend((0..N).map(|i| submit(&inst[2], i)));
    assert_eq!(accepted(&replays), N * (INSTANCES - 1), "counter must fire");
}

fn short_or_exact(retention_ms: u64) -> usize {
    let store = SharedReplayStore::new(MemoryReplayStore::with_retention_ms(retention_ms));
    let t = T_S * 1000;
    let a = instance(t, &store);
    let b = instance(t + span() as i64, &store);
    let first: Vec<_> = (0..N).map(|i| submit(&a, i)).collect();
    assert_eq!(accepted(&first), N, "positive control");
    let replays: Vec<_> = (0..N).map(|i| submit(&b, i)).collect();
    accepted(&replays)
}

/// 保持が窓どおりなら窓の端でも 0 件、1 ms 短い保管なら 100 件が受理される。後者が計数で検知できる。
#[test]
fn agcr_26_retention_equal_to_window_accepts_0_at_window_end() {
    assert_eq!(short_or_exact(span()), 0);
}

#[test]
fn agcr_26_negative_control_short_retention_counter_fires() {
    assert_eq!(short_or_exact(span() - 1), N);
}

const START_URL: &str = "https://example.test/device_authorization";

/// 開始の要求は `DpopPorts` を通らない。時計の値が違い、同じ記録を共有する呼び出し側をインスタンスとして置く。
fn present(i: usize, now_ms: i64, store: &SharedReplayStore) -> Result<(), DpopError> {
    let p = base(i).p("htu", &format!("\"{START_URL}\""));
    let s = signed(&p);
    check_htm(&s, "POST")?;
    check_htu(&s, START_URL)?;
    check_iat(&s, now_ms, window())?;
    run(check_jti_once(&s, &rec(), store, now_ms))
}

#[test]
fn agcr_23_start_request_replay_to_other_instances_accepts_0_of_100() {
    let store = shared();
    let at = |i: usize, d: i64| (T_S + i as i64) * 1000 + d;
    let first: Vec<_> = (0..N).map(|i| present(i, at(i, 0), &store)).collect();
    assert_eq!(accepted(&first), N, "positive control");
    let replays: Vec<_> = (0..N)
        .flat_map(|i| [(i, 1_000), (i, 30_000)])
        .map(|(i, d)| present(i, at(i, d), &store))
        .collect();
    assert_eq!(replays.len(), 2 * N);
    assert!(replays.iter().all(|r| *r == Err(DpopError::Jti)));
    assert_eq!(accepted(&replays), 0, "replays accepted");
    let e = DpopError::Jti;
    assert_eq!(
        e.rejection_at(ProofPlace::StartRequest).oauth_error(),
        Some("invalid_dpop_proof")
    );
}

/// 3 つのインスタンスが同じ proof を同時に出しても、受理は proof ごとにちょうど 1 件。
#[test]
fn agcr_23_concurrent_same_proof_to_instances_accepts_exactly_1() {
    let store = shared();
    // nonce を載せた proof はスレッドの外で作る（barrier の途中で失敗すると試験が止まるため）。
    let first = instance(T_S * 1000, &store);
    let proofs: Vec<SignedProof> = (0..N)
        .map(|i| match check(&first, &signed(&unsigned(i))) {
            Err(PortCheckError::UseDpopNonce(next)) => {
                signed(&unsigned(i).p("nonce", &q(next.value().expose())))
            }
            _ => panic!("case {i}: not use_dpop_nonce"),
        })
        .collect();
    let barrier = Barrier::new(INSTANCES);
    let per_thread: Vec<Vec<bool>> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..INSTANCES)
            .map(|k| {
                let (store, barrier, proofs) = (&store, &barrier, &proofs);
                s.spawn(move || {
                    let ports = instance(T_S * 1000 + 1_000 * k as i64, store);
                    proofs
                        .iter()
                        .map(|proof| {
                            barrier.wait();
                            check(&ports, proof).is_ok()
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    for i in 0..N {
        let n = per_thread.iter().filter(|t| t[i]).count();
        assert_eq!(n, 1, "proof index {i}: accepted count");
    }
    let total: usize = per_thread.iter().flatten().filter(|b| **b).count();
    assert_eq!(total, N);
}
