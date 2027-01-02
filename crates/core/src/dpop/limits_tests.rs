//! 保持 >= 窓の検査と、記録の共有・保持の試験（AGCR-23・AGCR-26・AGCR-56 の (b)。TASK-428 4/8）。
//!
//! 〔モック〕で、確定の証拠にしない（ACPT-7）。窓の値は PoC の値で要件の値ではない。
//! 実際の保管の保持と複数インスタンスでの共有は組込み先の契約テストが確かめる（AUDB-71）。

use std::sync::LazyLock;

use fandhe_auth_secret::SecretString;

use super::claims::check_required_claims;
use super::compact::check_compact_jwt;
use super::iat::IatWindow;
use super::limits::{DpopLimits, JtiRetention, LimitsError, NonceStep, ProofLengthLimits};
use super::port_fakes::{
    ConfiguredNonceMac, ConfiguredPublicUrl, MemoryReplayStore, SharedReplayStore, calls,
    fresh_material,
};
use super::public_url::RequestPath;
use super::test_support::{MAX, MAX_JTI, WF, WP, base, limits, run, window, with_nonce};
use super::verifier::{DpopPorts, PortCheckError, ProofRequest, ProofSite};
use super::verifier_tests::StubSha;
use crate::ports::fixed::FixedClock;

const T_S: i64 = 1_700_000_000;

static MATERIAL: LazyLock<SecretString> = LazyLock::new(fresh_material);

type Ports = DpopPorts<FixedClock, SharedReplayStore, ConfiguredNonceMac, ConfiguredPublicUrl>;

fn lens() -> ProofLengthLimits {
    ProofLengthLimits::new(MAX, MAX_JTI)
}

/// `DpopLimits::new` を試験の初期値の区切りで呼ぶ。
fn build(
    w: IatWindow,
    retention: JtiRetention,
    lengths: ProofLengthLimits,
) -> Result<DpopLimits, LimitsError> {
    DpopLimits::new(w, retention, lengths, NonceStep::initial())
}

fn span() -> u64 {
    window().acceptance_span_ms()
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

/// `iat = T + Wf`（窓の未来側の端）の proof を `p` に出す。
fn submit(p: &Ports, i: usize) -> Result<(), PortCheckError> {
    let proof = base(i).p("iat", &(T_S + i64::from(WF)).to_string());
    let path = RequestPath::new("/t").unwrap();
    let req = ProofRequest {
        client_id: "client-a",
        method: "POST",
        path: &path,
        site: ProofSite::TokenEndpoint,
    };
    with_nonce(&proof, |s| {
        run(p.check_with_ports(s, &req, limits(), &StubSha)).map(|_| ())
    })
}

#[test]
fn agcr_26_retention_below_window_is_rejected_at_the_boundary() {
    let w = window();
    let s = w.acceptance_span_ms();
    assert_eq!(s, (u64::from(WP) + u64::from(WF)) * 1000);
    assert!(build(w, JtiRetention::from_millis(s), lens()).is_ok());
    assert!(build(w, JtiRetention::from_millis(s + 1), lens()).is_ok());
    assert_eq!(
        build(w, JtiRetention::from_millis(s - 1), lens()).unwrap_err(),
        LimitsError::RetentionShorterThanWindow
    );
}

#[test]
fn agcr_26_past_side_alone_is_not_enough() {
    let w = window();
    let past_only = JtiRetention::from_millis(u64::from(WP) * 1000);
    assert!(build(w, past_only, lens()).is_err());
}

#[test]
fn agcr_26_zero_retention_and_extreme_window() {
    assert!(build(IatWindow::new(1, 0), JtiRetention::from_millis(0), lens()).is_err());
    assert!(build(IatWindow::new(0, 0), JtiRetention::from_millis(0), lens()).is_ok());
    let w = IatWindow::new(u32::MAX, u32::MAX);
    assert!(
        build(
            w,
            JtiRetention::from_millis(w.acceptance_span_ms() - 1),
            lens()
        )
        .is_err()
    );
    assert!(build(w, JtiRetention::from_millis(w.acceptance_span_ms()), lens()).is_ok());
}

#[test]
fn agcr_26_limits_expose_declared_values() {
    let l = limits();
    assert_eq!(l.window(), window());
    assert_eq!(l.retention().as_millis(), span());
}

/// 記録の時刻 T に出した `iat = T + Wf` の proof は T + Wp + Wf まで D11 を通る。保持が窓どおりなら、その時刻でも拒否される。
#[test]
fn agcr_26_retention_equal_to_window_refuses_replay_at_window_end() {
    let store = SharedReplayStore::new(MemoryReplayStore::with_retention_ms(span()));
    let t = T_S * 1000;
    assert!(submit(&instance(t, &store), 1).is_ok());
    let end = instance(t + span() as i64, &store);
    assert!(matches!(
        submit(&end, 1),
        Err(PortCheckError::ReplayRefused)
    ));
}

/// 陰性対照: 保持が窓より 1 ms 短い保管は、同じ手順で再提示を受理してしまう。上の試験がこの構成を検知できることを示す。
#[test]
fn agcr_26_negative_control_short_retention_is_detected() {
    let store = SharedReplayStore::new(MemoryReplayStore::with_retention_ms(span() - 1));
    let t = T_S * 1000;
    assert!(submit(&instance(t, &store), 1).is_ok());
    let end = instance(t + span() as i64, &store);
    assert!(
        submit(&end, 1).is_ok(),
        "short retention must be observable"
    );
}

#[test]
fn agcr_23_replay_to_another_instance_is_refused() {
    let store = SharedReplayStore::new(MemoryReplayStore::with_retention_ms(span()));
    let a = instance(T_S * 1000, &store);
    let b = instance(T_S * 1000 + 1000, &store);
    assert!(submit(&a, 1).is_ok());
    assert!(matches!(submit(&b, 1), Err(PortCheckError::ReplayRefused)));
}

/// 陰性対照: 記録を共有しない 2 つのインスタンスは再送を受理する。共有の欠けを上の試験が検知できることを示す。
#[test]
fn agcr_23_negative_control_unshared_store_is_detected() {
    let a = instance(
        T_S * 1000,
        &SharedReplayStore::new(MemoryReplayStore::with_retention_ms(span())),
    );
    let b = instance(
        T_S * 1000 + 1000,
        &SharedReplayStore::new(MemoryReplayStore::with_retention_ms(span())),
    );
    assert!(submit(&a, 1).is_ok());
    assert!(submit(&b, 1).is_ok(), "unshared store must be observable");
}

#[test]
fn agcr_26_clock_going_backwards_does_not_forget() {
    let store = SharedReplayStore::new(MemoryReplayStore::with_retention_ms(span()));
    assert!(submit(&instance(T_S * 1000 + 1000, &store), 1).is_ok());
    let earlier = instance(T_S * 1000, &store);
    assert!(matches!(
        submit(&earlier, 1),
        Err(PortCheckError::ReplayRefused)
    ));
}

#[test]
fn agcr_26_store_is_not_called_when_window_check_rejects() {
    let inner = MemoryReplayStore::with_retention_ms(span());
    let h = inner.calls();
    let store = SharedReplayStore::new(inner);
    let far = instance(T_S * 1000 + 3_600_000, &store);
    assert!(matches!(
        submit(&far, 1),
        Err(PortCheckError::Proof(super::DpopError::Iat))
    ));
    assert_eq!(calls(&h), 0);
}

/// AGCR-26: 宣言した初期値は D-2026-10-17-33 の (2) の値と一致する（spec の数を直書きして比べる）。
#[test]
fn agcr_26_initial_declares_the_spec_values() {
    let l = DpopLimits::initial();
    assert_eq!(l.window(), IatWindow::new(60, 5));
    assert_eq!(l.retention().as_millis(), 65_000);
    assert_eq!(l.lengths().max_proof_len(), 4096);
    assert_eq!(l.lengths().max_jti_len(), 128);
}

/// AGCR-26: 初期値の窓・保持・長さを `new` に通しても受理され、保持が 1 ms 短ければ拒否される。
#[test]
fn agcr_26_initial_satisfies_the_retention_relation() {
    let l = DpopLimits::initial();
    let ok = build(l.window(), l.retention(), l.lengths());
    assert!(ok.is_ok());
    let short = JtiRetention::from_millis(l.retention().as_millis() - 1);
    assert_eq!(
        build(l.window(), short, l.lengths()).unwrap_err(),
        LimitsError::RetentionShorterThanWindow
    );
}

/// AGCR-12・AGCR-13: 宣言した長さの上限が D2・D3 の境界に結び付く（4096 は受理・4097 は拒否、128 は受理・129 は拒否）。
#[test]
fn agcr_26_initial_length_limits_bind_to_d2_and_d3() {
    let n = DpopLimits::initial().lengths();
    // ちょうど上限の長さの proof は受理され、上限を 1 下げると拒否される。
    let max = n.max_proof_len();
    let v = (0..max)
        .map(|pad| {
            let mut p = base(1);
            p = p.p("pad", &format!("\"{}\"", "a".repeat(pad)));
            p.render()
        })
        .find(|v| v.len() == max)
        .expect("a proof of exactly the limit exists");
    assert!(check_compact_jwt(v.as_bytes(), max).is_ok());
    assert!(check_compact_jwt(v.as_bytes(), max - 1).is_err());

    let proof_with_jti = |len: usize| {
        base(1)
            .p("jti", &format!("\"{}\"", "a".repeat(len)))
            .render()
    };
    let accepted = proof_with_jti(n.max_jti_len());
    let c = check_compact_jwt(accepted.as_bytes(), MAX).unwrap();
    assert!(check_required_claims(&c, n.max_jti_len()).is_ok());
    let over = proof_with_jti(n.max_jti_len() + 1);
    let c = check_compact_jwt(over.as_bytes(), MAX).unwrap();
    assert!(check_required_claims(&c, n.max_jti_len()).is_err());
}

/// SECR-11・AGCR-27: Debug に値が出ない。
#[test]
fn agcr_26_debug_does_not_print_values() {
    let l = DpopLimits::initial();
    let s = format!("{l:?} {:?}", l.lengths());
    for v in ["4096", "128", "60", "65000"] {
        assert!(!s.contains(v));
    }
}
