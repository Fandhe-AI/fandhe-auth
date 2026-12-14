//! 保持 >= 窓の検査と、記録の共有・保持の試験（AGCR-23・AGCR-26・AGCR-56 の (b)。TASK-428 4/8）。
//!
//! 〔モック〕で、確定の証拠にしない（ACPT-7）。窓の値は PoC の値で要件の値ではない。
//! 実際の保管の保持と複数インスタンスでの共有は組込み先の契約テストが確かめる（AUDB-71）。

use super::iat::IatWindow;
use super::limits::{DpopLimits, JtiRetention, LimitsError};
use super::port_fakes::{
    ConfiguredNonceKey, ConfiguredPublicUrl, MemoryReplayStore, SharedReplayStore, calls,
    fresh_material,
};
use super::public_url::RequestPath;
use super::test_support::{WF, WP, base, limits, run, signed, window};
use super::verifier::{DpopPorts, PortCheckError, ProofRequest, ProofSite};
use super::verifier_tests::StubSha;
use crate::ports::fixed::FixedClock;

const T_S: i64 = 1_700_000_000;

type Ports = DpopPorts<FixedClock, SharedReplayStore, ConfiguredNonceKey, ConfiguredPublicUrl>;

fn span() -> u64 {
    window().acceptance_span_ms()
}

fn instance(now_ms: i64, store: &SharedReplayStore) -> Ports {
    DpopPorts::new(
        FixedClock::new(now_ms),
        store.clone(),
        ConfiguredNonceKey::present(fresh_material()),
        ConfiguredPublicUrl::new("https://example.test", &["/t"]),
    )
}

/// `iat = T + Wf`（窓の未来側の端）の proof を `p` に出す。
fn submit(p: &Ports, i: usize) -> Result<(), PortCheckError> {
    let proof = signed(&base(i).p("iat", &(T_S + i64::from(WF)).to_string()));
    let path = RequestPath::new("/t").unwrap();
    let req = ProofRequest {
        method: "POST",
        path: &path,
        site: ProofSite::TokenEndpoint,
    };
    run(p.check_with_ports(&proof, &req, limits(), &StubSha)).map(|_| ())
}

#[test]
fn agcr_26_retention_below_window_is_rejected_at_the_boundary() {
    let w = window();
    let s = w.acceptance_span_ms();
    assert_eq!(s, (u64::from(WP) + u64::from(WF)) * 1000);
    assert!(DpopLimits::new(w, JtiRetention::from_millis(s)).is_ok());
    assert!(DpopLimits::new(w, JtiRetention::from_millis(s + 1)).is_ok());
    assert_eq!(
        DpopLimits::new(w, JtiRetention::from_millis(s - 1)).unwrap_err(),
        LimitsError::RetentionShorterThanWindow
    );
}

#[test]
fn agcr_26_past_side_alone_is_not_enough() {
    let w = window();
    let past_only = JtiRetention::from_millis(u64::from(WP) * 1000);
    assert!(DpopLimits::new(w, past_only).is_err());
}

#[test]
fn agcr_26_zero_retention_and_extreme_window() {
    assert!(DpopLimits::new(IatWindow::new(1, 0), JtiRetention::from_millis(0)).is_err());
    assert!(DpopLimits::new(IatWindow::new(0, 0), JtiRetention::from_millis(0)).is_ok());
    let w = IatWindow::new(u32::MAX, u32::MAX);
    assert!(DpopLimits::new(w, JtiRetention::from_millis(w.acceptance_span_ms() - 1)).is_err());
    assert!(DpopLimits::new(w, JtiRetention::from_millis(w.acceptance_span_ms())).is_ok());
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
    assert_eq!(submit(&end, 1), Err(PortCheckError::ReplayRefused));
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
    assert_eq!(submit(&b, 1), Err(PortCheckError::ReplayRefused));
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
    assert_eq!(submit(&earlier, 1), Err(PortCheckError::ReplayRefused));
}

#[test]
fn agcr_26_store_is_not_called_when_window_check_rejects() {
    let inner = MemoryReplayStore::with_retention_ms(span());
    let h = inner.calls();
    let store = SharedReplayStore::new(inner);
    let far = instance(T_S * 1000 + 3_600_000, &store);
    assert_eq!(
        submit(&far, 1),
        Err(PortCheckError::Proof(super::DpopError::Iat))
    );
    assert_eq!(calls(&h), 0);
}
