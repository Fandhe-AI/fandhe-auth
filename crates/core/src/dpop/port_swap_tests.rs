//! 4 つの口の差し替えを `check_with_ports` 越しに流す試験（TASK-777 5/6。AGCR-56 の (a)(c)(d) と D14）。
//! 流すのは今つながっている区分（D8・D9・D11〜D14）だけ。件数 100 は spec の操作の値を引くだけで、要件の値の決定ではない。
//! (b) の検査は `limits`（`limits_tests`）、D1〜D7 の区分はここでは流さない（`docs/records/task-777-dpop-ports.md`）。
//! D10 は nonce を載せ直して通すだけで、拒否の試験は `d10_tests` が持つ。
//! 成功は受理ではない（ACPT-7）。

use super::DpopError;
use super::port_fakes::{
    ALL_REPLAY_FAULTS, Calls, ConfiguredNonceMac, ConfiguredPublicUrl, MemoryReplayStore, calls,
    fresh_material,
};
use super::public_url::RequestPath;
use super::test_support::{base, limits, run, with_nonce};
use super::verifier::{DpopPorts, PortCheckError, ProofRequest, ProofSite};
use super::verifier_tests::StubSha;
use crate::ports::fixed::FixedClock;

const N: usize = 100;

type Ports = DpopPorts<FixedClock, MemoryReplayStore, ConfiguredNonceMac, ConfiguredPublicUrl>;

struct Handles {
    store: Calls,
    key: Calls,
    recorded: Calls,
}

fn build(
    now_ms: i64,
    store: MemoryReplayStore,
    key: ConfiguredNonceMac,
    url: ConfiguredPublicUrl,
) -> (Ports, Handles) {
    let h = Handles {
        store: store.calls(),
        key: key.calls(),
        recorded: store.recorded(),
    };
    (DpopPorts::new(FixedClock::new(now_ms), store, key, url), h)
}

fn good_url() -> ConfiguredPublicUrl {
    ConfiguredPublicUrl::new("https://example.test", &["/t"])
}

fn at(i: usize) -> i64 {
    (1_700_000_000 + i as i64) * 1000
}

fn check(p: &Ports, i: usize) -> Result<(), PortCheckError> {
    let path = RequestPath::new("/t").unwrap();
    let req = ProofRequest {
        client_id: "client-a",
        method: "POST",
        path: &path,
        site: ProofSite::TokenEndpoint,
    };
    with_nonce(&base(i), |s| {
        run(p.check_with_ports(s, &req, limits(), &StubSha)).map(|_| ())
    })
}

/// 100 件が全て同じ拒否になること。
fn all_rejected(
    make: impl Fn(usize) -> (Ports, Handles),
    expect: fn(&PortCheckError) -> bool,
) -> Vec<Handles> {
    (0..N)
        .map(|i| {
            let (p, h) = make(i);
            assert!(matches!(check(&p, i), Err(e) if expect(&e)), "case {i}");
            h
        })
        .collect()
}

#[test]
fn agcr_56_positive_control_and_replay_rejected() {
    for i in 0..N {
        let (p, h) = build(
            at(i),
            MemoryReplayStore::new(),
            ConfiguredNonceMac::present(fresh_material()),
            good_url(),
        );
        assert!(check(&p, i).is_ok(), "case {i}");
        // 口の呼び出しは、nonce なしの発行 1 回と、載せ直しの検証 1 回。
        assert_eq!((calls(&h.key), calls(&h.store)), (2, 1));
        assert!(
            matches!(check(&p, i), Err(PortCheckError::ReplayRefused)),
            "case {i}"
        );
    }
}

#[test]
fn agcr_56_a_clock_outside_window_rejects_before_other_ports() {
    let hs = all_rejected(
        |i| {
            build(
                at(i) + 3_600_000,
                MemoryReplayStore::new(),
                ConfiguredNonceMac::present(fresh_material()),
                good_url(),
            )
        },
        |e| matches!(e, PortCheckError::Proof(DpopError::Iat)),
    );
    assert!(
        hs.iter()
            .all(|h| calls(&h.store) == 0 && calls(&h.key) == 0)
    );
}

#[test]
fn agcr_56_c_missing_nonce_mac_key_rejects_without_recording() {
    for mk in [
        ConfiguredNonceMac::missing as fn() -> ConfiguredNonceMac,
        ConfiguredNonceMac::unavailable,
    ] {
        let hs = all_rejected(
            |i| build(at(i), MemoryReplayStore::new(), mk(), good_url()),
            |e| matches!(e, PortCheckError::NonceUnavailable),
        );
        assert!(hs.iter().all(|h| calls(&h.store) == 0));
    }
}

#[test]
fn agcr_56_d_wrong_or_unresolvable_public_url_rejects() {
    let cases: [(&str, &[&str]); 2] = [
        ("https://other.test", &["/t"]),
        ("https://example.test", &[]),
    ];
    for (b, known) in cases {
        let hs = all_rejected(
            |i| {
                let u = ConfiguredPublicUrl::new(b, known);
                build(
                    at(i),
                    MemoryReplayStore::new(),
                    ConfiguredNonceMac::present(fresh_material()),
                    u,
                )
            },
            |e| matches!(e, PortCheckError::Proof(DpopError::Htu)),
        );
        assert!(
            hs.iter()
                .all(|h| calls(&h.store) == 0 && calls(&h.key) == 0)
        );
    }
}

#[test]
fn agcr_23_store_failures_reject_and_do_not_consume() {
    for fault in ALL_REPLAY_FAULTS {
        for i in 0..N {
            let (p, h) = build(
                at(i),
                MemoryReplayStore::failing(fault),
                ConfiguredNonceMac::present(fresh_material()),
                good_url(),
            );
            assert!(
                matches!(check(&p, i), Err(PortCheckError::ReplayRefused)),
                "case {i}"
            );
            assert_eq!(calls(&h.store), 1);
            // 未消費: 失敗した呼び出しは何も記録しない（AGCR-23）。
            assert_eq!(calls(&h.recorded), 0, "case {i}");
        }
    }
}
