//! 完了のときの拒否の負の試験（TASK-729 9/10）。根拠: PLG-1・PLG-2 の (1)〜(4)・PLG-3・PLG-32・THRT-25・SECR-11・SECR-13。
//! 本番と同じ順（消費 → 結び付け → 接続・目的）で流す。別の処理の `state`（FlowMismatch）を作る処理は未実装で、
//! (2) は 2 つの流れの `state` と結び付けの値の取り違えで確かめる。繰り返しの回数は要件の値ではない。
//! 代替の口は試験ファイルの中だけに置く（DPOL-28〜32）。

use fandhe_auth_secret::SecretString;

use super::binding::verify_browser_binding;
use super::binding_tests::MapPort;
use super::complete_error::CompleteRejectReason as R;
use super::completion_target::verify_completion_target;
use super::flow_store::{consume_flow_state, store_flow_state};
use super::flow_store_tests::{EXP, KeyMap, One, presented, run};
use super::memory_flow_store::MemoryFlowStateStore;
use super::state_tests::Seq;
use super::{
    BeginOutcome, BeginPorts, BeginRequest, BrowserBinding, CompleteError, ConnectionId, FlowId,
    FlowPurpose, begin_external_login,
};

const ROUNDS: usize = 20;

struct Rig {
    keys: KeyMap,
    port: MapPort,
    store: MemoryFlowStateStore,
    seq: Seq,
}

fn bind(v: &str) -> BrowserBinding {
    BrowserBinding::new(SecretString::new(v.to_string()))
}

fn conn(v: &str) -> ConnectionId {
    ConnectionId::new(v).unwrap()
}

impl Rig {
    fn new() -> Self {
        Self {
            keys: KeyMap::default(),
            port: MapPort::new(),
            store: MemoryFlowStateStore::default(),
            seq: Seq::new(),
        }
    }

    /// 開始して保存する。
    fn start(&self, flow: &str, binding: &str) -> BeginOutcome {
        let req = BeginRequest::new(conn("corp-idp"), FlowPurpose::Login, bind(binding));
        let out = begin_external_login(
            &req,
            &One,
            &super::plugin_check_tests::registry_of(&["plugin-a"]),
            FlowId::new(flow).unwrap(),
            super::flow_ttl_tests::expiry_at(EXP),
            BeginPorts {
                rng: &self.seq,

                binding: &self.port,

                digest: &super::pkce_tests::NullDigest,
                verifier_cipher: &super::pkce_tests::MapCipher::new(),
                nonce: &super::nonce_tests::MapNoncePort::new(),
            },
        )
        .unwrap();
        run(store_flow_state(&out, &self.keys, &self.store)).unwrap();
        out
    }

    /// 完了の側を本番の順に流す。
    fn complete(
        &self,
        state: &SecretString,
        binding: Option<&BrowserBinding>,
        callback: &ConnectionId,
        purpose: FlowPurpose,
    ) -> Result<(), CompleteError> {
        let flow = run(consume_flow_state(state, EXP - 1, &self.keys, &self.store))?;
        let verified = verify_browser_binding(&flow, binding, &self.port)?;
        verify_completion_target(&verified, callback, purpose).map(|_| ())
    }
}

fn reason(r: Result<(), CompleteError>) -> R {
    r.expect_err("must be rejected").reason()
}

fn surface(e: &CompleteError) -> Vec<String> {
    super::secrecy_scan::error_surface(e)
}

#[test]
fn plg2_positive_control_same_everything_passes() {
    let rig = Rig::new();
    let out = rig.start("flow-1", "b-1");
    let r = rig.complete(
        &presented(&out),
        Some(&bind("b-1")),
        &conn("corp-idp"),
        FlowPurpose::Login,
    );
    assert!(r.is_ok());
}

#[test]
fn plg2_1_other_browser_is_rejected() {
    for _ in 0..ROUNDS {
        let rig = Rig::new();
        let out = rig.start("flow-1", "b-1");
        let r = rig.complete(
            &presented(&out),
            Some(&bind("b-other")),
            &conn("corp-idp"),
            FlowPurpose::Login,
        );
        assert_eq!(reason(r), R::BindingMismatch);
    }
}

#[test]
fn plg2_2_state_of_another_flow_is_rejected_in_both_directions() {
    for _ in 0..ROUNDS {
        let rig = Rig::new();
        let x = rig.start("flow-x", "bind-x");
        let y = rig.start("flow-y", "bind-y");
        let c = conn("corp-idp");
        // Y の state に X の結び付けの値。
        let r = rig.complete(
            &presented(&y),
            Some(&bind("bind-x")),
            &c,
            FlowPurpose::Login,
        );
        assert_eq!(reason(r), R::BindingMismatch);
        // 逆向き。
        let r = rig.complete(
            &presented(&x),
            Some(&bind("bind-y")),
            &c,
            FlowPurpose::Login,
        );
        assert_eq!(reason(r), R::BindingMismatch);
    }
}

#[test]
fn plg1_plg2_3_callback_of_another_connection_is_rejected() {
    for _ in 0..ROUNDS {
        let rig = Rig::new();
        let out = rig.start("flow-1", "b-1");
        let r = rig.complete(
            &presented(&out),
            Some(&bind("b-1")),
            &conn("other-idp"),
            FlowPurpose::Login,
        );
        assert_eq!(reason(r), R::ConnectionMismatch);
    }
}

#[test]
fn plg1_lookalike_connection_ids_are_rejected_by_exact_bytes() {
    for look in [
        "Corp-IDP",
        "CORP-IDP",
        " corp-idp",
        "corp-idp ",
        "corp-id",
        "corp-idp-2",
        "corp",
    ] {
        let rig = Rig::new();
        let out = rig.start("flow-1", "b-1");
        let r = rig.complete(
            &presented(&out),
            Some(&bind("b-1")),
            &ConnectionId::new(look).unwrap(),
            FlowPurpose::Login,
        );
        assert_eq!(reason(r), R::ConnectionMismatch, "{look:?}");
    }
}

#[test]
fn plg2_4_other_purpose_is_rejected() {
    for purpose in [FlowPurpose::Link, FlowPurpose::StepUp] {
        for _ in 0..ROUNDS {
            let rig = Rig::new();
            let out = rig.start("flow-1", "b-1");
            let r = rig.complete(
                &presented(&out),
                Some(&bind("b-1")),
                &conn("corp-idp"),
                purpose,
            );
            assert_eq!(reason(r), R::PurposeMismatch);
        }
    }
}

#[test]
fn plg3_replayed_unknown_and_empty_state_are_rejected() {
    let rig = Rig::new();
    let out = rig.start("flow-1", "b-1");
    let p = presented(&out);
    let c = conn("corp-idp");
    rig.complete(&p, Some(&bind("b-1")), &c, FlowPurpose::Login)
        .unwrap();
    for _ in 0..ROUNDS {
        let r = rig.complete(&p, Some(&bind("b-1")), &c, FlowPurpose::Login);
        assert_eq!(reason(r), R::StateConsumed);
    }
    for s in ["", "unknown-state"] {
        let r = rig.complete(
            &SecretString::new(s.to_string()),
            Some(&bind("b-1")),
            &c,
            FlowPurpose::Login,
        );
        assert_eq!(reason(r), R::StateMissing, "{s:?}");
    }
}

#[test]
fn plg3_retry_with_correct_values_after_a_later_rejection_is_rejected() {
    let c = conn("corp-idp");
    // (後段の拒否の種類, 結び付け, 接続, 目的)
    let cases: [(R, &str, &str, FlowPurpose); 3] = [
        (
            R::BindingMismatch,
            "b-wrong",
            "corp-idp",
            FlowPurpose::Login,
        ),
        (
            R::ConnectionMismatch,
            "b-1",
            "other-idp",
            FlowPurpose::Login,
        ),
        (R::PurposeMismatch, "b-1", "corp-idp", FlowPurpose::Link),
    ];
    for (want, b, cn, purpose) in cases {
        let rig = Rig::new();
        let out = rig.start("flow-1", "b-1");
        let p = presented(&out);
        assert_eq!(
            reason(rig.complete(&p, Some(&bind(b)), &conn(cn), purpose)),
            want
        );
        // 消費は戻らない: 正しい値でも通らない。
        let r = rig.complete(&p, Some(&bind("b-1")), &c, FlowPurpose::Login);
        assert_eq!(reason(r), R::StateConsumed);
    }
}

#[test]
fn plg32_all_rejections_look_the_same_and_leak_nothing() {
    let rig = Rig::new();
    let out = rig.start("flow-1", "bind-secret-1");
    let p = presented(&out);
    let state_value = p.expose().to_string();
    let c = conn("corp-idp");
    let errs = [
        rig.complete(&p, Some(&bind("bind-secret-2")), &c, FlowPurpose::Login),
        rig.complete(&p, Some(&bind("bind-secret-1")), &c, FlowPurpose::Login),
    ];
    let mut all: Vec<CompleteError> = errs.into_iter().filter_map(Result::err).collect();
    for (b, cn, purpose) in [
        ("bind-secret-1", "other-idp", FlowPurpose::Login),
        ("bind-secret-1", "corp-idp", FlowPurpose::Link),
        ("bind-secret-2", "corp-idp", FlowPurpose::Login),
    ] {
        let o = rig.start("flow-2", "bind-secret-1");
        all.push(
            rig.complete(&presented(&o), Some(&bind(b)), &conn(cn), purpose)
                .unwrap_err(),
        );
    }
    // 消費済みの再提示。
    all.push(
        rig.complete(&p, Some(&bind("bind-secret-1")), &c, FlowPurpose::Login)
            .unwrap_err(),
    );
    assert!(all.len() >= 5);
    let want = surface(&all[0]);
    for e in &all {
        let s = surface(e);
        assert_eq!(s, want);
        for t in &s {
            for secret in [
                state_value.as_str(),
                "bind-secret-1",
                "bind-secret-2",
                "corp-idp",
                "other-idp",
            ] {
                assert!(!t.contains(secret), "leaked");
            }
        }
    }
}
