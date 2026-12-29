//! 接続の無効化で完了を止める試験（TASK-746 4/6。`PLG-40`・`PLG-32`・`THRT-25`）。
//! 本番と同じ順（消費 → 結び付け → 接続・目的 → 接続の状態）で流す。作成の数え役は〔仮想〕で、
//! 本物の作成（TASK-752・TASK-724）ではない。繰り返しの回数は要件の値ではない。
//! 代替の口は試験ファイルの中だけに置く（DPOL-28〜32）。無効化と完了の競合は `connection_race_tests`（5/6）。

use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use fandhe_auth_secret::SecretString;

use super::binding::verify_browser_binding;
use super::binding_tests::MapPort;
use super::complete_error::CompleteRejectReason as R;
use super::completion_target::verify_completion_target;
use super::connection_status::{
    ConnectionStatus, ConnectionStatusEntry, ConnectionStatusLookup, ConnectionStatusUnavailable,
    verify_connection_active,
};
use super::flow_store::consume_flow_state;
use super::flow_store_tests::{EXP, KeyMap, one, presented, run, store_checked};
use super::memory_flow_store::MemoryFlowStateStore;
use super::state_tests::Seq;
use super::{
    BeginOutcome, BeginPorts, BeginRequest, BrowserBinding, CompleteError, ConnectionId, FlowId,
    FlowPurpose, begin_external_login,
};

const ROUNDS: usize = 20;

/// 何を返すかを切り替えられる代替の口。呼び出しと渡された ID を数える。
pub(super) struct SwitchLookup {
    answer: Mutex<Answer>,
    calls: AtomicUsize,
    asked: Mutex<Vec<String>>,
}

#[derive(Clone)]
pub(super) enum Answer {
    Status(ConnectionStatus),
    Unknown,
    /// 別の ID を載せて返す（大小文字・空白・前方一致の実装の再現）。
    Other(String, ConnectionStatus),
    Fail,
}

impl SwitchLookup {
    pub(super) fn new(a: Answer) -> Self {
        Self {
            answer: Mutex::new(a),
            calls: AtomicUsize::new(0),
            asked: Mutex::new(Vec::new()),
        }
    }
    pub(super) fn set(&self, a: Answer) {
        *self.answer.lock().unwrap() = a;
    }
    /// 問い合わせを受けた接続 ID（順に）。
    pub(super) fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }
    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl ConnectionStatusLookup for SwitchLookup {
    fn status(
        &self,
        id: &ConnectionId,
    ) -> Result<Option<ConnectionStatusEntry>, ConnectionStatusUnavailable> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.asked.lock().unwrap().push(id.as_str().to_string());
        match self.answer.lock().unwrap().clone() {
            Answer::Status(s) => Ok(Some(ConnectionStatusEntry::new(id.clone(), s))),
            Answer::Unknown => Ok(None),
            Answer::Other(o, s) => Ok(Some(ConnectionStatusEntry::new(
                ConnectionId::new(o).unwrap(),
                s,
            ))),
            Answer::Fail => Err(ConnectionStatusUnavailable),
        }
    }
}

pub(super) struct Rig {
    keys: KeyMap,
    port: MapPort,
    store: MemoryFlowStateStore,
    seq: Seq,
    created: AtomicUsize,
}

pub(super) fn bind(v: &str) -> BrowserBinding {
    BrowserBinding::new(SecretString::new(v.to_string()))
}

pub(super) fn conn(v: &str) -> ConnectionId {
    ConnectionId::new(v).unwrap()
}

impl Rig {
    pub(super) fn new() -> Self {
        Self {
            keys: KeyMap::default(),
            port: MapPort::new(),
            store: MemoryFlowStateStore::default(),
            seq: Seq::new(),
            created: AtomicUsize::new(0),
        }
    }

    pub(super) fn start(&self, flow: &str) -> BeginOutcome {
        self.start_for(flow, FlowPurpose::Login)
    }

    /// 開始の口は連結・step-up を拒否する（`TASK-752` まで）ので、保存の前に目的を差し替える〔仮想〕。
    pub(super) fn start_for(&self, flow: &str, purpose: FlowPurpose) -> BeginOutcome {
        let req = BeginRequest::new(conn("corp-idp"), FlowPurpose::Login, bind("b-1"));
        let mut out = begin_external_login(
            &req,
            &one(),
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
        out.flow_state.purpose = purpose;
        run(store_checked(&out, &self.keys, &self.store)).unwrap();
        out
    }

    /// 完了の側を本番の順に流す。全ての検査を通ったときだけ「作成」を 1 数える。
    pub(super) fn complete(
        &self,
        state: &SecretString,
        callback: &ConnectionId,
        lookup: &dyn ConnectionStatusLookup,
    ) -> Result<(), CompleteError> {
        self.complete_for(state, callback, FlowPurpose::Login, lookup)
    }

    pub(super) fn complete_for(
        &self,
        state: &SecretString,
        callback: &ConnectionId,
        purpose: FlowPurpose,
        lookup: &dyn ConnectionStatusLookup,
    ) -> Result<(), CompleteError> {
        let flow = run(consume_flow_state(state, EXP - 1, &self.keys, &self.store))?;
        let verified = verify_browser_binding(&flow, Some(&bind("b-1")), &self.port)?;
        let target = verify_completion_target(&verified, callback, purpose)?;
        let active = verify_connection_active(&target, lookup)?;
        assert_eq!(active.flow_state().connection_id().as_str(), "corp-idp");
        assert_eq!(format!("{active:?}"), "ConnectionActiveVerified");
        self.created.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    pub(super) fn created(&self) -> usize {
        self.created.load(Ordering::SeqCst)
    }
}

pub(super) fn reason(r: Result<(), CompleteError>) -> R {
    r.expect_err("must be rejected").reason()
}

pub(super) fn enabled() -> SwitchLookup {
    SwitchLookup::new(Answer::Status(ConnectionStatus::Enabled))
}

#[test]
fn plg40_positive_control_enabled_passes_and_creates_once() {
    let rig = Rig::new();
    let lk = enabled();
    let out = rig.start("flow-1");
    assert!(
        rig.complete(&presented(&out), &conn("corp-idp"), &lk)
            .is_ok()
    );
    assert_eq!(rig.created(), 1);
}

#[test]
fn plg40_1_disabled_after_begin_is_rejected() {
    for _ in 0..ROUNDS {
        let rig = Rig::new();
        let lk = enabled();
        let out = rig.start("flow-1");
        lk.set(Answer::Status(ConnectionStatus::Disabled));
        let r = rig.complete(&presented(&out), &conn("corp-idp"), &lk);
        assert_eq!(reason(r), R::ConnectionDisabled);
        assert_eq!(rig.created(), 0);
    }
}

#[test]
fn plg40_status_is_read_at_completion_not_at_begin() {
    let rig = Rig::new();
    let lk = enabled();
    let out = rig.start("flow-1");
    // 開始では口を引かず、消費・照合の前にも引かない。
    assert_eq!(lk.calls(), 0);
    lk.set(Answer::Status(ConnectionStatus::Disabled));
    lk.set(Answer::Status(ConnectionStatus::Enabled));
    assert!(
        rig.complete(&presented(&out), &conn("corp-idp"), &lk)
            .is_ok()
    );
    assert_eq!(lk.calls(), 1);
    assert_eq!(rig.created(), 1);
}

#[test]
fn plg40_status_is_not_consulted_when_an_earlier_check_fails() {
    let rig = Rig::new();
    let lk = enabled();
    let out = rig.start("flow-1");
    let r = rig.complete(&presented(&out), &conn("other-idp"), &lk);
    assert_eq!(reason(r), R::ConnectionMismatch);
    assert_eq!(lk.calls(), 0);
}

#[test]
fn plg40_3_replay_after_rejection_is_rejected_even_if_reenabled() {
    for reenable in [false, true] {
        let rig = Rig::new();
        let lk = SwitchLookup::new(Answer::Status(ConnectionStatus::Disabled));
        let out = rig.start("flow-1");
        let p = presented(&out);
        let c = conn("corp-idp");
        assert_eq!(reason(rig.complete(&p, &c, &lk)), R::ConnectionDisabled);
        if reenable {
            lk.set(Answer::Status(ConnectionStatus::Enabled));
        }
        for _ in 0..ROUNDS {
            assert_eq!(reason(rig.complete(&p, &c, &lk)), R::StateConsumed);
        }
        assert_eq!(rig.created(), 0);
    }
}

#[test]
fn plg40_unknown_mismatched_id_and_port_failure_are_rejected() {
    let cases = [
        (Answer::Unknown, R::ConnectionUnknown),
        (
            Answer::Other("Corp-IDP".into(), ConnectionStatus::Enabled),
            R::ConnectionUnknown,
        ),
        (
            Answer::Other(" corp-idp".into(), ConnectionStatus::Enabled),
            R::ConnectionUnknown,
        ),
        (
            Answer::Other("corp-idp-2".into(), ConnectionStatus::Enabled),
            R::ConnectionUnknown,
        ),
        (
            Answer::Other("corp".into(), ConnectionStatus::Enabled),
            R::ConnectionUnknown,
        ),
        (Answer::Fail, R::DependencyUnavailable),
    ];
    for (a, want) in cases {
        let rig = Rig::new();
        let lk = SwitchLookup::new(a);
        let out = rig.start("flow-1");
        let r = rig.complete(&presented(&out), &conn("corp-idp"), &lk);
        assert_eq!(reason(r), want);
        assert_eq!(rig.created(), 0);
    }
}

#[test]
fn plg1_status_is_asked_for_the_pinned_connection_only() {
    let rig = Rig::new();
    let lk = enabled();
    let out = rig.start("flow-1");
    rig.complete(&presented(&out), &conn("corp-idp"), &lk)
        .unwrap();
    assert_eq!(*lk.asked.lock().unwrap(), vec!["corp-idp".to_string()]);
}

#[test]
fn plg32_disabled_looks_the_same_outside() {
    let secret_conn = "corp-idp";
    let mut errs: Vec<(String, CompleteError)> = Vec::new();
    let answers = [
        Answer::Status(ConnectionStatus::Disabled),
        Answer::Unknown,
        Answer::Fail,
        Answer::Other("x".into(), ConnectionStatus::Enabled),
    ];
    for (i, a) in answers.into_iter().enumerate() {
        let rig = Rig::new();
        let lk = SwitchLookup::new(a);
        let out = rig.start("flow-1");
        let p = presented(&out);
        let state_value = p.expose().to_string();
        errs.push((
            state_value.clone(),
            rig.complete(&p, &conn(secret_conn), &lk).unwrap_err(),
        ));
        // 消費済みの再提示と別の接続のコールバックも同じ面になる。
        errs.push((
            state_value,
            rig.complete(&p, &conn(secret_conn), &lk).unwrap_err(),
        ));
        let o2 = rig.start(&format!("flow-b{i}"));
        errs.push((
            presented(&o2).expose().to_string(),
            rig.complete(&presented(&o2), &conn("other-idp"), &lk)
                .unwrap_err(),
        ));
    }
    let want = super::secrecy_scan::error_surface(&errs[0].1);
    for (state_value, e) in &errs {
        let s = super::secrecy_scan::error_surface(e);
        assert_eq!(s, want);
        for t in &s {
            for secret in [state_value.as_str(), secret_conn, "other-idp"] {
                assert!(!t.contains(secret), "leaked");
            }
        }
    }
}
