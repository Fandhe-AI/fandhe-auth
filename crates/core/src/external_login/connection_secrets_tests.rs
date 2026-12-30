//! 秘密を得られないときの拒否の試験（`TASK-722` 3/8。`HOST-5`）。
//! 開始は `start_external_login`（固定 → 登録値 → 接続の状態 → 秘密の確かめ → Plugin の URL → 照合 → 保存）、完了は「消費 → 結び付け → 接続・目的 → 接続の状態 → 秘密」の順に流す。
//! 契約に反する振る舞い（空・別の ID）はこのファイルの `Secrets` で作る。契約どおりの振る舞いは、名前に
//! `shared_fake` を含む試験が共用の `secret_provider::fake`、ほかの試験が `Secrets` を差し込む。
//! どちらも試験ビルドだけに置く（DPOL-28〜32）。秘密値は実行時に作り、失敗の文言に出さない（`SECR-23`）。

use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

use fandhe_auth_secret::SecretString;

use super::binding::verify_browser_binding;
use super::binding_tests::MapPort;
use super::complete_error::CompleteRejectReason;
use super::completion_target::verify_completion_target;
use super::connection_secrets::{
    SecretRejectReason, fetch_connection_secrets, require_secrets_for_begin, secrets_for_complete,
};
use super::connection_status::{
    ConnectionActiveVerified, ConnectionStatus, verify_connection_active,
};
use super::connection_status_tests::{Answer, SwitchLookup, bind, conn, enabled};
use super::connection_validate::ValidConnection;
use super::flow_seal::StoredFlow;
use super::flow_store::{
    ConsumeOutcome, FlowStateStore, FlowStoreError, PutOutcome, StateKey, consume_flow_state,
};
use super::flow_store_tests::{EXP, KeyMap, presented, run, store_checked};
use super::memory_flow_store::MemoryFlowStateStore;
use super::secrecy_scan::error_surface;
use super::start::{StartPorts, start_external_login};
use super::start_url_tests::{UrlPlugin, active_status, registry};
use super::state_tests::Seq;
use super::{
    BeginError, BeginOutcome, BeginPorts, BeginRejectReason, CompleteError, ConnectionId,
    FlowPurpose, pin_begin_flow,
};
use crate::external_login::BeginRequest;
use crate::secret_provider::fake::{ALL_FAILURES, FakeSecretProvider, Injected};
use crate::secret_provider::{ConnectionSecrets, SecretError, SecretProvider};

pub(super) const A: &str = "corp-idp";
pub(super) const B: &str = "other-idp";

/// 代替の口が接続ごとに返すもの。
#[derive(Clone, Copy)]
pub(super) enum Behave {
    Ok,
    Fail(SecretError),
    Empty,
    /// 別の接続 ID を載せて返す。
    Other(&'static str),
    Hang,
}

/// 接続 A の振る舞いを切り替えられる代替の口。B は常に成功する。
pub(super) struct Secrets {
    a: Mutex<Behave>,
    value_a: SecretString,
    value_b: SecretString,
    asked: Mutex<Vec<String>>,
}

impl Secrets {
    fn new(a: Behave) -> Self {
        Self::with_values(
            a,
            SecretString::new(format!("val-{}", 6 * 7)),
            SecretString::new(format!("val-{}", 7 * 8)),
        )
    }

    /// 接続 A・B の秘密を呼び出し側が渡す（走査の登録簿の値を流すため）。
    pub(super) fn with_values(a: Behave, value_a: SecretString, value_b: SecretString) -> Self {
        Self {
            a: Mutex::new(a),
            value_a,
            value_b,
            asked: Mutex::new(Vec::new()),
        }
    }

    fn set(&self, a: Behave) {
        *self.a.lock().unwrap() = a;
    }

    fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }
}

impl SecretProvider for Secrets {
    fn connection_secrets(
        &self,
        id: &ConnectionId,
    ) -> impl Future<Output = Result<ConnectionSecrets, SecretError>> + Send {
        self.asked.lock().unwrap().push(id.as_str().to_string());
        let behave = if id.as_str() == A {
            *self.a.lock().unwrap()
        } else {
            Behave::Ok
        };
        let value = if id.as_str() == A {
            self.value_a.clone()
        } else {
            self.value_b.clone()
        };
        let ready = match behave {
            Behave::Ok => Some(Ok(ConnectionSecrets::new(id.clone(), value))),
            Behave::Fail(e) => Some(Err(e)),
            Behave::Empty => Some(Ok(ConnectionSecrets::new(
                id.clone(),
                SecretString::new(String::new()),
            ))),
            Behave::Other(o) => Some(Ok(ConnectionSecrets::new(conn(o), value))),
            Behave::Hang => None,
        };
        async move {
            match ready {
                Some(r) => r,
                None => std::future::pending().await,
            }
        }
    }
}

/// 保存の回数を数える保存先。
#[derive(Default)]
pub(super) struct CountingStore {
    inner: MemoryFlowStateStore,
    pub(super) puts: AtomicUsize,
}

impl FlowStateStore for CountingStore {
    async fn put(&self, key: &StateKey, state: StoredFlow) -> Result<PutOutcome, FlowStoreError> {
        self.puts.fetch_add(1, Ordering::SeqCst);
        self.inner.put(key, state).await
    }

    async fn consume_once(
        &self,
        key: &StateKey,
        now_ms: i64,
    ) -> Result<ConsumeOutcome, FlowStoreError> {
        self.inner.consume_once(key, now_ms).await
    }
}

pub(super) struct Rig {
    keys: KeyMap,
    port: MapPort,
    pub(super) store: CountingStore,
    seq: Seq,
}

impl Rig {
    pub(super) fn new() -> Self {
        Self {
            keys: KeyMap::default(),
            port: MapPort::new(),
            store: CountingStore::default(),
            seq: Seq::new(),
        }
    }

    fn begin(&self, connection: &str) -> Result<BeginOutcome, BeginError> {
        let req = BeginRequest::new(conn(connection), FlowPurpose::Login, bind("b-1"));
        pin_begin_flow(
            &req,
            &super::plugin_check_tests::connections_of(&[(A, "plugin-a"), (B, "plugin-a")]),
            &super::plugin_check_tests::registry_of(&["plugin-a"]),
            super::flow_ttl_tests::expiry_at(EXP),
            BeginPorts {
                rng: &self.seq,
                binding: &self.port,
                digest: &super::pkce_tests::NullDigest,
                cipher: &super::pkce_tests::MapCipher::new(),
                nonce: &super::nonce_tests::MapNoncePort::new(),
            },
        )
    }

    pub(super) fn start(
        &self,
        connection: &str,
        secrets: &impl SecretProvider,
    ) -> Result<BeginOutcome, BeginError> {
        let req = BeginRequest::new(conn(connection), FlowPurpose::Login, bind("b-1"));
        let (status, plugin) = (active_status(), UrlPlugin::honest());
        run(start_external_login(
            &req,
            &registry(&[A, B]),
            &super::plugin_check_tests::registry_of(&["plugin-a"]),
            super::flow_ttl_tests::expiry_at(EXP),
            StartPorts {
                begin: BeginPorts {
                    rng: &self.seq,
                    binding: &self.port,
                    digest: &super::pkce_tests::NullDigest,
                    cipher: &super::pkce_tests::MapCipher::new(),
                    nonce: &super::nonce_tests::MapNoncePort::new(),
                },
                status: &status,
                secrets,
                plugin: &plugin,
                keys: &self.keys,
                store: &self.store,
            },
        ))
        .map(|started| started.outcome().clone())
    }

    /// 呼び出し側の秘密の口を使わずに保存する（完了の側だけを失敗させる準備）。
    pub(super) fn stored(&self, connection: &str) -> BeginOutcome {
        let out = self.begin(connection).unwrap();
        run(store_checked(&out, &self.keys, &self.store)).unwrap();
        out
    }

    pub(super) fn with_active<T>(
        &self,
        out: &BeginOutcome,
        connection: &str,
        lookup: &SwitchLookup,
        f: impl FnOnce(&ConnectionActiveVerified<'_>, &ValidConnection) -> Result<T, CompleteError>,
    ) -> Result<T, CompleteError> {
        let flow = run(consume_flow_state(
            &presented(out),
            EXP - 1,
            &self.keys,
            &super::pkce_tests::MapCipher::new(),
            &self.store,
        ))?;
        let verified = verify_browser_binding(&flow, Some(&bind("b-1")), &self.port)?;
        let target = verify_completion_target(&verified, &conn(connection), FlowPurpose::Login)?;
        let active = verify_connection_active(&target, lookup)?;
        let registry = registry(&[A, B]);
        let checked = registry.connection(&conn(connection)).expect("registered");
        f(&active, checked)
    }

    pub(super) fn complete(
        &self,
        out: &BeginOutcome,
        connection: &str,
        secrets: &impl SecretProvider,
    ) -> Result<ConnectionSecrets, CompleteError> {
        self.with_active(out, connection, &enabled(), |active, checked| {
            run(secrets_for_complete(active, checked, secrets))
        })
    }
}

/// 1 回だけ poll する（`run` は `Pending` で回り続ける）。
pub(super) fn poll_once<F: Future>(f: Pin<&mut F>) -> Poll<F::Output> {
    f.poll(&mut Context::from_waker(Waker::noop()))
}

/// 使えない秘密の全ての形と、期待する内部の理由。
pub(super) fn failures() -> Vec<(Behave, SecretRejectReason)> {
    // wildcard なしの match。種別を足すと落ちるので、下の一覧も見直す。
    let reason = |e: SecretError| match e {
        SecretError::Missing => SecretRejectReason::Missing,
        SecretError::Unavailable => SecretRejectReason::Unavailable,
        SecretError::Timeout => SecretRejectReason::Timeout,
        SecretError::PermissionDenied => SecretRejectReason::PermissionDenied,
    };
    let mut all: Vec<_> = [
        SecretError::Missing,
        SecretError::Unavailable,
        SecretError::Timeout,
        SecretError::PermissionDenied,
    ]
    .into_iter()
    .map(|e| (Behave::Fail(e), reason(e)))
    .collect();
    all.push((Behave::Empty, SecretRejectReason::EmptySecret));
    for other in [B, "Corp-IDP", "corp", "corp-idp-2"] {
        all.push((Behave::Other(other), SecretRejectReason::ConnectionMismatch));
    }
    all
}

#[test]
fn host5_positive_control_secret_available_passes_begin_and_completion() {
    let rig = Rig::new();
    let secrets = Secrets::new(Behave::Ok);
    let out = rig.start(A, &secrets).unwrap();
    assert_eq!(rig.store.puts.load(Ordering::SeqCst), 1);
    let got = rig.complete(&out, A, &secrets).unwrap();
    assert_eq!(got.connection_id().as_str(), A);
    assert!(
        got.client_secret().expose() == secrets.value_a.expose(),
        "secret differs from the requested connection's"
    );
    // 開始と完了で 1 回ずつ、固定した接続の ID だけを渡す（PLG-1）。
    assert_eq!(secrets.asked(), [A, A]);
}

#[test]
fn host5_every_failure_maps_to_its_internal_reason() {
    for (behave, want) in failures() {
        let secrets = Secrets::new(behave);
        let got = run(fetch_connection_secrets(&secrets, &conn(A)));
        assert_eq!(got.err(), Some(want));
        assert_eq!(secrets.asked(), [A]);
    }
}

#[test]
fn host5_every_failure_rejects_begin_and_stores_nothing() {
    for (behave, _) in failures() {
        let rig = Rig::new();
        let secrets = Secrets::new(behave);
        let err = rig.start(A, &secrets).unwrap_err();
        assert_eq!(err.reason(), BeginRejectReason::SecretUnavailable);
        assert_eq!(rig.store.puts.load(Ordering::SeqCst), 0);
        assert_eq!(secrets.asked(), [A]);
    }
}

#[test]
fn host5_every_failure_rejects_completion() {
    for (behave, _) in failures() {
        let rig = Rig::new();
        let out = rig.stored(A);
        let secrets = Secrets::new(behave);
        let err = rig.complete(&out, A, &secrets).unwrap_err();
        assert_eq!(err.reason(), CompleteRejectReason::DependencyUnavailable);
        assert_eq!(secrets.asked(), [A]);
    }
}

#[test]
fn host5_provider_is_not_called_when_an_earlier_check_fails() {
    let rig = Rig::new();
    let secrets = Secrets::new(Behave::Ok);
    assert!(rig.start("unregistered", &secrets).is_err());
    let out = rig.stored(A);
    let disabled = SwitchLookup::new(Answer::Status(ConnectionStatus::Disabled));
    let r = rig.with_active(&out, A, &disabled, |active, checked| {
        run(secrets_for_complete(active, checked, &secrets))
    });
    assert!(r.is_err());
    assert!(secrets.asked().is_empty());
}

#[test]
fn host5_thrt25_rejections_look_the_same_outside() {
    let unrelated_begin = Rig::new().begin("unregistered").unwrap_err();
    let want_begin = error_surface(&unrelated_begin);
    let rig = Rig::new();
    let out = rig.stored(A);
    let disabled = SwitchLookup::new(Answer::Status(ConnectionStatus::Disabled));
    let unrelated_complete = rig
        .with_active(&out, A, &disabled, |_, _| Ok(()))
        .unwrap_err();
    let want_complete = error_surface(&unrelated_complete);

    for (behave, reason) in failures() {
        let secrets = Secrets::new(behave);
        let begin = error_surface(&Rig::new().start(A, &secrets).unwrap_err());
        let rig = Rig::new();
        let out = rig.stored(A);
        let complete = error_surface(&rig.complete(&out, A, &secrets).unwrap_err());
        // error_surface は source の連なりも足すので、長さの一致は source が無いことも示す。
        assert_eq!(begin, want_begin);
        assert_eq!(complete, want_complete);
        let kind = format!("{reason:?}");
        for text in begin.iter().chain(&complete) {
            for hidden in [A, secrets.value_a.expose(), kind.as_str()] {
                assert!(!text.contains(hidden), "leaked");
            }
        }
    }
}

#[test]
fn host5_other_connection_continues_and_failure_is_not_remembered() {
    for (behave, _) in failures() {
        let secrets = Secrets::new(behave);
        let rig = Rig::new();
        assert!(rig.start(A, &secrets).is_err());

        let rig = Rig::new();
        let out = rig.start(B, &secrets).unwrap();
        let got = rig.complete(&out, B, &secrets).unwrap();
        assert!(
            got.client_secret().expose() == secrets.value_b.expose(),
            "secret differs from the requested connection's"
        );

        secrets.set(Behave::Ok);
        let rig = Rig::new();
        let out = rig.start(A, &secrets).unwrap();
        assert!(rig.complete(&out, A, &secrets).is_ok());
    }
}

// PLG-1: 有効だと確かめた流れと違う接続の値では、秘密を引かない。
#[test]
fn plg1_secrets_are_not_fetched_for_another_connection() {
    let rig = Rig::new();
    let secrets = Secrets::new(Behave::Ok);
    let out = rig.stored(A);
    let others = registry(&[A, B]);
    let other = others.connection(&conn(B)).expect("registered");
    let error = rig
        .with_active(&out, A, &enabled(), |active, _| {
            run(secrets_for_complete(active, other, &secrets)).map(|_| ())
        })
        .unwrap_err();
    assert_eq!(error.reason(), CompleteRejectReason::ConnectionMismatch);
    assert!(secrets.asked().is_empty());
}

#[test]
fn host5_unresolved_provider_never_succeeds() {
    let rig = Rig::new();
    let secrets = Secrets::new(Behave::Hang);
    let out = rig.begin(A).unwrap();
    let mut begin = std::pin::pin!(require_secrets_for_begin(&out, &secrets));
    assert!(poll_once(begin.as_mut()).is_pending());

    let out = rig.stored(A);
    let r = rig.with_active(&out, A, &enabled(), |active, checked| {
        let mut complete = std::pin::pin!(secrets_for_complete(active, checked, &secrets));
        assert!(poll_once(complete.as_mut()).is_pending());
        Ok(())
    });
    assert!(r.is_ok());
}

#[test]
fn host25_futures_are_send() {
    fn assert_send<T: Send>(_: &T) {}
    let rig = Rig::new();
    let secrets = Secrets::new(Behave::Ok);
    let out = rig.stored(A);
    assert_send(&require_secrets_for_begin(&out, &secrets));
    rig.with_active(&out, A, &enabled(), |active, checked| {
        assert_send(&secrets_for_complete(active, checked, &secrets));
        Ok(())
    })
    .unwrap();
}

/// A と B を登録した共用の代替アダプター。
pub(super) fn shared_fake() -> FakeSecretProvider {
    FakeSecretProvider::new([
        (conn(A), SecretString::new(format!("val-{}", 6 * 7))),
        (conn(B), SecretString::new(format!("val-{}", 7 * 8))),
    ])
}

#[test]
fn lib7_shared_fake_passes_begin_and_completion() {
    let rig = Rig::new();
    let secrets = shared_fake();
    let out = rig.start(A, &secrets).unwrap();
    let got = rig.complete(&out, A, &secrets).unwrap();
    assert_eq!(got.connection_id().as_str(), A);
    assert_eq!(secrets.requests(), [conn(A), conn(A)]);
}

#[test]
fn host5_shared_fake_failures_reject_and_other_connection_continues() {
    for failure in ALL_FAILURES {
        let want = match failure {
            Injected::Fail(SecretError::Missing) => SecretRejectReason::Missing,
            Injected::Fail(SecretError::Unavailable) => SecretRejectReason::Unavailable,
            Injected::Fail(SecretError::Timeout) => SecretRejectReason::Timeout,
            Injected::Fail(SecretError::PermissionDenied) => SecretRejectReason::PermissionDenied,
            Injected::Provide | Injected::NoResponse => panic!("not an immediate failure"),
        };
        let secrets = shared_fake();
        secrets.set_outcome(&conn(A), failure);
        let got = run(fetch_connection_secrets(&secrets, &conn(A)));
        assert_eq!(got.err(), Some(want));

        let rig = Rig::new();
        let err = rig.start(A, &secrets).unwrap_err();
        assert_eq!(err.reason(), BeginRejectReason::SecretUnavailable);
        assert_eq!(rig.store.puts.load(Ordering::SeqCst), 0);

        let out = rig.stored(A);
        let err = rig.complete(&out, A, &secrets).unwrap_err();
        assert_eq!(err.reason(), CompleteRejectReason::DependencyUnavailable);

        let rig = Rig::new();
        let out = rig.start(B, &secrets).unwrap();
        assert!(rig.complete(&out, B, &secrets).is_ok());
    }
}

#[test]
fn host5_shared_fake_no_response_never_passes_begin() {
    let rig = Rig::new();
    let secrets = shared_fake();
    secrets.set_outcome(&conn(A), Injected::NoResponse);
    let out = rig.begin(A).unwrap();
    let mut begin = std::pin::pin!(require_secrets_for_begin(&out, &secrets));
    assert!(poll_once(begin.as_mut()).is_pending());
}
