//! 外部ログインの開始の順序の試験（`TASK-722`。`HOST-5`・`HOST-25`・`PLG-1`・`PLG-3`・`THRT-25`）。
//! 秘密の 4 種別の失敗・空・別の接続は、同じ処理を通る `connection_secrets_tests` が持つ。
//! 代替の口は試験ビルドだけに置く（DPOL-28〜32）。〔モック〕の範囲で、行の確定に数えない（`ACPT-7`）。

use std::cell::Cell;
use std::future::Future;
use std::marker::PhantomData;
use std::sync::atomic::Ordering;
use std::task::Poll;

use super::binding_tests::MapPort;
use super::connection_secrets::{BeginSecretsVerified, require_secrets_for_begin};
use super::connection_secrets_tests::{A, CountingStore, poll_once, shared_fake};
use super::connection_status_tests::{bind, conn};
use super::flow_store::{FlowStateStore, FlowStoreError, StateKeyPort, consume_flow_state};
use super::flow_store_tests::{Broken, EXP, FailingKeys, KeyMap, presented, run};
use super::nonce_tests::MapNoncePort;
use super::pkce_tests::{MapCipher, NullDigest};
use super::secrecy_scan::error_surface;
use super::start::{StartPorts, StartedExternalLogin, start_external_login};
use super::start_url_tests::{UrlPlugin, active_status, registry};
use super::state_tests::Seq;
use super::{BeginError, BeginPorts, BeginRejectReason, BeginRequest, FlowId, FlowPurpose};
use crate::dpop::thumbprint::Sha256Port;
use crate::secret_provider::fake::{FakeSecretProvider, Injected};

fn assert_send<T: Send>(_: &T) {}

/// 固定の段の口を、呼び出し側の局所の値から束ねる。
fn ports<'a>(
    seq: &'a Seq,
    binding: &'a MapPort,
    cipher: &'a MapCipher,
    nonce: &'a MapNoncePort,
) -> BeginPorts<'a> {
    BeginPorts {
        rng: seq,
        binding,
        digest: &NullDigest,
        verifier_cipher: cipher,
        nonce,
    }
}

type Ports<'a, S> = StartPorts<'a, FakeSecretProvider, S, UrlPlugin>;

fn start<S: FlowStateStore>(
    connection: &str,
    purpose: FlowPurpose,
    ports: Ports<'_, S>,
) -> impl Future<Output = Result<StartedExternalLogin, BeginError>> + Send {
    // future が登録簿を借り続けるので、試験の間は残す。
    let connections = Box::leak(Box::new(registry(&[A])));
    let req = BeginRequest::new(conn(connection), purpose, bind("b-1"));
    start_external_login(
        &req,
        connections,
        &super::plugin_check_tests::registry_of(&["plugin-a"]),
        FlowId::new("flow-1").unwrap(),
        super::flow_ttl_tests::expiry_at(EXP),
        ports,
    )
}

// PLG-1・PLG-3: 固定した接続の秘密を 1 回だけ確かめ、保存した流れは完了の側で取り出せる。
#[test]
fn plg3_start_stores_once_after_asking_the_pinned_connection() {
    let (seq, port, cipher, nonce) = (
        Seq::new(),
        MapPort::new(),
        MapCipher::new(),
        MapNoncePort::new(),
    );
    let (secrets, keys, store) = (shared_fake(), KeyMap::default(), CountingStore::default());
    let out = run(start(
        A,
        FlowPurpose::Login,
        StartPorts {
            begin: ports(&seq, &port, &cipher, &nonce),
            status: &active_status(),
            plugin: &UrlPlugin::honest(),
            secrets: &secrets,
            keys: &keys,
            store: &store,
        },
    ))
    .unwrap();
    assert_eq!(store.puts.load(Ordering::SeqCst), 1);
    assert_eq!(secrets.requests(), [conn(A)]);
    let presented = presented(out.outcome());
    let flow = run(consume_flow_state(&presented, EXP - 1, &keys, &store)).unwrap();
    assert_eq!(flow.connection_id().as_str(), A);
}

// HOST-5: 固定で拒否した開始は、秘密の口も保存も呼ばない。
#[test]
fn host5_rejected_pin_asks_no_secret_and_stores_nothing() {
    let cases = [
        (
            "unregistered",
            FlowPurpose::Login,
            BeginRejectReason::ConnectionUnknown,
        ),
        (A, FlowPurpose::Link, BeginRejectReason::PurposeNotSupported),
    ];
    for (connection, purpose, want) in cases {
        let (seq, port, cipher, nonce) = (
            Seq::new(),
            MapPort::new(),
            MapCipher::new(),
            MapNoncePort::new(),
        );
        let (secrets, keys, store) = (shared_fake(), KeyMap::default(), CountingStore::default());
        let err = run(start(
            connection,
            purpose,
            StartPorts {
                begin: ports(&seq, &port, &cipher, &nonce),
                status: &active_status(),
                plugin: &UrlPlugin::honest(),
                secrets: &secrets,
                keys: &keys,
                store: &store,
            },
        ))
        .unwrap_err();
        assert_eq!(err.reason(), want);
        assert!(secrets.requests().is_empty());
        assert_eq!(store.puts.load(Ordering::SeqCst), 0);
    }
}

// HOST-5: 秘密の口が応答しない間は成功を返さず、状態を保存しない。
#[test]
fn host5_no_response_keeps_start_pending_and_stores_nothing() {
    let (seq, port, cipher, nonce) = (
        Seq::new(),
        MapPort::new(),
        MapCipher::new(),
        MapNoncePort::new(),
    );
    let (secrets, keys, store) = (shared_fake(), KeyMap::default(), CountingStore::default());
    secrets.set_outcome(&conn(A), Injected::NoResponse);
    let (status, plugin) = (active_status(), UrlPlugin::honest());
    let mut pending = std::pin::pin!(start(
        A,
        FlowPurpose::Login,
        StartPorts {
            begin: ports(&seq, &port, &cipher, &nonce),
            status: &status,
            plugin: &plugin,
            secrets: &secrets,
            keys: &keys,
            store: &store,
        },
    ));
    for _ in 0..3 {
        assert!(matches!(poll_once(pending.as_mut()), Poll::Pending));
    }
    assert_eq!(store.puts.load(Ordering::SeqCst), 0);
}

fn rejected_after_secrets<S: FlowStateStore>(keys: &dyn StateKeyPort, store: &S) -> BeginError {
    let (seq, port, cipher, nonce) = (
        Seq::new(),
        MapPort::new(),
        MapCipher::new(),
        MapNoncePort::new(),
    );
    let secrets = shared_fake();
    let err = run(start(
        A,
        FlowPurpose::Login,
        StartPorts {
            begin: ports(&seq, &port, &cipher, &nonce),
            status: &active_status(),
            plugin: &UrlPlugin::honest(),
            secrets: &secrets,
            keys,
            store,
        },
    ))
    .unwrap_err();
    assert_eq!(secrets.requests(), [conn(A)]);
    err
}

// PLG-3・THRT-25: 保存できない開始は拒否し、外向きの形は秘密の失敗・未登録の接続と変わらない。
#[test]
fn thrt25_store_failures_look_like_other_rejections() {
    let (seq, port, cipher, nonce) = (
        Seq::new(),
        MapPort::new(),
        MapCipher::new(),
        MapNoncePort::new(),
    );
    let (secrets, keys, store) = (shared_fake(), KeyMap::default(), CountingStore::default());
    let unknown = run(start(
        "unregistered",
        FlowPurpose::Login,
        StartPorts {
            begin: ports(&seq, &port, &cipher, &nonce),
            status: &active_status(),
            plugin: &UrlPlugin::honest(),
            secrets: &secrets,
            keys: &keys,
            store: &store,
        },
    ))
    .unwrap_err();
    secrets.set_outcome(
        &conn(A),
        Injected::Fail(crate::secret_provider::SecretError::Missing),
    );
    let refused = run(start(
        A,
        FlowPurpose::Login,
        StartPorts {
            begin: ports(&seq, &port, &cipher, &nonce),
            status: &active_status(),
            plugin: &UrlPlugin::honest(),
            secrets: &secrets,
            keys: &keys,
            store: &store,
        },
    ))
    .unwrap_err();
    let want = error_surface(&unknown);
    assert_eq!(error_surface(&refused), want);

    let failures = [
        rejected_after_secrets(&keys, &Broken(FlowStoreError::Retryable)),
        rejected_after_secrets(&keys, &Broken(FlowStoreError::Unknown)),
        rejected_after_secrets(&FailingKeys, &CountingStore::default()),
    ];
    for err in failures {
        assert_eq!(err.reason(), BeginRejectReason::StateStoreUnavailable);
        assert_eq!(error_surface(&err), want);
    }
}

/// `Sync` でない SHA-256 の口（中身は `NullDigest`）。
struct NotSyncSha(PhantomData<Cell<()>>);

impl Sha256Port for NotSyncSha {
    fn digest(&self, input: &[u8]) -> [u8; 32] {
        NullDigest.digest(input)
    }
}

// HOST-25: 固定の段だけが使う口が `Sync` でなくても、返る future は `Send`。
#[test]
fn host25_start_future_is_send_with_non_sync_pin_ports() {
    let (seq, port, cipher, nonce) = (
        Seq::new(),
        MapPort::new(),
        MapCipher::new(),
        MapNoncePort::new(),
    );
    let (secrets, keys, store) = (shared_fake(), KeyMap::default(), CountingStore::default());
    let sha = NotSyncSha(PhantomData);
    let req = BeginRequest::new(conn(A), FlowPurpose::Login, bind("b-1"));
    let connections = registry(&[A]);
    let (status, plugin) = (active_status(), UrlPlugin::honest());
    let future = start_external_login(
        &req,
        &connections,
        &super::plugin_check_tests::registry_of(&["plugin-a"]),
        FlowId::new("flow-1").unwrap(),
        super::flow_ttl_tests::expiry_at(EXP),
        StartPorts {
            begin: BeginPorts {
                digest: &sha,
                ..ports(&seq, &port, &cipher, &nonce)
            },
            status: &status,
            plugin: &plugin,
            secrets: &secrets,
            keys: &keys,
            store: &store,
        },
    );
    assert_send(&future);
    assert!(run(future).is_ok());
}

macro_rules! assert_not_impl {
    ($t:ty: $($bound:tt)+) => {
        const _: fn() = || {
            trait AmbiguousIfImpl<A> {
                fn some_item() {}
            }
            impl<T: ?Sized> AmbiguousIfImpl<()> for T {}
            impl<T: ?Sized + $($bound)+> AmbiguousIfImpl<u8> for T {}
            let _ = <$t as AmbiguousIfImpl<_>>::some_item;
        };
    };
}

assert_not_impl!(BeginSecretsVerified<'static>: Clone);
assert_not_impl!(BeginSecretsVerified<'static>: Default);

// SECR-11: 印の表示は固定の文字列。
#[test]
fn secr11_begin_proof_debug_is_fixed() {
    let out = super::flow_store_tests::begin(&Seq::new(), "b-1");
    let secrets = shared_fake();
    let proof = run(require_secrets_for_begin(&out, &secrets)).unwrap();
    assert_eq!(format!("{proof:?}"), "BeginSecretsVerified");
    assert_eq!(format!("{proof:#?}"), "BeginSecretsVerified");
}

/// 状態を保存できる呼び出しの字句。
const PUT_CALLS: [&str; 2] = [".put(", "::put("];
const STORE_CALL: [&str; 1] = ["store_flow_state("];

/// `(相対パス, 本文)` ごとの、注記でない行に `needles` が現れる件数。0 件のファイルは除く。
fn calls_by_file<'a>(sources: &'a [(String, String)], needles: &[&str]) -> Vec<(&'a str, usize)> {
    sources
        .iter()
        .map(|(name, src)| {
            let count = src
                .lines()
                .filter(|l| !l.trim_start().starts_with("//"))
                .map(|l| needles.iter().map(|n| l.matches(n).count()).sum::<usize>())
                .sum();
            (name.as_str(), count)
        })
        .filter(|(_, count)| *count > 0)
        .collect()
}

/// `external_login` の本番のファイル。試験専用のファイルは除く。
fn production_sources() -> Vec<(String, String)> {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let read = |p: std::path::PathBuf| std::fs::read_to_string(p).expect("readable source");
    let mut out = vec![(
        "external_login.rs".to_string(),
        read(src.join("external_login.rs")),
    )];
    for entry in std::fs::read_dir(src.join("external_login")).expect("readable source dir") {
        let path = entry.expect("dir entry").path();
        assert!(path.is_file(), "scan does not descend into directories");
        let name = path.file_name().and_then(|n| n.to_str()).expect("name");
        if !name.ends_with("_tests.rs")
            && name != "memory_flow_store.rs"
            && name != "secrecy_scan.rs"
        {
            out.push((name.to_string(), read(path.clone())));
        }
    }
    out.sort();
    out
}

// HOST-5: 型で縛れない `put` の直接の呼び出しが本番に増えていないことを、ファイルごとの件数で固定する。
// `store_flow_state(` の `flow_store.rs` の 1 件は定義の行。
// 限界: 字句の走査で、別名の取り込み・マクロ・関数の値渡しを経た呼び出しは見ない。
#[test]
fn host5_only_the_checked_path_reaches_put() {
    let mut sources = production_sources();
    assert_eq!(calls_by_file(&sources, &PUT_CALLS), [("flow_store.rs", 1)]);
    assert_eq!(
        calls_by_file(&sources, &STORE_CALL),
        [("flow_store.rs", 1), ("start.rs", 1)]
    );
    // 照合の期待値を作る本番の場所は開始の順序の 1 箇所だけ。
    assert_eq!(
        calls_by_file(&sources, &["ExpectedAuthorizationRequest::new("]),
        [("start.rs", 1)]
    );
    // 陽性対照: 既に呼んでいるファイルに足した 2 件目と、別のファイルの呼び出し。
    for (name, src) in &mut sources {
        if name == "flow_store.rs" || name == "start.rs" {
            src.push_str("\nstore.put(&k, s);\nstore_flow_state(&v, k, s);");
        }
    }
    sources.push((
        "planted.rs".to_string(),
        "FlowStateStore::put(&store, &k, s);\nstore_flow_state(&v, k, s);".to_string(),
    ));
    assert_eq!(
        calls_by_file(&sources, &PUT_CALLS),
        [("flow_store.rs", 2), ("start.rs", 1), ("planted.rs", 1)]
    );
    assert_eq!(
        calls_by_file(&sources, &STORE_CALL),
        [("flow_store.rs", 2), ("start.rs", 2), ("planted.rs", 1)]
    );
}
