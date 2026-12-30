//! 回転（接続の client secret の更新）の前後で流れが壊れないことの試験（`TASK-722` 5/8。`HOST-6`・`HOST-5`・`HOST-3`）。
//! 更新の実行は組込み先の担当で、ここでは代替アダプターの差し替えで表す〔モック〕。秘密値は実行時に作り、
//! 失敗の文言に出さない（`SECR-23`・`SECR-26`）。末尾の保持の走査は字句の検査で〔仮想〕。

use std::collections::BTreeSet;
use std::future::Future;
use std::path::Path;
use std::task::Poll;

use fandhe_auth_secret::SecretString;

use super::complete_error::CompleteRejectReason;
use super::connection_secrets::secrets_for_complete;
use super::connection_secrets_tests::{A, B, Rig, poll_once, shared_fake};
use super::connection_status_tests::{conn, enabled};
use super::{BeginOutcome, BeginRejectReason, ConnectionId};
use crate::secret_provider::fake::{ALL_FAILURES, FakeSecretProvider, Injected};
use crate::secret_provider::{ConnectionSecrets, SecretError, SecretProvider};

/// `shared_fake` が接続 A・B に登録する値と同じ値。
fn old_a() -> SecretString {
    SecretString::new(format!("val-{}", 6 * 7))
}

fn old_b() -> SecretString {
    SecretString::new(format!("val-{}", 7 * 8))
}

fn rotated(generation: u32) -> SecretString {
    SecretString::new(format!("rot-{generation}"))
}

pub(super) fn assert_secret(got: &ConnectionSecrets, want: &SecretString) {
    assert!(
        got.client_secret().expose() == want.expose(),
        "secret differs from the expected generation"
    );
}

/// 同じ `Rig` で始めた流れの `state` が互いに違うこと（`Seq` は連番のため）。
fn assert_distinct_states(flows: &[&BeginOutcome]) {
    let states: BTreeSet<&str> = flows.iter().map(|f| f.state().expose()).collect();
    assert!(states.len() == flows.len(), "flows share a state");
}

#[test]
fn host6_flows_begun_before_rotation_complete_with_the_new_secret() {
    let rig = Rig::new();
    let secrets = shared_fake();
    let a: Vec<_> = (0..3).map(|_| rig.start(A, &secrets).unwrap()).collect();
    let b = rig.start(B, &secrets).unwrap();
    assert_distinct_states(&[&a[0], &a[1], &a[2], &b]);

    secrets.replace_secret(&conn(A), rotated(1));

    for flow in &a {
        let got = rig.complete(flow, A, &secrets).unwrap();
        assert_secret(&got, &rotated(1));
        assert!(
            got.client_secret().expose() != old_a().expose(),
            "completion used the previous secret"
        );
    }
    assert_secret(&rig.complete(&b, B, &secrets).unwrap(), &old_b());
}

#[test]
fn host6_new_flow_right_after_rotation_passes_with_the_new_secret() {
    let rig = Rig::new();
    let secrets = shared_fake();
    secrets.replace_secret(&conn(A), rotated(1));
    let flow = rig.start(A, &secrets).unwrap();
    assert_secret(&rig.complete(&flow, A, &secrets).unwrap(), &rotated(1));
}

#[test]
fn host6_completion_uses_the_latest_of_repeated_rotations() {
    let rig = Rig::new();
    let secrets = shared_fake();
    let flow = rig.start(A, &secrets).unwrap();
    secrets.replace_secret(&conn(A), rotated(1));
    secrets.replace_secret(&conn(A), rotated(2));
    assert_secret(&rig.complete(&flow, A, &secrets).unwrap(), &rotated(2));
}

#[test]
fn host6_secret_is_fetched_once_at_begin_and_once_at_completion() {
    let rig = Rig::new();
    let secrets = shared_fake();
    let flow = rig.start(A, &secrets).unwrap();
    assert_eq!(secrets.requests(), [conn(A)]);
    secrets.replace_secret(&conn(A), rotated(1));
    rig.complete(&flow, A, &secrets).unwrap();
    assert_eq!(secrets.requests(), [conn(A), conn(A)]);
}

// HOST-5: 更新中の失敗は拒否し、旧い値で成功する経路を持たない。PLG-3: 消費した流れはやり直せない。
#[test]
fn host6_failure_during_rotation_rejects_and_recovery_uses_the_new_secret() {
    for failure in ALL_FAILURES {
        let rig = Rig::new();
        let secrets = shared_fake();
        let failed = rig.start(A, &secrets).unwrap();
        let pending = rig.start(A, &secrets).unwrap();
        assert_distinct_states(&[&failed, &pending]);

        secrets.replace_secret(&conn(A), rotated(1));
        secrets.set_outcome(&conn(A), failure);
        let err = rig.complete(&failed, A, &secrets).unwrap_err();
        assert_eq!(err.reason(), CompleteRejectReason::DependencyUnavailable);
        let puts = rig.store.puts.load(std::sync::atomic::Ordering::SeqCst);
        let err = rig.start(A, &secrets).unwrap_err();
        assert_eq!(err.reason(), BeginRejectReason::SecretUnavailable);
        assert_eq!(
            rig.store.puts.load(std::sync::atomic::Ordering::SeqCst),
            puts
        );

        secrets.set_outcome(&conn(A), Injected::Provide);
        let asked = secrets.requests().len();
        assert!(rig.complete(&failed, A, &secrets).is_err());
        assert_eq!(secrets.requests().len(), asked);
        assert_secret(&rig.complete(&pending, A, &secrets).unwrap(), &rotated(1));
    }
}

/// 呼び出しの時点で内側の future を作り、1 回だけ `Pending` を返してから解決する。
struct YieldOnce<'a>(&'a FakeSecretProvider);

impl SecretProvider for YieldOnce<'_> {
    fn connection_secrets(
        &self,
        id: &ConnectionId,
    ) -> impl Future<Output = Result<ConnectionSecrets, SecretError>> + Send {
        let inner = self.0.connection_secrets(id);
        async move {
            let mut yielded = false;
            std::future::poll_fn(move |_| {
                if std::mem::replace(&mut yielded, true) {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })
            .await;
            inner.await
        }
    }
}

#[test]
fn host6_rotation_during_a_pending_call_keeps_that_call_on_its_value() {
    let rig = Rig::new();
    let secrets = shared_fake();
    let first = rig.start(A, &secrets).unwrap();
    let next = rig.start(A, &secrets).unwrap();
    assert_distinct_states(&[&first, &next]);
    let asked = secrets.requests().len();
    let slow = YieldOnce(&secrets);

    rig.with_active(&first, A, &enabled(), |active, checked| {
        let mut call = std::pin::pin!(secrets_for_complete(active, checked, &slow));
        assert!(poll_once(call.as_mut()).is_pending());
        secrets.replace_secret(&conn(A), rotated(1));
        let Poll::Ready(got) = poll_once(call.as_mut()) else {
            panic!("call did not resolve");
        };
        assert_secret(&got?, &old_a());
        Ok(())
    })
    .unwrap();
    assert_eq!(secrets.requests().len(), asked + 1);

    assert_secret(&rig.complete(&next, A, &secrets).unwrap(), &rotated(1));
}

/// 呼び出しをまたいで値を持てる項目の語。
const STATEFUL: [&str; 10] = [
    "static ",
    "OnceLock",
    "LazyLock",
    "thread_local",
    "Mutex",
    "RwLock",
    "RefCell",
    "Cell<",
    "HashMap",
    "BTreeMap",
];

fn code_lines(src: &str) -> String {
    src.lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

fn stateful_words(code: &str) -> Vec<&'static str> {
    STATEFUL.into_iter().filter(|w| code.contains(w)).collect()
}

// HOST-6: 秘密を扱う本番部に、呼び出しをまたぐ入れ物が無い。
// 限界: 字句の走査で、実行時のメモリや、取り出した値の複製は見えない（消去は `SECR-22`）。
#[test]
fn host6_secret_modules_hold_no_state_between_calls() {
    // `secret_provider.rs` は trait より前にも `#[cfg(test)]` があるので、試験 module の位置で切る。
    let (provider, _) = include_str!("../secret_provider.rs")
        .split_once("#[cfg(test)]\nmod tests {")
        .expect("test module marker");
    let provider = code_lines(provider);
    let fetch = code_lines(include_str!("connection_secrets.rs"));
    assert!(provider.contains("pub struct ConnectionSecrets"));
    assert!(provider.contains("pub trait SecretProvider"));
    assert!(fetch.contains("fn fetch_connection_secrets"));

    assert_eq!(stateful_words(&provider), Vec::<&str>::new());
    assert_eq!(stateful_words(&fetch), Vec::<&str>::new());
    let complete = code_lines(include_str!("complete.rs"));
    assert!(complete.contains("async fn complete_external_login"));
    assert_eq!(stateful_words(&complete), Vec::<&str>::new());
    let planted = format!("{fetch}\nstatic KEPT: OnceLock<u8> = OnceLock::new();");
    assert_eq!(stateful_words(&planted), ["static ", "OnceLock"]);
}

/// 本番のファイルのうち `ConnectionSecrets` を名指すものを `root` からの相対パスで集める。
fn naming_files(root: &Path, dir: &Path, found: &mut BTreeSet<String>) {
    for entry in std::fs::read_dir(dir).expect("readable source dir") {
        let path = entry.expect("dir entry").path();
        let name = path.file_name().and_then(|n| n.to_str()).expect("name");
        if path.is_dir() {
            if name != "tests" {
                naming_files(root, &path, found);
            }
        } else if name.ends_with(".rs")
            && !name.ends_with("_tests.rs")
            && name != "tests.rs"
            && name != "fake.rs"
            && code_lines(&std::fs::read_to_string(&path).expect("readable source"))
                .contains("ConnectionSecrets")
        {
            let rel = path.strip_prefix(root).expect("under root");
            found.insert(rel.to_string_lossy().replace('\\', "/"));
        }
    }
}

// HOST-6: 型名を書く本番のファイル（`crates/core/src`）を固定する。増やすときは、保持しないことを確かめてから直す。
// 限界: 型名を書かず型推論で受けるだけの呼び出し元は見ない。
#[test]
fn host6_only_listed_production_files_name_the_secret_container() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut found = BTreeSet::new();
    naming_files(&root, &root, &mut found);
    assert_eq!(
        found.into_iter().collect::<Vec<_>>(),
        [
            // 完了の入口。検証の口へ参照で渡すだけで、保持しない（上の走査の対象）。
            "external_login/complete.rs",
            "external_login/connection_secrets.rs",
            "secret_provider.rs"
        ]
    );
}
