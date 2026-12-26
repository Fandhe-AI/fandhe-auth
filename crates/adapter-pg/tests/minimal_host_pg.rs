//! 参照実装を保存先にした最小の組込み先をハーネスで起動する試験（TASK-716・#7888。`LIB-4`〜`LIB-7`）。
//! DB を使う試験は `#[ignore]`（`make it-db`）。結果は〔仮想〕〔モック〕で、確定に数えない（`ACPT-7`）。
//! 値は実行時に作り、失敗の表示に値を出さない（`SECR-23`）。
//! `build` と呼び出しで `block_on` するので、`#[tokio::test]` でなく自前の runtime を使う。

mod common;

use common::minimal_host::{PgHostStores, connect, pg_host};
use common::{rand_secret, sha256};
use fandhe_auth_core::db_contract::{
    AuthCodeClientId, AuthCodeRedirectUri, AuthCodeScope, ChangeKind, NewPendingAuthz,
    PendingAuthzCapacity, PendingAuthzKey, PendingAuthzRequest, PendingAuthzStore,
    PkceS256Challenge, PresentedSession, PrincipalId, Recorded, SessionLineageId, SessionRecord,
    SessionRevocation, SessionStore, SessionValueHash,
};
use fandhe_auth_it_harness::{
    Database, DatabaseConfig, EndpointHandle, Harness, HarnessConfig, HarnessErrorKind,
    HostComponent, VersionInfo,
};
use fandhe_auth_secret::SecretString;
use tokio::runtime::{Handle, Runtime};

const NOW: i64 = 1_000;
const EXPIRES: i64 = 100_000;
const REV: &str = "0123456789abcdef0123456789abcdef01234567";

fn runtime() -> Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime")
}

/// DB の接続情報を起動時に読んで組み立てる Host の構成要素。
fn pg_component(endpoint: EndpointHandle, rt: Handle) -> HostComponent<PgHostStores> {
    HostComponent::deferred(move || {
        let ep = endpoint.get()?;
        pg_host(rt.block_on(connect(&ep))?)
    })
}

#[test]
fn start_fails_when_the_database_is_not_running() {
    let rt = runtime();
    let endpoint = Database::new(DatabaseConfig::new()).endpoint_handle();
    let component = pg_component(endpoint, rt.handle().clone());
    let handle = component.handle();
    let err = Harness::start(HarnessConfig::new().with(Box::new(component)))
        .err()
        .expect("start fails");
    assert_eq!(err.kind(), HarnessErrorKind::StartFailed);
    assert_eq!(err.to_string(), "harness error: StartFailed (Host)");
    assert!(!handle.is_running());
}

#[test]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
fn host_on_postgres_keeps_state_in_the_database() {
    let rt = runtime();
    let db = Database::new(DatabaseConfig::new());
    let endpoint = db.endpoint_handle();
    let component = pg_component(endpoint.clone(), rt.handle().clone());
    let handle = component.handle();
    let running = Harness::start(
        HarnessConfig::new()
            .with(Box::new(component))
            .with(Box::new(db)),
    )
    .expect("harness starts");
    let ep = endpoint.get().expect("endpoint");

    // 別のプール。表の作成を繰り返しても通ることも兼ねる。
    let other = rt.block_on(connect(&ep)).expect("second pool");

    let raw = rand_secret();
    let digest: [u8; 32] = sha256(&raw).try_into().expect("32 bytes");
    let principal = PrincipalId::new(vec![7; 8]).expect("principal");
    let row = SessionRecord::at_login(
        SessionLineageId::new(vec![1, 2]).expect("lineage"),
        principal,
        SessionValueHash::new(digest),
        NOW,
        EXPIRES,
        fandhe_auth_core::auth_config::AuthConfig::new().session_idle_timeout(),
        NOW,
    )
    .expect("record");
    let presented = PresentedSession::new(SecretString::new(raw.clone())).expect("presented");
    let key_value = rand_secret();
    let key = || PendingAuthzKey::new(SecretString::new(key_value.clone())).expect("key");
    let request = PendingAuthzRequest::new(
        AuthCodeClientId::new(vec![1]).expect("client"),
        AuthCodeRedirectUri::new("https://rp.example/cb".to_owned()).expect("uri"),
        PkceS256Challenge::new(&[5; 32]).expect("pkce"),
        AuthCodeScope::new(["openid".to_owned()]).expect("scope"),
        None,
        None,
        None,
        None,
    );
    let pending = NewPendingAuthz::new(key(), request, NOW, EXPIRES).expect("pending");
    let capacity = PendingAuthzCapacity::new(1_000.try_into().expect("nonzero"));

    handle
        .with(|h| {
            rt.block_on(async {
                let stores = h.store();
                stores
                    .session
                    .insert_session(Recorded::new(row, ChangeKind::Issuance))
                    .await
                    .expect("insert");
                let auth = stores
                    .session
                    .authenticate_session(&presented, NOW + 1)
                    .await
                    .expect("authenticate");
                assert!(auth.is_some());
                assert!(
                    other
                        .session
                        .authenticate_session(&presented, NOW + 1)
                        .await
                        .expect("authenticate from another pool")
                        .is_some()
                );
                stores
                    .pending_authz
                    .hold_pending_authz(&pending, capacity)
                    .await
                    .expect("hold");
                assert!(
                    other
                        .pending_authz
                        .find_pending_authz(&key(), NOW + 1)
                        .await
                        .expect("find")
                        .is_some()
                );
                let id = stores.session.session_id_for_presented(&presented);
                stores
                    .session
                    .revoke_session(Recorded::new(
                        SessionRevocation::new(id, NOW + 2),
                        ChangeKind::Revocation,
                    ))
                    .await
                    .expect("revoke");
                assert!(
                    other
                        .session
                        .authenticate_session(&presented, NOW + 3)
                        .await
                        .expect("authenticate after revoke")
                        .is_none()
                );
            });
        })
        .expect("running host");

    // 秘密値の非露出は、DB の操作の後に取った記録で照合する（`SECR-6`・`SECR-23`）。
    let version = VersionInfo::new("0.0.0", REV, false, REV, "rustc 1.100.0").unwrap();
    let record = running.run_record(version).unwrap().to_string();
    assert!(record.contains("component: Database started real\n"));
    assert!(record.contains("component: Host started real\n"));

    let shown = format!("{handle:?}{}", handle.with(|h| format!("{h:?}")).unwrap());
    for secret in [ep.password.expose(), raw.as_str(), key_value.as_str()] {
        assert!(!shown.contains(secret) && !record.contains(secret));
    }

    handle
        .with(|h| rt.block_on(h.store().close()))
        .expect("close");
    rt.block_on(other.close());
    running.stop().expect("stops");
    assert!(handle.with(|_| ()).is_none());
}
