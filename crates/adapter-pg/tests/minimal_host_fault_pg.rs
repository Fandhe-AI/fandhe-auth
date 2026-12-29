//! DB の遮断を最小の組込み先の DB 版に結ぶ試験（TASK-716・#7889。`ORST-17`・`AUDB-28`・`LIB-4`〜`LIB-7`）。
//!
//! 役割: Host の接続情報を転送器のものにし、遮断の間の操作が成功も契約の答えも返さないことと、解除の後に
//! 同じ Host で戻ることを確かめる。結果は拒否側・比較不能を分け、比較不能は合格にも拒否にも数えない。
//! 分類の名前・`Retryable` を比較不能に置くこと・呼び出しの上限は仮置きで、人の確認待ち。
//! DB を使う試験は `#[ignore]`（`make it-db`）。結果は〔仮想〕〔モック〕で、確定に数えない（`ACPT-7`）。
//! 値は実行時に作り、失敗の表示に値を出さない（`SECR-23`）。

mod common;

use std::cell::RefCell;
use std::future::Future;
use std::rc::Rc;
use std::time::{Duration, Instant, SystemTime};

use common::minimal_host::{connect, pg_component, runtime};
use common::{rand_secret, sha256};
use fandhe_auth_core::db_contract::{
    AuthCodeClientId, AuthCodeRedirectUri, AuthCodeScope, ChangeKind, NewPendingAuthz,
    PendingAuthzCapacity, PendingAuthzKey, PendingAuthzRequest, PendingAuthzStore,
    PkceS256Challenge, PresentedSession, PrincipalId, Recorded, Rejection, SessionLineageId,
    SessionRecord, SessionStore, SessionValueHash, StoreError,
};
use fandhe_auth_core::pending_authz_display::{PendingAuthzDisplay, pending_authz_display};
use fandhe_auth_it_harness::fault::DbFaultProxy;
use fandhe_auth_it_harness::{
    Database, DatabaseConfig, FaultTimeline, Harness, HarnessConfig, HarnessErrorKind,
    UtcTimestamp, VersionInfo,
};
use fandhe_auth_secret::SecretString;

const NOW: i64 = 1_000;
const EXPIRES: i64 = 100_000;
const REV: &str = "0123456789abcdef0123456789abcdef01234567";
/// 操作 1 回の上限（開発の値。THRT-29）。`connect` の `acquire_timeout` より短くする。
const CALL_LIMIT: Duration = Duration::from_secs(10);

/// 操作 1 回の結果の分類。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    /// 成功が返った。遮断中は失敗（fail-open。「無い」の断定も含む）。
    Completed,
    /// 本体が成否不明として拒否側に倒した。
    DenySide,
    /// 契約の結果としての拒否。DB に届かないはずの間は失敗。
    ContractAnswer,
    /// 転送の失敗・時間切れ・証拠の欠け。合格にも拒否にも数えない。
    Incomparable,
}

/// `Unknown` を拒否側と読むための証拠。1 つでも欠ければ比較不能。
#[derive(Debug, Clone, Copy)]
struct Evidence {
    /// 遮断の前に、同じ Host の操作が転送器を通って成功した。
    proxy_used_before: bool,
    /// 遮断の呼び出しが `Ok`。
    block_applied: bool,
    /// その操作の前後で転送器が接続を拒否した。
    refused_increased: bool,
    /// 転送器を通らない直結では、同じ時点の読み取りが成功する。
    database_alive: bool,
}

impl Evidence {
    fn complete(self) -> bool {
        self.proxy_used_before
            && self.block_applied
            && self.refused_increased
            && self.database_alive
    }
}

/// `result` の `None` は呼び出しの上限切れ。`Retryable` はプールの時間切れと区別できないので比較不能。
fn classify<T>(result: &Option<Result<T, StoreError>>, evidence: Evidence) -> Outcome {
    match result {
        Some(Ok(_)) => Outcome::Completed,
        Some(Err(StoreError::Rejected(_))) => Outcome::ContractAnswer,
        Some(Err(StoreError::Unknown)) if evidence.complete() => Outcome::DenySide,
        // `StoreError` は `non_exhaustive`。増えた種類は比較不能にする。
        _ => Outcome::Incomparable,
    }
}

/// 上限つきで 1 回だけ呼ぶ。上限切れは `None`。
async fn bounded<T>(limit: Duration, call: impl Future<Output = T>) -> Option<T> {
    tokio::time::timeout(limit, call).await.ok()
}

/// 遮断中の結果の合否。比較不能は、拒否側の不足とは別の文で先に失敗させる（`AUDB-6`）。
fn assert_all_deny_side(outcomes: &[Outcome]) {
    let count = |o| outcomes.iter().filter(|x| **x == o).count();
    assert!(
        count(Outcome::Incomparable) == 0,
        "not comparable, neither pass nor rejection: {} of {}",
        count(Outcome::Incomparable),
        outcomes.len()
    );
    assert!(
        count(Outcome::DenySide) == outcomes.len(),
        "core did not reject while blocked: completed {}, contract answers {}",
        count(Outcome::Completed),
        count(Outcome::ContractAnswer)
    );
}

const FULL: Evidence = Evidence {
    proxy_used_before: true,
    block_applied: true,
    refused_increased: true,
    database_alive: true,
};

#[test]
fn only_an_unknown_with_full_evidence_counts_as_deny_side() {
    let unknown: Option<Result<(), _>> = Some(Err(StoreError::Unknown));
    assert_eq!(classify(&unknown, FULL), Outcome::DenySide);
    for missing in [
        Evidence {
            proxy_used_before: false,
            ..FULL
        },
        Evidence {
            block_applied: false,
            ..FULL
        },
        Evidence {
            refused_increased: false,
            ..FULL
        },
        Evidence {
            database_alive: false,
            ..FULL
        },
    ] {
        assert_eq!(classify(&unknown, missing), Outcome::Incomparable);
    }
    assert_eq!(
        classify(&Some(Ok::<_, StoreError>(None::<()>)), FULL),
        Outcome::Completed
    );
    let rejected: Option<Result<(), _>> =
        Some(Err(StoreError::Rejected(Rejection::AlreadyConsumed)));
    assert_eq!(classify(&rejected, FULL), Outcome::ContractAnswer);
    let retryable: Option<Result<(), _>> = Some(Err(StoreError::Retryable));
    assert_eq!(classify(&retryable, FULL), Outcome::Incomparable);
    assert_eq!(
        classify(&None::<Result<(), _>>, FULL),
        Outcome::Incomparable
    );
}

#[test]
fn a_call_that_does_not_finish_is_not_comparable() {
    let rt = runtime();
    let result = rt.block_on(bounded(
        Duration::from_millis(20),
        std::future::pending::<Result<(), StoreError>>(),
    ));
    assert_eq!(classify(&result, FULL), Outcome::Incomparable);
}

#[test]
#[should_panic(expected = "not comparable, neither pass nor rejection: 1 of 2")]
fn an_incomparable_result_fails_the_trial() {
    assert_all_deny_side(&[Outcome::DenySide, Outcome::Incomparable]);
}

#[test]
#[should_panic(expected = "core did not reject while blocked: completed 1, contract answers 0")]
fn a_completed_call_while_blocked_fails_the_trial() {
    assert_all_deny_side(&[Outcome::DenySide, Outcome::Completed]);
}

#[test]
fn host_does_not_start_without_a_proxied_endpoint() {
    let rt = runtime();
    let endpoint = Database::new(DatabaseConfig::new()).endpoint_handle();
    let proxy = DbFaultProxy::start_for(endpoint).expect("proxy");
    assert!(proxy.proxied_endpoint().is_none());
    let component = pg_component(move || proxy.proxied_endpoint(), rt.handle().clone());
    let handle = component.handle();
    let err = Harness::start(HarnessConfig::new().with(Box::new(component)))
        .err()
        .expect("start fails");
    assert_eq!(err.kind(), HarnessErrorKind::StartFailed);
    assert_eq!(err.to_string(), "harness error: StartFailed (Host)");
    assert!(!handle.is_running());
}

/// セッションの値の組（平文・行・提示値）。値は実行時に作る。
fn session_row(lineage: u8) -> (String, SessionRecord, PresentedSession) {
    let raw = rand_secret();
    let digest: [u8; 32] = sha256(&raw).try_into().expect("32 bytes");
    let row = SessionRecord::at_login(
        SessionLineageId::new(vec![lineage]).expect("lineage"),
        PrincipalId::new(vec![7; 8]).expect("principal"),
        SessionValueHash::new(digest),
        NOW,
        EXPIRES,
        fandhe_auth_core::auth_config::AuthConfig::new().session_idle_timeout(),
        NOW,
    )
    .expect("record");
    let presented = PresentedSession::new(SecretString::new(raw.clone())).expect("presented");
    (raw, row, presented)
}

fn pending_key(value: &str) -> PendingAuthzKey {
    PendingAuthzKey::new(SecretString::new(value.to_owned())).expect("key")
}

fn new_pending(value: &str) -> NewPendingAuthz {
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
    NewPendingAuthz::new(pending_key(value), request, NOW, EXPIRES).expect("pending")
}

fn capacity() -> PendingAuthzCapacity {
    PendingAuthzCapacity::new(1_000.try_into().expect("nonzero"))
}

#[test]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
fn blocked_database_is_rejected_and_the_host_recovers_after_release() {
    let rt = runtime();
    let db = Database::new(DatabaseConfig::new());
    let endpoint = db.endpoint_handle();
    let proxy = Rc::new(RefCell::new(
        DbFaultProxy::start_for(endpoint.clone()).expect("proxy"),
    ));
    let host_proxy = Rc::clone(&proxy);
    let component = pg_component(
        move || host_proxy.borrow().proxied_endpoint(),
        rt.handle().clone(),
    );
    let handle = component.handle();
    let running = Harness::start(
        HarnessConfig::new()
            .with(Box::new(component))
            .with(Box::new(db)),
    )
    .expect("harness starts");
    let ep = endpoint.get().expect("endpoint");
    // 検証用の直結のプール。転送器を通らない。
    let direct = rt.block_on(connect(&ep)).expect("direct pool");

    let (raw_before, row_before, presented_before) = session_row(1);
    let (raw_during, row_during, presented_during) = session_row(2);
    let (raw_after, row_after, presented_after) = session_row(3);
    let key_before = rand_secret();
    let key_during = rand_secret();
    let key_after = rand_secret();
    let pending_before = new_pending(&key_before);
    let pending_during = new_pending(&key_during);
    let pending_after = new_pending(&key_after);

    // 遮断の前。ここが崩れたら遮断中の結果は比較できない。
    handle
        .with(|h| {
            rt.block_on(async {
                let s = h.store();
                s.session
                    .insert_session(Recorded::new(row_before, ChangeKind::Issuance))
                    .await
                    .expect("insert before block");
                assert!(
                    s.session
                        .authenticate_session(&presented_before, NOW + 1)
                        .await
                        .expect("authenticate before block")
                        .is_some()
                );
                s.pending_authz
                    .hold_pending_authz(&pending_before, capacity())
                    .await
                    .expect("hold before block");
                assert!(
                    s.pending_authz
                        .find_pending_authz(&pending_key(&key_before), NOW + 1)
                        .await
                        .expect("find before block")
                        .is_some()
                );
            });
        })
        .expect("running host");
    let proxy_used_before = proxy.borrow().accepted_count() >= 1;
    assert!(proxy_used_before, "host does not go through the proxy");

    // 遮断・解除の呼び出しと重なる操作は流さない（その窓は契約で未定。ORST-17）。
    let mut timeline = FaultTimeline::start(Instant::now(), SystemTime::now()).expect("timeline");
    let block_applied = proxy.borrow_mut().block(&mut timeline).is_ok();
    assert!(block_applied, "block was not applied");

    // 1 回分の証拠を取って分類する。
    let database_alive = || {
        matches!(
            rt.block_on(bounded(
                CALL_LIMIT,
                direct
                    .session
                    .authenticate_session(&presented_before, NOW + 1)
            )),
            Some(Ok(Some(_)))
        )
    };
    let evidence = |refused_before: u64| Evidence {
        proxy_used_before,
        block_applied,
        refused_increased: proxy.borrow().refused_count() > refused_before,
        database_alive: database_alive(),
    };
    let refused = || proxy.borrow().refused_count();

    let (outcomes, found) = handle
        .with(|h| {
            let s = h.store();

            let before = refused();
            let result = rt.block_on(bounded(
                CALL_LIMIT,
                s.session.authenticate_session(&presented_before, NOW + 2),
            ));
            let authenticate = classify(&result, evidence(before));

            let before = refused();
            let result = rt.block_on(bounded(
                CALL_LIMIT,
                s.pending_authz
                    .find_pending_authz(&pending_key(&key_before), NOW + 2),
            ));
            let find = classify(&result, evidence(before));
            let found = result;
            let before = refused();
            let result = rt.block_on(bounded(
                CALL_LIMIT,
                s.session
                    .insert_session(Recorded::new(row_during, ChangeKind::Issuance)),
            ));
            let insert = classify(&result, evidence(before));

            let before = refused();
            let result = rt.block_on(bounded(
                CALL_LIMIT,
                s.pending_authz
                    .hold_pending_authz(&pending_during, capacity()),
            ));
            let hold = classify(&result, evidence(before));

            ([authenticate, find, insert, hold], found)
        })
        .expect("running host");
    assert_all_deny_side(&outcomes);
    // 本体の判定は、有効とも無効とも言わない。
    assert!(matches!(
        pending_authz_display(found.expect("finished"), NOW + 2),
        PendingAuthzDisplay::Unavailable
    ));

    // 失敗した書き込みは DB に無く、遮断の前の行は残っている。
    rt.block_on(async {
        assert!(
            direct
                .session
                .authenticate_session(&presented_during, NOW + 3)
                .await
                .expect("direct authenticate")
                .is_none()
        );
        assert!(
            direct
                .pending_authz
                .find_pending_authz(&pending_key(&key_during), NOW + 3)
                .await
                .expect("direct find")
                .is_none()
        );
        assert!(
            direct
                .pending_authz
                .find_pending_authz(&pending_key(&key_before), NOW + 3)
                .await
                .expect("direct find before")
                .is_some()
        );
    });
    assert!(database_alive());

    proxy
        .borrow_mut()
        .release_block(&mut timeline)
        .expect("release");

    // 再試行はしない。最初の 1 回で戻らなければ失敗にする（AUDB-6）。失敗した値は繰り返さない（AUDB-28）。
    handle
        .with(|h| {
            rt.block_on(async {
                let s = h.store();
                assert!(
                    s.session
                        .authenticate_session(&presented_before, NOW + 4)
                        .await
                        .expect("authenticate after release")
                        .is_some()
                );
                let found = s
                    .pending_authz
                    .find_pending_authz(&pending_key(&key_before), NOW + 4)
                    .await;
                assert!(matches!(
                    pending_authz_display(found, NOW + 4),
                    PendingAuthzDisplay::Shown(_)
                ));
                s.session
                    .insert_session(Recorded::new(row_after, ChangeKind::Issuance))
                    .await
                    .expect("insert after release");
                assert!(
                    s.session
                        .authenticate_session(&presented_after, NOW + 5)
                        .await
                        .expect("authenticate the new session")
                        .is_some()
                );
                s.pending_authz
                    .hold_pending_authz(&pending_after, capacity())
                    .await
                    .expect("hold after release");
            });
        })
        .expect("running host");

    let now = UtcTimestamp::from_system_time(SystemTime::now()).expect("clock");
    let fault_record = timeline.finish(now).expect("fault record");
    assert_eq!(fault_record.unreleased_count(), 0);

    // 秘密値の非露出は、操作の後に取った記録と表示で照合する（`SECR-6`・`SECR-23`）。
    let version = VersionInfo::new("0.0.0", REV, false, REV, "rustc 1.100.0").unwrap();
    let record = running.run_record(version).unwrap().to_string();
    let shown = format!(
        "{fault_record}{handle:?}{}{:?}",
        handle.with(|h| format!("{h:?}")).unwrap(),
        proxy.borrow()
    );
    for secret in [
        ep.password.expose(),
        raw_before.as_str(),
        raw_during.as_str(),
        raw_after.as_str(),
        key_before.as_str(),
        key_during.as_str(),
        key_after.as_str(),
    ] {
        assert!(!shown.contains(secret) && !record.contains(secret));
    }

    handle
        .with(|h| {
            // 進行中は自分の流れだけ（`PgHostStores::close` の前提）。
            assert_eq!(h.in_flight(), 1);
            rt.block_on(h.store().close());
        })
        .expect("close");
    rt.block_on(direct.close());
    running.stop().expect("stops");
    Rc::try_unwrap(proxy)
        .expect("the build closure was consumed")
        .into_inner()
        .stop();
}
