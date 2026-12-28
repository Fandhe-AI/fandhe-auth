//! 接続 ID での失効の契約テスト（`connection_revocation_cases`）をメモリ実装で流す（TASK-795 4/6）。
//! 〔モック〕の確認で、AUDB-78 の充足・確定の根拠にしない（ACPT-7）。

use super::store::MemorySessionStore;
use super::{block_on, conn};
use fandhe_auth_core::db_contract::{
    ChangeKind, PrincipalId, Recorded, SessionId, SessionOrigin, SessionOriginRevocation,
    SessionRevocation, SessionStore, SessionTouchInterval, SessionTouchOutcome, StoreError,
};
use fandhe_auth_db_tests::contract::session::{
    SessionLineageSeed, SessionSeed, connection_revocation_cases, lineage_revocation_cases,
};
use fandhe_auth_db_tests::runner::{TableRun, run_cases};
use std::future::Future;

fn run<S: SessionStore + SessionSeed>(factory: impl Fn() -> S) -> TableRun {
    block_on(run_cases("memory", factory, &connection_revocation_cases()))
}

fn failed_ids(r: &TableRun) -> Vec<&'static str> {
    r.outcomes()
        .iter()
        .filter(|o| o.failure().is_some())
        .map(|o| o.id())
        .collect()
}

#[test]
fn contract_connection_revocation_cases_pass_on_memory() {
    let r = run(MemorySessionStore::new);
    assert_eq!(r.executed(), 4, "{:?}", r.outcomes());
    assert_eq!(r.failed(), 0, "{:?}", r.outcomes());
}

#[test]
fn contract_lineage_revocation_cases_pass_on_memory() {
    let r = block_on(run_cases(
        "memory",
        MemorySessionStore::new,
        &lineage_revocation_cases(),
    ));
    assert_eq!((r.executed(), r.failed()), (1, 0), "{:?}", r.outcomes());
}

/// 内側の実装を包み、失効の操作だけを差し替える試験用の型。
struct Wrapped {
    inner: MemorySessionStore,
    mode: Mode,
}

#[derive(Clone, Copy)]
enum Mode {
    /// 何も変えずに `Ok` を返す。
    Noop,
    /// 接続を見ず、本人の一致だけで失効させる。
    IgnoreConnection,
}

impl SessionSeed for Wrapped {
    fn seed_session(
        &self,
        id: &SessionId,
        principal: &PrincipalId,
        origin: &SessionOrigin,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner.seed_session(id, principal, origin)
    }
}

impl SessionLineageSeed for Wrapped {
    fn seed_lineage_credential(
        &self,
        session: &SessionId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner.seed_lineage_credential(session)
    }

    fn lineage_credential_revoked(
        &self,
        session: &SessionId,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        self.inner.lineage_credential_revoked(session)
    }
}

impl SessionStore for Wrapped {
    fn insert_session(
        &self,
        _record: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::SessionRecord,
        >,
    ) -> impl std::future::Future<Output = Result<(), fandhe_auth_core::db_contract::StoreError>> + Send
    {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    fn authenticate_session(
        &self,
        _presented: &fandhe_auth_core::db_contract::PresentedSession,
        _now_ms: i64,
    ) -> impl std::future::Future<
        Output = Result<
            Option<fandhe_auth_core::db_contract::AuthenticatedSession>,
            fandhe_auth_core::db_contract::StoreError,
        >,
    > + Send {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    fn list_principal_sessions(
        &self,
        _: &fandhe_auth_core::db_contract::PrincipalId,
        _: Option<&fandhe_auth_core::db_contract::SessionId>,
        _: i64,
    ) -> impl std::future::Future<
        Output = Result<
            Vec<fandhe_auth_core::db_contract::PrincipalSessionSummary>,
            fandhe_auth_core::db_contract::StoreError,
        >,
    > + Send {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    fn touch_session(
        &self,
        id: &SessionId,
        now_ms: i64,
        interval: SessionTouchInterval,
    ) -> impl Future<Output = Result<SessionTouchOutcome, StoreError>> + Send {
        self.inner.touch_session(id, now_ms, interval)
    }

    fn revoke_session(
        &self,
        revocation: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner.revoke_session(revocation)
    }

    async fn revoke_sessions_by_connection(
        &self,
        revocation: Recorded<SessionOriginRevocation>,
    ) -> Result<(), StoreError> {
        {
            if let Mode::IgnoreConnection = self.mode {
                // 接続が違っても、同じ本人の別接続（D）まで巻き込んで失効させる。
                let (rev, _) = revocation.into_parts();
                for o in [
                    rev.origin().clone(),
                    SessionOrigin::ExternalLogin(conn("s78c-d")),
                ] {
                    let r = SessionOriginRevocation::new(o, rev.principal().cloned(), rev.at_ms())
                        .unwrap();
                    self.inner
                        .revoke_sessions_by_connection(Recorded::new(r, ChangeKind::Revocation))
                        .await?;
                }
            }
            Ok(())
        }
    }

    fn record_session_reauthentication(
        &self,
        reauthentication: Recorded<fandhe_auth_core::db_contract::SessionReauthentication>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner.record_session_reauthentication(reauthentication)
    }

    fn session_authentication(
        &self,
        id: &SessionId,
        now_ms: i64,
    ) -> impl Future<
        Output = Result<Option<fandhe_auth_core::db_contract::SessionAuthentication>, StoreError>,
    > + Send {
        self.inner.session_authentication(id, now_ms)
    }

    fn assign_session_scope(
        &self,
        assignment: Recorded<fandhe_auth_core::db_contract::SessionScopeAssignment>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.inner.assign_session_scope(assignment)
    }
}

#[test]
fn noop_revocation_fails_every_case() {
    let r = run(|| Wrapped {
        inner: MemorySessionStore::new(),
        mode: Mode::Noop,
    });
    assert_eq!(r.executed(), 4);
    assert_eq!(r.failed(), 4, "{:?}", r.outcomes());
}

#[test]
fn revocation_that_ignores_connection_fails_connection_case() {
    let r = run(|| Wrapped {
        inner: MemorySessionStore::new(),
        mode: Mode::IgnoreConnection,
    });
    let failed = failed_ids(&r);
    assert!(failed.contains(&"AUDB-78/connection"), "{:?}", r.outcomes());
}

#[test]
fn noop_revocation_fails_the_lineage_case() {
    let r = block_on(run_cases(
        "memory",
        || Wrapped {
            inner: MemorySessionStore::new(),
            mode: Mode::Noop,
        },
        &lineage_revocation_cases(),
    ));
    assert_eq!((r.executed(), r.failed()), (1, 1), "{:?}", r.outcomes());
}
