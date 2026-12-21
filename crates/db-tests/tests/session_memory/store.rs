//! 接続 ID を保持するセッションの試験専用のメモリ実装（TASK-795 2/6。AUDB-78 の前提）。
//!
//! TASK-716 のメモリ実装ではなく、移しは人の判断を待つ（LIB-6・LIB-15）。本番の代わりに使わない。
//! プロセス内のロックだけで守るので原子性の証拠にならない（AUDB-15）。この合格は〔モック〕の確認で、
//! AUDB-78 の充足の根拠にしない（ACPT-7）。系譜の資格情報は試験専用の口（`SessionLineageSeed`）だけで持つ。
//! 名前は仮称で人の確認待ち。

use fandhe_auth_core::db_contract::{
    ChangeKind, PrincipalId, Recorded, Rejection, SessionId, SessionOrigin,
    SessionOriginRevocation, SessionRevocation, SessionStore, StoreError,
};
use fandhe_auth_db_tests::contract::session::{SessionLineageSeed, SessionSeed};
use std::future::Future;
use std::sync::Mutex;

// TODO(TASK-598): SessionId が契約に入ったら鍵の型を揃える。
/// 試験の中だけの不透明なセッションの鍵。`Debug` は値を出さない（SECR-23）。
#[derive(Clone, PartialEq, Eq)]
pub struct Key(String);

impl Key {
    pub fn new(s: &str) -> Self {
        Self(s.to_owned())
    }
}

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Key(..)")
    }
}

struct Entry {
    key: Key,
    principal: PrincipalId,
    origin: SessionOrigin,
    revoked_at_ms: Option<i64>,
    /// 系譜の資格情報の失効の印。外側 `None` は未設置、内側は失効の時刻。セッションの失効からは導かない。
    lineage: Option<Option<i64>>,
}

/// 接続 ID（確立の手段）をセッションごとに保持するメモリ実装。
#[derive(Default)]
pub struct MemorySessionStore {
    rows: Mutex<Vec<Entry>>,
    records: Mutex<Vec<ChangeKind>>,
}

impl MemorySessionStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// 同じ鍵が既にあれば何も変えず `false`（確立の手段を上書きしない）。
    pub fn establish(&self, key: Key, principal: PrincipalId, origin: SessionOrigin) -> bool {
        let mut g = self.rows.lock().expect("lock");
        if g.iter().any(|e| e.key == key) {
            return false;
        }
        g.push(Entry {
            key,
            principal,
            origin,
            revoked_at_ms: None,
            lineage: None,
        });
        true
    }

    pub fn origin_of(&self, key: &Key) -> Option<SessionOrigin> {
        let g = self.rows.lock().expect("lock");
        g.iter().find(|e| &e.key == key).map(|e| e.origin.clone())
    }

    /// 失効の時刻（未失効・未知は `None`）。
    pub fn revoked_at_of(&self, key: &Key) -> Option<i64> {
        let g = self.rows.lock().expect("lock");
        g.iter()
            .find(|e| &e.key == key)
            .and_then(|e| e.revoked_at_ms)
    }

    /// 書かれた変更記録の件数。
    pub fn record_count(&self) -> usize {
        self.records.lock().expect("lock").len()
    }

    pub fn principal_of(&self, key: &Key) -> Option<PrincipalId> {
        let g = self.rows.lock().expect("lock");
        g.iter()
            .find(|e| &e.key == key)
            .map(|e| e.principal.clone())
    }
}

impl std::fmt::Debug for MemorySessionStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MemorySessionStore(..)")
    }
}

impl SessionStore for MemorySessionStore {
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
    // TODO(TASK-598): 鍵の型を SessionId に揃えるときに延長を扱う。このメモリ実装は期限を持たない。
    fn touch_session(
        &self,
        _id: &SessionId,
        _now_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }

    fn revoke_session(
        &self,
        revocation: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (rev, recs) = revocation.into_parts();
        let mut g = self.rows.lock().expect("lock");
        let r = match g
            .iter_mut()
            .find(|e| e.key.0 == rev.id().expose() && e.revoked_at_ms.is_none())
        {
            Some(e) => {
                e.revoked_at_ms = Some(rev.at_ms());
                self.records
                    .lock()
                    .expect("lock")
                    .extend(recs.iter().map(|c| c.kind()));
                Ok(())
            }
            None => Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
        };
        std::future::ready(r)
    }

    // AUDB-78: 接続 ID（と任意の本人）に一致する未失効の行だけを失効させる。0 件は記録も変えない。
    fn revoke_sessions_by_connection(
        &self,
        revocation: Recorded<SessionOriginRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (rev, recs) = revocation.into_parts();
        let mut g = self.rows.lock().expect("lock");
        let mut changed = 0usize;
        for e in g.iter_mut() {
            let principal_ok = rev.principal().is_none_or(|p| p == &e.principal);
            if e.revoked_at_ms.is_none() && e.origin == *rev.origin() && principal_ok {
                e.revoked_at_ms = Some(rev.at_ms());
                if let Some(l) = e.lineage.as_mut() {
                    l.get_or_insert(rev.at_ms());
                }
                changed += 1;
            }
        }
        if changed > 0 {
            self.records
                .lock()
                .expect("lock")
                .extend(recs.iter().map(|c| c.kind()));
        }
        std::future::ready(Ok(()))
    }

    fn record_session_reauthentication(
        &self,
        _reauthentication: Recorded<fandhe_auth_core::db_contract::SessionReauthentication>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }

    fn session_authentication(
        &self,
        _id: &SessionId,
        _now_ms: i64,
    ) -> impl Future<
        Output = Result<Option<fandhe_auth_core::db_contract::SessionAuthentication>, StoreError>,
    > + Send {
        std::future::ready(Err(StoreError::Unknown))
    }

    fn assign_session_scope(
        &self,
        _assignment: Recorded<fandhe_auth_core::db_contract::SessionScopeAssignment>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

// 試験の準備専用。同じ ID が既にあれば上書きせず拒否する。
impl SessionSeed for MemorySessionStore {
    fn seed_session(
        &self,
        id: &SessionId,
        principal: &PrincipalId,
        origin: &SessionOrigin,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let ok = self.establish(Key::new(id.expose()), principal.clone(), origin.clone());
        std::future::ready(if ok {
            Ok(())
        } else {
            Err(StoreError::Rejected(Rejection::AlreadyRegistered))
        })
    }
}

// 試験の準備専用。系譜の印はセッションの失効とは別に持つ。
impl SessionLineageSeed for MemorySessionStore {
    fn seed_lineage_credential(
        &self,
        session: &SessionId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut g = self.rows.lock().expect("lock");
        let r = match g.iter_mut().find(|e| e.key.0 == session.expose()) {
            Some(e) if e.lineage.is_none() => {
                e.lineage = Some(None);
                Ok(())
            }
            _ => Err(StoreError::Rejected(Rejection::AlreadyRegistered)),
        };
        std::future::ready(r)
    }

    fn lineage_credential_revoked(
        &self,
        session: &SessionId,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        let g = self.rows.lock().expect("lock");
        let r = match g.iter().find(|e| e.key.0 == session.expose()) {
            Some(Entry {
                lineage: Some(l), ..
            }) => Ok(l.is_some()),
            _ => Err(StoreError::Unknown),
        };
        std::future::ready(r)
    }
}
