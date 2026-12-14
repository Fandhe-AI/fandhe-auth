//! 接続 ID を保持するセッションの試験専用のメモリ実装（TASK-795 2/6。AUDB-78 の前提）。
//!
//! TASK-716 のメモリ実装ではなく、移しは人の判断を待つ（LIB-6・LIB-15）。本番の代わりに使わない。
//! プロセス内のロックだけで守るので原子性の証拠にならない（AUDB-15）。この合格は〔モック〕の確認で、
//! AUDB-78 の充足の根拠にしない（ACPT-7）。系譜の資格情報（refresh など）はまだ持たない。
//! 名前は仮称で人の確認待ち。

use fandhe_auth_core::db_contract::{
    PrincipalId, Recorded, Rejection, SessionId, SessionOrigin, SessionRevocation, SessionStore,
    StoreError,
};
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
    /// 絶対期限（UTC ミリ秒）。`None` は期限なし（試験の都合）。
    expires_at_ms: Option<i64>,
    last_active_ms: Option<i64>,
    revoked_at_ms: Option<i64>,
}

/// 接続 ID（確立の手段）をセッションごとに保持するメモリ実装。
#[derive(Default)]
pub struct MemorySessionStore(Mutex<Vec<Entry>>);

impl MemorySessionStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// 同じ鍵が既にあれば何も変えず `false`（確立の手段を上書きしない）。
    pub fn establish(&self, key: Key, principal: PrincipalId, origin: SessionOrigin) -> bool {
        let mut g = self.0.lock().expect("lock");
        if g.iter().any(|e| e.key == key) {
            return false;
        }
        g.push(Entry {
            key,
            principal,
            origin,
            expires_at_ms: None,
            last_active_ms: None,
            revoked_at_ms: None,
        });
        true
    }

    /// 絶対期限を設ける（未知の鍵は `false`）。
    pub fn set_expiry(&self, key: &Key, expires_at_ms: i64) -> bool {
        let mut g = self.0.lock().expect("lock");
        match g.iter_mut().find(|e| &e.key == key) {
            Some(e) => {
                e.expires_at_ms = Some(expires_at_ms);
                true
            }
            None => false,
        }
    }

    pub fn last_active_of(&self, key: &Key) -> Option<i64> {
        let g = self.0.lock().expect("lock");
        g.iter()
            .find(|e| &e.key == key)
            .and_then(|e| e.last_active_ms)
    }

    pub fn revoked_at_of(&self, key: &Key) -> Option<i64> {
        let g = self.0.lock().expect("lock");
        g.iter()
            .find(|e| &e.key == key)
            .and_then(|e| e.revoked_at_ms)
    }

    pub fn origin_of(&self, key: &Key) -> Option<SessionOrigin> {
        let g = self.0.lock().expect("lock");
        g.iter().find(|e| &e.key == key).map(|e| e.origin.clone())
    }

    pub fn principal_of(&self, key: &Key) -> Option<PrincipalId> {
        let g = self.0.lock().expect("lock");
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

// AUDB-21: 延長・失効は 1 つのロックの中の条件付き更新。未知・失効済み・期限切れは区別しない（THRT-25）。
impl SessionStore for MemorySessionStore {
    fn touch_session(
        &self,
        id: &SessionId,
        now_ms: i64,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        let key = Key::new(id.expose());
        let mut g = self.0.lock().expect("lock");
        let r = match g.iter_mut().find(|e| e.key == key) {
            Some(e) if e.revoked_at_ms.is_none() && e.expires_at_ms.is_none_or(|x| now_ms < x) => {
                // 値は小さくしない。
                e.last_active_ms = Some(e.last_active_ms.map_or(now_ms, |v| v.max(now_ms)));
                Ok(())
            }
            _ => Err(StoreError::Rejected(Rejection::Expired)),
        };
        std::future::ready(r)
    }

    fn revoke_session(
        &self,
        revocation: Recorded<SessionRevocation>,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        let (rev, _records) = revocation.into_parts();
        let key = Key::new(rev.id().expose());
        let mut g = self.0.lock().expect("lock");
        let r = match g.iter_mut().find(|e| e.key == key) {
            Some(e) if e.revoked_at_ms.is_none() => {
                e.revoked_at_ms = Some(rev.at_ms());
                Ok(())
            }
            _ => Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
        };
        std::future::ready(r)
    }
}
