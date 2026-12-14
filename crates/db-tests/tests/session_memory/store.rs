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
        });
        true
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

// 延長・失効は契約の必須メソッド（TASK-598 1/4）。この試験用の実装は SessionId の行を持たず、
// どの ID も未知なので、契約どおり未知の ID と同じ一様の拒否を返し、何も変えない（SESS-21・THRT-25。AUDB-21）。
impl SessionStore for MemorySessionStore {
    fn touch_session(
        &self,
        _id: &SessionId,
        _now_ms: i64,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Rejected(Rejection::Expired)))
    }

    fn revoke_session(
        &self,
        _revocation: Recorded<SessionRevocation>,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Rejected(Rejection::AlreadyConsumed)))
    }
}
