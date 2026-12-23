//! `ApiKeyStore` の試験専用のメモリ実装（`AUDB-77`）。本番の代わりに使わない（`LIB-6`）。
//!
//! プロセス内のロックだけで守るので、別のインスタンス・プロセスをまたぐ原子性の証拠にならない。
//! この実装があることは `AUDB-77` を満たしたことを意味しない（`ACPT-7`）。
//! `Flaw` は契約テストが検知力を確かめるための欠陥で、試験ビルドの中だけにある（feature・環境変数では有効にしない。`DPOL-31`）。
//! ハッシュは索引（`BTreeMap` のキー）で引き当て、ソースに `==` で比べる箇所を置かない。

use std::collections::BTreeMap;
use std::future::ready;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use super::store::*;
use crate::db_contract::{ChangeKind, PrincipalId, Recorded, Rejection, StoreError};

/// 差し込む欠陥。`None` が正しい実装。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Flaw {
    None,
    RevokeIgnored,
    RevokeAnyOwner,
    ExpiryInclusive,
    OverwritingIssue,
    ListOtherOwners,
    LastUsedRegress,
    RecordOnReject,
    SplitRevoke,
    LooseLookup,
    WrongStoredHash,
}

struct ApiKeyRow {
    id: [u8; 16],
    owner: PrincipalId,
    name: String,
    scope: Vec<String>,
    issued_at_ms: i64,
    expires_at_ms: i64,
    revoked_at_ms: Option<i64>,
    last_used_at_ms: Option<i64>,
}

#[derive(Default)]
struct ApiKeyStoreState {
    rows: BTreeMap<[u8; 32], ApiKeyRow>,
    records: Vec<ChangeKind>,
}

pub(super) struct MemoryApiKeyStore {
    inner: Mutex<ApiKeyStoreState>,
    flaw: Flaw,
}

impl MemoryApiKeyStore {
    pub(super) fn new() -> Self {
        Self::with_flaw(Flaw::None)
    }

    pub(super) fn with_flaw(flaw: Flaw) -> Self {
        Self {
            inner: Mutex::new(ApiKeyStoreState::default()),
            flaw,
        }
    }

    /// ロックが毒されたら成否不明（`AUDB-28`）。
    fn lock(&self) -> Result<MutexGuard<'_, ApiKeyStoreState>, StoreError> {
        self.inner.lock().map_err(|_| StoreError::Unknown)
    }

    /// 保存した全ての値のバイト列（行の全ての欄）。試験の走査用。
    pub(super) fn dump_rows(&self) -> Vec<Vec<u8>> {
        let g = self.inner.lock().unwrap();
        let mut out = Vec::new();
        for (hash, r) in &g.rows {
            out.push(hash.to_vec());
            out.push(r.id.to_vec());
            out.push(r.owner.as_bytes().to_vec());
            out.push(r.name.as_bytes().to_vec());
            out.extend(r.scope.iter().map(|s| s.as_bytes().to_vec()));
            for t in [Some(r.issued_at_ms), Some(r.expires_at_ms), r.revoked_at_ms]
                .into_iter()
                .chain([r.last_used_at_ms])
                .flatten()
            {
                out.push(t.to_le_bytes().to_vec());
            }
        }
        out
    }

    /// 書いた変更の記録の種別（書いた順）。
    pub(super) fn change_kinds(&self) -> Vec<ChangeKind> {
        self.inner.lock().unwrap().records.clone()
    }

    fn live(&self, r: &ApiKeyRow, now_ms: i64) -> bool {
        let unrevoked = r.revoked_at_ms.is_none() || self.flaw == Flaw::RevokeIgnored;
        let in_time = now_ms < r.expires_at_ms
            || (self.flaw == Flaw::ExpiryInclusive && now_ms == r.expires_at_ms);
        unrevoked && in_time
    }

    fn issue(&self, new: Recorded<NewApiKey<'_>>) -> Result<(), StoreError> {
        let (n, recs) = new.into_parts();
        let kinds: Vec<ChangeKind> = recs.iter().map(|r| r.kind()).collect();
        let mut g = self.lock()?;
        let key = *n.hash().as_bytes();
        let id = *n.id().as_bytes();
        let duplicate = g.rows.contains_key(&key) || g.rows.values().any(|r| r.id == id);
        if duplicate && self.flaw != Flaw::OverwritingIssue {
            if self.flaw == Flaw::RecordOnReject {
                g.records.extend(kinds);
            }
            return Err(StoreError::Rejected(Rejection::AlreadyRegistered));
        }
        g.rows.retain(|_, r| r.id != id);
        g.rows.insert(
            key,
            ApiKeyRow {
                id,
                owner: n.owner().clone(),
                name: n.name().as_str().to_owned(),
                scope: n.scope().items().iter().cloned().collect(),
                issued_at_ms: n.issued_at_ms(),
                expires_at_ms: n.expires_at_ms(),
                revoked_at_ms: None,
                last_used_at_ms: None,
            },
        );
        g.records.extend(kinds);
        Ok(())
    }

    fn lookup(
        &self,
        hash: &super::ApiKeyHash,
        now_ms: i64,
    ) -> Result<Option<ApiKeyRecord>, StoreError> {
        let g = self.lock()?;
        let found = if self.flaw == Flaw::LooseLookup {
            // 欠陥: ハッシュによらず最初の生きた行を返す。
            g.rows.iter().find(|(_, r)| self.live(r, now_ms))
        } else {
            g.rows.get_key_value(hash.as_bytes())
        };
        let Some((stored, r)) = found else {
            return Ok(None);
        };
        let mut stored = *stored;
        if self.flaw == Flaw::WrongStoredHash {
            // 欠陥: 保存したハッシュと違う値を返す。
            stored[0] ^= 1;
        }
        if !self.live(r, now_ms) {
            return Ok(None);
        }
        let scope = ApiKeyScope::new(r.scope.iter().cloned()).ok_or(StoreError::Unknown)?;
        Ok(Some(ApiKeyRecord::new(
            ApiKeyId::from_bytes(r.id),
            r.owner.clone(),
            scope,
            r.expires_at_ms,
            // RevokeIgnored は絞り込みを忘れる欠陥で、列の値は偽らない。
            r.revoked_at_ms.is_some(),
            stored,
        )))
    }

    fn revoke(&self, rev: Recorded<ApiKeyRevocation>) -> Result<(), StoreError> {
        let (rv, recs) = rev.into_parts();
        let kinds: Vec<ChangeKind> = recs.iter().map(|r| r.kind()).collect();
        let reject = StoreError::Rejected(Rejection::AlreadyConsumed);
        let id = *rv.id().as_bytes();
        let eligible = |g: &ApiKeyStoreState| {
            g.rows.values().any(|r| {
                r.id == id
                    && r.revoked_at_ms.is_none()
                    && (self.flaw == Flaw::RevokeAnyOwner || r.owner == *rv.owner())
            })
        };
        let mut g = self.lock()?;
        let ok = eligible(&g);
        if self.flaw == Flaw::SplitRevoke && ok {
            // 読んでから書くまでの間にロックを手放す欠陥。
            drop(g);
            std::thread::sleep(Duration::from_millis(2));
            g = self.lock()?;
        }
        if !ok {
            if self.flaw == Flaw::RecordOnReject {
                g.records.extend(kinds);
            }
            return Err(reject);
        }
        for r in g.rows.values_mut().filter(|r| r.id == id) {
            r.revoked_at_ms = Some(rv.revoked_at_ms());
        }
        g.records.extend(kinds);
        Ok(())
    }

    fn list(&self, owner: &PrincipalId) -> Result<Vec<ApiKeySummary>, StoreError> {
        let g = self.lock()?;
        let mut out = Vec::new();
        for r in g.rows.values() {
            let mine = r.owner == *owner || self.flaw == Flaw::ListOtherOwners;
            if !mine || r.revoked_at_ms.is_some() {
                continue;
            }
            out.push(ApiKeySummary::new(
                ApiKeyId::from_bytes(r.id),
                ApiKeyName::new(r.name.clone()).ok_or(StoreError::Unknown)?,
                ApiKeyScope::new(r.scope.iter().cloned()).ok_or(StoreError::Unknown)?,
                r.expires_at_ms,
                r.last_used_at_ms,
            ));
        }
        Ok(out)
    }

    fn record_use(&self, id: &ApiKeyId, now_ms: i64) -> Result<(), StoreError> {
        let mut g = self.lock()?;
        let live = |r: &ApiKeyRow| r.id == *id.as_bytes() && self.live(r, now_ms);
        let Some(r) = g.rows.values_mut().find(|r| live(r)) else {
            return Err(StoreError::Rejected(Rejection::Expired));
        };
        r.last_used_at_ms = Some(match (self.flaw, r.last_used_at_ms) {
            (Flaw::LastUsedRegress, _) | (_, None) => now_ms,
            (_, Some(prev)) => prev.max(now_ms),
        });
        Ok(())
    }
}

// 試験専用の module の中だが、`make audit-ids` は別ファイルの cfg(test) を辿れないので項目にも付ける。
#[cfg(test)]
impl ApiKeyStore for MemoryApiKeyStore {
    fn issue_api_key(
        &self,
        new: Recorded<NewApiKey<'_>>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(self.issue(new))
    }

    fn lookup_api_key(
        &self,
        hash: &super::ApiKeyHash,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<ApiKeyRecord>, StoreError>> + Send {
        ready(self.lookup(hash, now_ms))
    }

    fn revoke_api_key(
        &self,
        revocation: Recorded<ApiKeyRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(self.revoke(revocation))
    }

    fn list_api_keys(
        &self,
        owner: &PrincipalId,
    ) -> impl Future<Output = Result<Vec<ApiKeySummary>, StoreError>> + Send {
        ready(self.list(owner))
    }

    fn record_api_key_use(
        &self,
        id: &ApiKeyId,
        now_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(self.record_use(id, now_ms))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api_key::expiry_tests::expiry;
    use crate::api_key::format_tests::Recording;
    use crate::api_key::scope_tests::granted;
    use crate::api_key::{ApiKeyPrefix, issue};
    use crate::ports::fixed::FixedRng;

    #[test]
    fn audb28_poisoned_lock_is_unknown_for_every_operation() {
        let s = MemoryApiKeyStore::new();
        let sha = Recording::new();
        let k = issue(
            &ApiKeyPrefix::new("tstkey").unwrap(),
            &FixedRng::new(1),
            &sha,
        )
        .unwrap();
        std::thread::scope(|t| {
            let _ = t
                .spawn(|| {
                    let _g = s.inner.lock().unwrap();
                    panic!("poison");
                })
                .join();
        });
        let id = ApiKeyId::from_bytes([1; 16]);
        let owner = PrincipalId::new(vec![1]).unwrap();
        assert_eq!(s.lookup(k.hash(), 0).err(), Some(StoreError::Unknown));
        assert_eq!(s.list(&owner).err(), Some(StoreError::Unknown));
        assert_eq!(s.record_use(&id, 0), Err(StoreError::Unknown));
        let rv =
            ApiKeyRevocation::new(owner.clone(), ApiKeyId::from_bytes([1; 16]), 0).into_recorded();
        assert_eq!(s.revoke(rv), Err(StoreError::Unknown));
        let new = NewApiKey::new(
            &k,
            id,
            granted(owner, ApiKeyScope::new(["read".to_owned()]).unwrap()),
            ApiKeyName::new("poison").unwrap(),
            expiry(0, 10),
        );
        assert_eq!(s.issue(new.into_recorded()), Err(StoreError::Unknown));
    }
}
