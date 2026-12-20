//! 外部 Identity の連結の試験専用のメモリ実装（TASK-751 5/8。`IDLK-2`・`AUDB-74` の前提）。
//!
//! TASK-716 のメモリ実装ではなく、移しは人の判断を待つ（LIB-6・LIB-15）。本番の代わりに使わない。
//! プロセス内のロックだけで守るので、DB の条件による原子性の証拠にならない（AUDB-15）。
//! この合格は〔モック〕の確認で、`IDLK-2` の充足の根拠にしない（ACPT-7）。名前は仮称で人の確認待ち。

use fandhe_auth_core::db_contract::{
    ChangeKind, ExternalIdentityKey, ExternalIdentityLink, ExternalIdentityUnlink,
    IdentityLinkOutcome, IdentityLinkStore, IdentityUnlinkOutcome, LinkedIdentitySummary,
    PrincipalId, Recorded, Rejection, StoreError,
};
use fandhe_auth_db_tests::contract::identity_link::boundary::{
    IdentityLinkInjection, IdentityLinkInterrupted, IdentityLinkReadBack, IdentityLinkRecordCounts,
};
use std::future::{Future, ready};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Mutex;

#[derive(Default)]
struct State {
    links: Vec<(PrincipalId, ExternalIdentityKey)>,
    records: Vec<ChangeKind>,
}

/// 連結の行と変更記録を 1 つのロックで持つメモリ実装（変更と記録を同じ単位にする。HOST-11・HOST-12）。
#[derive(Default)]
pub struct MemoryIdentityLinkStore {
    state: Mutex<State>,
}

impl MemoryIdentityLinkStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// 連結の行の件数。
    pub fn link_count(&self) -> usize {
        self.state.lock().expect("lock").links.len()
    }

    /// 書かれた変更記録の件数。
    pub fn record_count(&self) -> usize {
        self.state.lock().expect("lock").records.len()
    }

    /// 書かれた変更記録の種別。
    pub fn record_kinds(&self) -> Vec<ChangeKind> {
        self.state.lock().expect("lock").records.clone()
    }

    /// ロックを毒にする（AUDB-28 の試験用）。
    pub fn poison_for_test(&self) {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            let _guard = self.state.lock().unwrap();
            panic!("poison for test");
        }));
    }

    /// 保存している全行の値をバイト列で返す（IDLK-19 の走査用。`State` を分解するので欄が増えると落ちる）。
    pub fn dump_for_test(&self) -> Vec<Vec<u8>> {
        let g = self.state.lock().expect("lock");
        let State { links, records } = &*g;
        let mut out = Vec::new();
        for (p, k) in links {
            out.push(p.as_bytes().to_vec());
            out.push(k.connection_id().as_str().as_bytes().to_vec());
            out.push(k.issuer().as_str().as_bytes().to_vec());
            out.push(k.subject().as_str().as_bytes().to_vec());
        }
        out.extend(records.iter().map(|r| format!("{r:?}").into_bytes()));
        out
    }

    /// 判定と書き込みを `State` に対して行う。`at` があればその点で打ち切り、`State` を書き換えたまま返す
    /// （呼び出し側が複製を捨てる）。
    fn apply_link(
        g: &mut State,
        link: &ExternalIdentityLink,
        records: &[ChangeKind],
        at: Option<IdentityLinkInjection>,
    ) -> Result<IdentityLinkOutcome, StoreError> {
        if let Some((owner, _)) = g.links.iter().find(|(_, k)| k == link.key()) {
            return if owner == link.principal() {
                Ok(IdentityLinkOutcome::Unchanged)
            } else {
                Err(StoreError::Rejected(Rejection::AlreadyLinked))
            };
        }
        // 同じ本人が同じ接続 ID の別の鍵を持つ（IDLK-3・D-2026-12-18-5。接続 ID だけで見る）。
        let same_connection = g.links.iter().any(|(p, k)| {
            p == link.principal()
                && k.connection_id().as_str() == link.key().connection_id().as_str()
        });
        if same_connection {
            return Err(StoreError::Rejected(Rejection::AlreadyLinked));
        }
        g.links.push((link.principal().clone(), link.key().clone()));
        if at == Some(IdentityLinkInjection::AfterLinkChange) {
            return Err(StoreError::Unknown);
        }
        g.records.extend(records.iter().copied());
        if at == Some(IdentityLinkInjection::AfterRecord) {
            return Err(StoreError::Unknown);
        }
        if at == Some(IdentityLinkInjection::BeforeCommit) {
            return Err(StoreError::Unknown);
        }
        Ok(IdentityLinkOutcome::Linked)
    }

    fn link_now(
        &self,
        link: Recorded<ExternalIdentityLink>,
    ) -> Result<IdentityLinkOutcome, StoreError> {
        let (link, records) = link.into_parts();
        let kinds: Vec<ChangeKind> = records.iter().map(|r| r.kind()).collect();
        // 判定と書き込みを 1 回のロックの中で行う（読んでから書く 2 段に割らない。AUDB-15）。
        let mut g = self.state.lock().map_err(|_| StoreError::Unknown)?;
        Self::apply_link(&mut g, &link, &kinds, None)
    }

    /// 注入点で打ち切り、複製を捨てて commit しない（`Err` の種類は呼び出し側が見ない）。
    fn link_interrupted_now(
        &self,
        link: Recorded<ExternalIdentityLink>,
        at: IdentityLinkInjection,
    ) -> Result<(), StoreError> {
        let (link, records) = link.into_parts();
        let kinds: Vec<ChangeKind> = records.iter().map(|r| r.kind()).collect();
        let g = self.state.lock().map_err(|_| StoreError::Unknown)?;
        let mut scratch = State {
            links: g.links.clone(),
            records: g.records.clone(),
        };
        match Self::apply_link(&mut scratch, &link, &kinds, Some(at)) {
            Err(e) => Err(e),
            // 注入点を通らずに成功した場合も commit しない。
            Ok(_) => Err(StoreError::Unknown),
        }
    }
}

impl std::fmt::Debug for MemoryIdentityLinkStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MemoryIdentityLinkStore(..)")
    }
}

impl IdentityLinkStore for MemoryIdentityLinkStore {
    // TODO(TASK-794): 4/6 で解除を実装する。それまでは成否不明で、成功と読まれない（AUDB-28）。
    fn unlink_external_identity(
        &self,
        _unlink: Recorded<ExternalIdentityUnlink>,
    ) -> impl Future<Output = Result<IdentityUnlinkOutcome, StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn link_external_identity(
        &self,
        link: Recorded<ExternalIdentityLink>,
    ) -> impl Future<Output = Result<IdentityLinkOutcome, StoreError>> + Send {
        ready(self.link_now(link))
    }

    fn find_linked_principal(
        &self,
        key: &ExternalIdentityKey,
    ) -> impl Future<Output = Result<Option<PrincipalId>, StoreError>> + Send {
        ready(self.state.lock().map_err(|_| StoreError::Unknown).map(|g| {
            g.links
                .iter()
                .find(|(_, k)| k == key)
                .map(|(p, _)| p.clone())
        }))
    }

    fn list_external_identities(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<Vec<ExternalIdentityKey>, StoreError>> + Send {
        ready(self.state.lock().map_err(|_| StoreError::Unknown).map(|g| {
            g.links
                .iter()
                .filter(|(p, _)| p == principal)
                .map(|(_, k)| k.clone())
                .collect()
        }))
    }

    // 接続 ID だけを写す。issuer・subject は要約に載せない（IDLK-18）。
    fn list_linked_identity_summaries(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<Vec<LinkedIdentitySummary>, StoreError>> + Send {
        ready(self.state.lock().map_err(|_| StoreError::Unknown).map(|g| {
            g.links
                .iter()
                .filter(|(p, _)| p == principal)
                .map(|(_, k)| LinkedIdentitySummary::new(k.connection_id().clone()))
                .collect()
        }))
    }
}

impl IdentityLinkReadBack for MemoryIdentityLinkStore {
    fn link_record_counts(
        &self,
    ) -> impl Future<Output = Result<IdentityLinkRecordCounts, StoreError>> + Send {
        ready(self.state.lock().map_err(|_| StoreError::Unknown).map(|g| {
            IdentityLinkRecordCounts {
                link: g.records.iter().filter(|k| **k == ChangeKind::Link).count(),
                unlink: g
                    .records
                    .iter()
                    .filter(|k| **k == ChangeKind::Unlink)
                    .count(),
            }
        }))
    }
}

impl IdentityLinkInterrupted for MemoryIdentityLinkStore {
    fn link_interrupted(
        &self,
        link: Recorded<ExternalIdentityLink>,
        at: IdentityLinkInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(self.link_interrupted_now(link, at))
    }

    // TODO(TASK-794): 4/6 で解除を実装した後に注入を実装する。それまでは成否不明で、成功と読まれない（AUDB-28）。
    fn unlink_interrupted(
        &self,
        _unlink: Recorded<ExternalIdentityUnlink>,
        _at: IdentityLinkInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }
}
