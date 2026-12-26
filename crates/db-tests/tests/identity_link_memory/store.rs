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
use fandhe_auth_core::external_assertion::ConnectionId;
use fandhe_auth_db_tests::contract::identity_link::boundary::{
    IdentityLinkInjection, IdentityLinkInterrupted, IdentityLinkReadBack, IdentityLinkRecordCounts,
};
use fandhe_auth_db_tests::contract::identity_link::unlink::{
    IdentityLinkConditionSeed, IdentityLinkPasskeyRevocationSeed,
};
use std::future::{Future, ready};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Mutex;

#[derive(Default, Clone)]
struct State {
    links: Vec<(PrincipalId, ExternalIdentityKey)>,
    records: Vec<ChangeKind>,
    passkeys: Vec<PrincipalId>,
    enabled_connections: Vec<ConnectionId>,
    disabled_connections: Vec<ConnectionId>,
    inactive_principals: Vec<PrincipalId>,
}

/// 連結の行と変更記録を 1 つのロックで持つメモリ実装（変更と記録を同じ単位にする。HOST-11・HOST-12）。
///
/// 解除の判定材料（失効していない passkey・無効化した接続）も同じロックで持ち、読んでから消す 2 段に割らない
/// （IDLK-8・IDLK-20）。有効と確認済みの接続（`enable_connection_for_test`）だけを数え、有効性が不明な接続は数えない（IDLK-8）。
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
        let State {
            links,
            records,
            passkeys,
            enabled_connections,
            disabled_connections,
            inactive_principals,
        } = &*g;
        let mut out = Vec::new();
        for (p, k) in links {
            out.push(p.as_bytes().to_vec());
            out.push(k.connection_id().as_str().as_bytes().to_vec());
            out.push(k.issuer().as_str().as_bytes().to_vec());
            out.push(k.subject().as_str().as_bytes().to_vec());
        }
        out.extend(records.iter().map(|r| format!("{r:?}").into_bytes()));
        out.extend(passkeys.iter().map(|p| p.as_bytes().to_vec()));
        out.extend(
            enabled_connections
                .iter()
                .map(|c| c.as_str().as_bytes().to_vec()),
        );
        out.extend(
            disabled_connections
                .iter()
                .map(|c| c.as_str().as_bytes().to_vec()),
        );
        out.extend(inactive_principals.iter().map(|p| p.as_bytes().to_vec()));
        out
    }

    /// 失効していない passkey を 1 本足す（試験用）。
    pub fn add_passkey_for_test(&self, principal: &PrincipalId) {
        self.state
            .lock()
            .expect("lock")
            .passkeys
            .push(principal.clone());
    }

    /// 最後の passkey の削除を模擬する（IDLK-20 の (2)）。削除後に残る手段が 0 なら拒否して何も変えない。
    pub fn remove_passkey_for_test(&self, principal: &PrincipalId) -> Result<bool, StoreError> {
        let mut g = self.state.lock().map_err(|_| StoreError::Unknown)?;
        let Some(i) = g.passkeys.iter().position(|p| p == principal) else {
            return Ok(false);
        };
        let rest = Self::login_methods(&g, principal, None) - 1;
        if rest == 0 {
            return Ok(false);
        }
        g.passkeys.remove(i);
        Ok(true)
    }

    /// 接続を有効と確認済みにする（試験用。IDLK-8）。確認していない接続は認証手段に数えない。
    pub fn enable_connection_for_test(&self, connection: &ConnectionId) {
        self.state
            .lock()
            .expect("lock")
            .enabled_connections
            .push(connection.clone());
    }

    /// 接続を無効化する（行は消さない。IDLK-10）。
    pub fn disable_connection_for_test(&self, connection: &ConnectionId) {
        self.state
            .lock()
            .expect("lock")
            .disabled_connections
            .push(connection.clone());
    }

    /// 本人を無効化する（試験用）。無効な本人への連結は拒否する。
    pub fn deactivate_principal_for_test(&self, principal: &PrincipalId) {
        self.state
            .lock()
            .expect("lock")
            .inactive_principals
            .push(principal.clone());
    }

    /// 本人に残る認証手段の数。`except` の行は数えない。
    fn login_methods(
        g: &State,
        principal: &PrincipalId,
        except: Option<&ExternalIdentityKey>,
    ) -> usize {
        let passkeys = g.passkeys.iter().filter(|p| *p == principal).count();
        let links = g
            .links
            .iter()
            .filter(|(p, k)| {
                p == principal
                    && Some(k) != except
                    && g.enabled_connections.contains(k.connection_id())
                    && !g.disabled_connections.contains(k.connection_id())
            })
            .count();
        passkeys + links
    }

    /// 解除の判定・削除・記録を `State` に対して行う。`at` の扱いは `apply_link` と同じ。
    fn apply_unlink(
        g: &mut State,
        unlink: &ExternalIdentityUnlink,
        records: &[ChangeKind],
        at: Option<IdentityLinkInjection>,
    ) -> Result<IdentityUnlinkOutcome, StoreError> {
        let Some(i) = g
            .links
            .iter()
            .position(|(p, k)| p == unlink.principal() && k == unlink.key())
        else {
            return Ok(IdentityUnlinkOutcome::NotLinked);
        };
        if Self::login_methods(g, unlink.principal(), Some(unlink.key())) == 0 {
            return Err(StoreError::Rejected(Rejection::LastLoginMethod));
        }
        g.links.remove(i);
        if at == Some(IdentityLinkInjection::AfterLinkChange) {
            return Err(StoreError::Unknown);
        }
        g.records.extend(records.iter().copied());
        if at == Some(IdentityLinkInjection::AfterRecord)
            || at == Some(IdentityLinkInjection::BeforeCommit)
        {
            return Err(StoreError::Unknown);
        }
        Ok(IdentityUnlinkOutcome::Unlinked)
    }

    fn unlink_now(
        &self,
        unlink: Recorded<ExternalIdentityUnlink>,
    ) -> Result<IdentityUnlinkOutcome, StoreError> {
        let (unlink, records) = unlink.into_parts();
        let kinds: Vec<ChangeKind> = records.iter().map(|r| r.kind()).collect();
        let mut g = self.state.lock().map_err(|_| StoreError::Unknown)?;
        Self::apply_unlink(&mut g, &unlink, &kinds, None)
    }

    /// 注入点で打ち切り、複製を捨てて commit しない。`Ok` になった場合も commit せず `Unknown`。
    fn unlink_interrupted_now(
        &self,
        unlink: Recorded<ExternalIdentityUnlink>,
        at: IdentityLinkInjection,
    ) -> Result<(), StoreError> {
        let (unlink, records) = unlink.into_parts();
        let kinds: Vec<ChangeKind> = records.iter().map(|r| r.kind()).collect();
        let g = self.state.lock().map_err(|_| StoreError::Unknown)?;
        let mut scratch = g.clone();
        match Self::apply_unlink(&mut scratch, &unlink, &kinds, Some(at)) {
            Err(e) => Err(e),
            Ok(_) => Err(StoreError::Unknown),
        }
    }

    /// 判定と書き込みを `State` に対して行う。`at` があればその点で打ち切り、`State` を書き換えたまま返す
    /// （呼び出し側が複製を捨てる）。
    fn apply_link(
        g: &mut State,
        link: &ExternalIdentityLink,
        records: &[ChangeKind],
        at: Option<IdentityLinkInjection>,
    ) -> Result<IdentityLinkOutcome, StoreError> {
        // 本人の有効を同じロックの中で見る（THRT-25: 拒否の種類は `AlreadyLinked` に寄せる）。
        if g.inactive_principals.contains(link.principal()) {
            return Err(StoreError::Rejected(Rejection::AlreadyLinked));
        }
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
        let mut scratch = g.clone();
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
    fn unlink_external_identity(
        &self,
        unlink: Recorded<ExternalIdentityUnlink>,
    ) -> impl Future<Output = Result<IdentityUnlinkOutcome, StoreError>> + Send {
        ready(self.unlink_now(unlink))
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

    fn unlink_interrupted(
        &self,
        unlink: Recorded<ExternalIdentityUnlink>,
        at: IdentityLinkInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(self.unlink_interrupted_now(unlink, at))
    }
}

impl IdentityLinkConditionSeed for MemoryIdentityLinkStore {
    fn seed_passkey(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.add_passkey_for_test(principal);
        ready(Ok(()))
    }

    fn mark_connection_active(
        &self,
        connection: &ConnectionId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.enable_connection_for_test(connection);
        ready(Ok(()))
    }

    fn mark_connection_inactive(
        &self,
        connection: &ConnectionId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.disable_connection_for_test(connection);
        ready(Ok(()))
    }

    fn mark_principal_inactive(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.deactivate_principal_for_test(principal);
        ready(Ok(()))
    }
}

impl IdentityLinkPasskeyRevocationSeed for MemoryIdentityLinkStore {
    // `passkeys` は失効していないものだけを持つので、本人の行を取り除く。
    fn revoke_seeded_passkeys(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(
            self.state
                .lock()
                .map_err(|_| StoreError::Unknown)
                .map(|mut g| g.passkeys.retain(|p| p != principal)),
        )
    }
}
