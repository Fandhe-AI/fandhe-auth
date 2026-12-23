//! 監査の記録を写しと照合する試験専用のメモリ実装（TASK-499 4/6。AAUD-29）。
//!
//! 本物の仕組みでも TASK-716 のメモリ実装でもなく、本番で使わない。
//! 写しも同じプロセスのメモリにあり、管理者の分離・耐久性・追記専用の強制の証拠にならない。
//! 〔モック〕の確認で、AAUD-29 を確定にしない（ACPT-7・CG-2）。
//! 詳細は `docs/records/task-499-audit-tamper.md` の 4/6。名前は仮称で人の確認待ち。

use fandhe_auth_core::db_contract::{
    AuditCopyDifference, AuditCopyFinding, AuditCopyKey, AuditCopyReconcileError,
    AuditCopyReconciler, AuditCopyReport, AuditKind, AuditRecordFields, AuditStore, NewAuditEntry,
    StoreError,
};
use fandhe_auth_db_tests::contract::audit::ReadBackAuditEntry;
use fandhe_auth_db_tests::contract::audit::copy::{AuditCopyRewriteScope, AuditCopyTamperProbe};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::future::Future;
use std::sync::{Mutex, MutexGuard};

/// DB 役の 1 行。`outgoing` は書き込みのときに作った転送待ちのバイト列で、管理者が変えられる DB 側にある。
struct Row {
    columns: Columns,
    outgoing: Vec<u8>,
}

impl Row {
    fn of(entry: &NewAuditEntry) -> Self {
        Self {
            columns: Columns::Readable(Box::new(ReadBackAuditEntry::from(entry))),
            outgoing: entry.canonical_bytes().as_bytes().to_vec(),
        }
    }
}

enum Columns {
    Readable(Box<ReadBackAuditEntry>),
    /// 読めない行（未知の列挙子など）。
    Unreadable,
}

#[derive(Default)]
struct State {
    rows: BTreeMap<u64, Row>,
    /// 消した行のキーを使い回さない。
    next_key: u64,
    /// 写し。足すだけで、変える・消す口を置かない。
    copy: BTreeMap<u64, Vec<u8>>,
    fail: Option<AuditCopyReconcileError>,
}

impl State {
    /// 転送の位置。DB 側の印でなく写しの側の最大のキーから求める。
    fn transferred(&self) -> Option<u64> {
        self.copy.keys().next_back().copied()
    }

    fn after_transfer(&self, key: u64) -> bool {
        self.transferred().is_none_or(|p| key > p)
    }

    fn reconcile(&self) -> Result<AuditCopyReport, AuditCopyReconcileError> {
        if let Some(e) = self.fail {
            return Err(e);
        }
        let keys: BTreeSet<u64> = self.rows.keys().chain(self.copy.keys()).copied().collect();
        let (mut compared, mut uncopied) = (0, 0);
        let mut findings = Vec::new();
        for key in keys {
            let copied = self.copy.get(&key).map(Vec::as_slice);
            if copied.is_none() && self.after_transfer(key) {
                uncopied += 1;
                continue;
            }
            compared += 1;
            let difference = match self.rows.get(&key).map(|r| &r.columns) {
                Some(Columns::Unreadable) => Some(AuditCopyDifference::Mismatch),
                // 転送待ちのバイト列は使わない（使うと列だけの改ざんを見逃す）。
                Some(Columns::Readable(entry)) => {
                    let stored = fields(entry).canonical_bytes();
                    AuditCopyDifference::between(Some(&stored), copied)
                }
                None => AuditCopyDifference::between(None, copied),
            };
            if let Some(difference) = difference {
                findings.push(AuditCopyFinding::new(copy_key(key), difference));
            }
        }
        Ok(AuditCopyReport::new(compared, uncopied, findings))
    }
}

fn copy_key(key: u64) -> AuditCopyKey {
    AuditCopyKey::new(key.to_be_bytes().to_vec()).expect("key")
}

/// 読み返した値の全ての欄を正規化の入力にする。
fn fields(entry: &ReadBackAuditEntry) -> AuditRecordFields<'_> {
    let mut f = AuditRecordFields::new(entry.kind(), entry.at_ms());
    if let Some(v) = entry.actor() {
        f = f.with_actor(v);
    }
    if let Some(v) = entry.target() {
        f = f.with_target(v);
    }
    if let Some(v) = entry.detail() {
        f = f.with_detail(v);
    }
    if let Some(v) = entry.source() {
        f = f.with_source(v);
    }
    if let Some(v) = entry.issuance() {
        f = f.with_issuance(v);
    }
    if let Some(v) = entry.confirmation() {
        f = f.with_confirmation(v);
    }
    f
}

/// DB 役の行と、別に持つ写しを突き合わせる。`admin_*` は DB の管理者役の改ざんの口。
#[derive(Default)]
pub struct MemoryAuditCopy {
    state: Mutex<State>,
}

impl MemoryAuditCopy {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().expect("lock")
    }

    /// 転送の位置より後の行を写しへ足し、件数を返す。契約の操作ではない。
    pub fn transfer(&self) -> usize {
        let mut s = self.state();
        let pending: Vec<(u64, Vec<u8>)> = s
            .rows
            .iter()
            .filter(|(k, _)| s.after_transfer(**k))
            .map(|(k, r)| (*k, r.outgoing.clone()))
            .collect();
        let count = pending.len();
        s.copy.extend(pending);
        count
    }

    /// 行の内容と転送待ちのバイト列の両方を差し替える。
    pub fn admin_rewrite(&self, key: u64, entry: &NewAuditEntry) {
        *self.state().rows.get_mut(&key).expect("row") = Row::of(entry);
    }

    /// 行の欄だけを差し替え、転送待ちのバイト列は変えない。
    pub fn admin_rewrite_columns(&self, key: u64, entry: &NewAuditEntry) {
        self.state().rows.get_mut(&key).expect("row").columns = Row::of(entry).columns;
    }

    /// 種別と時刻に当たる読める行がちょうど 1 件のときだけ、そのキーを返す。
    fn only_key_at(&self, kind: AuditKind, at_ms: i64) -> Option<u64> {
        let s = self.state();
        let mut hits = s.rows.iter().filter(|(_, r)| match &r.columns {
            Columns::Readable(e) => e.kind() == kind.as_str() && e.at_ms() == at_ms,
            Columns::Unreadable => false,
        });
        match (hits.next(), hits.next()) {
            (Some((key, _)), None) => Some(*key),
            _ => None,
        }
    }

    pub fn admin_corrupt(&self, key: u64) {
        self.state().rows.get_mut(&key).expect("row").columns = Columns::Unreadable;
    }

    pub fn admin_remove(&self, key: u64) {
        self.state().rows.remove(&key).expect("row");
    }

    /// 指定の空きキーに偽の行を挿す。
    pub fn admin_put(&self, key: u64, entry: &NewAuditEntry) {
        let mut s = self.state();
        assert!(s.rows.insert(key, Row::of(entry)).is_none(), "occupied");
        s.next_key = s.next_key.max(key + 1);
    }

    /// DB か写しを読めない状態にする（`None` で解除）。
    pub fn fail_with(&self, error: Option<AuditCopyReconcileError>) {
        self.state().fail = error;
    }
}

impl fmt::Debug for MemoryAuditCopy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MemoryAuditCopy(..)")
    }
}

impl AuditStore for MemoryAuditCopy {
    fn append_audit_entry(
        &self,
        entry: &NewAuditEntry,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut s = self.state();
        let key = s.next_key;
        s.next_key += 1;
        s.rows.insert(key, Row::of(entry));
        std::future::ready(Ok(()))
    }
}

impl AuditCopyReconciler for MemoryAuditCopy {
    fn reconcile_audit_copy(
        &self,
    ) -> impl Future<Output = Result<AuditCopyReport, AuditCopyReconcileError>> + Send {
        std::future::ready(self.state().reconcile())
    }
}

impl AuditCopyTamperProbe for MemoryAuditCopy {
    fn transfer_audit_copy(&self) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.transfer();
        std::future::ready(Ok(()))
    }

    fn rewrite_audit_entry_as_admin(
        &self,
        kind: AuditKind,
        at_ms: i64,
        entry: &NewAuditEntry,
        scope: AuditCopyRewriteScope,
    ) -> impl Future<Output = Result<AuditCopyKey, StoreError>> + Send {
        let result = self.only_key_at(kind, at_ms).ok_or(StoreError::Unknown);
        if let Ok(key) = result {
            match scope {
                AuditCopyRewriteScope::ColumnsOnly => self.admin_rewrite_columns(key, entry),
                AuditCopyRewriteScope::ColumnsAndPending => self.admin_rewrite(key, entry),
            }
        }
        std::future::ready(result.map(copy_key))
    }
}
