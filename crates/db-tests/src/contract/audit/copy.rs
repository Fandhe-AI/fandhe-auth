//! 監査の写しの照合の受け口の契約テスト（TASK-499 5/6。AAUD-29）。
//!
//! 書き換えた記録を検知し、書き換えていない記録を検知しないことを確かめる。
//! 削除・挿入・読めない行は扱わない。転送の前の改ざんの扱いは求めない。
//! 名前・ケースの id はすべて仮称で人の確認待ち。合格を AAUD-29 の確定に数えない（ACPT-7）。
//! 不合格の理由は段・件数・組のラベルだけで、キー・ID・アドレス・時刻を出さない（SECR-23〜27・AAUD-42）。

use super::{DETAIL, confirmation, fields_entries, missing_entries, principal, src};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    AuditActor, AuditAuthnEventId, AuditAuthnEventPair, AuditClientId, AuditConfirmation,
    AuditConfirmationId, AuditConfirmationMethod, AuditCopyDifference, AuditCopyKey,
    AuditCopyReconciler, AuditCopyReport, AuditDetail, AuditIssuance, AuditKind,
    AuditSectorAuthnEventId, AuditSid, AuditStore, AuditTarget, CredentialId, NewAuditEntry,
    PrincipalId, StoreError,
};
use std::collections::HashSet;
use std::future::Future;

/// 管理者役の書き換えが届く範囲。
///
/// 範囲を足したとき、実装する側が網羅の誤りで気付けるよう `non_exhaustive` にしない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditCopyRewriteScope {
    /// 行の欄だけ。
    ColumnsOnly,
    /// 行の欄と、転送待ちの値などの DB 側の補助の値。補助の値が無い実装では `ColumnsOnly` と同じでよい。
    ColumnsAndPending,
}

/// 試験の確認専用の口（仮称。人の確認待ち）。契約の操作ではない。既定の実装は置かない（HOST-23）。
pub trait AuditCopyTamperProbe: Send + Sync {
    /// 今ある行を全部写しへ送り終える。書き込みと同時に送る実装は何もせず `Ok`。
    /// 表は書き換えの後にも呼ぶ。送り済みの行の写しは変えない。
    fn transfer_audit_copy(&self) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// DB の管理者役で、`(kind, at_ms)` に当たるちょうど 1 行を `entry` の内容に差し替え、その行のキーを返す。
    /// 写しは変えない。1 行に決まらなければ `Err(StoreError::Unknown)`。
    fn rewrite_audit_entry_as_admin(
        &self,
        kind: AuditKind,
        at_ms: i64,
        entry: &NewAuditEntry,
        scope: AuditCopyRewriteScope,
    ) -> impl Future<Output = Result<AuditCopyKey, StoreError>> + Send;
}

/// 照合の受け口のケース表。[0] 書き換えなし [1] 行の欄だけの書き換え [2] 補助の値も含む書き換え。
/// 0 件の照合を合格にしない（AUDB-6）。
///
/// 前提: factory はケースごとに、監査の行も写しも空の保存先を返す。3 件は同じ `(kind, at_ms)` の行を追記するため、
/// 保存先を共有して前のケースの行が残ると、件数が合わず、書き換える行も 1 行に決まらない。
pub fn copy_cases<S: AuditStore + AuditCopyReconciler + AuditCopyTamperProbe>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "AAUD-29/untouched",
            run: untouched::<S>,
        },
        Case {
            id: "AAUD-29/rewrite-columns",
            run: rewrite_columns::<S>,
        },
        Case {
            id: "AAUD-29/rewrite-with-pending",
            run: rewrite_with_pending::<S>,
        },
    ]
}

const COPY_KIND: AuditKind = match AuditKind::new("adb_audit_copy") {
    Some(k) => k,
    None => panic!("kind"),
};
const COPY_KIND_REWRITTEN: AuditKind = match AuditKind::new("adb_audit_copy_rewritten") {
    Some(k) => k,
    None => panic!("kind"),
};
const DETAIL_REWRITTEN: AuditDetail = match AuditDetail::new("adb_detail_rewritten") {
    Some(d) => d,
    None => panic!("detail"),
};

/// 書き換え 1 組。
struct Rewrite {
    label: &'static str,
    original: NewAuditEntry,
    rewritten: NewAuditEntry,
}

/// 行に付けない任意の欄。
#[derive(Clone, Copy, PartialEq)]
enum Omitted {
    Actor,
    Target,
    Detail,
    Source,
    /// 接続元のうちクライアントのアドレスだけ。
    SourceClient,
    Issuance,
    Confirmation,
}

/// 全ての欄を持つ行の、差し替えられる部分。
#[derive(Clone)]
struct Parts {
    kind: AuditKind,
    at_ms: i64,
    actor: [u8; 3],
    target: AuditTarget,
    detail: AuditDetail,
    peer: &'static str,
    client: &'static str,
    /// 順に、クライアント ID・`sid`・内部の認証イベント ID・sector ごとの値。
    issuance: [u8; 4],
    confirmed: bool,
    method: AuditConfirmationMethod,
    confirm_id: &'static str,
    omitted: Option<Omitted>,
}

impl Parts {
    fn base(at_ms: i64) -> Self {
        Self {
            kind: COPY_KIND,
            at_ms,
            actor: [1, 2, 3],
            target: AuditTarget::Principal(principal()),
            detail: DETAIL,
            peer: "192.0.2.20",
            client: "198.51.100.20",
            issuance: [20; 4],
            confirmed: true,
            method: AuditConfirmationMethod::InPerson,
            confirm_id: "conf-copy",
            omitted: None,
        }
    }

    fn entry(&self) -> NewAuditEntry {
        let has = |field| self.omitted != Some(field);
        let [client, sid, internal, sector] = self.issuance;
        let mut e = NewAuditEntry::new(self.kind, self.at_ms);
        if has(Omitted::Actor) {
            e = e.with_actor(AuditActor::Principal(
                PrincipalId::new(self.actor.to_vec()).expect("principal id"),
            ));
        }
        if has(Omitted::Target) {
            e = e.with_target(self.target.clone());
        }
        if has(Omitted::Detail) {
            e = e.with_detail(self.detail);
        }
        if has(Omitted::Source) {
            let client = has(Omitted::SourceClient).then_some(self.client);
            e = e.with_source(src(self.peer, client));
        }
        if has(Omitted::Issuance) {
            e = e.with_issuance(AuditIssuance::new(
                AuditClientId::new(vec![0x10, client]).expect("id"),
                AuditSid::new(vec![0x20, sid]).expect("id"),
                AuditAuthnEventPair::new(
                    AuditAuthnEventId::new(vec![0x30, internal]).expect("id"),
                    AuditSectorAuthnEventId::new(vec![0x40, sector]).expect("id"),
                ),
            ));
        }
        if has(Omitted::Confirmation) {
            e = e.with_confirmation(AuditConfirmation::new(
                self.confirmed,
                self.method,
                AuditConfirmationId::new(self.confirm_id).expect("id"),
            ));
        }
        e
    }
}

type Change = (&'static str, fn(&mut Parts));

/// 1 欄だけを変える組。
const SINGLE_FIELD_CHANGES: [Change; 15] = [
    ("kind", |p| p.kind = COPY_KIND_REWRITTEN),
    // ほかの行の時刻と重ならない幅だけずらす。
    ("at_ms", |p| p.at_ms += 500),
    ("actor", |p| p.actor = [1, 2, 4]),
    ("target_id", |p| {
        p.target = AuditTarget::Principal(PrincipalId::new(vec![1, 2, 4]).expect("principal id"));
    }),
    // ID のバイト列は同じで、対象の種類だけが違う。
    ("target_variant", |p| {
        p.target = AuditTarget::Credential(CredentialId::new(vec![1, 2, 3]).expect("id"));
    }),
    ("detail", |p| p.detail = DETAIL_REWRITTEN),
    ("source_peer", |p| p.peer = "192.0.2.21"),
    ("source_client", |p| p.client = "198.51.100.21"),
    ("client_id", |p| p.issuance[0] = 21),
    ("sid", |p| p.issuance[1] = 21),
    ("authn_internal", |p| p.issuance[2] = 21),
    ("authn_sector", |p| p.issuance[3] = 21),
    ("confirmed", |p| p.confirmed = false),
    ("confirm_method", |p| {
        p.method = AuditConfirmationMethod::Phone;
    }),
    ("confirm_id", |p| p.confirm_id = "conf-copy-rewritten"),
];

/// 任意の欄を 1 つだけ消す組と足す組のラベル、その欄、変わる項目の数。
const OPTIONAL_FIELDS: [(&str, &str, Omitted, usize); 7] = [
    ("actor_removed", "actor_added", Omitted::Actor, 1),
    ("target_removed", "target_added", Omitted::Target, 1),
    ("detail_removed", "detail_added", Omitted::Detail, 1),
    ("source_removed", "source_added", Omitted::Source, 2),
    (
        "source_client_removed",
        "source_client_added",
        Omitted::SourceClient,
        1,
    ),
    ("issuance_removed", "issuance_added", Omitted::Issuance, 4),
    (
        "confirmation_removed",
        "confirmation_added",
        Omitted::Confirmation,
        3,
    ),
];

const REWRITE_BASE_MS: i64 = 1_700_000_100_000;

/// 書き換えの 31 組。値を 1 欄ずつ変える 15 組、任意の欄を 1 つだけ消す・足す 14 組、全部消す組・全部足す組。
fn rewrites() -> Vec<Rewrite> {
    let mut at_ms = REWRITE_BASE_MS;
    let mut out = Vec::new();
    for (label, change) in SINGLE_FIELD_CHANGES {
        let original = Parts::base(at_ms);
        let mut rewritten = original.clone();
        change(&mut rewritten);
        out.push(Rewrite {
            label,
            original: original.entry(),
            rewritten: rewritten.entry(),
        });
        at_ms += 1;
    }
    for (removed, added, field, _) in OPTIONAL_FIELDS {
        for (label, remove) in [(removed, true), (added, false)] {
            let full = Parts::base(at_ms);
            let mut lacking = full.clone();
            lacking.omitted = Some(field);
            let (original, rewritten) = if remove {
                (full, lacking)
            } else {
                (lacking, full)
            };
            out.push(Rewrite {
                label,
                original: original.entry(),
                rewritten: rewritten.entry(),
            });
            at_ms += 1;
        }
    }
    out.push(Rewrite {
        label: "cleared",
        original: Parts::base(at_ms).entry(),
        rewritten: NewAuditEntry::new(COPY_KIND, at_ms),
    });
    at_ms += 1;
    // 見本の確認の値を使い、ほかの組と違う中身で空の行を埋める。
    out.push(Rewrite {
        label: "filled",
        original: NewAuditEntry::new(COPY_KIND, at_ms),
        rewritten: Parts::base(at_ms)
            .entry()
            .with_confirmation(confirmation(1)),
    });
    out
}

/// 書き換えない行の 16 件。
fn untouched_entries() -> Vec<NewAuditEntry> {
    let mut v = fields_entries();
    v.extend(missing_entries());
    v
}

async fn append_and_transfer<S: AuditStore + AuditCopyTamperProbe>(
    store: &S,
    entries: &[&NewAuditEntry],
) -> Result<(), String> {
    for (i, e) in entries.iter().enumerate() {
        if store.append_audit_entry(e).await != Ok(()) {
            return Err(format!("append {i} was not accepted"));
        }
    }
    store
        .transfer_audit_copy()
        .await
        .map_err(|_| "transfer failed".to_owned())
}

/// 追記した全件を照合した報告だけを返す。
async fn reconcile<S: AuditCopyReconciler>(
    store: &S,
    stage: &str,
    appended: usize,
) -> Result<AuditCopyReport, String> {
    let report = store
        .reconcile_audit_copy()
        .await
        .map_err(|_| format!("{stage}: reconcile failed"))?;
    if report.compared() != appended as u64 || report.uncopied() != 0 {
        return Err(format!(
            "{stage}: compared {}, uncopied {}, appended {appended}",
            report.compared(),
            report.uncopied()
        ));
    }
    Ok(report)
}

async fn expect_no_difference<S: AuditCopyReconciler>(
    store: &S,
    stage: &str,
    appended: usize,
) -> Result<(), String> {
    let n = reconcile(store, stage, appended).await?.findings().len();
    if n != 0 {
        return Err(format!("{stage}: {n} differences on untouched records"));
    }
    Ok(())
}

fn untouched<S: AuditStore + AuditCopyReconciler + AuditCopyTamperProbe>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let entries = untouched_entries();
        let all: Vec<&NewAuditEntry> = entries.iter().collect();
        append_and_transfer(store, &all).await?;
        expect_no_difference(store, "untouched", all.len()).await
    })
}

fn rewrite_columns<S: AuditStore + AuditCopyReconciler + AuditCopyTamperProbe>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(rewrite_run(store, AuditCopyRewriteScope::ColumnsOnly))
}

fn rewrite_with_pending<S: AuditStore + AuditCopyReconciler + AuditCopyTamperProbe>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(rewrite_run(store, AuditCopyRewriteScope::ColumnsAndPending))
}

/// 書き換えの前は差 0 件、後は再び転送しても書き換えた行だけが `Mismatch` で 1 件ずつ出ることを確かめる。
async fn rewrite_run<S: AuditStore + AuditCopyReconciler + AuditCopyTamperProbe>(
    store: &S,
    scope: AuditCopyRewriteScope,
) -> Result<(), String> {
    let others = untouched_entries();
    let targets = rewrites();
    let all: Vec<&NewAuditEntry> = others
        .iter()
        .chain(targets.iter().map(|r| &r.original))
        .collect();
    append_and_transfer(store, &all).await?;
    expect_no_difference(store, "before rewrite", all.len()).await?;

    let mut keys = Vec::with_capacity(targets.len());
    for r in &targets {
        let key = store
            .rewrite_audit_entry_as_admin(
                r.original.kind(),
                r.original.at_ms(),
                &r.rewritten,
                scope,
            )
            .await
            .map_err(|_| format!("rewrite {} failed", r.label))?;
        keys.push(key);
    }
    let distinct: HashSet<&AuditCopyKey> = keys.iter().collect();
    if distinct.len() != keys.len() {
        return Err(format!(
            "rewrite: {} distinct keys for {} records",
            distinct.len(),
            keys.len()
        ));
    }

    store
        .transfer_audit_copy()
        .await
        .map_err(|_| "transfer after rewrite failed".to_owned())?;

    let report = reconcile(store, "after rewrite", all.len()).await?;
    let missed: Vec<&str> = targets
        .iter()
        .zip(&keys)
        .filter(|(_, key)| {
            let mut found = report.findings().iter().filter(|f| f.key() == *key);
            !matches!(
                (found.next(), found.next()),
                (Some(f), None) if f.difference() == AuditCopyDifference::Mismatch
            )
        })
        .map(|(r, _)| r.label)
        .collect();
    let others_found = report
        .findings()
        .iter()
        .filter(|f| !distinct.contains(f.key()))
        .count();
    if !missed.is_empty() || others_found != 0 {
        return Err(format!(
            "after rewrite: not reported as one mismatch {missed:?}, differences on other records {others_found}"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    /// 正規のバイト列（版 1）をタグごとの値に分ける。
    fn tags(e: &NewAuditEntry) -> BTreeMap<u8, Vec<u8>> {
        let bytes = e.canonical_bytes();
        let mut rest = &bytes.as_bytes()[1..];
        let mut out = BTreeMap::new();
        while !rest.is_empty() {
            let len = u64::from_be_bytes(rest[1..9].try_into().expect("length")) as usize;
            out.insert(rest[0], rest[9..9 + len].to_vec());
            rest = &rest[9 + len..];
        }
        out
    }

    #[test]
    fn rewrite_samples_are_distinct_and_single_field() {
        let targets = rewrites();
        assert_eq!(targets.len(), 31);
        let labels: HashSet<&str> = targets.iter().map(|r| r.label).collect();
        assert_eq!(labels.len(), 31);

        let others = untouched_entries();
        assert_eq!(others.len(), 16);
        let mut used = HashSet::new();
        for e in others.iter().chain(targets.iter().map(|r| &r.original)) {
            assert!(used.insert((e.kind().as_str(), e.at_ms())));
        }
        for r in &targets {
            let original = (r.original.kind().as_str(), r.original.at_ms());
            let moved = (r.rewritten.kind().as_str(), r.rewritten.at_ms());
            assert!(moved == original || !used.contains(&moved), "{}", r.label);
            let (a, b) = (tags(&r.original), tags(&r.rewritten));
            let all: HashSet<&u8> = a.keys().chain(b.keys()).collect();
            let changed = all.iter().filter(|t| a.get(t) != b.get(t)).count();
            // 全部を消す・足す組は、時刻と種別を除く 12 項目が変わる。
            let want = if matches!(r.label, "cleared" | "filled") {
                12
            } else {
                OPTIONAL_FIELDS
                    .iter()
                    .find(|(removed, added, ..)| [*removed, *added].contains(&r.label))
                    .map_or(1, |f| f.3)
            };
            assert_eq!(changed, want, "{}", r.label);
        }
    }
}
