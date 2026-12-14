//! 領域「監査」の契約テストの本体（TASK-611 3/4。AUDB-50）。
//!
//! - [`append_cases`] は追記した欄が欠けず・埋まらずに読み返せることを確かめる。更新・削除の拒否は #847、失敗の監査の順序は TASK-601（AUDB-26）。
//! - [`cases`] は TASK-601 の表で 0 件のまま。参照実装・偽の実装での合格を AUDB-50 の確定に数えない（ACPT-7）。
//! - 種別ごとに必須にする欄は決めない（AAUD-2・AAUD-3・TASK-477 の側。未決）。

use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    AuditActor, AuditDetail, AuditKind, AuditSource, AuditStore, AuditTarget, CredentialId,
    DeviceRequestId, NewAuditEntry, PrincipalId, SigningKeyId, StoreError,
};
use std::future::Future;

// TODO(TASK-601): ケースを足す。
/// 監査の契約のケース表。0 件の間は実測なしで、契約の充足の根拠にならない（AUDB-6）。
pub fn cases<S: AuditStore>() -> Vec<Case<S>> {
    Vec::new()
}

/// 読み返した 1 件。欄は private で、`Debug` は ID・接続元の値を出さない。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadBackAuditEntry {
    kind: String,
    actor: Option<AuditActor>,
    target: Option<AuditTarget>,
    detail: Option<String>,
    source: Option<AuditSource>,
    at_ms: i64,
}

impl ReadBackAuditEntry {
    /// 種別のコードと時刻から作る。ほかの欄は無い。
    pub fn new(kind: impl Into<String>, at_ms: i64) -> Self {
        Self {
            kind: kind.into(),
            actor: None,
            target: None,
            detail: None,
            source: None,
            at_ms,
        }
    }

    /// actor を付ける。
    #[must_use]
    pub fn with_actor(mut self, actor: AuditActor) -> Self {
        self.actor = Some(actor);
        self
    }

    /// 対象を付ける。
    #[must_use]
    pub fn with_target(mut self, target: AuditTarget) -> Self {
        self.target = Some(target);
        self
    }

    /// 詳細のコードを付ける。
    #[must_use]
    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    /// 接続元を付ける。
    #[must_use]
    pub fn with_source(mut self, source: AuditSource) -> Self {
        self.source = Some(source);
        self
    }

    /// 種別のコード。
    pub fn kind(&self) -> &str {
        &self.kind
    }

    /// actor。
    pub fn actor(&self) -> Option<&AuditActor> {
        self.actor.as_ref()
    }

    /// 対象。
    pub fn target(&self) -> Option<&AuditTarget> {
        self.target.as_ref()
    }

    /// 詳細のコード。
    pub fn detail(&self) -> Option<&str> {
        self.detail.as_deref()
    }

    /// 接続元。
    pub fn source(&self) -> Option<&AuditSource> {
        self.source.as_ref()
    }

    /// 時刻（UTC Unix ミリ秒）。
    pub fn at_ms(&self) -> i64 {
        self.at_ms
    }
}

impl From<&NewAuditEntry> for ReadBackAuditEntry {
    fn from(e: &NewAuditEntry) -> Self {
        Self {
            kind: e.kind().as_str().to_owned(),
            actor: e.actor().cloned(),
            target: e.target().cloned(),
            detail: e.detail().map(|d| d.as_str().to_owned()),
            source: e.source().cloned(),
            at_ms: e.at_ms(),
        }
    }
}

/// 試験の確認専用の読み返しの口（仮称。人の確認待ち）。
///
/// 監査の照会の契約の操作ではない（照会は TASK-477 の群）。既定の実装は置かない（HOST-23）。
pub trait AuditReadBack: Send + Sync {
    /// 指定の種別で追記された全件を返す。順は問わない。
    fn read_back_audit_entries(
        &self,
        kind: AuditKind,
    ) -> impl Future<Output = Result<Vec<ReadBackAuditEntry>, StoreError>> + Send;
}

const FIELDS_KIND: AuditKind = match AuditKind::new("adb_audit_fields") {
    Some(k) => k,
    None => panic!("kind"),
};
const MISSING_KIND: AuditKind = match AuditKind::new("adb_audit_missing") {
    Some(k) => k,
    None => panic!("kind"),
};
const DETAIL: AuditDetail = match AuditDetail::new("adb_detail") {
    Some(d) => d,
    None => panic!("detail"),
};

fn principal() -> PrincipalId {
    PrincipalId::new(vec![1, 2, 3]).expect("principal id")
}

fn src(peer: &str, client: Option<&str>) -> AuditSource {
    AuditSource::new(
        peer.parse().expect("addr"),
        client.map(|c| c.parse().expect("addr")),
    )
}

/// 全ての欄を持つ追記（対象の 4 種を 1 件ずつ、IPv6 の接続元を 1 件。試験の値）。
pub fn fields_entries() -> Vec<NewAuditEntry> {
    let targets = [
        AuditTarget::Principal(principal()),
        AuditTarget::Credential(CredentialId::new(vec![4, 5]).expect("id")),
        AuditTarget::SigningKey(SigningKeyId::new("adb-audit-kid".to_owned()).expect("kid")),
        AuditTarget::DeviceRequest(DeviceRequestId::new(vec![6, 7]).expect("id")),
    ];
    let mut out: Vec<NewAuditEntry> = targets
        .into_iter()
        .enumerate()
        .map(|(i, t)| {
            NewAuditEntry::new(FIELDS_KIND, 1_700_000_000_000 + i as i64)
                .with_actor(AuditActor::Principal(principal()))
                .with_target(t)
                .with_detail(DETAIL)
                .with_source(src("192.0.2.7", Some("198.51.100.9")))
        })
        .collect();
    out.push(
        NewAuditEntry::new(FIELDS_KIND, 1_700_000_000_100)
            .with_actor(AuditActor::Principal(principal()))
            .with_target(AuditTarget::Principal(principal()))
            .with_detail(DETAIL)
            .with_source(src("2001:db8::1", Some("2001:db8::2"))),
    );
    out
}

/// 省ける欄を欠かした追記（時刻は引数の値のまま。AUDB-16）。
pub fn missing_entries() -> Vec<NewAuditEntry> {
    let k = MISSING_KIND;
    vec![
        NewAuditEntry::new(k, 0),
        NewAuditEntry::new(k, i64::MIN).with_actor(AuditActor::Principal(principal())),
        NewAuditEntry::new(k, i64::MAX).with_target(AuditTarget::Principal(principal())),
        NewAuditEntry::new(k, 1).with_detail(DETAIL),
        NewAuditEntry::new(k, 2).with_source(src("192.0.2.8", None)),
        NewAuditEntry::new(k, 3).with_source(src("2001:db8::3", None)),
        NewAuditEntry::new(k, 4)
            .with_actor(AuditActor::Principal(principal()))
            .with_source(src("192.0.2.9", Some("198.51.100.10"))),
    ]
}

/// 監査の追記のケース表。[0] 全欄 [1] 欠けた欄（AUDB-50。ケースの id は仮称で人の確認待ち）。
pub fn append_cases<S: AuditStore + AuditReadBack>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "AUDB-50/fields",
            run: fields_round_trip::<S>,
        },
        Case {
            id: "AUDB-50/missing",
            run: missing_round_trip::<S>,
        },
    ]
}

fn fields_round_trip<S: AuditStore + AuditReadBack>(store: &S) -> CaseFuture<'_> {
    Box::pin(round_trip(store, FIELDS_KIND, fields_entries()))
}

fn missing_round_trip<S: AuditStore + AuditReadBack>(store: &S) -> CaseFuture<'_> {
    Box::pin(round_trip(store, MISSING_KIND, missing_entries()))
}

fn diff(a: &ReadBackAuditEntry, b: &ReadBackAuditEntry) -> Vec<&'static str> {
    let mut v = Vec::new();
    if a.kind != b.kind {
        v.push("kind");
    }
    if a.actor != b.actor {
        v.push("actor");
    }
    if a.target != b.target {
        v.push("target");
    }
    if a.detail != b.detail {
        v.push("detail");
    }
    if a.source != b.source {
        v.push("source");
    }
    if a.at_ms != b.at_ms {
        v.push("at_ms");
    }
    v
}

/// 全件を追記し（`Ok` 以外は不合格。AUDB-28）、種別で読み返して欄ごとに一致することを確かめる。
/// 理由は件数と欄の名前だけで、値は出さない（SECR-23〜27）。
async fn round_trip<S: AuditStore + AuditReadBack>(
    store: &S,
    kind: AuditKind,
    entries: Vec<NewAuditEntry>,
) -> Result<(), String> {
    for (i, e) in entries.iter().enumerate() {
        if store.append_audit_entry(e).await != Ok(()) {
            return Err(format!("append {i} was not accepted"));
        }
    }
    let mut got = store
        .read_back_audit_entries(kind)
        .await
        .map_err(|_| "read back failed".to_owned())?;
    if got.len() != entries.len() {
        return Err(format!("read back {} of {}", got.len(), entries.len()));
    }
    let mut unmatched = Vec::new();
    for (i, e) in entries.iter().enumerate() {
        let want = ReadBackAuditEntry::from(e);
        match got.iter().position(|g| *g == want) {
            Some(p) => {
                got.swap_remove(p);
            }
            None => unmatched.push((i, want)),
        }
    }
    if let Some((i, want)) = unmatched.first() {
        let fields = got
            .iter()
            .map(|g| diff(want, g))
            .min_by_key(Vec::len)
            .unwrap_or_default();
        return Err(format!("entry {i} differs in {fields:?}"));
    }
    Ok(())
}
