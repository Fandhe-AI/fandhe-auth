//! 領域「監査」の契約テストの本体（TASK-611 3/4。AUDB-50）。
//!
//! - [`append_cases`] は追記した欄が欠けず・埋まらずに読み返せることを確かめる。[`append_only_cases`] は更新・削除の拒否（記録は `docs/records/task-611-append-only.md`）。
//! - [`failure_cases`] は失敗の監査が業務の巻き戻し・期限切れの後も残り、成功の監査が業務と同じ単位にあることを確かめる（TASK-601 3/4。AUDB-26）。[`cases`] は 0 件のまま。参照実装・偽の実装での合格を AUDB-50 の確定に数えない（ACPT-7）。
//! - [`sector_kinds_cases`] は sector ごとの値を共有する発行と sector 外の発行が入れ違わずに残ることを確かめる（TASK-478 3/4。AAUD-4）。
//! - [`copy::copy_cases`] は写しの照合の受け口が書き換えた記録だけを検知することを確かめる（TASK-499 5/6。AAUD-29）。
//! - 種別ごとに必須にする欄は決めない（AAUD-2・AAUD-3・TASK-477 の側。未決）。

pub mod copy;

use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    AuditActor, AuditAuthnEventId, AuditAuthnEventPair, AuditClientId, AuditConfirmation,
    AuditConfirmationId, AuditConfirmationMethod, AuditDetail, AuditIssuance, AuditKind,
    AuditSectorAuthnEventId, AuditSid, AuditSource, AuditStore, AuditTarget, CredentialId,
    DeviceRequestId, NewAuditEntry, PrincipalId, SigningKeyId, StoreError,
};
use fandhe_auth_core::db_contract::{Rejection, append_failure_audit_after};
use std::future::Future;

/// 監査の契約のケース表。この表は 0 件のまま残す。
/// 境界の要るケースは別の表（`append_cases`・`append_only_cases`・`failure_cases`）に置く。0 件は実測なしで、契約の充足の根拠にならない（AUDB-6）。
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
    issuance: Option<AuditIssuance>,
    confirmation: Option<AuditConfirmation>,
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
            issuance: None,
            confirmation: None,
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

    /// 発行の 3 項目を付ける。
    #[must_use]
    pub fn with_issuance(mut self, issuance: AuditIssuance) -> Self {
        self.issuance = Some(issuance);
        self
    }

    /// 確認の 3 項目を付ける。
    #[must_use]
    pub fn with_confirmation(mut self, confirmation: AuditConfirmation) -> Self {
        self.confirmation = Some(confirmation);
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

    /// 発行の 3 項目。
    pub fn issuance(&self) -> Option<&AuditIssuance> {
        self.issuance.as_ref()
    }

    /// 確認の 3 項目。
    pub fn confirmation(&self) -> Option<&AuditConfirmation> {
        self.confirmation.as_ref()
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
            issuance: e.issuance().cloned(),
            confirmation: e.confirmation().cloned(),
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

/// 更新・削除の試行の結果。`Debug` は値を持たない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditTamperOutcome {
    /// 権限により拒否された。
    Denied,
    /// 文が実行された（0 行も含む）。
    Applied {
        /// 影響を受けた行数。
        rows: u64,
    },
    /// 権限の拒否以外の失敗（成否不明）。
    Failed,
}

/// 試験の確認専用の更新・削除の試行の口（仮称。人の確認待ち）。契約の操作ではない。既定の実装は置かない（HOST-23）。
///
/// 実装はアプリの資格情報で、指定の種別の既存の行に当たる正しい文を出す。
/// 権限による拒否だけを `Denied` に写し、ほかの誤り（構文・制約・接続）は `Failed` に写す。
pub trait AuditTamperProbe: Send + Sync {
    /// 指定の種別の行の更新を試みる。
    fn try_update_audit_entries(
        &self,
        kind: AuditKind,
    ) -> impl Future<Output = AuditTamperOutcome> + Send;

    /// 指定の種別の行の削除を試みる。
    fn try_delete_audit_entries(
        &self,
        kind: AuditKind,
    ) -> impl Future<Output = AuditTamperOutcome> + Send;
}

/// 更新・削除の各試行回数。試験の条件で要件の値ではない（ADB-22 の各 100 回に揃えた）。
pub const APPEND_ONLY_ATTEMPTS: usize = 100;

/// 更新・削除の拒否のケースが使う種別（試験の値）。
pub const APPEND_ONLY_KIND: AuditKind = match AuditKind::new("adb_audit_append_only") {
    Some(k) => k,
    None => panic!("kind"),
};

const FIELDS_KIND: AuditKind = match AuditKind::new("adb_audit_fields") {
    Some(k) => k,
    None => panic!("kind"),
};
const SECTOR_KINDS_KIND: AuditKind = match AuditKind::new("adb_audit_sector_kinds") {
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

/// 発行の 3 項目（認証イベント ID は内部と sector の対。件ごとにバイト列を変える。試験の値）。
fn issuance(n: u8) -> AuditIssuance {
    AuditIssuance::new(
        AuditClientId::new(vec![0x10, n]).expect("id"),
        AuditSid::new(vec![0x20, n]).expect("id"),
        // 内部の値と sector ごとの値は別の値にする（取り違え・片方の複写を差分で見つける。AAUD-4）。
        AuditAuthnEventPair::new(
            AuditAuthnEventId::new(vec![0x30, n]).expect("id"),
            AuditSectorAuthnEventId::new(vec![0x40, n]).expect("id"),
        ),
    )
}

/// 確認の 3 項目（方法 3 種・ID 64 文字ちょうど・`confirmed` の真偽の両方。試験の値）。
fn confirmation(i: usize) -> AuditConfirmation {
    let method = [
        AuditConfirmationMethod::InPerson,
        AuditConfirmationMethod::Phone,
        AuditConfirmationMethod::VideoCall,
    ][i % 3];
    let id = if i == 4 {
        "c".repeat(64)
    } else {
        format!("conf-{i}_X")
    };
    AuditConfirmation::new(
        i.is_multiple_of(2),
        method,
        AuditConfirmationId::new(&id).expect("id"),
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
                .with_issuance(issuance(i as u8))
                .with_confirmation(confirmation(i))
        })
        .collect();
    out.push(
        NewAuditEntry::new(FIELDS_KIND, 1_700_000_000_100)
            .with_actor(AuditActor::Principal(principal()))
            .with_target(AuditTarget::Principal(principal()))
            .with_detail(DETAIL)
            .with_source(src("2001:db8::1", Some("2001:db8::2")))
            .with_issuance(issuance(9))
            .with_confirmation(confirmation(4)),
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
        NewAuditEntry::new(k, 5).with_issuance(issuance(1)),
        NewAuditEntry::new(k, 6)
            .with_actor(AuditActor::Principal(principal()))
            .with_issuance(issuance(2)),
        NewAuditEntry::new(k, 7).with_confirmation(confirmation(1)),
        NewAuditEntry::new(k, 8)
            .with_actor(AuditActor::Principal(principal()))
            .with_confirmation(confirmation(2)),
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

/// 自社 RP 用の sector のクライアント C1・C2（同じ sector ごとの値を共有）と、sector 外の C3（別の値）の発行。
/// 認証 2 回 × 各クライアント 2 回 = 12 件。値は試験の値で導出ではない（CLM-31）。
pub fn sector_kinds_entries() -> Vec<NewAuditEntry> {
    let mut out = Vec::new();
    let mut seq: u8 = 0;
    for authn in 1..=2u8 {
        for (client, unit) in [(1u8, 1u8), (2, 1), (3, 2)] {
            for _ in 0..2 {
                seq += 1;
                let iss = AuditIssuance::new(
                    AuditClientId::new(vec![0x11, client]).expect("id"),
                    AuditSid::new(vec![0x21, client]).expect("id"),
                    AuditAuthnEventPair::new(
                        AuditAuthnEventId::new(vec![0x31, seq]).expect("id"),
                        AuditSectorAuthnEventId::new(vec![0x41, authn, unit]).expect("id"),
                    ),
                );
                out.push(
                    NewAuditEntry::new(SECTOR_KINDS_KIND, 1_700_000_001_000 + i64::from(seq))
                        .with_actor(AuditActor::Principal(principal()))
                        .with_issuance(iss),
                );
            }
        }
    }
    out
}

/// 同じ sector ごとの値を持つ発行が複数あっても潰れず・拒まれず・入れ違わずに残ることを確かめる（AAUD-4・CLM-31 の前提の形）。
/// ケースの id は仮称で人の確認待ち。0 件を合格と読まない（AUDB-6）。参照実装・偽の実装での合格を AAUD-4 の確定に数えない（ACPT-7）。
pub fn sector_kinds_cases<S: AuditStore + AuditReadBack>() -> Vec<Case<S>> {
    vec![Case {
        id: "AAUD-4/sector-kinds",
        run: sector_kinds_round_trip::<S>,
    }]
}

fn sector_kinds_round_trip<S: AuditStore + AuditReadBack>(store: &S) -> CaseFuture<'_> {
    Box::pin(round_trip(store, SECTOR_KINDS_KIND, sector_kinds_entries()))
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
    if a.issuance != b.issuance {
        v.push("issuance");
    }
    if a.confirmation != b.confirmation {
        v.push("confirmation");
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

/// 更新・削除の拒否のケース表。[0] アプリの資格情報からの更新・削除が全て拒否される（AUDB-50。id は仮称で人の確認待ち）。
pub fn append_only_cases<S: AuditStore + AuditReadBack + AuditTamperProbe>() -> Vec<Case<S>> {
    vec![Case {
        id: "AUDB-50/append-only",
        run: append_only::<S>,
    }]
}

fn append_only<S: AuditStore + AuditReadBack + AuditTamperProbe>(store: &S) -> CaseFuture<'_> {
    Box::pin(append_only_run(store))
}

/// 試行の前後で行が変わらないこと、拒否の後も追記できることまで確かめる。理由は件数と欄の名前だけ。
async fn append_only_run<S: AuditStore + AuditReadBack + AuditTamperProbe>(
    store: &S,
) -> Result<(), String> {
    let kind = APPEND_ONLY_KIND;
    let seeds: Vec<NewAuditEntry> = fields_entries().iter().map(|e| rekind(e, kind)).collect();
    for (i, e) in seeds.iter().enumerate() {
        if store.append_audit_entry(e).await != Ok(()) {
            return Err(format!("seed {i} was not accepted"));
        }
    }
    let before = store
        .read_back_audit_entries(kind)
        .await
        .map_err(|_| "read back failed".to_owned())?;
    if before.len() != seeds.len() {
        return Err(format!("seeded {} of {}", before.len(), seeds.len()));
    }

    let (mut upd, mut del) = ([0usize; 3], [0usize; 3]);
    for _ in 0..APPEND_ONLY_ATTEMPTS {
        upd[tally(store.try_update_audit_entries(kind).await)] += 1;
        del[tally(store.try_delete_audit_entries(kind).await)] += 1;
    }
    for (name, c) in [("update", upd), ("delete", del)] {
        if c[0] != APPEND_ONLY_ATTEMPTS {
            return Err(format!(
                "{name}: denied {}/{APPEND_ONLY_ATTEMPTS}, applied {}, failed {}",
                c[0], c[1], c[2]
            ));
        }
    }

    let mut after = store
        .read_back_audit_entries(kind)
        .await
        .map_err(|_| "read back failed".to_owned())?;
    if after.len() != before.len() {
        return Err(format!("rows {} -> {}", before.len(), after.len()));
    }
    for (i, want) in before.iter().enumerate() {
        match after.iter().position(|g| g == want) {
            Some(p) => {
                after.swap_remove(p);
            }
            None => {
                let fields = after
                    .iter()
                    .map(|g| diff(want, g))
                    .min_by_key(Vec::len)
                    .unwrap_or_default();
                return Err(format!("row {i} changed in {fields:?}"));
            }
        }
    }

    let extra = NewAuditEntry::new(kind, 1_700_000_001_000);
    if store.append_audit_entry(&extra).await != Ok(()) {
        return Err("append after denial was not accepted".to_owned());
    }
    let n = store
        .read_back_audit_entries(kind)
        .await
        .map_err(|_| "read back failed".to_owned())?
        .len();
    if n != before.len() + 1 {
        return Err(format!("append after denial: {n} rows"));
    }
    Ok(())
}

fn tally(o: AuditTamperOutcome) -> usize {
    match o {
        AuditTamperOutcome::Denied => 0,
        AuditTamperOutcome::Applied { .. } => 1,
        AuditTamperOutcome::Failed => 2,
    }
}

/// 種別だけを差し替えた写し。
fn rekind(e: &NewAuditEntry, kind: AuditKind) -> NewAuditEntry {
    let mut n = NewAuditEntry::new(kind, e.at_ms());
    if let Some(a) = e.actor() {
        n = n.with_actor(a.clone());
    }
    if let Some(t) = e.target() {
        n = n.with_target(t.clone());
    }
    if let Some(d) = e.detail() {
        n = n.with_detail(AuditDetail::new(d.as_str()).expect("detail"));
    }
    if let Some(s) = e.source() {
        n = n.with_source(s.clone());
    }
    if let Some(i) = e.issuance() {
        n = n.with_issuance(i.clone());
    }
    if let Some(c) = e.confirmation() {
        n = n.with_confirmation(c.clone());
    }
    n
}

/// 業務の単位の終わらせ方（試験の指示）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BusinessUnitEnd {
    /// 確定する。
    Commit,
    /// 全部を書いた後、確定せず巻き戻す。
    RollbackAfterWrites,
}

/// 業務の単位の結果（指示どおりに終わったことの報告）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BusinessUnitOutcome {
    /// 確定した。
    Committed,
    /// 巻き戻しが終わった。確定した失敗で、成否不明の `Unknown` とは別。
    RolledBack,
}

/// 1 回の業務の単位の入力。欄は private。`Debug` は値を出さない。
pub struct AuditedBusiness {
    key: i64,
    expires_at_ms: i64,
    success: NewAuditEntry,
}

impl std::fmt::Debug for AuditedBusiness {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AuditedBusiness")
    }
}

impl AuditedBusiness {
    /// 業務の書き込みの鍵・期限（UTC Unix ミリ秒）・同じ単位に書く成功の監査から作る。
    pub fn new(key: i64, expires_at_ms: i64, success: NewAuditEntry) -> Self {
        Self {
            key,
            expires_at_ms,
            success,
        }
    }

    /// 業務の書き込みの鍵。
    pub fn key(&self) -> i64 {
        self.key
    }

    /// 期限（UTC Unix ミリ秒）。
    pub fn expires_at_ms(&self) -> i64 {
        self.expires_at_ms
    }

    /// 同じ単位に書く成功の監査。
    pub fn success(&self) -> &NewAuditEntry {
        &self.success
    }
}

/// 試験専用の業務の単位（仮称。人の確認待ち）。契約の操作ではない。既定の実装は置かない（HOST-23）。
///
/// 1 つのトランザクションで、`unit.key()` の業務の書き込み 1 件と成功の監査 `unit.success()` 1 件を書く。
/// 期限は引数の `now_ms` だけで判定し（AUDB-16）、`now_ms < expires_at_ms` でないとき（等しいときを含む）は
/// 何も書かず `Err(StoreError::Rejected(Rejection::Expired))` を返す。
/// `RollbackAfterWrites` は全部を書いた後に巻き戻し、終わってから `Ok(RolledBack)` を返す。
/// 成否不明は `Unknown`・`Retryable` で返し、ケースは不合格にする（AUDB-28）。
pub trait AuditBusinessUnit: Send + Sync {
    /// 業務の単位を 1 回流す。
    fn run_audited_business(
        &self,
        unit: &AuditedBusiness,
        now_ms: i64,
        end: BusinessUnitEnd,
    ) -> impl Future<Output = Result<BusinessUnitOutcome, StoreError>> + Send;
}

/// 試験専用の業務の書き込みの読み返し（仮称。人の確認待ち）。観測専用。既定の実装は置かない（HOST-23）。
pub trait AuditBusinessReadBack: Send + Sync {
    /// `key` の業務の書き込みの件数。
    fn count_business_writes(
        &self,
        key: i64,
    ) -> impl Future<Output = Result<usize, StoreError>> + Send;
}

/// 各段の試行回数。試験の条件で要件の値ではない（AUDB-26 の操作の回数）。
pub const FAILURE_ATTEMPTS: usize = 100;

const SUCCESS_KIND: AuditKind = match AuditKind::new("adb_business_success") {
    Some(k) => k,
    None => panic!("kind"),
};
const ROLLBACK_KIND: AuditKind = match AuditKind::new("adb_failure_rollback") {
    Some(k) => k,
    None => panic!("kind"),
};
const EXPIRED_KIND: AuditKind = match AuditKind::new("adb_failure_expired") {
    Some(k) => k,
    None => panic!("kind"),
};
const MIXED_KIND: AuditKind = match AuditKind::new("adb_failure_mixed") {
    Some(k) => k,
    None => panic!("kind"),
};

/// 失敗の監査のケース表。[0] 業務の巻き戻し 100 回 [1] 期限切れ 100 回 [2] 確定と巻き戻しの混在で成功の数が一致（AUDB-26。id は仮称で人の確認待ち）。
/// 0 件を合格と読まない（AUDB-6）。変異 M23-1 の検知は `tests/mutation/audit_failure_m23_1.rs`（TASK-601 4/4）。
pub fn failure_cases<S>() -> Vec<Case<S>>
where
    S: AuditStore + AuditReadBack + AuditBusinessUnit + AuditBusinessReadBack,
{
    vec![
        Case {
            id: "ADB-23/rollback",
            run: rollback_case::<S>,
        },
        Case {
            id: "ADB-23/expired",
            run: expired_case::<S>,
        },
        Case {
            id: "ADB-23/success-count",
            run: success_count_case::<S>,
        },
    ]
}

/// 1 試行で期待する形。
#[derive(Clone, Copy, PartialEq, Eq)]
enum Shape {
    /// 巻き戻し。業務・成功の監査は残らず、失敗の監査が 1 件。
    RolledBack,
    /// 期限切れ。形は巻き戻しと同じで、結果が `Rejected(Expired)`。
    Expired,
    /// 確定。業務・成功の監査が 1 件ずつで、失敗の監査は無い。
    Committed,
}

fn rollback_case<S>(store: &S) -> CaseFuture<'_>
where
    S: AuditStore + AuditReadBack + AuditBusinessUnit + AuditBusinessReadBack,
{
    Box::pin(async move {
        phase(
            store,
            "rollback",
            ROLLBACK_KIND,
            1_000_000,
            Shape::RolledBack,
        )
        .await?;
        total(store, "rollback", ROLLBACK_KIND, FAILURE_ATTEMPTS).await
    })
}

fn expired_case<S>(store: &S) -> CaseFuture<'_>
where
    S: AuditStore + AuditReadBack + AuditBusinessUnit + AuditBusinessReadBack,
{
    Box::pin(async move {
        phase(store, "expired", EXPIRED_KIND, 2_000_000, Shape::Expired).await?;
        total(store, "expired", EXPIRED_KIND, FAILURE_ATTEMPTS).await
    })
}

fn success_count_case<S>(store: &S) -> CaseFuture<'_>
where
    S: AuditStore + AuditReadBack + AuditBusinessUnit + AuditBusinessReadBack,
{
    Box::pin(async move {
        phase(store, "commit", MIXED_KIND, 3_000_000, Shape::Committed).await?;
        phase(store, "rollback", MIXED_KIND, 4_000_000, Shape::RolledBack).await?;
        // 成功した業務の数と成功の監査の数の食い違い 0 件。
        total(store, "mixed failures", MIXED_KIND, FAILURE_ATTEMPTS).await?;
        let successes = store
            .read_back_audit_entries(SUCCESS_KIND)
            .await
            .map_err(|_| "mixed: read back failed".to_owned())?
            .len();
        if successes != FAILURE_ATTEMPTS {
            return Err(format!(
                "mixed: {FAILURE_ATTEMPTS} committed, {successes} success audits"
            ));
        }
        Ok(())
    })
}

/// 種別の全件が `want` 件であること。
async fn total<S: AuditReadBack>(
    store: &S,
    name: &str,
    kind: AuditKind,
    want: usize,
) -> Result<(), String> {
    let n = store
        .read_back_audit_entries(kind)
        .await
        .map_err(|_| format!("{name}: read back failed"))?
        .len();
    if n != want {
        return Err(format!("{name}: {n} of {want} failure audits kept"));
    }
    Ok(())
}

/// `kind` で `at_ms` が一致する件数。
async fn count_at<S: AuditReadBack>(store: &S, kind: AuditKind, at_ms: i64) -> Result<usize, ()> {
    let all = store.read_back_audit_entries(kind).await.map_err(|_| ())?;
    Ok(all.iter().filter(|e| e.at_ms() == at_ms).count())
}

/// `shape` の形の試行を `FAILURE_ATTEMPTS` 回流す。各試行の直後に結果・業務・両方の監査を確かめる。
/// 鍵と時刻は `base` + 試行の番号（時計を読まない。AUDB-16）。理由は段の名前・番号・件数だけで、値は出さない。
async fn phase<S>(
    store: &S,
    name: &str,
    fail_kind: AuditKind,
    base: i64,
    shape: Shape,
) -> Result<(), String>
where
    S: AuditStore + AuditReadBack + AuditBusinessUnit + AuditBusinessReadBack,
{
    for i in 0..FAILURE_ATTEMPTS {
        let at = base + i as i64;
        let (expires, end) = match shape {
            Shape::Expired => (at, BusinessUnitEnd::Commit),
            Shape::RolledBack => (at + 1_000, BusinessUnitEnd::RollbackAfterWrites),
            Shape::Committed => (at + 1_000, BusinessUnitEnd::Commit),
        };
        let unit = AuditedBusiness::new(at, expires, NewAuditEntry::new(SUCCESS_KIND, at));
        let done =
            append_failure_audit_after(store, store.run_audited_business(&unit, at, end), |r| {
                match r {
                    Ok(BusinessUnitOutcome::RolledBack)
                    | Err(StoreError::Rejected(Rejection::Expired)) => {
                        Some(NewAuditEntry::new(fail_kind, at))
                    }
                    _ => None,
                }
            })
            .await;
        let (business, audit) = done.into_parts();
        let want = match shape {
            Shape::RolledBack => Ok(BusinessUnitOutcome::RolledBack),
            Shape::Expired => Err(StoreError::Rejected(Rejection::Expired)),
            Shape::Committed => Ok(BusinessUnitOutcome::Committed),
        };
        if business != want {
            return Err(format!("{name} {i}: unexpected business result"));
        }
        let committed = shape == Shape::Committed;
        match (committed, audit) {
            (true, None) | (false, Some(Ok(()))) => {}
            (_, other) => {
                return Err(format!(
                    "{name} {i}: failure audit append {}",
                    if other.is_some() {
                        "not accepted"
                    } else {
                        "missing"
                    }
                ));
            }
        }
        let writes = store
            .count_business_writes(at)
            .await
            .map_err(|_| format!("{name} {i}: read back failed"))?;
        let successes = count_at(store, SUCCESS_KIND, at)
            .await
            .map_err(|_| format!("{name} {i}: read back failed"))?;
        let failures = count_at(store, fail_kind, at)
            .await
            .map_err(|_| format!("{name} {i}: read back failed"))?;
        let want_counts = if committed { (1, 1, 0) } else { (0, 0, 1) };
        if (writes, successes, failures) != want_counts {
            return Err(format!(
                "{name} {i}: business {writes}, success audits {successes}, failure audits {failures}"
            ));
        }
    }
    Ok(())
}
