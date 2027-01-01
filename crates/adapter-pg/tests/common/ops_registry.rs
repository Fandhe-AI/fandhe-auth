//! 運用の試験で作った秘密値を登録簿へ集める部品（TASK-510 2/8。SECR-6・SECR-24。試験専用・Docker 不要）。
//!
//! 値は「作って（または受けて）登録してから使う」口だけで扱い、登録簿は追加だけ。鍵は世代ごとに別の 1 件になる。
//! 参照実装の経路で実際に使う値（実経路）と、登録するだけの値（代役）を分けて数え、実経路が 0 件の段があれば失敗にする。
//! 代役は走査の針になるだけで、保管や包みの経路の確認ではない。段・型の名前は仮称（`LIB-15`）。
//! 集めた登録簿は `scan_ops_dump` で運用の後の DB 全体のダンプに掛け、`is_clean` で判定する（3/8。SECR-6・AAUD-30）。
//! バックアップのテキストと復元後のダンプも同じ口で掛ける（6/8。SECR-24）。
//! KEK と DB パスワードは `table_rows`・`scan_tables` で表の行に限っても確かめる（4/8）。

use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;

#[cfg(unix)]
use super::outbox_proc::unhex;
use super::rand_secret;
use super::storage_dump::STAGE as STORAGE_STAGE;
use fandhe_auth_it_harness::scan_registry::{RegistryKind, StageLabel, ValueRegistry};
use fandhe_auth_it_harness::secret_scan::{
    CheckedScan, Form, ScanPlan, Surface, SurfaceKind, builtin_control, checked_scan,
};
use fandhe_auth_secret::SecretString;
use ring::pkcs8::Document;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING as KEY_ALG, EcdsaKeyPair};

/// `ring` の P-256 の PKCS#8 の中のスカラーの先頭位置。正しさは `signing_scalar_matches` で毎回確かめる。
pub const SCALAR_OFFSET: usize = 36;
const SCALAR_LEN: usize = 32;
const PUBLIC_LEN: usize = 65;
const KEK_LEN: usize = 32;

/// 段。準備と、運用の試験の 5 つ。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum OpsStage {
    Setup,
    KeyUpdate,
    Restore,
    Restart,
    Fault,
    Audit,
}

impl OpsStage {
    pub const ALL: [OpsStage; 6] = [
        Self::Setup,
        Self::KeyUpdate,
        Self::Restore,
        Self::Restart,
        Self::Fault,
        Self::Audit,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Setup => "ops-setup",
            Self::KeyUpdate => "ops-key-update",
            Self::Restore => "ops-restore",
            Self::Restart => "ops-restart",
            Self::Fault => "ops-fault",
            Self::Audit => "ops-audit",
        }
    }

    pub fn stage(self) -> StageLabel {
        StageLabel::new(self.label()).expect("stage label")
    }
}

/// 段ごとの登録の件数。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct StageCounts {
    pub real: usize,
    pub stand_in: usize,
}

/// 集める側。`Debug` は件数だけ（SECR-11・SECR-23）。
#[derive(Debug, Default)]
pub struct OpsCollector {
    registry: ValueRegistry,
    counts: BTreeMap<OpsStage, StageCounts>,
}

/// 集め終えた結果。
#[derive(Debug)]
pub struct OpsRun {
    pub registry: ValueRegistry,
    pub counts: BTreeMap<OpsStage, StageCounts>,
}

/// 実経路の登録が 0 件の段。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MissingOpsStage(pub OpsStage);

impl OpsCollector {
    /// 先に流した試験の登録簿を引き継いで、以後の値を足す。
    pub fn new(registry: ValueRegistry) -> Self {
        Self {
            registry,
            counts: BTreeMap::new(),
        }
    }

    pub fn registry(&self) -> &ValueRegistry {
        &self.registry
    }

    /// 実経路で使う値を登録する。
    pub fn record(&mut self, stage: OpsStage, kind: RegistryKind, value: &SecretString) {
        self.registry
            .record_value(kind, &stage.stage(), value)
            .expect("record");
        self.counts.entry(stage).or_default().real += 1;
    }

    fn stand_in_bytes(&mut self, stage: OpsStage, kind: RegistryKind, bytes: &[u8]) {
        self.registry
            .record_bytes(kind, &stage.stage(), bytes)
            .expect("record");
        self.counts.entry(stage).or_default().stand_in += 1;
    }

    /// 代役の値を作って登録して返す。
    pub fn issue_stand_in(&mut self, stage: OpsStage, kind: RegistryKind) -> SecretString {
        let value = SecretString::new(rand_secret());
        self.stand_in_bytes(stage, kind, value.expose().as_bytes());
        value
    }

    /// KEK の代役を生のバイト列で作って登録する（1 回だけ符号化して保存した値にも針が当たる。二重の符号化には当たらない）。
    pub fn issue_kek(&mut self, stage: OpsStage) {
        let mut key = [0u8; KEK_LEN];
        SystemRandom::new().fill(&mut key).expect("random");
        self.stand_in_bytes(stage, RegistryKind::Kek, &key);
    }

    /// 署名鍵の代役を 1 世代作り、PKCS#8 の全文とスカラーを別々に登録する。
    pub fn issue_signing_key(&mut self, stage: OpsStage) {
        let document = new_p256_pkcs8();
        let pkcs8 = document.as_ref();
        self.stand_in_bytes(stage, RegistryKind::SigningKeyPkcs8, pkcs8);
        self.stand_in_bytes(stage, RegistryKind::SigningKeyScalar, p256_scalar(pkcs8));
    }

    /// クライアントの秘密鍵の代役を 1 世代作って登録する。
    pub fn issue_client_key(&mut self, stage: OpsStage) {
        let pkcs8 = new_p256_pkcs8();
        self.stand_in_bytes(stage, RegistryKind::ClientPrivateKey, pkcs8.as_ref());
    }

    /// 全ての段に実経路の登録があるときだけ結果を返す。代役だけの段は欠けと同じ。
    pub fn finish(self) -> Result<OpsRun, MissingOpsStage> {
        for stage in OpsStage::ALL {
            if self.counts.get(&stage).is_none_or(|c| c.real == 0) {
                return Err(MissingOpsStage(stage));
            }
        }
        Ok(OpsRun {
            registry: self.registry,
            counts: self.counts,
        })
    }
}

/// [`new_p256_pkcs8`] の鍵の秘密のスカラー。位置が公開鍵と対にならなければ失敗する。
pub fn p256_scalar(pkcs8: &[u8]) -> &[u8] {
    assert!(
        signing_scalar_matches(pkcs8, SCALAR_OFFSET),
        "scalar position"
    );
    &pkcs8[SCALAR_OFFSET..SCALAR_OFFSET + SCALAR_LEN]
}

/// 実行時に P-256 の鍵を 1 本作る。
pub fn new_p256_pkcs8() -> Document {
    EcdsaKeyPair::generate_pkcs8(&KEY_ALG, &SystemRandom::new()).expect("generate key")
}

/// `offset` からの 32 バイトが、末尾の公開鍵と対になる秘密のスカラーかどうか。
pub fn signing_scalar_matches(pkcs8: &[u8], offset: usize) -> bool {
    let Some(scalar) = pkcs8.get(offset..offset + SCALAR_LEN) else {
        return false;
    };
    let Some(public) = pkcs8.len().checked_sub(PUBLIC_LEN).map(|at| &pkcs8[at..]) else {
        return false;
    };
    EcdsaKeyPair::from_private_key_and_public_key(&KEY_ALG, scalar, public, &SystemRandom::new())
        .is_ok()
}

/// 走査の計画。全ての段と先に流す試験の段を期待し、面は DB のダンプ。
pub fn scan_plan(registry_path: Option<PathBuf>) -> ScanPlan {
    let mut expected_stages: Vec<StageLabel> = OpsStage::ALL.iter().map(|s| s.stage()).collect();
    expected_stages.push(StageLabel::new(STORAGE_STAGE).expect("stage label"));
    ScanPlan {
        expected_stages,
        expected_surfaces: vec![SurfaceKind::DbDump],
        registry_path,
    }
}

/// 登録簿の全件を DB のダンプに掛け、検出力の対照つきの結果を返す（SECR-6・AAUD-30・AAUD-31）。
///
/// - 前提: `dump` はプレーンのテキスト。圧縮された custom 形式は検査不能になる。
/// - 戻り値: 全ての段の登録と非空のダンプが無ければ検査不能。出力には `summary()` だけを使う（SECR-23）。
pub fn scan_ops_dump(registry: &ValueRegistry, dump: Vec<u8>) -> CheckedScan {
    let surfaces = [Surface::bytes(SurfaceKind::DbDump, dump)];
    checked_scan(registry, &scan_plan(None), &surfaces, &builtin_control())
}

/// 対照が通り、`dump_len` バイトの全てを読んで、どの形でも一致 0 件かつ検査不能が無いときだけ真。
///
/// `skipped_variants` は短く復号される値の報告なので条件にしない。
pub fn is_clean(c: &CheckedScan, dump_len: usize) -> bool {
    let m = &c.main;
    c.controls.passed()
        && m.needle_count > 0
        && dump_len > 0
        && m.bytes_scanned == dump_len
        && m.unscannable_total() == 0
        && Form::ALL.iter().all(|f| m.count_by_form(*f) == 0)
        && m.detail_matches() == 0
        && m.wrapped_matches() == 0
        && m.jwt_matches() == 0
        && m.total_matches() == 0
        && c.exit_code() == 0
}

/// プレーンのダンプを `COPY` のブロックごとの (`schema.table`, 行) に分ける。
///
/// 終端の欠け・読めない見出し・表が 0 個・同じ表が 2 回は `None`。行が 0 件の表も返す。
pub fn table_rows(dump: &[u8]) -> Option<Vec<(String, Vec<u8>)>> {
    let mut tables: Vec<(String, Vec<u8>)> = Vec::new();
    let mut open: Option<(String, Vec<u8>)> = None;
    for line in dump.split_inclusive(|b| *b == b'\n') {
        let text = line.strip_suffix(b"\n").unwrap_or(line);
        match open.take() {
            Some(table) if text == b"\\." => tables.push(table),
            Some((name, mut rows)) => {
                rows.extend_from_slice(line);
                open = Some((name, rows));
            }
            None => {
                let head = text
                    .strip_prefix(b"COPY ")
                    .and_then(|t| t.strip_suffix(b" FROM stdin;"));
                if let Some(head) = head {
                    let (name, _) = std::str::from_utf8(head).ok()?.split_once(" (")?;
                    open = Some((name.to_owned(), Vec::new()));
                }
            }
        }
    }
    let names: HashSet<&str> = tables.iter().map(|t| t.0.as_str()).collect();
    let complete = open.is_none() && !tables.is_empty() && names.len() == tables.len();
    complete.then_some(tables)
}

/// KEK と DB パスワードだけを、種類と段を保って写す。どちらかの種類が 0 件なら `None`。
#[cfg(unix)]
pub fn kek_and_db_password(registry: &ValueRegistry) -> Option<ValueRegistry> {
    const KINDS: [RegistryKind; 2] = [RegistryKind::Kek, RegistryKind::DbPassword];
    let mut picked = ValueRegistry::new();
    for e in registry
        .entries()
        .iter()
        .filter(|e| KINDS.contains(&e.kind()))
    {
        let bytes = unhex(e.hex_value().expose())?;
        picked.record_bytes(e.kind(), e.stage(), &bytes).ok()?;
    }
    KINDS
        .iter()
        .all(|k| picked.entries().iter().any(|e| e.kind() == *k))
        .then_some(picked)
}

/// KEK と DB パスワードを表の行に掛ける（SECR-6）。面の順は `rows` と同じ。種類が欠ければ `None`。
///
/// 空の表は許す。全ての表が空の場合は、呼び出し元が `is_clean` に行の合計バイト数を渡して落とす。
#[cfg(unix)]
pub fn scan_tables(registry: &ValueRegistry, rows: &[(String, Vec<u8>)]) -> Option<CheckedScan> {
    let picked = kek_and_db_password(registry)?;
    let plan = ScanPlan {
        expected_stages: vec![OpsStage::Setup.stage(), OpsStage::KeyUpdate.stage()],
        expected_surfaces: vec![SurfaceKind::DbDump],
        registry_path: None,
    };
    Some(scan_rows(&picked, &plan, rows))
}

/// 表ごとのバイト列を 1 面ずつにして掛ける。空の表は許すので、全て空の場合は呼び出し元が
/// `is_clean` に合計バイト数を渡して落とす。
pub fn scan_rows(
    registry: &ValueRegistry,
    plan: &ScanPlan,
    rows: &[(String, Vec<u8>)],
) -> CheckedScan {
    let surfaces: Vec<Surface> = rows
        .iter()
        .map(|(_, r)| Surface::bytes(SurfaceKind::DbDump, r.clone()).allow_empty())
        .collect();
    checked_scan(registry, plan, &surfaces, &builtin_control())
}
