//! 合成の試行の passkey の鍵が認証 DB・ログ・監査・バックアップに無いことを調べる部品（TASK-509 5/8。`SECR-9`。試験専用）。
//!
//! 鍵は実行時に作る P-256 の 1 本で、PKCS#8 の全文と秘密のスカラーを段を分けて登録簿に入れる。
//! 鍵のバイト列は登録簿だけが持つ。包んだ形・ハッシュ・暗号化・圧縮の形は見つけない。名前は仮称（`LIB-15`）。
//! 失敗の文言に値を出さない（`SECR-23`）。

use super::key_separation::{OutputScan, detected_in_stage, key_in_stage, scan_output_expecting};
use super::ops_registry::{is_clean, new_p256_pkcs8, p256_scalar};
use fandhe_auth_it_harness::scan_registry::{RegistryKind, StageLabel, ValueRegistry};
use fandhe_auth_it_harness::secret_scan::{
    CheckedScan, Form, ScanPlan, Surface, SurfaceKind, builtin_control, checked_scan,
};

pub const PKCS8_STAGE: &str = "syn-passkey-pkcs8";
pub const SCALAR_STAGE: &str = "syn-passkey-scalar";
/// 登録の段。走査の計画はこの全ての段を期待する。
pub const STAGES: [&str; 2] = [PKCS8_STAGE, SCALAR_STAGE];
pub const KIND: RegistryKind = RegistryKind::SyntheticPasskeyKey;

fn stage(label: &str) -> StageLabel {
    StageLabel::new(label).expect("stage label")
}

/// 鍵を 1 本作り、[`STAGES`] のうち `labels` の段だけを登録する。
pub fn registry_of(labels: &[&str]) -> ValueRegistry {
    let document = new_p256_pkcs8();
    let pkcs8 = document.as_ref();
    let mut registry = ValueRegistry::new();
    for label in labels {
        let bytes = match *label {
            PKCS8_STAGE => pkcs8,
            SCALAR_STAGE => p256_scalar(pkcs8),
            _ => panic!("unknown stage"),
        };
        registry
            .record_bytes(KIND, &stage(label), bytes)
            .expect("record");
    }
    registry
}

/// `label` の段の鍵のバイト列。
pub fn key_bytes(registry: &ValueRegistry, label: &str) -> Vec<u8> {
    key_in_stage(registry, label)
}

/// DB のプレーンの出力 1 つをテキスト全体と列の値の 2 通りで走査する。列の値を取り出せなければ `None`。
pub fn scan_db_output(registry: &ValueRegistry, output: &[u8]) -> Option<OutputScan> {
    scan_output_expecting(registry, output, STAGES.map(stage).to_vec())
}

/// ログ・監査の面 1 つの走査の結果。値は持たない。
pub struct SurfaceScan {
    pub checked: CheckedScan,
    pub bytes: usize,
}

impl SurfaceScan {
    /// 対照の合格・全バイトの読み取り・検査不能 0・一致 0 件のときだけ真。
    pub fn is_separated(&self) -> bool {
        is_clean(&self.checked, self.bytes)
    }
}

/// `kind` の面 1 つに掛ける。空の面は検査不能になる。
pub fn scan_surface(registry: &ValueRegistry, kind: SurfaceKind, bytes: &[u8]) -> SurfaceScan {
    let plan = ScanPlan {
        expected_stages: STAGES.map(stage).to_vec(),
        expected_surfaces: vec![kind],
        registry_path: None,
    };
    let surfaces = [Surface::bytes(kind, bytes.to_vec())];
    SurfaceScan {
        checked: checked_scan(registry, &plan, &surfaces, &builtin_control()),
        bytes: bytes.len(),
    }
}

/// `label` の段の鍵が `form` の形で検知されている。ほかの段は見ない（スカラーは PKCS#8 の一部）。
pub fn found(checked: &CheckedScan, label: &str, form: Form) -> bool {
    detected_in_stage(checked, label, KIND, form)
}
