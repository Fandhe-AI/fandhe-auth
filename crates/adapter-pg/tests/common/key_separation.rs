//! KEK・HMAC 鍵が認証 DB と同じ保存面に無いことを調べる部品（TASK-509 4/8。`SECR-9`。試験専用）。
//!
//! 鍵の用途ごとに段を分けて登録簿に入れ、DB の出力 1 つを「テキスト全体」と「列の値」の 2 通りで走査する。
//! 包んだ形・ハッシュ・暗号化・圧縮の形は見つけない。名前は仮称（`LIB-15`）。
//! 失敗の文言に値を出さない（`SECR-23`）。

use super::backup_values::{extract_values, value_bytes};
use super::ops_registry::{is_clean, scan_rows};
use super::outbox_proc::unhex;
use fandhe_auth_it_harness::scan_registry::{RegistryKind, StageLabel, ValueRegistry};
use fandhe_auth_it_harness::secret_scan::{
    CheckedScan, Detail, Form, ScanPlan, Surface, SurfaceKind, builtin_control, checked_scan,
};
use ring::rand::{SecureRandom, SystemRandom};

const KEY_LEN: usize = 32;

/// 認証 DB と同じ保存面に置かない鍵の用途。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyUse {
    Kek,
    SubMac,
    SidMac,
    DeviceMatch,
    UserCode,
    ConfirmationCode,
    DeliveredLoginCode,
    RecoveryConfirmation,
    DpopNonce,
}

impl KeyUse {
    /// 全ての用途。走査の計画はこの全ての段を期待する。
    pub const ALL: [KeyUse; 9] = [
        Self::Kek,
        Self::SubMac,
        Self::SidMac,
        Self::DeviceMatch,
        Self::UserCode,
        Self::ConfirmationCode,
        Self::DeliveredLoginCode,
        Self::RecoveryConfirmation,
        Self::DpopNonce,
    ];

    /// 段の名前。検出の結果で用途を見分ける。
    pub fn label(self) -> &'static str {
        match self {
            Self::Kek => "sep-kek",
            Self::SubMac => "sep-sub-mac",
            Self::SidMac => "sep-sid-mac",
            Self::DeviceMatch => "sep-device-match",
            Self::UserCode => "sep-user-code",
            Self::ConfirmationCode => "sep-confirmation-code",
            Self::DeliveredLoginCode => "sep-delivered-login-code",
            Self::RecoveryConfirmation => "sep-recovery-confirmation",
            Self::DpopNonce => "sep-dpop-nonce",
        }
    }

    pub fn kind(self) -> RegistryKind {
        match self {
            Self::Kek => RegistryKind::Kek,
            _ => RegistryKind::HmacKey,
        }
    }

    pub fn stage(self) -> StageLabel {
        StageLabel::new(self.label()).expect("stage label")
    }
}

/// 渡した用途ごとに、32 バイトの乱数の代役を 1 件ずつ登録する。
pub fn stand_ins(uses: &[KeyUse]) -> ValueRegistry {
    let mut registry = ValueRegistry::new();
    for key_use in uses {
        let mut key = [0u8; KEY_LEN];
        SystemRandom::new().fill(&mut key).expect("random");
        registry
            .record_bytes(key_use.kind(), &key_use.stage(), &key)
            .expect("record");
    }
    registry
}

/// `key_use` の段に登録した鍵。
pub fn key_of(registry: &ValueRegistry, key_use: KeyUse) -> Vec<u8> {
    key_in_stage(registry, key_use.label())
}

/// 段の名前が `label` の最初の 1 件。
pub fn key_in_stage(registry: &ValueRegistry, label: &str) -> Vec<u8> {
    registry
        .entries()
        .iter()
        .find(|e| e.stage().as_str() == label)
        .and_then(|e| unhex(e.hex_value().expose()))
        .expect("key of stage")
}

/// `key_use` の段・種類・`form` の形の検知がある。
pub fn detected(checked: &CheckedScan, key_use: KeyUse, form: Form) -> bool {
    detected_in_stage(checked, key_use.label(), key_use.kind(), form)
}

/// 段の名前・種類・`form` の形の検知がある。
pub fn detected_in_stage(
    checked: &CheckedScan,
    label: &str,
    kind: RegistryKind,
    form: Form,
) -> bool {
    checked.main.detections.iter().any(|d| {
        d.stage == label
            && d.secret_kind == kind
            && d.form == form
            && d.detail == Detail::Primary
            && !d.wrapped
    })
}

/// 発行の流れで使った HMAC 鍵を、ユーザーコードの段で `into` に写す。
/// `used` の HMAC 鍵がちょうど 1 件でなければ `None`（どの鍵か決められない）。
pub fn carry_user_code_key(into: &mut ValueRegistry, used: &ValueRegistry) -> Option<()> {
    let mut keys = used
        .entries()
        .iter()
        .filter(|e| e.kind() == RegistryKind::HmacKey);
    let (Some(entry), None) = (keys.next(), keys.next()) else {
        return None;
    };
    let value = unhex(entry.hex_value().expose())?;
    let key_use = KeyUse::UserCode;
    into.record_bytes(key_use.kind(), &key_use.stage(), &value)
        .ok()
}

/// 出力 1 つの走査の結果。値は持たない。
pub struct OutputScan {
    /// テキスト全体（表の外の内容も含む）。
    pub text: CheckedScan,
    pub text_bytes: usize,
    /// `COPY` の列の値（`bytea` は復号する）。
    pub columns: CheckedScan,
    pub column_bytes: usize,
}

impl OutputScan {
    /// 両方の走査が、対照の合格・全バイトの読み取り・検査不能 0・一致 0 件のときだけ真。
    pub fn is_separated(&self) -> bool {
        is_clean(&self.text, self.text_bytes) && is_clean(&self.columns, self.column_bytes)
    }
}

/// プレーンの出力 1 つを 2 通りで走査する。列の値を取り出せない出力は `None`。
/// 全ての用途の登録がそろわなければ検査不能になる。
pub fn scan_output(registry: &ValueRegistry, output: &[u8]) -> Option<OutputScan> {
    let stages = KeyUse::ALL.iter().map(|u| u.stage()).collect();
    scan_output_expecting(registry, output, stages)
}

/// [`scan_output`] の、期待する段を呼び出し元が渡す形。
pub fn scan_output_expecting(
    registry: &ValueRegistry,
    output: &[u8],
    expected_stages: Vec<StageLabel>,
) -> Option<OutputScan> {
    let values = extract_values(output)?;
    let plan = ScanPlan {
        expected_stages,
        expected_surfaces: vec![SurfaceKind::DbDump],
        registry_path: None,
    };
    let surfaces = [Surface::bytes(SurfaceKind::DbDump, output.to_vec())];
    Some(OutputScan {
        text: checked_scan(registry, &plan, &surfaces, &builtin_control()),
        text_bytes: output.len(),
        columns: scan_rows(registry, &plan, &values),
        column_bytes: value_bytes(&values),
    })
}
