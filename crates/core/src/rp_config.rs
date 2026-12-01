//! RP（登録済み自社クライアント）の設定の環境区分の型と、文字列からの変換（TASK-197 の 1/8）。
//!
//! 本体が持つのは型と変換だけである。区分の値を決めるのも、不明な値で受付を始めない実行
//! （終了コード 2）も組込み先（Hub）の担当で、本体は誤りを返すところまでを担う
//! （`PKEY-17`・`PKEY-18`・`PKEY-19`・`D-2026-10-30-1`。実行は Hub `ARUN-9`）。
//! 本体は `RpConfig` を自ら読み込まず、設定の読み込みは組込み先が行う（`PKEY-43`・`HOST-22`）。
//! 環境変数・ファイルを読まないため、本モジュールの変換は文字列を受ける純粋な関数である。
//!
//! 区分の取り違えは、後続の検査（`localhost`・http の origin の許可。`PKEY-24`・`PKEY-40`）を
//! 緩める入口になる。このため既定値を持たず（`Default` なし）、綴りは完全一致だけを受ける。
//! 空白の除去・大文字小文字の正規化・別名は置かない。
//!
//! 名前（`RpProfile`・`UnknownRpProfile`）と綴り（`development`・`production`）は仮称・仮の値で、
//! spec に定めが無い。人が決める（Hub の `ARUN-9` の設定と合わせる）。
//!
//! TODO(#404): `RpConfig` の型を同じ module に置く。検査 `validate(profile)` は `PKEY-40`・`TASK-781`。
//!
//! ステータス: 根拠の行は検討中のものを含む。この型があることは各行を満たしたことを意味しない（`ACPT-7`）。
//!
//! ```
//! use fandhe_auth_core::rp_config::RpProfile;
//!
//! let p: RpProfile = "production".parse().unwrap();
//! assert_eq!(p, RpProfile::Production);
//! ```
//!
//! 既定値は無い。
//!
//! ```compile_fail
//! use fandhe_auth_core::rp_config::RpProfile;
//!
//! let _ = RpProfile::default();
//! ```

use core::fmt;
use core::str::FromStr;

/// RP の設定の環境区分。
///
/// 呼び出し元は組込み先の設定の読み込みで、本番と開発の許可の幅を切り替える検査（`PKEY-40`）が使う。
/// `#[non_exhaustive]` のため、組込み先の `match` は wildcard の腕が要る。知らない列挙子は
/// 本番と同じ厳しさで扱うか、拒否する（fail-closed。`LIB-22`）。`Default` は付けない（`PKEY-18`・`PKEY-24`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RpProfile {
    /// 開発。
    Development,
    /// 本番。
    Production,
}

impl RpProfile {
    /// 正規の綴りを返す。[`FromStr`] で同じ値に戻る。
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Development => "development",
            Self::Production => "production",
        }
    }
}

/// 不明な環境区分の誤り。入力の値を載せない（`SECR-23` の趣旨。設定の誤記に秘密値が混ざりうる）。
#[derive(Clone, PartialEq, Eq)]
pub struct UnknownRpProfile {
    _private: (),
}

impl fmt::Debug for UnknownRpProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UnknownRpProfile")
    }
}

impl fmt::Display for UnknownRpProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("unknown rp profile")
    }
}

impl core::error::Error for UnknownRpProfile {}

impl FromStr for RpProfile {
    type Err = UnknownRpProfile;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "development" => Ok(Self::Development),
            "production" => Ok(Self::Production),
            _ => Err(UnknownRpProfile { _private: () }),
        }
    }
}
