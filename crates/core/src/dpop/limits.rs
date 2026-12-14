//! 使用済み `jti` の保持と `iat` の窓の関係の検査（AGCR-26・AGCR-56 の (b)。型名は仮称で人の確認待ち）。
//!
//! 役割: 組込み先が宣言する保持の長さ [`JtiRetention`] が窓の受理幅以上であることを、[`DpopLimits`] の生成で確かめる。
//! 検証の段（`verifier`）は検査済みの組だけを受け、保持が窓に足りない構成は D14 に届かない。
//! 境界: 本体が確かめるのは宣言した値と窓の関係だけで、保管が実際に保持することは組込み先の契約テストが確かめる（AUDB-71）。
//! 既定値・検査を外す引数・feature は置かない（HOST-23・DPOL-30〜DPOL-32）。値の宣言は #541。
//! 通ったことは AGCR-26 を満たしたことを意味しない（検討中。ACPT-7）。

use core::fmt;

use super::iat::IatWindow;

/// 組込み先が宣言する使用済み記録の保持の長さ（ミリ秒）。記録の時刻（`record_once` の `now_ms`）から数える。
///
/// `Default` は付けない（HOST-23）。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct JtiRetention(u64);

impl JtiRetention {
    pub(crate) const fn from_millis(ms: u64) -> Self {
        Self(ms)
    }

    pub(crate) const fn as_millis(self) -> u64 {
        self.0
    }
}

// SECR-11・AGCR-27: 値を出さない固定の文字列。
impl fmt::Debug for JtiRetention {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JtiRetention(..)")
    }
}

/// 検査を通らなかった理由。値を運ばない。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum LimitsError {
    /// 保持が窓の受理幅（Wp + Wf）より短い（AGCR-26）。
    RetentionShorterThanWindow,
}

impl fmt::Debug for LimitsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LimitsError(..)")
    }
}

/// 検査済みの窓と保持の組。作れるのは [`DpopLimits::new`] だけ（AGCR-56 の (b)）。
#[derive(Clone, Copy)]
pub(crate) struct DpopLimits {
    window: IatWindow,
    retention: JtiRetention,
}

impl DpopLimits {
    /// 保持が窓の受理幅（Wp + Wf）以上のときだけ作る。短ければ `RetentionShorterThanWindow`。
    pub(crate) fn new(window: IatWindow, retention: JtiRetention) -> Result<Self, LimitsError> {
        if retention.as_millis() < window.acceptance_span_ms() {
            return Err(LimitsError::RetentionShorterThanWindow);
        }
        Ok(Self { window, retention })
    }

    pub(crate) const fn window(self) -> IatWindow {
        self.window
    }

    /// 宣言した保持。保管の契約テストの入力に使う。
    #[allow(dead_code)]
    pub(crate) const fn retention(self) -> JtiRetention {
        self.retention
    }
}

impl fmt::Debug for DpopLimits {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DpopLimits(..)")
    }
}
