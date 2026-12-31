//! 使用済み `jti` の保持と `iat` の窓の関係の検査（AGCR-26・AGCR-56 の (b)。型名は仮称で人の確認待ち）と、nonce の区切りの長さの範囲の検査（AGCR-25）。
//!
//! 役割: 組込み先が宣言する保持の長さ [`JtiRetention`] が窓の受理幅以上であることを、[`DpopLimits`] の生成で確かめる。
//! 検証の段（`verifier`）は検査済みの組だけを受け、保持が窓に足りない構成は D14 に届かない。
//! 境界: 本体が確かめるのは宣言した値と窓の関係だけで、保管が実際に保持することは組込み先の契約テストが確かめる（AUDB-71）。
//! 窓・保持・長さの値は組込み先が設定で渡す。PoC-9 由来の固定値は本番コードに置かず、試験内の `DpopLimits::initial` だけが持つ（D-2026-10-17-33 の (2)・HOST-17・coding-rust.md「本番に持ち込まない PoC 由来物」）。
//! 検査を外す引数・feature は置かない（DPOL-30〜DPOL-32）。
//! 通ったことは AGCR-26 を満たしたことを意味しない（検討中。ACPT-7）。

use core::fmt;

use super::iat::IatWindow;

/// `iat` の窓の過去側の初期値（秒。AGCR-20 の Wp）。AGCR-26・D-2026-10-17-33 の (2)。
///
/// PoC-9 由来の値で要件の値ではない。本番の開始から 3 か月の後に見直す（AGCR-26）。
#[cfg(test)]
pub(crate) const INITIAL_IAT_PAST_SECS: u32 = 60;

/// `iat` の窓の未来側の初期値（秒。AGCR-20 の Wf）。出典と見直しは [`INITIAL_IAT_PAST_SECS`] と同じ。
#[cfg(test)]
pub(crate) const INITIAL_IAT_FUTURE_SECS: u32 = 5;

/// proof 全体の長さの上限の初期値（AGCR-12 の D2）。AGCR-26。出典と見直しは [`INITIAL_IAT_PAST_SECS`] と同じ。
#[cfg(test)]
pub(crate) const INITIAL_MAX_PROOF_LEN: usize = 4096;

/// `jti` の長さの上限の初期値（AGCR-13 の D3）。AGCR-26。出典と見直しは [`INITIAL_IAT_PAST_SECS`] と同じ。
#[cfg(test)]
pub(crate) const INITIAL_MAX_JTI_LEN: usize = 128;

/// nonce の区切りの長さの初期値（ミリ秒）。利用者の決定 `D-2026-10-17-49` の (1)（AGCR-25）。
#[cfg(test)]
pub(crate) const INITIAL_NONCE_STEP_MS: i64 = 60_000;

/// 区切りの長さの上限（ミリ秒）。`TASK-726` の設定の一覧の G5。
/// 上限の向きは未決で、超える値を拒否する厳しい側に倒す（DPOL-32）。
const MAX_NONCE_STEP_MS: i64 = 60_000;

/// 検査済みの nonce の区切りの長さ（名前は仮称）。作る口は [`NonceStep::from_millis`] だけ（試験では `initial` も使う）。
///
/// `Default` は付けない（HOST-23）。発行と検証に同じ値を渡すのは呼ぶ側の義務。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct NonceStep(i64);

impl NonceStep {
    /// 0 以下と上限を超える値は `NonceStepOutOfRange`。
    #[allow(dead_code)] // TODO(TASK-431): 組込み先の設定から作る入口へ結線する。
    pub(crate) const fn from_millis(ms: i64) -> Result<Self, LimitsError> {
        if ms <= 0 || ms > MAX_NONCE_STEP_MS {
            return Err(LimitsError::NonceStepOutOfRange);
        }
        Ok(Self(ms))
    }

    /// 試験用の初期値。
    #[cfg(test)]
    pub(crate) const fn initial() -> Self {
        Self(INITIAL_NONCE_STEP_MS)
    }

    /// 常に正。
    pub(crate) const fn as_millis(self) -> i64 {
        self.0
    }
}

// SECR-11・AGCR-27: 値を出さない固定の文字列。
impl fmt::Debug for NonceStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NonceStep(..)")
    }
}

/// proof と `jti` の長さの上限（D2・D3）。値は検査しない。0 は全て拒否する側に倒れる（fail-closed。HOST-17）。
///
/// `Default` は付けない。値は組込み先が [`ProofLengthLimits::new`] で渡す。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct ProofLengthLimits {
    max_proof_len: usize,
    max_jti_len: usize,
}

impl ProofLengthLimits {
    pub(crate) const fn new(max_proof_len: usize, max_jti_len: usize) -> Self {
        Self {
            max_proof_len,
            max_jti_len,
        }
    }

    /// proof 全体の長さの上限（D2）。
    #[allow(dead_code)] // TODO(TASK-431): D2 の入口へ渡す。
    pub(crate) const fn max_proof_len(self) -> usize {
        self.max_proof_len
    }

    /// `jti` の長さの上限（D3）。
    #[allow(dead_code)] // TODO(TASK-431): D3 の入口へ渡す。
    pub(crate) const fn max_jti_len(self) -> usize {
        self.max_jti_len
    }
}

// SECR-11・AGCR-27: 値を出さない固定の文字列。
impl fmt::Debug for ProofLengthLimits {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProofLengthLimits(..)")
    }
}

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
    /// nonce の区切りの長さが 0 以下か上限超え（AGCR-25）。
    NonceStepOutOfRange,
}

impl fmt::Debug for LimitsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LimitsError(..)")
    }
}

/// 検査済みの窓・保持・長さの上限・nonce の区切りの組。作れるのは [`DpopLimits::new`] だけ（試験では `initial` も使う）（AGCR-56 の (b)）。
#[derive(Clone, Copy)]
pub(crate) struct DpopLimits {
    window: IatWindow,
    retention: JtiRetention,
    lengths: ProofLengthLimits,
    nonce_step: NonceStep,
}

impl DpopLimits {
    /// 保持が窓の受理幅（Wp + Wf）以上のときだけ作る。短ければ `RetentionShorterThanWindow`。
    pub(crate) fn new(
        window: IatWindow,
        retention: JtiRetention,
        lengths: ProofLengthLimits,
        nonce_step: NonceStep,
    ) -> Result<Self, LimitsError> {
        if retention.as_millis() < window.acceptance_span_ms() {
            return Err(LimitsError::RetentionShorterThanWindow);
        }
        Ok(Self {
            window,
            retention,
            lengths,
            nonce_step,
        })
    }

    /// 試験用の初期値の組（AGCR-26・D-2026-10-17-33 の (2)）。保持は窓の受理幅から導くので関係式が必ず成り立つ。
    ///
    /// PoC-9 由来の値で要件の値ではなく、本番の開始から 3 か月の後に見直す。状態は検討中で、
    /// この宣言は AGCR-26 を満たしたことを意味しない（ACPT-7）。
    #[must_use]
    #[cfg(test)]
    pub(crate) const fn initial() -> Self {
        let window = IatWindow::new(INITIAL_IAT_PAST_SECS, INITIAL_IAT_FUTURE_SECS);
        Self {
            window,
            retention: JtiRetention::from_millis(window.acceptance_span_ms()),
            lengths: ProofLengthLimits::new(INITIAL_MAX_PROOF_LEN, INITIAL_MAX_JTI_LEN),
            nonce_step: NonceStep::initial(),
        }
    }

    pub(crate) const fn window(self) -> IatWindow {
        self.window
    }

    /// 宣言した保持。保管の契約テストの入力に使う。
    #[allow(dead_code)]
    pub(crate) const fn retention(self) -> JtiRetention {
        self.retention
    }

    /// 宣言した長さの上限（D2・D3）。
    #[allow(dead_code)] // TODO(TASK-431): 入口へ渡す。
    pub(crate) const fn lengths(self) -> ProofLengthLimits {
        self.lengths
    }

    pub(crate) const fn nonce_step(self) -> NonceStep {
        self.nonce_step
    }
}

impl fmt::Debug for DpopLimits {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DpopLimits(..)")
    }
}
