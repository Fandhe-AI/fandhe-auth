//! D11: `iat` はサーバーの現在時刻に対する窓の内側（AGCR-20）。
//!
//! 入力は [`SignedProof`] だけで、署名の検証（D7）より前には呼べない（AGCR-17）。時刻は値で受け、ここでは読まない
//! （DPOL-1・DPOL-3）。時計を読んで渡すのは検証の入口（TASK-777。AGCR-56）である。
//! 窓の値は設定として TASK-428（AGCR-26）が宣言し、ここは既定値を持たない。外す引数・設定・feature は作らない
//! （DPOL-30〜DPOL-32）。通ったことは proof の受理ではない（ACPT-7）。
//!
//! ちょうどの境界（過去 Wp 秒・未来 Wf 秒）を受理する選択は PoC-9 に合わせたもので、
//! spec が決めているのは「窓の外は拒否、Wp−1・Wf−1 は受理」まで。人の確認待ち（TASK-431・AGCR-29）。
//! 自前の検査で、人のレビューの対象である（確認済みではない）。

use super::DpopError;
use super::signature::SignedProof;

/// `iat` の窓。過去 `past_secs` 秒・未来 `future_secs` 秒まで（秒）。型名は仮称で人の確認待ち。
///
/// 符号なしなので負の窓は作れない。保持との関係式の検査は `limits`（AGCR-26）。
// TODO(TASK-428): 既定値の宣言と長さの上限の検査（#541）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct IatWindow {
    past_secs: u32,
    future_secs: u32,
}

impl IatWindow {
    /// 窓を作る。
    #[must_use]
    pub(crate) const fn new(past_secs: u32, future_secs: u32) -> Self {
        Self {
            past_secs,
            future_secs,
        }
    }

    /// 過去側の幅（秒）。
    #[must_use]
    pub(crate) const fn past_secs(self) -> u32 {
        self.past_secs
    }

    /// 未来側の幅（秒）。
    #[must_use]
    pub(crate) const fn future_secs(self) -> u32 {
        self.future_secs
    }

    /// 受理されうる時間の長さ（ミリ秒）。過去側と未来側の和（AGCR-26）。
    ///
    /// 記録の時刻に `iat = 記録 + Wf` の proof は `記録 + Wp + Wf` まで D11 を通るため、保持はこの長さ以上が要る。
    #[must_use]
    pub(crate) const fn acceptance_span_ms(self) -> u64 {
        (self.past_secs as u64 + self.future_secs as u64) * 1000
    }
}

/// D11: `iat` が `now_unix_ms`（UTC ミリ秒。`Clock::now` と同じ単位。AUDB-36）を中心とする窓の内側かを見る。
///
/// 比較は i128 のミリ秒で行い、攻撃者が選べる `iat` の極端な値でも桁あふれしない。拒否は [`DpopError::Iat`]。
// TODO(TASK-777): 検証の入口が `Clock` から読んだ時刻をここへ渡す。
pub(crate) fn check_iat(
    signed: &SignedProof,
    now_unix_ms: i64,
    window: IatWindow,
) -> Result<(), DpopError> {
    let iat_ms = i128::from(signed.claims().iat()) * 1000;
    let now = i128::from(now_unix_ms);
    let lo = now - i128::from(window.past_secs) * 1000;
    let hi = now + i128::from(window.future_secs) * 1000;
    if lo <= iat_ms && iat_ms <= hi {
        Ok(())
    } else {
        Err(DpopError::Iat)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_accessors() {
        let w = IatWindow::new(60, 5);
        assert_eq!((w.past_secs(), w.future_secs()), (60, 5));
    }

    #[test]
    fn acceptance_span_is_sum_of_both_sides() {
        assert_eq!(IatWindow::new(60, 5).acceptance_span_ms(), 65_000);
        assert_eq!(IatWindow::new(0, 0).acceptance_span_ms(), 0);
        assert_eq!(
            IatWindow::new(u32::MAX, u32::MAX).acceptance_span_ms(),
            2 * u64::from(u32::MAX) * 1000
        );
    }
}
