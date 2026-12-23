//! 組込み先から受ける時刻と乱数の口（ポート）。
//!
//! 役割: 本体は OS の時刻・乱数を直接読まない（`DPOL-1`・`DPOL-3`・`HOST-22`）。呼ぶ側は本体、実装する側は組込み先で、
//! 本体はこの trait 越しにだけ現在時刻と乱数を得る（`HOST-1`・`HOST-2`）。依存の向きは「組込み先 → 本体」で、本体は実装を持たない。
//!
//! 形: 同期の trait で、`Send + Sync` を要求する（`HOST-21` の追記・`HOST-25`）。object safe に保ち、`dyn` で持つか
//! ジェネリクスで持つかは決めない（`TASK-714`）。必須のメソッドだけを置き、既定の実装つきのメソッドは置かない（`HOST-23`）。
//!
//! `Clock` は `pub(crate)` にとどめる。`now()` が失敗を返せない形で、`D-2026-11-21-8` の D8 の「期限切れの種別」と
//! 食い違うため、人の判断待ち（TODO(#5234): 公開の形と失敗の種別は人が決めるまで `expect(dead_code)` を外さない）。
//! `Rng`・`RngError` は公開のまま。
//!
//! 状態: 名前（`Clock`・`Rng`・`RngError`・`ports`）と置き場は提案で、人の確認待ち（`D-2026-11-21-8` の D11・ACPT-7）。
//! この module があることは `HOST-1`・`HOST-2` を満たしたことを意味しない。
//!
//! やらないことと受け先:
//! - 固定時計・固定乱数の代替アダプターは `fixed`（`#[cfg(test)]`。試験ビルドだけ）。crate の外から使える形は未定で、
//!   `Clock` の公開の形（#5234）と一緒に決める。1 インスタンスだけをずらす時計は `skewed`（同じく試験ビルドだけ）
//! - 契約テスト（非減少・長さ分の充填・変異）は `contract_tests`（`#[cfg(test)]`）。使い方の文書: #5252
//!
//! 乱数の供給元が使えないときは `Err` を返し、呼び出し側は処理を始めずに失敗を返す。
//! ```
//! use fandhe_auth_core::ports::{Rng, RngError};
//!
//! struct Down;
//! impl Rng for Down {
//!     fn fill(&self, _buf: &mut [u8]) -> Result<(), RngError> {
//!         Err(RngError::Unavailable)
//!     }
//! }
//!
//! fn make_token(rng: &dyn Rng) -> Result<[u8; 16], RngError> {
//!     let mut buf = [0u8; 16];
//!     rng.fill(&mut buf)?;
//!     Ok(buf)
//! }
//! assert_eq!(make_token(&Down), Err(RngError::Unavailable));
//! ```
//! 種別は増えうるため、外の crate から網羅 match できない。
//! ```compile_fail
//! use fandhe_auth_core::ports::RngError;
//!
//! fn f(e: RngError) -> u8 {
//!     match e {
//!         RngError::Unavailable => 0,
//!         RngError::Timeout => 1,
//!     }
//! }
//! ```

use std::fmt;

/// 現在時刻の口。呼ぶ側は本体、実装する側は組込み先（`HOST-1`）。
///
/// 戻り値は Unix エポックからの UTC ミリ秒で、秒に丸めない（`AUDB-36`）。
/// 同じプロセス内で値が減らないこと（非減少）は実装する側が保証する。減る実装は `contract_tests` で不合格になる。
///
/// 本体の期限の判定は渡された値だけで決まり、`now < expires_at` のときだけ有効とする（`AUDB-16`）。
/// 時刻が戻っても消費済みを未消費に戻さない（消費の結果はストレージが持つ）。
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "kept crate-private until the Clock shape (failure kind, D-2026-11-21-8 D8) is decided by a human; contract tests live in ports/contract_tests.rs"
    )
)]
pub(crate) trait Clock: Send + Sync {
    /// 現在の UTC ミリ秒を返す。
    fn now(&self) -> i64;
}

/// 暗号論的な乱数の口。呼ぶ側は本体、実装する側は組込み先（`HOST-2`）。
///
/// 暗号論的な乱数の供給元を使う義務は組込み先にある。予測されてはならない値（state・nonce・`code_verifier`・
/// 認証コード・API Key・TOTP の秘密・確認コード等）は全てこれで作る。生成した値は呼び出し側が秘密値の型で持つ（`HOST-4`）。
///
/// 実装は panic で失敗を表さず、`Err` で返す。
pub trait Rng: Send + Sync {
    /// `buf` の全長を乱数で埋める。長さ 0 の `buf` は `Ok(())`。
    ///
    /// # Errors
    ///
    /// 供給元が使えない・期限内に得られないときは [`RngError`] を返す。
    /// `Err` のとき `buf` の中身は未規定で、呼び出し側は使わずに捨てる。
    /// 部分的な値や 0 埋めの値で処理を始めず、失敗を呼び出し元へ返す（`HOST-2`）。
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError>;
}

/// [`Rng::fill`] の失敗。種別だけを持ち、文字列・原因・値を持たない（`HOST-5` の追記・`SECR-23`）。
///
/// 外に出す失敗理由への畳み方は呼び出し側が決める（`THRT-25` の考え方）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RngError {
    /// 乱数の供給元が使えない。
    Unavailable,
    /// 組込み先が持つ呼び出しの期限内に得られなかった（`HOST-24` の追記）。
    Timeout,
}

impl fmt::Display for RngError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // 文言は英語の固定文字列（D-2026-11-20-13）。
        match self {
            Self::Unavailable => f.write_str("random source unavailable"),
            Self::Timeout => f.write_str("random source timed out"),
        }
    }
}

impl std::error::Error for RngError {}

#[cfg(test)]
mod contract_tests;
#[cfg(test)]
pub(crate) mod fixed;
#[cfg(test)]
pub(crate) mod skewed;

#[cfg(test)]
mod tests {
    use super::fixed::FixedClock;
    use super::*;

    struct Failing(RngError);
    impl Rng for Failing {
        fn fill(&self, _buf: &mut [u8]) -> Result<(), RngError> {
            Err(self.0)
        }
    }

    fn assert_error<E: std::error::Error + Send + Sync + 'static>() {}

    #[test]
    fn host2_rng_error_display_has_kind_only() {
        assert_eq!(
            RngError::Unavailable.to_string(),
            "random source unavailable"
        );
        assert_eq!(RngError::Timeout.to_string(), "random source timed out");
        assert_eq!(format!("{:?}", RngError::Timeout), "Timeout");
        assert_error::<RngError>();
    }

    #[test]
    fn host2_ports_are_dyn_compatible_and_shared() {
        let c: Box<dyn Clock> = Box::new(FixedClock::new(5));
        let r: &dyn Rng = &Failing(RngError::Timeout);
        assert_eq!(c.now(), 5);
        assert_eq!(r.fill(&mut [0u8; 4]), Err(RngError::Timeout));
    }

    #[test]
    fn host2_caller_returns_err_without_starting() {
        fn start(rng: &dyn Rng) -> Result<bool, RngError> {
            rng.fill(&mut [0u8; 8])?;
            Ok(true)
        }
        assert_eq!(
            start(&Failing(RngError::Unavailable)),
            Err(RngError::Unavailable)
        );
    }

    #[test]
    fn usage_example_clock_returns_given_value() {
        assert_eq!(FixedClock::new(1_700_000_000_123).now(), 1_700_000_000_123);
    }

    #[test]
    fn usage_example_expiry_is_strictly_before() {
        // 使い方の例（本体の判定を通らない）。AUDB-16 の境界の書き方を示す。
        let expires_at = 1_000;
        let valid = |c: &dyn Clock| c.now() < expires_at;
        assert!(valid(&FixedClock::new(999)));
        assert!(!valid(&FixedClock::new(1_000)));
        assert!(!valid(&FixedClock::new(1_001)));
    }
}
