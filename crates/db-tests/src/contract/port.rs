//! 依存ポートの契約テスト（`HOST-24`・`LIB-11`〜`LIB-13`）が共有する部品。名前は全て仮称。
//!
//! - 対象の呼び出しは panic を捕まえ、試験側の待つ上限（各 `…Probe` の `wait_limit`）と競争させる。
//! - 不合格の理由は種別と場合の名前だけにし、接続 ID・URL・秘密値・panic の中身を入れない（`SECR-23`）。
//! - 限界: 標準の panic hook が stderr に出す文は消さない。解決しない `wait_limit` を渡すと試験は止まる。
//!   同期の口（`Clock`・`Rng`）の戻らない呼び出しは中断できない。
//! - 待つ上限の値は試験側が決め、本体は数値を持たない。期限の層を持たない代替の実装を試験側の包みで
//!   `Timeout` に写す場合に確かめられるのは種別の対応だけで、実時間の打ち切りは確かめない。
//! - **この合格だけで本番に使わない。** 時計の単位と進み、`OutboundHttp` の TLS・CA・接続ごとの許可リストは
//!   この契約テストで確かめられない。組込み先が別に確かめる（理由は各契約の doc）。

use std::collections::hash_map::RandomState;
use std::future::{Future, poll_fn};
use std::hash::BuildHasher;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::pin;
use std::task::Poll;

/// 実行のたびに違う試験の値の尾。暗号の乱数ではない。
pub(crate) fn nonce() -> u64 {
    RandomState::new().hash_one(0_u8)
}

/// 試験側の準備の口（状態の用意・注入）が失敗した。
///
/// non_exhaustive を付けない理由: 欄を持たず、組込み先の試験が値を作る。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeFailed;

/// 対象の呼び出しが値を返さなかった理由。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Broken {
    Unresolved,
    Panicked,
}

impl Broken {
    pub(crate) fn reason(self, case: &str) -> String {
        match self {
            Self::Unresolved => format!("{case}: unresolved within the wait limit"),
            Self::Panicked => format!("{case}: panicked"),
        }
    }
}

/// 対象の panic を結果にする。panic の中身は捨てる。
pub(crate) fn guard<T>(f: impl FnOnce() -> T) -> Result<T, Broken> {
    catch_unwind(AssertUnwindSafe(f)).map_err(|_| Broken::Panicked)
}

/// 作り終えた対象の future を、待つ上限と競争させる。対象を先に poll する。
pub(crate) async fn bounded<F: Future>(
    subject: Result<F, Broken>,
    limit: impl Future<Output = ()>,
) -> Result<F::Output, Broken> {
    let mut subject = pin!(subject?);
    let mut limit = pin!(limit);
    poll_fn(|cx| {
        match guard(|| subject.as_mut().poll(cx)) {
            Err(broken) => return Poll::Ready(Err(broken)),
            Ok(Poll::Ready(value)) => return Poll::Ready(Ok(value)),
            Ok(Poll::Pending) => {}
        }
        limit.as_mut().poll(cx).map(|()| Err(Broken::Unresolved))
    })
    .await
}

/// 準備の口の失敗を不合格の理由にする。
pub(crate) fn setup(result: Result<(), ProbeFailed>) -> Result<(), String> {
    result.map_err(|ProbeFailed| "test setup failed".to_string())
}
