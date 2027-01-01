//! 第三者の組込み先に見立て、口の義務の入口を本体の公開の口だけで流す（`TASK-718`・`LIB-11`）。
//! 模擬の合格は確定の根拠にしない（`ACPT-7`）。

mod attempts;
mod clients;
mod jwks;

use std::task::{Context, Poll, Waker};
use std::time::Duration;

use fandhe_auth_db_tests::contract::session_token_store::Task;

/// 呼び出し 1 回の上限（試験の値）。
pub const LIMIT: Duration = Duration::from_millis(200);

/// ランタイムなしで進める関数。上限のミリ秒の数だけ poll する。
pub fn advance(mut task: Task<'_>, limit: Duration) {
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..limit.as_millis() {
        if matches!(task.as_mut().poll(&mut cx), Poll::Ready(())) {
            return;
        }
    }
}
