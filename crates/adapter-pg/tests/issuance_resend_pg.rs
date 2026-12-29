//! 成功を受け取っていない発行を、起動し直した子から再送しても全件成功し、二重の発行にならないことの確かめ
//! （TASK-555 9/10。AVLB-33・AUDB-10・AUDB-18・AUDB-52）。Docker が要るので `#[ignore]`。
//!
//! 同じ事象・同じ要求が 2 回届きうるので、受け手が `jti` で冪等に扱う前提で試験を書く。
//! commit されなかった要求の再送は成功し、commit 済みなのに成功を受け取っていない要求の再送は拒否される。
//! 子に signal の handler は無く、同じサービスの再起動ではない。
//! 合図の受け取りは作らない。進行中の流れを待つ停止は `minimal_host_drain_pg.rs` が見る。
//! 参照実装での合格で、組込み先の合格・`AVLB-33` の確定に数えない（ACPT-7）。回数は試験の条件で要件の値ではない。
#![cfg(unix)]

mod common;

use common::issuance_resend_run::run_resend;
use common::issuance_stop::{Route, run_issuance_child};
use common::issuance_stop_run::StopSignal;

/// 子の試験名。argv にこの名前があるときだけ子として動く。
const CHILD_NAME: &str = "issuance_resend_child";

/// 子の入口。親が引数付きで起動し直したときだけ動く。
#[test]
#[ignore = "child entry: spawned by the parent test"]
fn issuance_resend_child() {
    run_issuance_child(CHILD_NAME);
}

/// 交換を各時点で SIGTERM で止め、成功を受け取っていない発行を新しい子から再送する（受け手は `jti` で冪等）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn exchange_sigterm_resend_succeeds_for_unreceived() {
    run_resend(StopSignal::Term, CHILD_NAME, Route::Exchange).await;
}

/// 交換を各時点で SIGKILL で止め、成功を受け取っていない発行を新しい子から再送する（受け手は `jti` で冪等）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn exchange_sigkill_resend_succeeds_for_unreceived() {
    run_resend(StopSignal::Kill, CHILD_NAME, Route::Exchange).await;
}

/// 回転を各時点で SIGTERM で止め、成功を受け取っていない発行を新しい子から再送する（受け手は `jti` で冪等）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn rotation_sigterm_resend_succeeds_for_unreceived() {
    run_resend(StopSignal::Term, CHILD_NAME, Route::Rotate).await;
}

/// 回転を各時点で SIGKILL で止め、成功を受け取っていない発行を新しい子から再送する（受け手は `jti` で冪等）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn rotation_sigkill_resend_succeeds_for_unreceived() {
    run_resend(StopSignal::Kill, CHILD_NAME, Route::Rotate).await;
}
