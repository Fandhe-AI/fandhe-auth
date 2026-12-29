//! 発行の途中で発行しているプロセスに SIGTERM を送っても、行はあるのに記録が無い発行が残らないことの確かめ
//! （TASK-480 3/6。AAUD-9・AUDB-52・HOST-11）。Docker が要るので `#[ignore]`。
//!
//! 子プロセスは、この試験のバイナリを引数付きで起動し直したもの（`issuance_stop_child`）。止める位置は
//! 試験の DDL（trigger と advisory lock）だけで決め、本番の経路に切り替えの口を作らない（DPOL-30〜32）。
//! 子の接続だけが止まり、親の準備・再試行は止まらない。接続設定と seed は stdin の 1 行で渡す（SECR-6・SECR-10）。
//! 子に signal の handler は無く、既定の終了だけを試す。
//! 合図の受け取りは作らない。進行中の流れを待つ停止は `minimal_host_drain_pg.rs` が見る。
//! 回転にはアクセストークンの行が無い（契約の外）ので、回転の試験はその行の証拠にならない。
//! 参照実装での合格で、組込み先の合格・`AAUD-9` の確定に数えない（ACPT-7）。回数は試験の条件で要件の値ではない。
//! TASK-555 7/10: セッション・系列ごとの二重の発行の数え（AVLB-33）も同じ駆動部で確かめる。
#![cfg(unix)]

mod common;

use common::issuance_stop::{Route, run_issuance_child};
use common::issuance_stop_run::{StopSignal, run_route};

/// 子の試験名。argv にこの名前があるときだけ子として動く。
const CHILD_NAME: &str = "issuance_stop_child";

/// 子の入口。親が引数付きで起動し直したときだけ動く。
#[test]
#[ignore = "child entry: spawned by the parent test"]
fn issuance_stop_child() {
    run_issuance_child(CHILD_NAME);
}

/// 交換の途中（消費の後・行の前、行の後・記録の前、記録の後、commit の処理の中、応答の後）で SIGTERM を送る。
/// AAUD-9 の操作（SIGTERM・各時点 50 回）と期待 3（記録の無い発行済みトークン 0 件）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn exchange_sigterm_at_each_point_leaves_no_unrecorded_issuance() {
    run_route(StopSignal::Term, CHILD_NAME, Route::Exchange).await;
}

/// 回転の途中の同じ 5 時点で SIGTERM を送る（アクセストークンの行は契約の外）。
/// AAUD-9 の操作（SIGTERM・各時点 50 回）と期待 3（記録の無い発行済みトークン 0 件）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn rotation_sigterm_at_each_point_leaves_no_unrecorded_issuance() {
    run_route(StopSignal::Term, CHILD_NAME, Route::Rotate).await;
}
