//! 発行の途中で発行しているプロセスに SIGKILL を送っても、記録の無い発行済みトークンが残らないことの確かめ
//! （TASK-480 4/6。AAUD-9・AUDB-52・HOST-11）。Docker が要るので `#[ignore]`。
//!
//! 駆動部は SIGTERM の試験と共有（`common/issuance_stop_run.rs`）で、送る signal だけが違う。
//! 子はこの試験のバイナリを引数付きで起動し直したもの。止める位置は試験の DDL だけで決め、本番の経路に切り替えの口を
//! 作らない（DPOL-30〜32）。接続設定と seed は stdin の 1 行で渡す（SECR-6・SECR-10）。
//! SIGKILL は捕まえられず、子は後片付けをしないで終わる。子に handler は無いので DB から見た形は SIGTERM と同じで、
//! この段は捕まえられない停止の場合を足す。合図の受け取りは作らない。
//! 進行中の流れを待つ停止は `minimal_host_drain_pg.rs` が見る。
//! 回転にはアクセストークンの行が無い（契約の外）。参照実装での合格で、`AAUD-9` の確定に数えない（ACPT-7）。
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

/// 交換の途中の 5 時点で SIGKILL を送る。
/// AAUD-9 の操作（SIGKILL・各時点 50 回）と期待 3（記録の無い発行済みトークン 0 件）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn exchange_sigkill_at_each_point_leaves_no_unrecorded_issuance() {
    run_route(StopSignal::Kill, CHILD_NAME, Route::Exchange).await;
}

/// 回転の途中の同じ 5 時点で SIGKILL を送る（アクセストークンの行は契約の外）。
/// AAUD-9 の操作（SIGKILL・各時点 50 回）と期待 3（記録の無い発行済みトークン 0 件）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn rotation_sigkill_at_each_point_leaves_no_unrecorded_issuance() {
    run_route(StopSignal::Kill, CHILD_NAME, Route::Rotate).await;
}
