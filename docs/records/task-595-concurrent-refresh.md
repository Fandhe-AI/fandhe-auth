# TASK-595 同じ refresh の同時提示の記録

`TASK-595`（`AUDB-19`・`AUDB-33`）の記録。判定と「確定」への変更は人が行う（ACPT-7）。
参照実装・模擬での合格を、組込み先の実装の合格にも、`AUDB-19`・`AUDB-33` の確定の範囲の拡大にも数えない。

## 確定の範囲（この記録が言えること）

- PostgreSQL の参照実装（`crates/adapter-pg`。仮称・試験専用）と、`crates/db-tests` の試験専用の模擬に限る。
- 実行時間の値は 1 回の実行の測定値で、R ではない。環境で変わる。

## 旧実装の値は R の根拠にしない

- PoC-1 の実行時間（8〜220 秒）は、負けた全員が同じ系列の失効を同時に行ってデッドロック（`40P01`）が起きていた直す前の値で、R（実行時間の最大値と最小値の比の上限）の根拠にしない。
- `refresh_deadlock_repro_pg`・`refresh_deadlock_free_pg` の対照が出す直す前の形の所要時間も、R の入力にしない。
- R の入力にできるのは、系列の失効を固定順序の 1 回の排他にした実装で、デッドロック 0 件を確かめた実行の分布だけ。
- R を決めるのは人（`TASK-31`。反映は `TASK-596`）。決まるまで `AUDB-33` の R は検討中のまま。

## 試験の置き場

| 層 | 置き場 | 確かめること |
| --- | --- | --- |
| 枠 | `crates/db-tests/src/contract/token/concurrent.rs`（計測は `concurrent/timing.rs`） | 成功 1 件・失効の記録と系列の整合・再ログイン・計測点 |
| 模擬 | `crates/db-tests/tests/refresh_concurrent_frame.rs`・`tests/mutation/refresh_concurrent_m11_1.rs` | 枠の検知力・M11-1 |
| PG | `crates/adapter-pg/tests/refresh_concurrent_m11_1_pg.rs` | M11-1 |
| PG | `refresh_revocation_records_pg.rs`・`refresh_lineage_pg.rs` | 記録と系列の整合 |
| PG | `refresh_concurrent_rotation_pg.rs` | 成功 1 件と再ログイン |
| PG | `refresh_deadlock_free_pg.rs`・`refresh_deadlock_repro_pg.rs` | デッドロック 0 件と陽性対照 |
| PG | `refresh_concurrent_timing_pg.rs` | 計測点（5 試行。`contract_scale=false`） |
| PG | `refresh_concurrent_suite_pg.rs`（8/8） | 契約規模（2・64 並列 × 100 試行）の一式 |

## 実行の結果（事実。合否の判定ではない）

- 実行日 2026-12-16。`cargo test -p fandhe-auth-adapter-pg --locked --test refresh_concurrent_suite_pg -- --ignored --nocapture`（終了コード 0。1 passed・0 failed）。
- 環境: `postgres:17.12`（Docker）・論理 CPU 10・負荷用プール 70 本。
- 全試行（各 100）で成功 1 件・失効の記録と系列の整合・再ログインが通った。デッドロックの増分は 2 並列・64 並列とも 0 件（`pg_stat_database.deadlocks`）。

```
refresh-concurrent-timing parallel=2 trials=100 contract_scale=true interval=present_window min_ns=1189748 p50_ns=1573618 p95_ns=2689662 p99_ns=3562784 max_ns=4384970 max_over_min_milli=3685 class=measured
refresh-concurrent-timing parallel=64 trials=100 contract_scale=true interval=present_window min_ns=20586463 p50_ns=37471497 p95_ns=78721636 p99_ns=100088514 max_ns=126043442 max_over_min_milli=6122 class=measured
```

- 同じセッションで `refresh_deadlock_free_pg`（固定側 0 件・直す前の対照 129 件）・`refresh_concurrent_rotation_pg`・`refresh_concurrent_m11_1_pg`・`refresh_revocation_records_pg`・`refresh_concurrent_timing_pg`・`refresh_lineage_pg` も通った（終了コード 0）。
- 1 回の分布で、環境で変わる。R の決定に使うとき、再実行の要否は人が決める。

## 境界

- R の決定は `TASK-31`、反映は `TASK-596`。
- 再利用検知と登録の失効の分離は `TASK-622`、本人単位の失効は `TASK-608`、PG の変異の全数の常設は `TASK-627`。

## 残り（未決。決める人は利用者）

- R の値。
- 試験名・定数の仮称。
- `it-db` は CI で流れない（`TASK-6`）。CI の合格を根拠にしない。
- 実行時間が環境でばらつくことの扱い。
