# TASK-596 64 並列の試験の比の上限 R の合否基準（1/2）

根拠は `AUDB-33`・`AUDB-19`・`D-2026-12-22-7` の (3)(f)・`D-2026-12-23-2` の (3)(h)。読んだ spec の版は `282746f`。
R の決定と測定は `task-31-r-decision.md`・`task-31-revocation-ratio.md`。`AUDB-33` は検討中のまま（ACPT-7）。

## 判定の規則

- R = 3。比は、1 回の試験（64 並列 × 100 試行）の `present_window` の和どうしの、最大 ÷ 最小。対象は 64 並列だけ。
- 合格は `max_sum <= R * min_sum`（整数。ちょうど R 倍は合格）と、全ての回のデッドロック 0 件の両方。
- 不合格にするもの: 回数が 2 未満か指定と違う、試行数が 100 でない回、試行数の不一致、デッドロックの数が不明、最小が 0、桁あふれ。
- 1 回の実行の中の試行どうしの比（`max_over_min_milli`）には R を当てない。
- 置き場（名前は仮称で人の確認待ち）: `crates/db-tests` の `contract::token::concurrent` の `ratio`、結合試験は `crates/adapter-pg/tests/refresh_concurrent_ratio_pg.rs`。

## 実行（2026-12-25）

コマンド: `cargo test -p fandhe-auth-adapter-pg --locked --test refresh_concurrent_ratio_pg -- --ignored --nocapture`

- 条件: 回数 10（仮置き）、回ごとに新しい DB、接続プール 70、worker 4、build は test（debug）。
- 開始 2026-12-25T03:38:06Z（load average 18.91, 20.42, 14.78）、終了 2026-12-25T03:41:08Z（load average 8.14, 14.48, 13.45）。負荷は統制していない。
- この作業で流したのは上のコマンドの 1 回だけで、終了コード 0。
- 測った版はコミット前の作業ツリー（土台は `39b41df3`）で、後から試行数 100 の限定と失敗の文言の変更を足した（流し直していない）。

```
refresh-concurrent-ratio-run run=1 parallel=64 trials=100 sum_ns=9795085555 deadlocks=0 class=measured
refresh-concurrent-ratio-run run=2 parallel=64 trials=100 sum_ns=7214732823 deadlocks=0 class=measured
refresh-concurrent-ratio-run run=3 parallel=64 trials=100 sum_ns=7078173819 deadlocks=0 class=measured
refresh-concurrent-ratio-run run=4 parallel=64 trials=100 sum_ns=7301581237 deadlocks=0 class=measured
refresh-concurrent-ratio-run run=5 parallel=64 trials=100 sum_ns=8157244262 deadlocks=0 class=measured
refresh-concurrent-ratio-run run=6 parallel=64 trials=100 sum_ns=9186539326 deadlocks=0 class=measured
refresh-concurrent-ratio-run run=7 parallel=64 trials=100 sum_ns=7530742004 deadlocks=0 class=measured
refresh-concurrent-ratio-run run=8 parallel=64 trials=100 sum_ns=6878160528 deadlocks=0 class=measured
refresh-concurrent-ratio-run run=9 parallel=64 trials=100 sum_ns=8803561746 deadlocks=0 class=measured
refresh-concurrent-ratio-run run=10 parallel=64 trials=100 sum_ns=8350698496 deadlocks=0 class=measured
refresh-concurrent-ratio parallel=64 runs=10 limit=3 min_sum_ns=6878160528 max_sum_ns=9795085555 deadlocks=0 result=pass
```

和の最大 ÷ 最小の千分率（切り上げ）は 1425。

## 限界と残り

- 参照実装と試験用の DB での値で、`AUDB-33` の確定にも組込み先の合格にも数えない。CI は結合試験を流さない。
- 過去の測定は同じ起動で 2 並列を先に流したが、この試験は 64 並列だけを流す。
- 未決（`D-2026-12-22-7` の (5)(i)。決める人は利用者）: 回数の確定、負荷を統制した測り直し、比の分母と分子の持ち方、生の記録の置き場。
- 期待を絞った版の下書きは `TASK-596` 2/2（#1449）。
- この記録は、規則 1 の確認の記録（`D-2026-12-03-20` の (4)(c)(i)）に当たらない。
