# TASK-799 並列の refresh でのデッドロック検出の吸収の記録

`TASK-799`（`AUDB-82`・`AUDB-19`・`ADB-11`）の記録。判定と「確定」への変更は人が行う（ACPT-7）。
参照実装での結果を、組込み先の合格にも `AUDB-82` の確定にも数えない。2/6 以降も同じファイルに追記する。

## 確定の範囲（この記録が言えること）

- PostgreSQL の参照実装（`crates/adapter-pg`。試験専用）と、試験の中だけにある直す前の形に限る。
- 値は 1 回の実行の測定値で、環境で変わる。試行回数は試験の値で要件の値ではない（`AUDB-23`）。

## 1/6 再現の条件

- 直す前の形（系列を共有ロックで取り、後の UPDATE で排他へ格上げする。`PreFixShareLockStore` と同じ SQL）。
  種類別に数える `CountingPreFixStore` が包む。再試行はしない。
- 同じ refresh を 64 並列（比較に 2 並列）で提示する。試行回数 5、負荷用プール 70 本。
- 今の `PgTokenStore`（固定した形）ではデッドロックが 0 件（`TASK-595` の記録）。40P01 が出るのは直す前の形だけ。
- 件数の区分: `deadlock_detected`（40P01）・`serialization_failure`（40001）・`other_db_error`・`non_db_error`。

## 再現の手順

- 前提: Docker。`make it-db` でも流れる（CI は流さない）。
- コマンド: `cargo test -p fandhe-auth-adapter-pg --locked --test refresh_deadlock_absorb_repro_pg -- --ignored --nocapture`
- 表明: 全試行で区分の網羅・成功 1 件以下・件数の和が失敗数と一致。64 並列の 40P01 が合計 1 件以上。統計が安定する。頻度は合否に使わない。

## 実行の結果（事実。合否の判定ではない）

- 実行日 2026-12-18。上のコマンド。終了コード 0、1 passed・0 failed、92.55 秒。
- 環境: PostgreSQL 17.12（Docker）・`deadlock_timeout=1s`・`max_connections=300`・論理 CPU 10。
- 64 並列: 5 試行中 2 試行で 40P01（31 件・62 件。合計 93 件）、3 試行は 0 件。2 並列: 5 試行とも 0 件。
- `pg_stat_database.deadlocks` の増分は 93 件で、store の件数（64 並列 93・2 並列 0）と一致した。
- 40001・その他の DB の誤りは 0 件。40P01 が出た試行は 26〜57 秒かかった（`deadlock_timeout` の待ちが積み重なる）。

- 同じコードでの 2 回目（整形の後の再実行。終了コード 0、1 passed、267.35 秒）: 64 並列は 5 試行すべてで 40P01、合計 289 件。2 並列は 0 件。統計の増分は 289 件で store の件数と一致した。頻度は実行ごとに大きく変わる。

1 回目の出力:

```
parallel=64 trial=0 deadlock_detected=31 rotated=1 reuse_detected=32 failed=31 elapsed_ms=26052
parallel=64 trial=1 deadlock_detected=62 rotated=1 reuse_detected=1 failed=62 elapsed_ms=57034
parallel=64 trial=2..4 deadlock_detected=0 rotated=1 reuse_detected=63 failed=0
summary parallel=64 deadlock_detected_total=93 trials_without_deadlock=3
summary parallel=2 deadlock_detected_total=0 trials_without_deadlock=5
pg_stat_deadlocks_delta=Some(93)
```

## 境界

- 1/6 は再現と頻度の記録まで。吸収の形（2/6）・誤りを返すと失敗する試験（3/6）・上限超過（4/6）・材料のまとめ（5/6）・利用者の記録（6/6）は含まない。
- メモリの実装での実行・`AUDB-82` の規模（10 回 × 各 100 試行）での実行は含まない。

## 残り（未決。決める人は利用者）

- `AUDB-82` は内部に 40P01 が出ることを前提にするが、固定した形では出ない。吸収の試験の負荷に直す前の形を使ってよいか、別の負荷を作るか。
- 試行回数を `AUDB-82` の操作 (1) の規模に合わせるか（64 並列の 1 試行が最大約 1 分かかる）。
- 試験名・定数名は仮称。`it-db` は CI で流れないため、CI の合格を根拠にしない。
