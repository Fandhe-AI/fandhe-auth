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

## 2/6 吸収の形

上の「確定の範囲」「境界」は 1/6 の時点の記述で、書き換えない。この節が 2/6 の分を補う。

- 形: 試験の中だけの `AbsorbingPreFixStore`（仮称）が `TokenStore` の境界の内側で `run_from_start`（TASK-605）を回し、直す前の形の回転を試行ごとに新しいトランザクションで最初からやり直す。再試行するかは `retry.rs`・`retry_class.rs` が決め、試験側に SQLSTATE の再試行の規則は置かない。
- `PgTokenStore`（固定した形）には再試行を結線していない。`crates/adapter-pg/src/` は変えていない。
- 試験: `crates/adapter-pg/tests/refresh_deadlock_absorb_pg.rs`（`#[ignore]`。CI は流さない）。
- コマンド: `cargo test -p fandhe-auth-adapter-pg --locked --test refresh_deadlock_absorb_pg -- --ignored --nocapture`

### 条件（試験の値。要件の値でも本番に薦める値でもない。`AUDB-23`）

- 64 並列 × 20 試行、2 並列 × 5 試行。負荷用プール 70 本。
- 負荷の接続だけ `deadlock_timeout=10ms`。再試行は総数 10・間隔 2 秒。負荷全体の待ちの上限は 450 秒。
- 環境: PostgreSQL 17.12（Docker）・`max_connections=300`・論理 CPU 10。

### 合否に使う項目と記録だけの項目

- 合否（`AUDB-82` の期待 (1)）: 全試行で成功ちょうど 1 件・残りは再利用・拒否と失敗は 0 件、保存は 2 件で有効 0 件、上限超過 0 件。
- 合否（道具の整合）: `other_db_error`・`non_db_error` が 0 件。`40P01`＋`40001` の件数がやり直した回数と一致する。統計が安定する。
- 合否（負荷の前提。契約の合否ではない。`AUDB-6`）: 64 並列で内部の 40P01 が 1 件以上、やり直した呼び出しが 1 件以上。
- 記録だけ: 40P01 の件数・時間・試行の回数の分布。

### 実行の結果（事実。合否の判定ではない）

実行日 2026-12-24。上の条件で 3 回。3 回とも終了コード 0、1 passed。

| 回 | 64 並列の 40P01 | 試行の回数の分布（64 並列。1 回 / 2 回） | 上限超過 | 統計の増分 | 負荷の時間 |
| --- | --- | --- | --- | --- | --- |
| 1 | 320 | 960 / 320 | 0 | 320 | 約 30 秒 |
| 2 | 162 | 1118 / 162 | 0 | 162 | 約 20 秒 |
| 3 | 387 | 893 / 387 | 0 | 387 | 約 26 秒 |

2 並列は 3 回とも 40P01 が 0 件。

1 回目の出力（抜粋）:

```
parallel=64 trial=8 deadlock_detected=62 restarts=62 exhausted=0 rotated=1 reuse_detected=63 rejected=0 failed=0 elapsed_ms=2521
summary parallel=64 trials=20 deadlock_detected_total=320 restarted_calls=320
pg_stat_deadlocks_delta=Some(320) counted_64=320 counted_2=0
```

- 判定が空振りしないことの手元の確認（コミットしない一時的な変更。総数 1）: 終了コード 101。64 並列の trial 0 で 40P01 が 61 件、失敗 61 件、`rejected or failed outcome` で不合格。正式な変異の試験は 3/6。
- 参考の測定（コミットしない一時的な変更。`deadlock_timeout=1s`・総数 10・間隔 100 ms・64 並列は 5 試行、1 回だけ）: 終了コード 0。40P01 は 105 件（2 試行で 59 件と 46 件）で、すべて 2 回目で成功し、上限超過 0 件。40P01 が出た試行は約 44〜45 秒。この 1 回の結果で、既定の再試行がどの負荷でも足りることは示さない。

### 1/6 の再現の試験の再実行

`refresh_deadlock_absorb_repro_pg` は 64 並列の 40P01 が 0 件だと失敗する。実行日 2026-12-24 の結果は次のとおり。

- この段の変更を含むコード: 5 回のうち 3 回が終了コード 0（合計 18・3・104 件）、2 回が 101（0 件）。
- `tests/common/` の 3 ファイルを `origin/main`（550aff38）に戻したコード: 4 回のうち 2 回が終了コード 0（56・89 件）、2 回が 101（0 件）。
- 0 件での失敗は変更前のコードでも起きた。1/6 の試行回数（5）では再現しない実行がある。試験は変えていない。

ほかに `refresh_deadlock_repro_pg`・`refresh_deadlock_free_pg`・`refresh_concurrent_suite_pg`・`serializable_consume_once_pg`・`serializable_tables_pg` を 1 回ずつ流し、終了コード 0。`make lint`・`make build`・`make test`・`make check` は終了コード 0。

### 残り（2/6 の時点）

- 吸収の試験の負荷に直す前の形を使ってよいかは未決のまま（決める人は利用者）。この段は 1/6 の負荷を暫定で使った（Claude の案で、承認は得ていない）。
- `AUDB-82` の規模（PostgreSQL 10 回・メモリ 3 回、各 100 試行）での実行とメモリの実装での実行は含まない。
- `AUDB-82` の前提のうち、アダプターが内部の再試行の件数と種類を、DB に依らない種類の語と自由な文字列の詳細で道具へ返す形（`AUDB-81`）は含まない。この段は `AbsorbingPreFixStore` が SQLSTATE ごとの区分で数え、試験が表明に使って標準エラーに出すだけである。
- 誤りを返すと失敗する試験（3/6）・上限超過（4/6）・材料のまとめ（5/6）・利用者の記録（6/6）は含まない。
- 参照実装の結果は `AUDB-82` の確定にも組込み先の合格にも数えない（`ACPT-7`）。
