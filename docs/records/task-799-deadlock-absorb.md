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

## 3/6 誤りを返すと失敗する試験

`AUDB-82` の操作 (2) に当たる形を不合格にする試験。`Q-2026-11-02-7` の (c)（誤りを返す試行を期待として許すか）は
「許さない」で決定済み（`D-2026-11-04-4`。`AUDB-82` の期待）で、誤りの件数の許容値は置いていない。
判定の関数（`judge_exactly_one_rotation`）・`crates/db-tests/src/`・`crates/adapter-pg/src/` は変えていない。

### 形と条件

- Docker 不要: `crates/db-tests/tests/refresh_concurrent_frame.rs`。偽の store が、成功 1 件のまま負けの 1 件または「並列数 − 1」件に
  再試行できる失敗を返す形と、1 件に成否不明を返す形。2・64 並列の全試行で、判定の理由が `rejected or failed outcome` になることを表明する。
- PostgreSQL: `crates/adapter-pg/tests/refresh_deadlock_surfaced_pg.rs`（`#[ignore]`。CI は流さない）。
  変異は再試行しない直す前の形（`CountingPreFixStore`。spec の変異 ID は無い）、対照は `AbsorbingPreFixStore`（総数 10・間隔 2 秒）。
- 条件（試験の値。`AUDB-23`）: 64 並列 × 20 試行（実行の前に固定）、負荷用プール 70 本、負荷の接続だけ `deadlock_timeout=10ms`、全体の待ちの上限 450 秒。
- コマンド: `cargo test -p fandhe-auth-adapter-pg --locked --test refresh_deadlock_surfaced_pg -- --ignored --nocapture`

### 合否に使う項目と記録だけの項目

- 変異: `other_db_error`・`non_db_error` が 0 件。`40P01`＋`40001` の件数が呼び出し側の失敗の件数と一致する。
  その件数が 1 以上の試行は `rejected or failed outcome` で不合格、0 件の試行は合格。
  成功ちょうど 1 件で誤りがある不合格の試行が 1 つ以上ある。
- 変異の負荷の前提（契約の合否ではない。`AUDB-6`）: 呼び出し側に出た `40P01` が 1 件以上。
- 対照: 全試行で合格、上限超過 0 件、`other_db_error`・`non_db_error` が 0 件。負荷の前提はやり直した呼び出しが 1 件以上。
- 記録だけ: 件数・時間。

### 実行の結果（事実。合否の判定ではない）

実行日 2026-12-24。PostgreSQL 17.12（Docker）・`max_connections=300`・論理 CPU 10。3 回とも終了コード 0、1 passed。

| 回 | 変異の 40P01 | 変異の誤りが出た試行（全て不合格。表明で保証） | 対照の 40P01（内部） | 対照の不合格 | 全体の時間 |
| --- | --- | --- | --- | --- | --- |
| 1 | 1181 | 20 | 1176 | 0 | 約 74 秒 |
| 2 | 1183 | 20 | 1093 | 0 | 約 69 秒 |
| 3 | 446 | 10 | 1208 | 0 | 約 68 秒 |

3 回目は変異の 20 試行のうち 10 試行で `40P01` が 0 件だった（それらは合格）。

1 回目の出力（抜粋。summary の欄をまとめる前の形の出力で、今の試験は `trials_rejected_with_errors` の 1 欄を出す）:

```
shape=mutant trial=0 deadlock_detected=34 rotated=1 reuse_detected=29 rejected=0 failed=34 verdict=parallel 64 trial 0: rejected or failed outcome
shape=control trial=0 deadlock_detected=18 rotated=1 reuse_detected=63 rejected=0 failed=0 verdict=pass
summary shape=mutant trials=20 deadlock_detected_total=1181 trials_with_errors=20 trials_rejected=20 one_success_with_errors=20
```

- 判定が空振りしないことの手元の確認（コミットしない一時的な変更。判定を「失敗 1 件までは許す」にする）: Docker 不要の試験が
  2 並列の trial 0 で失敗した（理由の表明。判定は後段の `losers are not all reuse detected` に変わる）。戻した後、`src/` の差分は無い。
- 2/6 の吸収の試験の再実行は終了コード 0（64 並列の `40P01` 1222 件）。`make lint`・`make build`・`make test`・`make check` は終了コード 0。

レビューでの再実行（同じコマンドを 5 回。上の 3 回とは別で、件数はレビューの観測値）では、負荷の前提が満たされず失敗する実行があった。

- 1 回目は終了コード 101。変異の 20 試行で `deadlock_detected_total=0`（12.37 秒）で、`load precondition: no 40P01 surfaced to the caller` の表明で失敗した。0 件を合格と読まない作りによる（`AUDB-6`）。
- 残り 4 回は終了コード 0。変異の `40P01` は 215・249・317・392 件、不合格の試行は 6・9・9・10。
- 当時の load average は約 18〜32（論理 CPU 10）。同時に観測しただけで、原因とは確かめていない。
- 表明と、実行の前に固定した値（試行回数・`deadlock_timeout`・待ちの上限など）は変えていない。

### 残り（3/6 の時点）

- 変異と対照の負荷に直す前の形を使ってよいかは未決のまま（決める人は利用者）。暫定で使い、承認は得ていない。
- `AUDB-82` の規模（PostgreSQL 10 回・メモリ 3 回、各 100 試行）での実行、メモリの実装、`AUDB-81` の形での返却は含まない。
- 上限超過（4/6）・材料のまとめ（5/6）・利用者の記録（6/6）は含まない。
- 参照実装の結果は `AUDB-82` の確定にも組込み先の合格にも数えない（`ACPT-7`）。

## 4/6 上限を超えたときの扱い

`AUDB-82` の操作 (3) の分。上限を超えたときの挙動の分類で、`ADB-11` の合格の条件ではない。2/6・3/6 の「上限超過 0 件」は変えず、誤りの許容値も置かない（`Q-2026-11-02-7` の (c)）。

### 形と条件

- 試験: `crates/adapter-pg/tests/refresh_retry_exhausted_pg.rs`（Docker）と `crates/adapter-pg/src/retry.rs` の単体試験（Docker 不要。`audb82_*`）。
- コマンド: `cargo test -p fandhe-auth-adapter-pg --locked --test refresh_retry_exhausted_pg -- --ignored --nocapture`、`cargo test -p fandhe-auth-adapter-pg --locked --lib retry`。
- 対象は試験専用の直す前の形（`AbsorbingPreFixStore`）で、今の参照実装 `PgTokenStore` ではない。この形は失効の記録と通知を書かないので、それらの巻き戻しは確かめていない。
- 失敗は試験ファイルの DDL（trigger）で注入する。`40P01` は実際のデッドロックではなく、`pg_stat_database.deadlocks` は数えない。
- 条件（試験の値。要件の値ではない。`AUDB-23`）: 総数の上限 3、間隔 1 ms、全体の待ちの上限 60 秒。
- 注入点は、旧い値の消費・新しい値の保存の後・commit の時点・再利用の系列の失効の 4 つ。コードの組は `40P01`・`40001`・交互の 3 つ。

### 合否に使う項目と記録だけの項目

- 上限を超える 12 ケース: 戻り値が `StoreError::Retryable`、試行が上限と一致、上限超過が 1 件増、注入が上限の回数だけ当たる、保存が呼び出しの前と同じ。注入を外した同じ提示で解ける。
- 失敗の理由: 12 ケースの誤りの `Debug`・`Display` が 1 種類で、注入した SQLSTATE と文言を含まない。
- 対照: 失敗が上限より 1 回少なければ成功する。`P0001` は 1 回で `Unknown` で止まる。
- 単体: 原因（`55P03`・`25P02`・混在を含む）・代わりの誤り・上限の値によらず同じ誤りになる。最後の試行が対象外の失敗なら、その誤りのまま返る。
- 記録だけ: 件数・設定値。

「失敗の理由が一様」は、「再試行の対象の失敗で上限に達した呼び出しは、原因・位置・回数によらず同じ誤りを返す」と読んだ。これは Claude の読みで、決定ではない。対象外の失敗（`Unknown`・`Rejected`）を `Retryable` に畳む意味ではない（`AUDB-28`・`AUDB-30`）。

### 実行の結果（事実。合否の判定ではない）

実行日 2026-12-24。Docker の試験は 3 回とも終了コード 0、1 passed（上限を超える 12 ケース、理由 1 種類、全 20 ケース）。

- レビューの指摘で試験の値の持ち方（生成の直後から `SecretString`）とラベルを直した後も、Docker の試験を 3 回流し直し、3 回とも終了コード 0、1 passed。
- 判定が空振りしないことの手元の確認（コミットしない一時的な変更。上限到達の戻り値を `Unknown` にする）: Docker の試験は最初の上限超過のケースで失敗し、単体試験は `audb82_exhausted_reason_is_uniform` を含む 5 件が失敗した。戻した後、本番側の行の差分は無い。

### 残り（4/6 の時点）

- 変異と対照の負荷に直す前の形を使ってよいかは未決のまま（決める人は利用者）。
- `AUDB-82` の規模での実行、メモリの実装、`AUDB-81` の形での返却、`PgTokenStore` への再試行の結線は含まない。
- 材料のまとめ（5/6）・利用者の記録（6/6）は含まない。
- 参照実装の結果は `AUDB-82` の確定にも組込み先の合格にも数えない（`ACPT-7`）。

## 5/6 結果と記録の材料

読む人は 6/6 の利用者。整理の仕方は Claude の読みで、決定ではない。「人が記入」の欄は人だけが書く。
`AUDB-82` は検討中のままで、参照実装の結果は確定にも組込み先の合格にも数えない（`ACPT-7`）。

### 流し直した結果

実行日 2026-12-25。コードは `origin/main` の 9d1ff814。PostgreSQL 17.12（Docker）・論理 CPU 10。
回数は流す前に各 1 回と固定した。1 分の load average は約 17〜25（観測しただけで、結果との関係は確かめていない）。
R1〜R4 は `cargo test -p fandhe-auth-adapter-pg --locked --test <名前> -- --ignored --nocapture`。

| # | 対象 | 終了コード | passed / failed |
| --- | --- | --- | --- |
| R1 | `refresh_deadlock_absorb_pg` | 0 | 1 / 0 |
| R2 | `refresh_deadlock_surfaced_pg` | 0 | 1 / 0 |
| R3 | `refresh_retry_exhausted_pg` | 0 | 1 / 0 |
| R4 | `refresh_deadlock_absorb_repro_pg` | 101 | 0 / 1 |
| R5 | `cargo test -p fandhe-auth-adapter-pg --locked --lib retry` | 0 | 51 / 0 |
| R6 | `cargo test -p fandhe-auth-db-tests --locked --test refresh_concurrent_frame` | 0 | 24 / 0 |

R4 は 64 並列の `40P01` が 0 件で、負荷の前提を満たさなかった。検証できなかった実行で、契約の合格とも不合格とも読まない（`AUDB-6`）。流し直していない。

出力の引用（行を選んで引き、行の中は変えていない）:

```
R1 refresh-deadlock-absorb summary parallel=64 trials=20 deadlock_detected_total=181 restarted_calls=181
R1 refresh-deadlock-absorb summary parallel=2 trials=5 deadlock_detected_total=0 restarted_calls=0
R1 refresh-deadlock-absorb pg_stat_deadlocks_delta=Some(181) counted_64=181 counted_2=0 load_elapsed_ms=19709
R2 refresh-deadlock-surfaced shape=mutant trial=2 deadlock_detected=23 serialization_failure=0 other_db_error=0 non_db_error=0 rotated=1 reuse_detected=40 rejected=0 failed=23 verdict=parallel 64 trial 2: rejected or failed outcome elapsed_ms=353
R2 refresh-deadlock-surfaced summary shape=mutant trials=20 deadlock_detected_total=301 trials_rejected_with_errors=9 one_success_with_errors=9
R2 refresh-deadlock-surfaced summary shape=control trials=20 deadlock_detected_total=438 restarted_calls=438
R3 refresh-retry-exhausted conditions max_attempts=3 retry_interval_ms=1
R3 refresh-retry-exhausted exhausted_cases=12 distinct_reasons=1
R3 refresh-retry-exhausted summary cases=20
R4 refresh-deadlock-absorb-repro summary parallel=64 trials=5 deadlock_detected_total=0 trials_without_deadlock=5
R4 test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 12.11s
```

（行頭の `R1`〜`R4` はこの節で付けた番号。）

### 期待ごとの対応

| `AUDB-82` の操作と期待 | 示せたこと（上の範囲で） | 示せていないこと | 根拠 | 判定（人が記入） |
| --- | --- | --- | --- | --- |
| (1) 吸収 | 全試行で呼び出し側の拒否・失敗 0 件、成功ちょうど 1 件、上限超過 0 件（64 並列 20 試行・2 並列 5 試行） | 規模の実行、メモリの実装、固定した形での再試行 | 2/6、R1（`audb82_internal_retry_absorbs_40p01`）、R2 の対照 | |
| (2) 誤りを返す変異 | 成功 1 件でも誤りが返った試行は不合格。R2 では 20 試行中 9 試行が該当（残りは `40P01` 0 件） | 規模の実行、メモリの実装（R6 は偽の store） | 3/6、R2（`audb82_surfaced_40p01_is_rejected`）、R6（`one_surfaced_error_with_exactly_one_rotation_is_rejected`） | |
| (3) 上限超過の戻り値（合格の条件ではなく挙動の分類） | 注入した 12 ケースで `Retryable`、理由 1 種類、保存は呼び出し前と同じ | 実際のデッドロックでの上限超過、失効の記録と通知の巻き戻し | 4/6、R3（`audb82_retry_limit_returns_uniform_retryable`）、R5（`audb82_*`） | |

誤りを返すことを期待として許さない扱い（`Q-2026-11-02-7` の (c)）は `D-2026-11-04-4` で決定済み。(1)(2) の試験は呼び出し側の誤りの許容値を置いていない。

### 示せていないこと・限界

- `AUDB-82` の規模（PostgreSQL 10 回・メモリ 3 回、各 100 試行）での実行と、メモリの実装での実行をしていない。
- 内部の再試行の件数と種類を `AUDB-81` の形で道具へ返す部分が無い。
- 負荷は試験の中だけの直す前の形で、`PgTokenStore` に再試行は結線していない。固定した形では `40P01` が出ていない（`TASK-595` の記録）。
- 1/6・3/6 の試験は負荷の前提が満たされず失敗する実行がある（1/6 は 2/6 の節と R4、3/6 はレビューでの再実行）。
- 4/6 の `40P01` は trigger の注入で、実際のデッドロックではない。
- これらの Docker の試験は CI で流れない（`make it-db-ci` は対象外）。CI の合格を根拠にしない。
- `deadlock_timeout`・再試行の上限・間隔・試行回数は試験の値で、要件の値でも薦める値でもない（`AUDB-23`）。
- 内部の再試行の実装の置き場は組込み先の予定だが、受け先の行を人が確かめて記録するまで今の行の要求が有効（`D-2026-12-03-20` の (4)(c)(i)）。

### 人が決めること

| 番号 | 問い | 前段の案（出どころ） | 答え（人が記入） |
| --- | --- | --- | --- |
| 1 | 吸収の試験の負荷に直す前の形を使ってよいか、別の負荷を作るか | 暫定で使用。Claude の案で、承認は得ていない（2/6・3/6） | |
| 2 | 規模の実行とメモリの実装での実行を、いつ・どこで行うか | 無し | |
| 3 | `AUDB-81` の形での返却をどこで扱うか | 無し | |
| 4 | 1/6 の試行回数（5）と、負荷の前提で落ちる実行の扱い | 無し | |
| 5 | 「失敗の理由が一様」の読みはこれでよいか | 4/6 の Claude の読み | |
| 6 | 吸収の試験を CI の DB ジョブへ結線するか（`crates/it-harness/tests/db_job_frame.rs` の `TODO(TASK-799)` の扱いを含む） | 無し | |
| 7 | 試験名・型名・定数名（仮称）の確定 | 無し | |

### 6/6 の記入欄（人が記入）

| 項目 | 記入 |
| --- | --- |
| 確認した人 | |
| 日付 | |
| 対象の commit | |
| 誤りを返すことを期待として許さない扱いの確認 | |
| 残す条件 | |

### この段の境界

判定、`AUDB-82` のステータスの変更、spec の更新、試験の変更はしていない。
