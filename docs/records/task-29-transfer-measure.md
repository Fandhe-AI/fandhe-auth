# TASK-29 転送の遅れと復元の窓の測定

`TASK-29`（#1686。`AAUD-11`）の記録。1/8（#1687）で、測定項目・手順の下書き・2 案の観点と `AAUD-11` の期待の対応を足した。2/8 以降も、このファイルに節を追記する（30 KB を超えるなら主題で分ける）。
Claude の読み・案で、判定ではない。方式・遅れの上限の値・既定の方式・推奨は書かない（決めるのは利用者。`D-2026-10-17-24` の (4)・`D-2026-10-17-84`）。RPO 0（`D-2026-10-16-18` の (4)(iii)）を緩める判断もしない。
`AAUD-11`・`AVLB-11`・`ORST-8` のステータスに触れない（`ACPT-7`・`CG-2`）。名前・キー名・形式の語はすべて仮称で、人の確認待ち。
`AAUD-11` は本体と組込み先に分かれる予定（`D-2026-10-30-1`・`D-2026-12-03-20`）。この記録は規則 1 の確認の記録に当たらず、今の行の要求が有効（`.claude/rules/library-boundary.md`）。
spec の本文は写さず ID で引く。基準は pin 済みの spec の `fbc28b7`。組込み先の名前・ID・値は書かない。この段はコード・試験・`Cargo.toml`・CI を変えない。
件数・時間は試験の条件で、要件の値ではない。PoC の数値を既定値にも比べる値にも置かない。

## 1/8（#1687）測定項目の設計

### 比べる 2 案と用語

- (i) 転送の完了を発行の応答の前に待つ。(ii) 遅れの上限を RPO の例外として記録する。2 案の中身は `TASK-482` の記録（`docs/records/task-482-audit-transfer.md`）が持つ。この段は選ばない。
- 時刻の点は `TASK-482` の 1/8 を引き継ぐ。

| 点 | 意味 |
| --- | --- |
| `t_commit` | 業務の DB で commit した時点 |
| `t_transferred` | 追記専用の保存先に最初に届いた時点 |
| `t_respond` | 呼び出し元へ成功を返した時点 |
| `t_cut` | 復元点の時点 |

- 「転送の遅れ」は `t_transferred - t_commit` と読む。
- 「復元の窓」は、ある時点で業務の DB を復元したとき、保存先へ未到達で失われうる記録の範囲と読む。件数で表し、その時点の未到達の遅れの幅を添える。
- どちらの読みも仮で、人が確かめる。

### 測定項目の表（下書き）

キー名は `crates/it-harness/src/transfer/` の出力（形式 `fandhe-auth-it-transfer-trial/1`）に実在するものだけを書く。区分は `docs/harness/load.md` の `measured`・`test_condition`。`at_cut_`・`after_catch_up_` は切断点と追いついた後の接頭辞。

| # | 項目（定義） | 単位 | 既存のキー | 区分 | 既存で測れるか | 作る段 |
| --- | --- | --- | --- | --- | --- | --- |
| M1 | 遅れの分布（`t_transferred - t_commit`）の min・p50・p95・p99・max | ns | `{at_cut,after_catch_up}_transfer_lag_{min,p50,p95,p99,max}_ns` | measured | 測れる（起点の制約あり。下記） | 2/8（起点の幅） |
| M2 | 上限の超過の件数と、未到達のまま上限を超えた件数 | 件 | `*_transfer_lag_over_limit`・`*_transfer_lag_pending_over_limit` | measured | 測れる。(i) は上限を持たず `none` | 2/8 |
| M3 | 切断点の件数（commit・転送済み・未到達） | 件 | `*_transfer_lag_{committed,transferred,pending}` | measured | 測れる | なし |
| M4 | 復元で残る・失う件数（失うものは応答済みと未応答に分ける。保存先だけにある記録も数える） | 件 | `transfer_restore_loss_{restored,lost,lost_acknowledged,lost_unacknowledged,sink_only}` | measured | 測れる（復元はモデル。下記） | 3/8（復元点の掃引） |
| M5 | 応答の件数（応答した・しなかった） | 件 | `transfer_trial_{acknowledged,not_acknowledged}` | measured | 測れる | なし |
| M6 | 応答までの時間（`t_respond - t_commit`）の分布。(i) の待ちが応答に足す時間 | ns | なし | measured | 足りない | 2/8 |
| M7 | (i) の時間切れの件数と、保存先の停止中に成功を返さなかった件数 | 件 | なし（今の試行は保存先の停止を注入しない） | measured | 足りない | 2/8 |
| M8 | 計測の不備（対応のない到着・時計の逆行・対応のない応答） | 件 | `*_transfer_lag_{unmatched_arrivals,clock_reversed}`・`transfer_restore_loss_unmatched_acknowledgements` | measured | 測れる | なし |
| M9 | 試験の条件 | なし | `transfer_trial_{mode,source,clock,issuances,transfer_every,restore_point,batch_limit,wait_limit_ns,poll_interval_ns,max_lag_ns}` | test_condition | 出る | なし |

### 足りない点と `TASK-12` の記録の決まりとの差

今の試行は 1 回だけ流し、発行は逐次。`docs/harness/load.md` の決まりとの差は次のとおり（Claude の読み）。

- 値の行に `class=`・`refs=` が無い（試行の出力は `キー: 値` の形）。
- 繰り返しを通した p99 と最悪の回の行が無い。
- 機材と構成の条件の行（`condition_machine`・`condition_component`）が無い。
- 並行数を持たない。

測定項目に足す候補は「繰り返しの回数」「並行数」「機材・構成の条件」。2 つの形式（`fandhe-auth-it-transfer-trial/1` と `fandhe-auth-load-record/1`）をどう結ぶかは決めず、未決とする。

### 測定の条件と制約

変えられる条件は `TrialPlan` の欄で、発行の回数・(ii) の転送の間隔（件）・復元点・バッチの件数・転送元の種類（`Memory`・`Postgres`）・時計の種類（`Fake`・`System`）。方式側の引数は、(i) の待ちの上限と確認の間隔、(ii) の遅れの上限。値の候補はここに書かない。

`TASK-482` から引き継いだ制約。条件と未決として扱い、解決済みとは書かない。

- 遅れの起点が位置を取った後なので、遅れが少なめに出うる。2/8 への案として、commit の直前と位置を取った後の 2 点を取り、上下の幅で示す（仮）。
- 復元は「復元後の転送元」を別の転送元で表すモデルで、実際の復元ではない。`TASK-481`・`AAUD-10` は移管済みで、実際の復元で欠け 0 を確かめるのは `TASK-483`。
- 保存先はメモリの参照実装で、実物の追記専用の保存先ではない。
- 停止（`SIGTERM`・`SIGKILL`）と失敗の注入（`AAUD-9` の操作）を試行に結んでいない。`it-harness` の `fault`（`instance`・`external_store`）との結線を 2/8・3/8 で扱うか `TASK-483` に回すかは未決。
- PostgreSQL の転送元は地平より古い行だけを返す。commit 直後の位置が取れるのは逐次の発行に限られ、並行の発行を測れない。
- 実際の復元の後に位置が使い回されると、転送が黙って飛ばすか `Conflict` になりうる（未検証）。

### 手順の下書き

1. 既存の流し方は 2 つ。
  - メモリと偽の時計: `cargo test -p fandhe-auth-it-harness --locked --test transfer_trial`
  - PostgreSQL と実の時計（Docker 必須・`--ignored`）: `cargo test -p fandhe-auth-adapter-pg --locked --test issuance_transfer_modes_pg -- --ignored`（入口は `make it-db`）
  - 報告は `CARGO_TARGET_TMPDIR` の下へ新しいファイルで書き、本文を標準出力に出さない。
2. 段ごとの分担の案（仮）。
  - 2/8 遅れの試験: M6・M7・起点の幅・繰り返し・並行数を足す。
  - 3/8 復元の窓の試験: 復元点を動かしたときの M4 と、その時点の未到達の遅れの幅。
  - 4/8: 両方式を同じ条件（M9 の行を揃える）で流して記録する。
  - 5/8: 下の対応表に沿って比べる材料を並べる。
3. 合否は不変量だけで決める。`committed = transferred + pending`・`pending = restored + lost`・`lost = lost_acknowledged + lost_unacknowledged`・追いついた後の `pending` は 0・(i) の `lost_acknowledged` は 0。遅れの大小で合否を決めない。判定の欄は空けて人が記入する。

### 比べる観点と `AAUD-11` の期待の対応

`AAUD-11` の要素を短い言い換えのラベルで引く（行の本文は写さない）。

| ラベル | 言い換え |
| --- | --- |
| E1 | commit された全ての発行について、保存先に記録がある（欠け 0 件） |
| E2 | 復元の後も E1 と同じ |
| E3 | 判断の基準 1: 転送の前に業務の DB を復元したとき失われる記録の件数（遅れの実測） |
| E4 | 判断の基準 2: E3 と RPO 0 との差 |
| E5 | 前提: 記録の書き込みに失敗した発行は成功を返さない（`AAUD-9`） |

| 観点 | 期待 | (i) で見るもの | (ii) で見るもの | キー（または足りない／段） |
| --- | --- | --- | --- | --- |
| V1 欠けの有無 | E1 | 追いついた後の `pending` が 0、`transferred = committed` | 同左 | M3 |
| V2 復元の後の欠け | E2・E3 | `lost` | `lost` | M4 |
| V3 応答済みで失う件数 | E3・E4 | `lost_acknowledged`（構造上 0 のはず。実測で確かめる） | `lost_acknowledged`（RPO の例外の対象になりうる） | M4 |
| V4 遅れの分布と上限の超過 | E3 | 分布。上限なし | 分布と `over_limit`・`pending_over_limit` | M1・M2 |
| V5 RPO 0 との差 | E4 | V3 の件数（値は書かない） | V3 の件数と、上限の値に対応する時間幅 | M4・M2 |
| V6 成功を返さない発行 | E5 | `not_acknowledged`・時間切れ | `not_acknowledged` | M5・M7（足りない。2/8） |
| V7 応答までの時間 | `AAUD-11` の期待に無い補助（Claude の案。要求ではない） | 待ちが足す時間 | 待ちが無いこと | M6（足りない。2/8） |

逆向きの照合: E1 は V1、E2 は V2、E3 は V2・V3・V4、E4 は V3・V5、E5 は V6 が持つ。期待に観点が無い行は 0 件。

### 未決（決める人は利用者。この段では決めない）

- 方式、遅れの上限の値、例外の記録の置き場、上限を超えたときの扱い。
- `TASK-480` の未決 (c)。この repo で転送をどこまで作るか。
- 停止・失敗の注入と実際の復元を、`TASK-29` と `TASK-483` のどちらで測るか。
- 2 つの記録の形式の結び方。繰り返しの回数と並行数（試験の条件として 2/8 が置く）。
- 「転送の遅れ」「復元の窓」の読み、ファイル名・節立て。

### 2/8・3/8 への申し送り

- 測定項目の表の「足りない」の行（M6・M7・M1 の起点の幅）は 2/8、M4 の掃引は 3/8。
- 制約の「停止・失敗の注入」「実際の復元」は、受け持つ段を人が決めるまで持ち越す。

## 2/8（#1688）転送の遅れを繰り返し測る材料

Claude の読み・案で、判定ではない。方式・上限の値・推奨は書かない。名前・キー名・形式の語はすべて仮称で、人の確認待ち。
模擬の結果は `AAUD-11` の確定に数えず（`ACPT-7`・`CG-2`）、`AAUD-11` は検討中のまま。この段は規則 1 の確認の記録に当たらない。

### 置き場と流し方

- `crates/it-harness/src/transfer/timing.rs`（時刻の点と分布）・`measure.rs`（複数回の記録）・`trial.rs` の `run_timed_transfer_trial`。既存の `run_transfer_trial` と形式 `fandhe-auth-it-transfer-trial/1` は変えない。
- 試験: `cargo test -p fandhe-auth-it-harness --locked --test transfer_measure`（メモリと偽の時計。値は台本どおりで実測ではない）。
- 記録の形式は `fandhe-auth-it-transfer-measure/1`。`class=`・`refs=` の語は `docs/harness/load.md` から借りるが、`fandhe-auth-load-record/1` に準拠するとは言わない（2 形式の結び方は 1/8 の未決のまま）。
  行は `condition`・`condition_machine`・`run_record`・`trial`・`count`・`metric`・`worst_run`・`note`・空の `judgment:`。

### 時刻の点（1/8 の案との差）

時刻はすべて `MeteredSink` の時計で押す。外から押せるのは `issue` の呼び出しの直前（`a0`）と直後（`a1`）まで。実際の commit はその間にあり、`a0〜a1` は発行の呼び出し全体の幅になる（1/8 の案の「commit の直前」とは差がある）。

| 名前 | 式 |
| --- | --- |
| `lag_lower` / `lag_upper` | `到達 - a1` / `到達 - a0`（切断点と追いついた後の 2 つ。追いついた後はハーネスの時間が混ざる） |
| `response_lower` / `response_upper` | `応答 - a1` / `応答 - a0`（成功だけ） |
| `respond_call` | `respond` の中だけ（(i) の待ちが足す時間） |

時計の逆行は標本から外し `timing_clock_reversed` の件数で残す。件数は標本の件数ではなく延べで、同じ発行が切断点・追いついた後・応答の集計のそれぞれで逆行すれば、その数だけ数える。位置取得を `issue` から切り離す 3 段の形（`prepare`・`commit`・`locate`）は作っていない（`a1` が位置取得の後になる）。

### M1〜M9 のうち埋めたもの

- M1 の起点の幅・M6・M7 の時間切れと成功を返さなかった理由別の件数（`timed_out`・`transfer_error`・`mode_mismatch`）・繰り返しと最悪の回（p99 が最大の回。同値なら小さい番号）・条件の行（`repetitions`・`concurrency 1`・`sink memory_reference`・`restore model`・機材は `cpu_count`・`arch`・`os_family` だけ。ほかは `unknown`）。

### 残り（受け持つ段・未決）

| 項目 | 扱い |
| --- | --- |
| 保存先の停止の注入・`SIGTERM`／`SIGKILL`・実際の復元 | `TASK-483` |
| 復元点の掃引（M4） | 3/8（#1689）で作成済み（下の節） |
| 本番の測定・値・外れ値 | #1690 |
| 比較表 | #1691 |
| PostgreSQL と実の時計で複数回流す試験 | 未作成。`issuance_transfer_modes_pg.rs` の補助を共有する整理とあわせて後続（Docker 要）。この段は未検証 |
| 並行の発行 | 転送元が逐次の発行しか扱えない。並行数は 1 |
| `memory_mib`・`virtualization`・`build_profile` | `unknown`。`load-harness` への辺は人の確認が要る |

方式・上限の値・推奨・判定は書かない。

## 3/8（#1689）復元の窓を測る材料

Claude の読み・案で、判定ではない。模擬の結果は `AAUD-11` の確定に数えない（`ACPT-7`・`CG-2`）。規則 1 の確認の記録に当たらない。名前・キー名・形式の識別子は仮称。基準の spec の pin は `2598f1f`（`origin/main` の `docs/spec`）。

### 置き場と流し方

`crates/it-harness/src/transfer/window.rs`（型・記録）と `trial.rs` の `run_restore_window_trial`（入口）。試験は `crates/it-harness/tests/transfer_restore_window.rs`。

```
cargo test -p fandhe-auth-it-harness --locked --test transfer_restore_window
```

公開の型・既存の形式（`transfer-trial/1`・`transfer-measure/1`・`transfer-restore-loss/1`）は変えない。足すだけである。

### 作りと記録の形式

- 切断点は全発行の後の 1 つに固定する。同じ 1 回の切断点の写しに対し、昇順の復元点の列の各点で `measure_restore_loss` と同じ数え方を呼ぶ。復元点ごとに試行を流し直さない（実の時計で回ごとのばらつきが掃引に混ざらないため）。
- 記録は `fandhe-auth-it-transfer-restore-window/1`。行は `condition:`（`restore_points` を含む）・`condition_machine:`・`run_record:`・`cut:`・`cut_metric:`（未到達の経過）・`window:`（点ごとの M4）・`window_metric:`（失う記録の経過）・`count:`・`worst_run:`（点ごと。`lost` が最大の回、同値は小さい番号、全回 0 なら最小の番号）・`note:`・空の `judgment:`。
- 経過の下限は `切断点の時刻 - a1`、上限は `- a0`。時計が逆行した標本は外し `window_clock_reversed` に数える。

### 合否

不変量だけで決める。`committed = transferred + pending`・`pending = restored + lost`・`lost = lost_acknowledged + lost_unacknowledged`・`lost` は復元点について増えない。遅れの値の大小・件数の多少では決めない。

### 残り（受け持つ段・未決）

| 項目 | 扱い |
| --- | --- |
| 切断の時刻を動かす軸（発行の途中で切る） | 作らない。切断の後の応答が `AckLog` に混ざるため（`TASK-482` 8/8 の記録） |
| PostgreSQL と実の時計で流す掃引 | 未作成（Docker 要）。未検証 |
| 保存先の停止の注入・`SIGTERM`／`SIGKILL`・実際の復元 | `TASK-483` |
| 実際の測定・値・外れ値・負荷の状況 | #1690 |
| 比較表 | #1691 |
| 方式の決定 | #1692（利用者） |

方式・上限の値・推奨・判定は書かない。

## 4/8（#1690）測定の実行と結果

Claude の読み・案で、判定ではない。方式・上限の値・推奨・比較表は書かない（比較表は #1691、方式の決定は #1692 で利用者）。
保存先はメモリの参照実装、復元はモデルの模擬で、結果は `AAUD-11` の確定に数えない（`ACPT-7`・`CG-2`）。規則 1 の確認の記録に当たらない。基準の spec の pin は `2598f1f`、コードの基準は `2c749463`。実行日は 2026-12-20（UTC）。

### 入口と条件

- 入口は `crates/it-harness/tests/transfer_measure_run.rs`（`#[ignore]`。通常の `make test`・CI では流れない）。2 方式を同じ条件で、実の時計（`SystemLagClock`・`SystemWaitClock`）・メモリの転送元で流す。
- 条件は試験の定数で、要件の値でも候補でもない。発行 200 回・転送の間隔 60 件・バッチ 4・復元点 0,50,100,150,200・繰り返し 5 回・`concurrency 1`。共通の条件（発行数・転送の間隔・バッチ・復元点・時計・転送元）は両方式で揃え、30 ms の上限は `wait_limit_ns`（待ち上限）と `max_lag_ns`（遅れ上限）にそれぞれ置いた。方式固有の行（`mode`・`wait_limit_ns`・`poll_interval_ns`・`max_lag_ns`・`await_*`）を除いて、2 方式の `transfer_trial_*` の条件の行は一致する。
- ビルドは `cargo test` 既定の test プロファイル（最適化なし）。機材は 10 CPU の x86_64（`memory_mib`・`virtualization`・`build_profile` は `unknown` のまま）。

### 負荷の状況

他の負荷で値が乱れうる。実行の前後に取った値は次のとおり。

| 実行 | 前後の loadavg（1・5・15 分） | `rustc`・`cargo` | コンテナ |
| --- | --- | --- | --- |
| 1 回目 | 4.07・8.27・10.16（前後で同じ） | 0・0 | 11 |
| 2 回目 | 3.60・8.03・10.06（前後で同じ） | 0・0 | 11 |

別の worktree で他の自動実行が同じ機材を使っていた可能性があり、負荷平均の 5・15 分値は高い。実行自体は 1 秒未満で、ビルドは先に済んでいる。

### 実行の一覧

| # | コマンド | 結果 | 備考 |
| --- | --- | --- | --- |
| 1 | `cargo test -p fandhe-auth-it-harness --locked --test transfer_measure_run -- --ignored --test-threads=1` | 2 件成功（終了コードは出力の取り込みで取り損ね） | 繰り返し 10 回。出力が 1 ファイル約 40 KB で、記録の 30 KB の目安を超えるため、本文は写さず 2 回目へ置き換えた。失敗・外れ値の除外ではない |
| 2 | 同上 | 2 件成功・終了コード 0・約 0.03 秒 | 繰り返し 5 回。本文を下の 4 ファイルに写した |

PostgreSQL と実の時計で時刻つきの複数回流す入口は作っていない（未作成・未検証。`issuance_transfer_modes_pg.rs` の補助を共有する整理が要り、Docker を使うため）。

### 結果の本文（全行を写した。要約・間引き・外れ値の除外なし）

- `docs/records/transfer-measure-4of8-await-lag.md`（`await_before_response`・`transfer-measure/1`）
- `docs/records/transfer-measure-4of8-bounded-lag.md`（`bounded_lag`・`transfer-measure/1`）
- `docs/records/transfer-measure-4of8-await-window.md`（`await_before_response`・`transfer-restore-window/1`）
- `docs/records/transfer-measure-4of8-bounded-window.md`（`bounded_lag`・`transfer-restore-window/1`）

記録の中の `timed_out`・`transfer_error`・`mode_mismatch`・`timing_clock_reversed`・`window_clock_reversed` は全回 0。試験は不変量（`committed = transferred + pending`・`pending = restored + lost`・`lost = lost_acknowledged + lost_unacknowledged`・追いついた後の `pending` は 0・`lost` が復元点について増えない）だけで合否を決め、値の大小では決めない。

### 外れ値の扱い

閾値を作らず除外もしない。各回の p99・max は記録にそのまま並ぶ。最悪の回は記録の `worst_run:` の行（p99 が最大の回、同値は小さい番号）が示す。回ごとに最大値が p99 より大きく外れる行があり、その回も省いていない。

### 制約（再掲）

- 遅れの起点は `a0`〜`a1`（発行の呼び出し全体）の幅を持つ。メモリの発行は DB の処理を含まない。追いついた後の遅れにはハーネスの時間が混ざる。
- 復元は転送元から読み切って写すモデルで、実際の復元ではない。
- 停止の注入・`SIGTERM`／`SIGKILL`・実際の復元は `TASK-483`。並行の発行は測らない。

### 2/8・3/8 の「残り」への対応

上の表は書き換えない。「本番の測定・値・外れ値・負荷の状況（#1690）」の行は本節で扱った（模擬の範囲）。PostgreSQL と実の時計の掃引は未作成・未検証のまま。比較表は #1691、方式の決定は #1692。

## 5/8（#1691）2 案の比較の材料

Claude の読み・案で、判定ではない。方式・上限の値・推奨・判定は書かない（方式の決定は #1692 で利用者。`D-2026-12-19-5` の (3)(d)）。
保存先はメモリの参照実装、復元はモデルの模擬で、結果は `AAUD-11` の確定に数えない（`ACPT-7`・`CG-2`）。規則 1 の確認の記録に当たらない。基準の spec の pin は `2598f1f`、値の基準は 4/8 の記録（コードの基準 `2c749463`）。この段は文書だけを変え、測定はやり直していない。

### 置き場

比較表の本体は `docs/records/transfer-measure-5of8-compare.md`（2 ファイルの合計が 30 KB を超えるため分けた）。条件（M9）の表、観点 V1〜V7 ごとの (i)・(ii) の回ごとの実測、計測の不備（M8）、逆向きの照合、未測定の一覧を持つ。値はすべて 4/8 の 4 つの記録の行から機械的に引き、集計・評価の語・推奨は置いていない。

### 残りへの対応

- 2/8・3/8・4/8 の「残り」の「比較表 #1691」の行は、この節で扱った（模擬の範囲）。上の表は書き換えない。
- 停止の注入・`SIGTERM`／`SIGKILL`・実際の復元（E5 の確かめ）は `TASK-483`。PostgreSQL と実の時計の掃引・並行の発行・最適化ありのビルドは未測定のまま。
- 方式の決定は #1692（利用者）。

## 6/8（#1692）方式の決定（2026-12-22）

6/8〜8/8 の節は `AAUD-11` の確定に数えず、規則 1 の確認の記録に当たらない。上の「方式は書かない」の文は記録した時点のもの。

利用者の決定（選択肢への回答。伺ったのは Claude で、問いと説明の文も Claude が書いた）: **転送の完了を、発行の応答の前に待つ方式（(i)）にする**。原文は #1692 のコメント。

- 根拠にした測定: `docs/records/transfer-measure-5of8-compare.md`（観点は V2・V3。番号は Claude が付けた対応）。発行 200 回を 5 回流し、復元点を動かしたときに失った記録は、(i) が 0 件、(ii) が最大 20 件だった。
- 示した代償: 保存先が遅い・止まっているときは、発行も遅れるか失敗する。
- 限界: メモリの参照実装とモデルの復元での値で、PostgreSQL・保存先の停止・実際の復元では測っていない。`TASK-483` で確かめる。
- 決めていないこと: 待つ時間の上限の値、上限を超えたときの発行の扱いの細部。5/8 までの 30 ms は試験の定数で、候補の値ではない。`TASK-482` から引き継いだ未決（この repo で転送をどこまで作るか、`TASK-480` の未決 (c)）も残る。
- 決定記録（`D-`）は spec にまだ無い。
- `AAUD-11` は検討中のまま（`ACPT-7`）。期待（欠け 0 件）は緩めない。

Claude の読み（決定ではない）: `AAUD-11` の 2026-10-30 追記は、転送の方式と、応答の前に待つかの選択を組込み先が持つとする。この決定は、本体の契約と試験（`TASK-483`）が前提にする方式を決めたものと読み、組込み先の運用の選択を本体が決めたとは読まない。2026-12-03 追記のとおり、受け先の確認の記録までは今の行の要求が有効である（`D-2026-12-03-20` の (4)(c)(i)）。この読みは、利用者に個別には伺っていない。

## 7/8（#1693）`AAUD-11` の更新案

spec は直さず、案だけを置く。文面は ID と差分で書き、本文は写さない。

- 差分 1（持ち越しの解消）: 比べる 2 案のうち (i) を選んだことを、日付つきの追記で足す。比べる文と「決めるのは利用者」の文は残す。
- 差分 2（残る確認）: 停止の注入と実際の復元は `TASK-483` の結果で足す。それまで根拠欄に合格を書かない。
- 差分なし: 前提・操作・期待・優先度・ステータス。RPO の例外は作らない（(ii) を選んでいない）。
- 採否: （利用者が記入する。空欄のまま）

## 8/8（#1694）本実装（`TASK-483`）への引き継ぎ

1. 仕組みは (i) に絞る。出発点の案（Claude の案）は、試験専用の `crates/it-harness/src/transfer/await_response.rs` の `await_before_response`（`docs/records/task-482-audit-transfer.md` の 4/8・5/8）。
2. 確かめること: 発行を繰り返しながら `TASK-480` の停止と失敗の注入、続けて復元を行い、commit された全ての発行の記録が保存先にあり、復元の後も同じであること（欠け 0 件）。`TASK-481` は移管済みで、実際の復元の確かめは `TASK-483` が持つ。
3. 待ちの上限を超えたときに、成功を返さないこと（V6 は両方式とも 0 件で、停止を注入した条件では未測定）。待ちの上限の値は、実装の前に利用者へ伺う。
4. commit した後に転送が失敗したときの再送と、同じ記録を二重に数えないこと。
5. 未測定のまま残るもの: PostgreSQL と実の時計での測定、並行の発行、最適化ありのビルド。
6. `AAUD-11` が検討中のままであることの利用者の確認は、#1692 の選択の説明では個別に伺っていない。
