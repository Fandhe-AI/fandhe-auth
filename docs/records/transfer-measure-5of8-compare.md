# TASK-29 5/8 2 案の比較の材料（実測の記録から引いた表）

Claude の読み・案で、判定ではない。方式・上限の値・推奨・判定は書かない（方式は #1692 で利用者が決める。`D-2026-12-19-5` の (3)(d)）。RPO 0（`D-2026-10-16-18` の (4)(iii)）を緩める判断もしない。
保存先はメモリの参照実装、復元はモデルの模擬で、結果は `AAUD-11` の確定に数えない（`ACPT-7`・`CG-2`）。規則 1 の確認の記録に当たらない。組込み先の名前・ID・値は書かない。
基準の spec の pin は `2598f1f`。値の基準は 4/8 の記録（コードの基準 `2c749463`、PR #7199。繰り返し 5 回の 2 回目の実行）。索引・前提・未測定の一覧は `docs/records/task-29-transfer-measure.md` の 5/8 の節。

## 読み方

- 表の値はすべて 4 つの記録（`transfer-measure-4of8-{await,bounded}-{lag,window}.md`）の行から機械的に引いた。平均・比・差・回をまたぐ集計は作らず、回ごとの値を並べた。`none` は `none` のまま（0 に置き換えない）。
- (i) は `await_before_response`、(ii) は `bounded_lag`。観点 V1〜V7・期待 E1〜E5 のラベルは `task-29-transfer-measure.md` の 1/8 の節にある。
- 分布のセルは `n/p50_ns/p99_ns/max_ns`。切断点の遅れの `n` は (i) が 200、(ii) が 180。
- `*-lag.md`（遅れ）と `*-window.md`（復元の窓）は別々の実行で、同じ回番号を対にして読まない。
- V2・V3 は `*-window.md` の `window:` から引く。`*-lag.md` の `transfer_restore_loss_*` は復元点が 200 に固定されているため使わない。
- 1 回目の実行（繰り返し 10 回。本文を写していない）の値は使わない。

## 条件（M9。記録の `condition:` の行）

| 項目 | (i) | (ii) |
| --- | --- | --- |
| `transfer_trial_source`・`transfer_trial_clock` | memory・system | 同左 |
| `transfer_trial_issuances`・`transfer_trial_transfer_every`・`transfer_trial_batch_limit` | 200・60・4 | 同左 |
| `transfer_trial_restore_point`・`restore_points`（window） | 200・0,50,100,150,200 | 同左 |
| `repetitions`・`concurrency`・`sink`・`restore` | 5・1・memory_reference・model | 同左 |
| `cut`（window） | after_all_issuances | 同左 |
| `transfer_trial_mode` | await_before_response | bounded_lag |
| `transfer_trial_wait_limit_ns`・`transfer_trial_poll_interval_ns` | 30000000・10000000 | none・none |
| `transfer_trial_max_lag_ns` | none | 30000000 |
| `transfer_trial_await_batch_limit`・`transfer_trial_await_max_batches_per_attempt` | 4・4 | none・none |
| `condition_machine` | `cpu_count` 10・`arch` x86_64・`os_family` unix。`memory_mib`・`virtualization`・`build_profile` は `unknown` | 同左 |

- (ii) の切断点で未到達が 20 件なのは、条件（発行 200 回・転送の間隔 60 件・切断点は全発行の後の 1 つ）から算術で決まる値で、要件の値ではない（Claude の読み）。
- 30000000 ns の上限は試験の定数で、候補の値ではない。ビルドは最適化なしの test プロファイル。

## 比較表

判定の欄は置かない。出典は各表の見出しの行の種類と、上の「読み方」の 4 ファイル。

### V1 欠けの有無（E1）。出典 `*-lag.md` の `trial:`。セルは committed/transferred/pending

| 方式（`after_catch_up_transfer_lag_*`） | 回 1 | 回 2 | 回 3 | 回 4 | 回 5 |
| --- | --- | --- | --- | --- | --- |
| (i) await | 200/200/0 | 200/200/0 | 200/200/0 | 200/200/0 | 200/200/0 |
| (ii) bounded | 200/200/0 | 200/200/0 | 200/200/0 | 200/200/0 | 200/200/0 |

### V2・V3 復元点ごとの結果（E2・E3・E4）。出典 `*-window.md` の `window:`。セルは restored/lost/lost_acknowledged/lost_unacknowledged/sink_only

| 方式・復元点 | 回 1 | 回 2 | 回 3 | 回 4 | 回 5 |
| --- | --- | --- | --- | --- | --- |
| (i) await・0 | 0/0/0/0/200 | 0/0/0/0/200 | 0/0/0/0/200 | 0/0/0/0/200 | 0/0/0/0/200 |
| (i) await・50 | 0/0/0/0/150 | 0/0/0/0/150 | 0/0/0/0/150 | 0/0/0/0/150 | 0/0/0/0/150 |
| (i) await・100 | 0/0/0/0/100 | 0/0/0/0/100 | 0/0/0/0/100 | 0/0/0/0/100 | 0/0/0/0/100 |
| (i) await・150 | 0/0/0/0/50 | 0/0/0/0/50 | 0/0/0/0/50 | 0/0/0/0/50 | 0/0/0/0/50 |
| (i) await・200 | 0/0/0/0/0 | 0/0/0/0/0 | 0/0/0/0/0 | 0/0/0/0/0 | 0/0/0/0/0 |
| (ii) bounded・0 | 0/20/20/0/180 | 0/20/20/0/180 | 0/20/20/0/180 | 0/20/20/0/180 | 0/20/20/0/180 |
| (ii) bounded・50 | 0/20/20/0/130 | 0/20/20/0/130 | 0/20/20/0/130 | 0/20/20/0/130 | 0/20/20/0/130 |
| (ii) bounded・100 | 0/20/20/0/80 | 0/20/20/0/80 | 0/20/20/0/80 | 0/20/20/0/80 | 0/20/20/0/80 |
| (ii) bounded・150 | 0/20/20/0/30 | 0/20/20/0/30 | 0/20/20/0/30 | 0/20/20/0/30 | 0/20/20/0/30 |
| (ii) bounded・200 | 20/0/0/0/0 | 20/0/0/0/0 | 20/0/0/0/0 | 20/0/0/0/0 | 20/0/0/0/0 |

### `window:` の `worst_run:`（by=lost。復元点ごと）
- (i) await: restore_point=0 run=1; restore_point=50 run=1; restore_point=100 run=1; restore_point=150 run=1; restore_point=200 run=1; 
- (ii) bounded: restore_point=0 run=1; restore_point=50 run=1; restore_point=100 run=1; restore_point=150 run=1; restore_point=200 run=1; 

### V4 遅れの分布（E3）切断点。出典 `*-lag.md` の `metric:`。セルは n/p50_ns/p99_ns/max_ns

| 方式・行 | 回 1 | 回 2 | 回 3 | 回 4 | 回 5 |
| --- | --- | --- | --- | --- | --- |
| (i) await・lag_lower_at_cut | 200/1734/3844/22109 | 200/1701/2532/5646 | 200/1710/2589/2740 | 200/1720/2880/6423 | 200/1709/2571/2732 |
| (i) await・lag_upper_at_cut | 200/1856/4182/22220 | 200/1845/2652/5769 | 200/1828/2702/2863 | 200/1851/2996/6535 | 200/1825/2830/3128 |
| (ii) bounded・lag_lower_at_cut | 180/102783/131293/133072 | 180/105022/120480/121395 | 180/53016/71024/71824 | 180/52594/69923/70691 | 180/53660/71696/72485 |
| (ii) bounded・lag_upper_at_cut | 180/103118/131633/133392 | 180/105428/120816/121731 | 180/53198/71143/71978 | 180/52716/70043/70815 | 180/53800/71819/72622 |

切断点の上限の超過件数（`trial:` の `at_cut_transfer_lag_over_limit`・`at_cut_transfer_lag_pending_over_limit`。`none` は上限なし）

| 方式・行 | 回 1 | 回 2 | 回 3 | 回 4 | 回 5 |
| --- | --- | --- | --- | --- | --- |
| (i) await・at_cut_transfer_lag_over_limit | none | none | none | none | none |
| (i) await・at_cut_transfer_lag_pending_over_limit | none | none | none | none | none |
| (ii) bounded・at_cut_transfer_lag_over_limit | 0 | 0 | 0 | 0 | 0 |
| (ii) bounded・at_cut_transfer_lag_pending_over_limit | 0 | 0 | 0 | 0 | 0 |

`worst_run:`（`*-lag.md`。by=p99_ns）
- (i) await: lag_lower_at_cut 回1; lag_upper_at_cut 回1; lag_lower_after_catch_up 回1; lag_upper_after_catch_up 回1; response_lower 回1; response_upper 回1; respond_call 回1; 
- (ii) bounded: lag_lower_at_cut 回1; lag_upper_at_cut 回1; lag_lower_after_catch_up 回1; lag_upper_after_catch_up 回1; response_lower 回1; response_upper 回1; respond_call 回2; 

追いついた後の分布（`lag_lower_after_catch_up`・`lag_upper_after_catch_up`。ハーネスの時間が混ざる。主な値にしない）

| 方式・行 | 回 1 | 回 2 | 回 3 | 回 4 | 回 5 |
| --- | --- | --- | --- | --- | --- |
| (i) await・lag_lower_after_catch_up | 200/1734/3844/22109 | 200/1701/2532/5646 | 200/1710/2589/2740 | 200/1720/2880/6423 | 200/1709/2571/2732 |
| (i) await・lag_upper_after_catch_up | 200/1856/4182/22220 | 200/1845/2652/5769 | 200/1828/2702/2863 | 200/1851/2996/6535 | 200/1825/2830/3128 |
| (ii) bounded・lag_lower_after_catch_up | 200/105550/457803/459327 | 200/106055/376803/378278 | 200/54611/277007/278462 | 200/54068/269599/271075 | 200/54773/285335/286827 |
| (ii) bounded・lag_upper_after_catch_up | 200/106115/458139/459657 | 200/106357/377170/378684 | 200/54743/277132/278583 | 200/54205/269733/271212 | 200/55098/285465/286947 |

切断点での未到達の経過（`*-window.md` の `cut_metric:`。`n=0` の行は他の項が `none`）

| 方式・行 | 回 1 | 回 2 | 回 3 | 回 4 | 回 5 |
| --- | --- | --- | --- | --- | --- |
| (i) await・pending_age_lower | 0/none/none/none | 0/none/none/none | 0/none/none/none | 0/none/none/none | 0/none/none/none |
| (i) await・pending_age_upper | 0/none/none/none | 0/none/none/none | 0/none/none/none | 0/none/none/none | 0/none/none/none |
| (ii) bounded・pending_age_lower | 20/64732/72599/72599 | 20/51338/58449/58449 | 20/52087/59178/59178 | 20/53750/60731/60731 | 20/53265/60307/60307 |
| (ii) bounded・pending_age_upper | 20/64870/72931/72931 | 20/51460/58597/58597 | 20/52207/59352/59352 | 20/53877/60887/60887 | 20/53389/60534/60534 |

切断点の件数（`cut:`。セルは committed/transferred/pending）

| 方式 | 回 1 | 回 2 | 回 3 | 回 4 | 回 5 |
| --- | --- | --- | --- | --- | --- |
| (i) await | 200/200/0 | 200/200/0 | 200/200/0 | 200/200/0 | 200/200/0 |
| (ii) bounded | 200/180/20 | 200/180/20 | 200/180/20 | 200/180/20 | 200/180/20 |

### V5 失う記録の経過（E4）。出典 `*-window.md` の `window_metric:`。セルは n/p50_ns/p99_ns/max_ns

| 方式・行・復元点 | 回 1 | 回 2 | 回 3 | 回 4 | 回 5 |
| --- | --- | --- | --- | --- | --- |
| (i) await・lost_age_lower・0 | 0/none/none/none | 0/none/none/none | 0/none/none/none | 0/none/none/none | 0/none/none/none |
| (i) await・lost_age_lower・50 | 0/none/none/none | 0/none/none/none | 0/none/none/none | 0/none/none/none | 0/none/none/none |
| (i) await・lost_age_lower・100 | 0/none/none/none | 0/none/none/none | 0/none/none/none | 0/none/none/none | 0/none/none/none |
| (i) await・lost_age_lower・150 | 0/none/none/none | 0/none/none/none | 0/none/none/none | 0/none/none/none | 0/none/none/none |
| (i) await・lost_age_lower・200 | 0/none/none/none | 0/none/none/none | 0/none/none/none | 0/none/none/none | 0/none/none/none |
| (i) await・lost_age_upper・0 | 0/none/none/none | 0/none/none/none | 0/none/none/none | 0/none/none/none | 0/none/none/none |
| (i) await・lost_age_upper・50 | 0/none/none/none | 0/none/none/none | 0/none/none/none | 0/none/none/none | 0/none/none/none |
| (i) await・lost_age_upper・100 | 0/none/none/none | 0/none/none/none | 0/none/none/none | 0/none/none/none | 0/none/none/none |
| (i) await・lost_age_upper・150 | 0/none/none/none | 0/none/none/none | 0/none/none/none | 0/none/none/none | 0/none/none/none |
| (i) await・lost_age_upper・200 | 0/none/none/none | 0/none/none/none | 0/none/none/none | 0/none/none/none | 0/none/none/none |
| (ii) bounded・lost_age_lower・0 | 20/64732/72599/72599 | 20/51338/58449/58449 | 20/52087/59178/59178 | 20/53750/60731/60731 | 20/53265/60307/60307 |
| (ii) bounded・lost_age_lower・50 | 20/64732/72599/72599 | 20/51338/58449/58449 | 20/52087/59178/59178 | 20/53750/60731/60731 | 20/53265/60307/60307 |
| (ii) bounded・lost_age_lower・100 | 20/64732/72599/72599 | 20/51338/58449/58449 | 20/52087/59178/59178 | 20/53750/60731/60731 | 20/53265/60307/60307 |
| (ii) bounded・lost_age_lower・150 | 20/64732/72599/72599 | 20/51338/58449/58449 | 20/52087/59178/59178 | 20/53750/60731/60731 | 20/53265/60307/60307 |
| (ii) bounded・lost_age_lower・200 | 0/none/none/none | 0/none/none/none | 0/none/none/none | 0/none/none/none | 0/none/none/none |
| (ii) bounded・lost_age_upper・0 | 20/64870/72931/72931 | 20/51460/58597/58597 | 20/52207/59352/59352 | 20/53877/60887/60887 | 20/53389/60534/60534 |
| (ii) bounded・lost_age_upper・50 | 20/64870/72931/72931 | 20/51460/58597/58597 | 20/52207/59352/59352 | 20/53877/60887/60887 | 20/53389/60534/60534 |
| (ii) bounded・lost_age_upper・100 | 20/64870/72931/72931 | 20/51460/58597/58597 | 20/52207/59352/59352 | 20/53877/60887/60887 | 20/53389/60534/60534 |
| (ii) bounded・lost_age_upper・150 | 20/64870/72931/72931 | 20/51460/58597/58597 | 20/52207/59352/59352 | 20/53877/60887/60887 | 20/53389/60534/60534 |
| (ii) bounded・lost_age_upper・200 | 0/none/none/none | 0/none/none/none | 0/none/none/none | 0/none/none/none | 0/none/none/none |

### V6 成功を返さない発行（E5）。出典 `*-lag.md` の `trial:`・`count:`

| 方式・行 | 回 1 | 回 2 | 回 3 | 回 4 | 回 5 |
| --- | --- | --- | --- | --- | --- |
| (i) await・transfer_trial_not_acknowledged | 0 | 0 | 0 | 0 | 0 |
| (i) await・timed_out | 0 | 0 | 0 | 0 | 0 |
| (i) await・transfer_error | 0 | 0 | 0 | 0 | 0 |
| (i) await・mode_mismatch | 0 | 0 | 0 | 0 | 0 |
| (ii) bounded・transfer_trial_not_acknowledged | 0 | 0 | 0 | 0 | 0 |
| (ii) bounded・timed_out | 0 | 0 | 0 | 0 | 0 |
| (ii) bounded・transfer_error | 0 | 0 | 0 | 0 | 0 |
| (ii) bounded・mode_mismatch | 0 | 0 | 0 | 0 | 0 |

### V7 応答までの時間（補助）。出典 `*-lag.md` の `metric:`。セルは n/p50_ns/p99_ns/max_ns

| 方式・行 | 回 1 | 回 2 | 回 3 | 回 4 | 回 5 |
| --- | --- | --- | --- | --- | --- |
| (i) await・response_lower | 200/2996/6108/24102 | 200/2955/4796/6782 | 200/2979/4649/5128 | 200/2963/5226/8326 | 200/2954/5022/45087 |
| (i) await・response_upper | 200/3197/6245/24213 | 200/3100/4918/6905 | 200/3095/4762/5251 | 200/3094/5342/8438 | 200/3067/5137/45202 |
| (i) await・respond_call | 200/2801/5868/23908 | 200/2759/4603/6593 | 200/2755/4423/4934 | 200/2768/4904/5370 | 200/2762/4826/44872 |
| (ii) bounded・response_lower | 200/738/1543/1881 | 200/760/1223/1367 | 200/382/638/669 | 200/377/631/641 | 200/384/631/645 |
| (ii) bounded・response_upper | 200/1089/2039/6416 | 200/1104/1662/1942 | 200/522/790/1590 | 200/517/782/809 | 200/525/779/797 |
| (ii) bounded・respond_call | 200/61/80/196 | 200/61/84/136 | 200/36/49/150 | 200/35/55/62 | 200/35/48/66 |

`worst_run:`（by=p99_ns）は上の V4 の `worst_run:` の行に、`response_*`・`respond_call` も含めて並ぶ。

### 計測の不備（M8）。記録の値のまま

| 方式・行 | 回 1 | 回 2 | 回 3 | 回 4 | 回 5 |
| --- | --- | --- | --- | --- | --- |
| (i) await・at_cut_transfer_lag_unmatched_arrivals | 0 | 0 | 0 | 0 | 0 |
| (i) await・at_cut_transfer_lag_clock_reversed | 0 | 0 | 0 | 0 | 0 |
| (i) await・after_catch_up_transfer_lag_unmatched_arrivals | 0 | 0 | 0 | 0 | 0 |
| (i) await・after_catch_up_transfer_lag_clock_reversed | 0 | 0 | 0 | 0 | 0 |
| (i) await・transfer_restore_loss_unmatched_acknowledgements | 0 | 0 | 0 | 0 | 0 |
| (i) await・timing_clock_reversed | 0 | 0 | 0 | 0 | 0 |
| (i) await・window_clock_reversed | 0 | 0 | 0 | 0 | 0 |
| (ii) bounded・at_cut_transfer_lag_unmatched_arrivals | 0 | 0 | 0 | 0 | 0 |
| (ii) bounded・at_cut_transfer_lag_clock_reversed | 0 | 0 | 0 | 0 | 0 |
| (ii) bounded・after_catch_up_transfer_lag_unmatched_arrivals | 0 | 0 | 0 | 0 | 0 |
| (ii) bounded・after_catch_up_transfer_lag_clock_reversed | 0 | 0 | 0 | 0 | 0 |
| (ii) bounded・transfer_restore_loss_unmatched_acknowledgements | 0 | 0 | 0 | 0 | 0 |
| (ii) bounded・timing_clock_reversed | 0 | 0 | 0 | 0 | 0 |
| (ii) bounded・window_clock_reversed | 0 | 0 | 0 | 0 | 0 |

## 回ごとの値（均していない）

- 記録の回ごとの値をそのまま並べた。上の表で、(ii) の `lag_lower_at_cut` の p50_ns は回 1・2 が 102783・105022、回 3〜5 が 53016・52594・53660 と並ぶ。(i) の `response_lower` の max_ns は回 1 が 24102、回 5 が 45087 と並ぶ。原因は推測しない。
- 4/8 の「負荷の状況」の節のとおり、他の負荷で値が乱れうる（実行の前後の loadavg の 5・15 分値は高かった）。

## 逆向きの照合（1/8 と同じ形）

E1 は V1、E2 は V2、E3 は V2・V3・V4、E4 は V3・V5、E5 は V6 が持つ。期待に観点が無い行は 0 件。V7 は期待に無い補助（要求ではない）。

## 未測定の項目（0 で埋めない。推測値は置かない）

| 項目 | 扱い |
| --- | --- |
| 実物の追記専用の保存先 | 未測定（メモリの参照実装のみ） |
| 実際の復元 | 未測定（復元はモデルの模擬） |
| 保存先の停止・失敗の注入・`SIGTERM`／`SIGKILL`（V6 の E5 の確かめ） | 未測定。`TASK-483`。V6 の 0 件は、停止を注入していない条件での値 |
| PostgreSQL と実の時計で、時刻つきで複数回流す測定 | 未測定（入口を作っていない。未検証） |
| 並行の発行（`concurrency` が 1 を超える場合） | 未測定 |
| 最適化ありのビルド | 未測定 |
| `memory_mib`・`virtualization`・`build_profile` | `unknown` |
| 切断の時刻を動かす軸 | 作らない（3/8 の記録） |

方式・上限の値・推奨・判定は書かない。方式の決定は #1692（利用者）。
