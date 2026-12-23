# TASK-554 インスタンスと DB の時計の差の記録

`TASK-554`（親 Issue #652）の段ごとの記録。対象の行は `AVLB-31`（検討中）。行のステータスは変えない（`ACPT-7`）。
この記録は、行を満たしたことも、警報が運用担当に届くことも示さない。

基準の spec は、この repo の pin `503b0ee`。`D-2026-12-22-9`・`D-2026-12-22-10` は pin より後の決定で、ID で引く。
作業の時点で `docs/spec` は取得しておらず、行と決定の原文は確かめていない（下の行と決定の要約は実装の計画の読み）。
この repo の側の索引は `task-17-decision.md`。

## 1/6 差の測定と記録の型（#653）

### 行と決定の食い違い（人が決める）

- 計画の読みでは、`AVLB-31` の行（`A-2026-10-31-3` の追記）は、時計の差の測定と警報を組込み先の担当とし、本体は差を結果として返さない。
- 一方、`TASK-554` の内容は差の記録を含み、警報の条件の判定・知らせる口・試験はこの repo で作ると決まっている（`task-17-decision.md`）。
- 扱い（Claude の案で、決定ではない）: 差を返す公開 API を作らず、全て `pub(crate)` にする。
  DB の時刻の読み取りと周期の実行は、組込み先が実装して呼ぶ形にする。

### 作ったもの

`crates/core/src/clock_offset.rs`（名前は全て仮称）。

- `DbTimeSource`: DB の読み取り時点の時刻（UTC ミリ秒。`AUDB-36`）を返す口。トランザクションの開始時刻は返さない。
- `ClockOffset`: 「インスタンス − DB」の差。読み取りの前後の時計から得た幅（`min_ms`〜`max_ms`）か、不明と理由。
- `ClockOffsetRecord`: インスタンス ID・連番・測定の時刻・差。`Debug` は差と時刻を出さない。
- `ClockOffsetRecorder`: `sample` を 1 回呼ぶと 1 件記録する。持つのは最新の 1 件。周期は組込み先が持つ。

契約:

- 読めないときは不明の 1 件を記録し、0 や前回の値にしない。
- 読み取りの後のインスタンスの時刻が前より小さいときと、差が `i64` に収まらない場合も不明にする。
  読み取りの経過時間より小さい巻き戻りは後の時刻が前を下回らないため検出せず、`Known` として記録する。
- 同時に動く測定は 1 つ。途中で落とした測定は、記録も連番も変えない。
- 測った差で認証・期限の判定を補正しない。

### 試験と受け入れ条件の対応

試験は `crates/core/src/clock_offset/tests.rs`。時刻は手で進める偽物で、数値は試験の値（要件の値ではない）。

| 観点 | 試験 |
| --- | --- |
| 各インスタンスで呼ぶたびに記録される（受け入れ条件） | `avlb31_each_instance_records_its_offset_on_every_call` |
| 進み・遅れの符号 | `avlb31_offset_sign_is_instance_minus_db` |
| 往復の待ちの分だけ幅が開く | `avlb31_round_trip_widens_the_range_around_the_true_offset` |
| ずれの変化 | `avlb31_changed_skew_appears_in_the_next_record` |
| DB の失敗・期限切れ | `avlb31_db_failure_is_recorded_as_unknown` |
| 時計の逆行・あふれ | `avlb31_broken_clock_values_are_unknown` |
| 同時実行 | `avlb31_overlapping_call_does_nothing` |
| 取り消し | `avlb31_dropped_call_records_nothing_and_releases_the_flag` |
| 連番の終わり | `avlb31_sequence_is_never_reused` |
| `Debug` に値が出ない | `avlb31_debug_output_has_no_offset_or_time` |
| future が `Send` | `avlb31_sample_future_is_send` |

`cargo test -p fandhe-auth-core --lib --locked clock_offset` は 11 件が合格した。

検出力の確かめ（手元で一時的に変えて戻した。変更はコミットしていない）:

- DB の失敗を差 0 として記録する変更で、1 件が落ちた（`avlb31_db_failure_is_recorded_as_unknown`）。
- 読み取りの後の時計を使わず、前の値だけを使う変更で、2 件が落ちた（往復の幅と、時計の逆行・あふれの試験）。

### 限界

- 型と口は全て `pub(crate)` のため、公開の可否が決まるまで組込み先からは実装も呼び出しもできない。
  この記録の「組込み先が実装して呼ぶ」は、公開した場合の形である。
- 本番の呼び手は無い。受け入れ条件の「定期的に」は、組込み先が周期で呼ぶ形で、この repo に周期の実行は無い。
- 実物の DB の時刻では確かめていない（未検証）。合格は偽物を使った単体試験だけ。

### 未決（人が決める）

1. 上の食い違いの扱い（置き場、公開するか、組込み先に差を見せるか）。
2. 周期の値と、設定の項目にするか。
3. 記録の保存先と期間。
4. 差を幅で持つ形でよいか。
5. インスタンス ID を `status_observer` と同じ型で受ける形でよいか。
6. 観測のために DB の時計を受け取る口について、`.claude/rules/db-layer.md` の時刻の決まり（`AUDB-16`・`AUDB-36`）の例外を記録する必要があるか。

### 2/6 への申し送り

- 幅が閾値をまたぐときと、不明のときの扱いを決める。不明を「差なし」と読まない。
- 連番が尽きると最新の記録は古いまま残るので、`measured_at_ms` で古さを見る。

### 残り（組込み先の作業）

DB の時刻の口の実装、周期の実行、記録の保存、警報の道具への接続、運用担当に届くことの確かめ。

## 2/6 閾値の判定（#654）

原文の確認は実装の計画の段の記述（`AVLB-31`・`CLM-20`・`D-2026-10-17-19` の (2)(3)・`D-2026-12-08-3` の (3)(e)(h)）による。
実装の段では `docs/spec` を読んでおらず、確かめ直していない。両方の行は検討中で、ステータスは変えない。

### 作ったもの

`crates/core/src/clock_offset/threshold.rs` の `judge`（名前は全て仮称。`pub(crate)`。I/O と状態を持たない）。
T_skew の初期値は 5 秒で、閾値はその半分（初期値では 2,500 ms）。超えたら警報の対象。
T_skew は検査済みの型 `TSkew`（仮称）を引数で受ける。受け付けるのは 1 ms から初期値の 5,000 ms までで、初期値より緩い値と 0 以下の値は拒否する（締める側だけ）。
締める側の口は、`CLM-20` の行の 2026-12-09 の追記（`D-2026-12-09-2` の (3)(V-02) の (2)。向きの記録）による。この口は PR のレビュー指摘を受けて足した。
この追記は、手元の spec の写し（版は確かめていない）の行を読んだ。下限に 1 ms より大きい値は置かない（spec に値が無い）。
差は整数のミリ秒なので、奇数の T_skew の半分の切り捨ては判定の結果を変えない。

| 入力 | 結果 |
| --- | --- |
| 幅の全体が閾値の外 | `Alert(Exceeded)` |
| 幅の全体が閾値の内（ちょうど 2,500 ms を含む） | `Within` |
| 幅が閾値をまたぐ | `Alert(MayExceed)` |
| 不明のうち `OutOfRange` | `Alert(MayExceed)` |
| ほかの不明（DB の失敗・期限切れ・時計の逆行） | `Unknown(理由)` |

受け入れ条件は「差が T_skew の半分を超えると警報が出る(CLM-20)」。この段では判定が警報を返すところまでと読む。
残り: 警報を出す（知らせる口）は 3/6（#655）で、この段では満たしていない。

次は Claude の案で、決定ではない: またぐ幅と `OutOfRange` を警報に含める、不明を別の結果にする、T_skew の定数をこの module に置く。

### 試験と観点の対応

単体は `clock_offset/threshold/tests.rs`、記録器とつなぐ試験は `clock_offset/tests.rs`。

| 観点 | 試験 |
| --- | --- |
| 閾値は T_skew の半分 | `avlb31_threshold_is_half_of_t_skew` |
| 緩める値と 0 以下の拒否 | `clm20_t_skew_rejects_looser_and_non_positive_values` |
| 締めた値で閾値が下がる（境界・奇数） | `avlb31_tightened_t_skew_moves_the_threshold`・`avlb31_tightened_t_skew_alerts_the_recorded_skew` |
| ちょうど半分は超えていない | `avlb31_exactly_half_is_within` |
| 進み・遅れの両方の超過 | `avlb31_over_half_alerts_for_both_signs` |
| 閾値をまたぐ幅 | `avlb31_range_across_the_threshold_may_exceed`・`avlb31_round_trip_across_the_threshold_may_exceed` |
| `i64` の端と `OutOfRange` | `avlb31_extreme_values_do_not_overflow`・`avlb31_out_of_range_alerts` |
| 不明を差なしにしない | `avlb31_unknown_is_neither_within_nor_alert`・`avlb31_db_failure_is_not_judged_within` |
| `Debug` に値が出ない | `avlb31_judgment_debug_has_no_value` |
| 超えた側のインスタンスだけが警報（受け入れ条件） | `avlb31_only_the_instance_over_half_of_t_skew_alerts` |
| ずれの変化に判定が追随する | `avlb31_judgment_follows_the_recorded_skew` |

### 検証

- `cargo test -p fandhe-auth-core --lib --locked clock_offset`: 23 件合格。
- `make lint`・`make build`・`make test`・`make check`: 終了コード 0。
- 検出力: 次の一時的な変更ではいずれも試験が失敗し、戻した。`>` を `>=` にする（3 件）、`max < -閾値` の側を消す（2 件）、
  またぐ幅を `Within` にする（3 件）、不明を `Within` にする（2 件）。
- `TSkew` を足した指摘の修正の後: `cargo test -p fandhe-auth-core --locked`（失敗 0）・`make lint`・`make build` が終了コード 0。
  `make check` は一括では時間切れで、内訳の走査を分けて実行して通ることを確かめた。全 workspace の `make test` は時間切れで完了しておらず未検証。
  上の 23 件は修正前の件数で、検出力の確かめは流し直していない。
- セキュリティの確認は実装した agent の自己確認だけで、`security-auditor` の監査と人のレビューは受けていない。

### 限界

- 本番の呼び手は無い。実物の DB の時刻では未検証で、合格は偽物を使った単体試験だけ。
- DB の応答が遅いと幅が広がり、誤警報があり得る。
- 不明が続く間は超過を検出できない。

### 未決（人が決める）

1. T_skew の定数の最終の置き場（`CLM-20` の予定の置き場は任意の別 crate）。
2. 組込み先の設定（`AuthConfig`。仮称）から `TSkew` への受け渡しと関係式の検査。関係式の検査は `TASK-726` が受け持つと読む（`D-2026-12-09-2` の (3)(V-02)。記録者の当てはめ）。受け渡しの受け持ちは未定。型と口は crate 内なので、組込み先はまだ値を設定できない。
3. またぐ幅と `OutOfRange` を警報に含めるか。

### 3/6 への申し送り

- `Unknown` をどう知らせるか、同じ状態が続くときの重複をどう扱うかを決める。
- `latest()` の古さは `measured_at_ms` で見る。`SequenceExhausted` の扱いも決める。古さの上限は推測で置かない。

## 3/6 知らせる口（#655）

範囲は #652 の注（2026-12-22 の利用者の決定）と `task-17-decision.md` による。作るのは条件の判定・知らせる口・試験までで、
具体の道具への接続は作らない。行の原文（`AVLB-31`・`CLM-20`・`HOST-23`）は実装の段では確かめていない。ステータスは変えない。

### 作ったもの

`crates/core/src/clock_offset/alert.rs`（名前は全て仮称。`pub(crate)`）。

- `ClockNoticePort`: 知らせを受ける口。実装は組込み先で、渡せなかったら `Err` を返し、期限を持つ。既定の実装は無い。
- `ClockNotice`: インスタンス ID と、次のどれか。差・閾値・時刻の値と文字列を持たない。

| 種別 | 意味 | 持つもの |
| --- | --- | --- |
| `Alert` | 超過、または超過の可能性 | 連番と `AlertReason` |
| `Unmeasured` | 差が不明で、超過の有無を言えない | 連番と `UnknownReason` |
| `SequenceExhausted` | 連番が尽きて記録できない | インスタンス ID だけ |

- `ClockOffsetAlerter::check`: 測定・判定・知らせを 1 回で行う。結果は `Skipped`・`Within`・`Reported`（知らせと `delivery`）。

2/6 の申し送りへの扱い（Claude の案で、決定ではない）:

- 不明は警報と別の種別で必ず知らせ、`Within` に畳まない。
- 重複は抑えず、`Within` でない測定のたびに知らせる。受け手は（インスタンス ID・連番）で重複を除き、順を並べる。
- 知らせの失敗は `delivery` で呼び手に返す。待ち行列と再送は持たない。
- `check` は `latest()` を使わず、その回の記録だけを判定する。古さの上限の値は置かない。
- `SequenceExhausted` は毎回知らせ、古い記録を判定し直さない。

### 運用担当へ届く経路（下書き・未検証）

| 段 | 内容 | 担当 | この repo の状態 |
| --- | --- | --- | --- |
| 1 | タイマーが周期で `check` を呼ぶ（周期は未決） | 組込み先 | 無い |
| 2 | 測定・記録・判定 | 本体 | 作成済み（`pub(crate)`） |
| 3 | `ClockNoticePort` へ知らせる | 口は本体、実装は組込み先 | 口だけ作成済み |
| 4 | 口の実装が運用の監視へ渡す | 組込み先 | 未作成 |
| 5 | 監視の警報の経路から運用担当（人）へ届く | 組込み先 | 未作成・未検証 |

- インスタンス ID は不透明な値で、実際のインスタンスを引く手段は組込み先が持つ。
- 具体の道具への接続は、配備先と監視の道具の決定（`task-17-decision.md`）の後に組込み先が行い、この repo では作らない。
- 題名の「接続」のうち、できたのは口と経路の下書きまで。警報が運用担当に届くことは示していない。

### 試験と観点の対応

試験は `clock_offset/tests/alert.rs`。名前の接頭辞 `avlb31_`・`clm20_` は省く。

| 観点 | 試験 |
| --- | --- |
| 超えたインスタンスだけ知らせる | `only_the_instance_over_the_threshold_is_notified` |
| ちょうど半分は知らせない | `exactly_half_is_not_notified` |
| 進み・遅れの両方 | `both_directions_are_notified` |
| 閾値をまたぐ幅 | `range_across_the_threshold_is_notified_as_may_exceed` |
| 締めた T_skew | `tightened_t_skew_notifies_a_smaller_skew` |
| 不明を理由つきで知らせる | `unmeasured_offset_is_notified_with_its_reason` |
| 続く超過は毎回、戻れば知らせない | `continuing_state_is_notified_every_time_and_recovery_is_silent` |
| 知らせの失敗と次の回 | `failed_notice_is_returned_and_the_next_check_notifies_again` |
| 応答しない口でも測定は続く | `unresponsive_port_does_not_stop_the_next_measurement` |
| 知らせの途中の取り消し | `dropped_check_during_notice_keeps_the_record` |
| 測定の実行中は知らせない | `overlapping_check_is_skipped_without_notice` |
| 連番の終わり | `exhausted_sequence_is_notified_without_judging_the_old_record` |
| `Debug` に値が出ない・future が `Send` | `notice_debug_has_no_offset_or_time`・`check_future_is_send` |

### 検証

- `cargo test -p fandhe-auth-core --lib --locked clock_offset`: 40 件合格。
- `cargo test -p fandhe-auth-core --locked`（3,023 件、失敗 0）・`make lint`・`make build`・`make test`（5,208 件、失敗 0）: 終了コード 0。
- `make check`: 終了コード 0。
- 検出力（一時的に変えて戻した）: 不明を知らせない（1 件失敗）、口の `Err` を `Ok` にする（1 件）、`Within` でも知らせる（4 件）、
  `SequenceExhausted` で `latest()` を判定する（1 件）。
- セキュリティの確認は実装した agent の自己確認だけで、`security-auditor` の監査と人のレビューは受けていない。

### 限界

- 本番の呼び手は無く、口の実装も無い。合格は偽物を使った単体試験だけ。
- 知らせに失敗した直後に差が戻ると、その警報は `delivery` の失敗としてだけ残る。
- DB の読み取りが応答しない間は `Skipped` が続き、知らせは出ない（期限は組込み先が持つ）。
- `check` が呼ばれないことは本体から検出できない。組込み先が知らせの途絶とは別に見る。

### 未決（人が決める）

1. 専用の口にするか、`AuthEventSink` の種別にするか。公開の可否。
2. 重複を抑えるか。
3. 不明を急ぎの警報に含めるか。
4. 知らせに失敗した分を保持するか。

### 4/6 への申し送り

- 段階的にずらす注入では、`check` の結果で段ごとの知らせを見られる。

## 4/6 段階的にずらす注入（#656）

受け入れ条件は「複数のインスタンスのうち 1 つだけ時計をずらした状態で試験できること」。`AVLB-31` の行は検討中のままで、この段は行を満たしたことを示さない。
実装の段では `docs/spec` を取得しておらず、行の原文は確かめていない（行の扱いは実装の計画の記述による）。
この段の時点の pin は `e28b49f` で、冒頭の `503b0ee` は 1/6 の時点の値。

### 作ったもの

`crates/core/src/ports/skewed.rs`（試験ビルドだけ。`pub(crate)`。名前は全て仮称・Claude の案で、人の確認待ち）。

- `SkewedClock`: 共有の基準の時刻と自分のずれ（ミリ秒）の和を返す `Clock`。
- `ClockFleet`: 基準の時刻と、インスタンスごとのずれの組。`base()` はずれない時計で、DB の時刻に使う。
  `advance` は全体の時刻を進め、`run_stages` は 1 インスタンスのずれを段ごとに入れ替えて（ずれ, 結果）を返す。

契約:

- ずれるのは対象の 1 つだけ。段の間は次の値へ直接入れ替え、終了時と観測の panic 時は 0 に戻す。
- 1 インスタンス・空の段・範囲外の対象・負の `advance`・和や加算のあふれは panic（飽和・丸めをしない）。
- 小さい方へ動く段では `now()` が減る。`HOST-1` の非減少を意図して破る注入で、契約テストの合格例にしない。
- 本番の口は作らない（OS の時計・環境変数・feature・設定・公開 API なし）。`Debug` は実装しない。

### 試験と観点の対応

部品の試験は `ports/skewed.rs`、`check` とつなぐ試験は `clock_offset/tests/stages.rs`。名前の接頭辞 `avlb31_`・`host1_` は省く。

| 観点 | 試験 |
| --- | --- |
| 超えた段の対象だけが警報、記録の差は対象が段のずれ・ほかは 0、対象を替えても同じ（受け入れ条件） | `only_the_skewed_instance_alerts_stage_by_stage` |
| 対象だけがずれる・段の順と件数 | `only_the_target_is_skewed_at_each_stage_in_order` |
| panic の後にずれが戻る | `skew_is_reset_when_observation_panics` |
| 時刻を進めてもずれを保つ | `advance_moves_every_clock_and_keeps_the_skew` |
| 時計が戻る（意図した挙動） | `injection_makes_the_target_clock_go_back` |
| 調べない形と不正な値の拒否 | `single_instance_is_rejected`・`empty_stages_are_rejected`・`unknown_target_is_rejected`・`negative_advance_is_rejected` |
| あふれ | `advance_overflow_is_not_wrapped`・`skewed_time_overflow_is_not_saturated` |

段は `0, 2500, 2501, 5000, 2500, 0, -2500, -2501, 0`（試験の値）、インスタンスは 3 つ。

### 検証

- `cargo test -p fandhe-auth-core --lib --locked -- skewed clock_offset`: 51 件合格。
- 検出力（一時的に変えて戻した）: ずれを全インスタンスに当てる（4 件失敗）、当てない（5 件）、終了時に 0 へ戻さない（3 件）。
- `make lint`・`make build`・`make test`（5,232 件、失敗 0）・`make check`: 終了コード 0。
- セキュリティの確認は実装した agent の自己確認だけで、`security-auditor` の監査と人のレビューは受けていない。
  `core` の `ClockFleet`・`SkewedClock` の参照は、定義と `stages.rs`（どちらも試験ビルドだけ）以外に無い。

### 限界

- 合格は偽物の時計と DB の時刻による単体試験だけ。実物の DB と実際の複数プロセスでは未検証。
- crate の外（`crates/core/tests/`・`it-harness`）からは使えない。

### 未決（人が決める）

1. 名前と置き場。
2. `it-harness` の注入器（`fault::clock`。型名 `SkewedClock` が同じ）と 2 つ持つ形でよいか。一本化には crate 間の辺の追加が要る。

### 5/6 への申し送り

- `run_stages` の戻り値（ずれ, 結果）を段ごとの記録に使える。
- client assertion の `exp`・`iat` の判定（`OCL-26`）は、計画の段の検索では実装が見つかっていない（`TASK-307` は未完了）。待つかは人の判断。
- `auth_time` に近い判定は `api_key/session_gate.rs` の `check_recent_auth` だが、`CLM-20` の判定に当たるかは未確認。
- 無操作の期限（`SESS-19`）を延長の条件に入れるかは、契約の側で未決。
- 判定の代わりを試験の中に書いて「判定を確かめた」と数えない。

## 5/6 3つの判定の結果を段ごとに調べる試験（#657）

**受け入れ条件は満たしていない。** 3 つの判定のうち client assertion の判定は実装が無く、調べていない。
無操作の期限の判定も同じ。行の原文は実装の段では確かめておらず（`docs/spec` は未取得）、行の扱いは実装の計画の読み。
この段の時点の pin は `e28b49f`。`AVLB-31` は検討中のままで、「食い違い 0 件」の結論はここでは出さない。

| 判定 | 実装 | この段の扱い |
| --- | --- | --- |
| `auth_time`（`SESS-13`・`SESS-39` の窓） | `core` の `check_recent_auth` | 調べた。`CLM-20` の判定に当たるかは未確認 |
| セッションの絶対期限（`SESS-18`） | DB の実装の中の比較 | `adapter-pg` の参照実装で調べた |
| 無操作の期限（`SESS-19`） | 無い（`TASK-224`） | 未実施 |
| client assertion の `exp`・`iat`（`OCL-26`） | 無い（`TASK-307`） | 未実施 |

`SESS-19` を延長の条件に入れるかは、4/6 の申し送りでは未決としている。計画の段の読みでは、pin の `D-2026-12-22-10` の (3)(b) で、
最後の操作の時刻の更新の条件に無操作の期限も入れると決まっている。

### 段ごとの結果

段は `0, 2500, 5000, 5001, 0, -2500, -5000, -5001, 0`（ミリ秒。試験の値で、要件の値ではない）。インスタンスは 3 つで、
対象を順に替えた。ずれていないインスタンスは全段で「ずれ 0」の列と同じ結果だった。通は通る（有効）、否は拒否（無効）。

`auth_time`（`session_gate_skew_tests`。偽の `SessionStore`。窓は 100,000 ms、基準の時刻は 1,000,000。右の 6 列は対象の段ごとの結果）:

| 事例 | `auth_time` | ずれ 0 | +2500 | +5000 | +5001 | -2500 | -5000 | -5001 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 窓の中ほど | 950,000 | 通 | 通 | 通 | 通 | 通 | 通 | 通 |
| 窓を大きく過ぎた | 890,000 | 否 | 否 | 否 | 否 | 否 | 否 | 否 |
| 窓の終わりの手前 | 902,500 | 通 | 否 | 否 | 否 | 通 | 通 | 通 |
| 認証の直後 | 1,000,000 | 通 | 通 | 通 | 通 | 否 | 否 | 否 |
| 窓がちょうど終わった | 900,000 | 否 | 否 | 否 | 否 | 通 | 通 | 通 |
| 窓の終わりが +5000 の境 | 905,000 | 通 | 通 | 否 | 否 | 通 | 通 | 通 |
| 窓の終わりが +5001 の境 | 905,001 | 通 | 通 | 通 | 否 | 通 | 通 | 通 |
| 認証が -5000 の境 | 995,000 | 通 | 通 | 通 | 通 | 通 | 通 | 否 |
| 認証が -2500 の境 | 997,500 | 通 | 通 | 通 | 通 | 通 | 否 | 否 |

絶対期限（`session_clock_skew_pg`。PostgreSQL の参照実装。B は基準の時刻。右の 6 列は対象の段ごとの結果）:

| 事例 | 期限 | ずれ 0 | +2500 | +5000 | +5001 | -2500 | -5000 | -5001 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 期限まで遠い | B + 3,600,000 | 通 | 通 | 通 | 通 | 通 | 通 | 通 |
| 期限を大きく過ぎた | B - 3,600,000 | 否 | 否 | 否 | 否 | 否 | 否 | 否 |
| 期限の手前 | B + 2,500 | 通 | 否 | 否 | 否 | 通 | 通 | 通 |
| ちょうど期限 | B | 否 | 否 | 否 | 否 | 通 | 通 | 通 |
| 期限が +5000 の境 | B + 5,000 | 通 | 通 | 否 | 否 | 通 | 通 | 通 |
| 期限が +5001 の境 | B + 5,001 | 通 | 通 | 通 | 否 | 通 | 通 | 通 |
| 期限が -5000 の境 | B - 5,000 | 否 | 否 | 否 | 否 | 否 | 否 | 通 |
| 期限が -2500 の境 | B - 2,500 | 否 | 否 | 否 | 否 | 否 | 通 | 通 |

### 検証

- `cargo test -p fandhe-auth-core --lib --locked -- session_gate skewed clock_offset`: 57 件合格。
- `cargo test -p fandhe-auth-adapter-pg --locked --test session_clock_skew_pg -- --ignored`（Docker）: 1 件合格。
- `make lint`・`make build`・`make test`（5,244 件、失敗 0）・`make check`: 終了コード 0。
- 検出力（一時的に変えて戻し、いずれも試験が失敗した）: 窓の `>=` を `>` にする、`auth_time` が未来の拒否を外す、
  `core` のずれを当てない、参照実装の `<` を `<=` にする、DB の試験でずれた時刻を渡さない。
- 段の大きさの区別（両試験）: `STAGES` の ±5,000 と ±5,001 のそれぞれを ±2,500 に、±5,001 を ±5,000 に置き換えると、どれも失敗した。
- セキュリティの確認は実装した agent の自己確認だけで、`security-auditor` の監査と人のレビューは受けていない。

### 限界

- 1 プロセス内の偽の時計。実際の複数プロセスと組込み先の DB の実装では未検証。

### 未決（人が決める）

1. `TASK-307`・`TASK-224` を待つか、#657・#658 の条件を分けるか。
2. `check_recent_auth` を `AVLB-31` の「`auth_time` の判定」と数えてよいか。
3. 境界の近くの食い違いを「食い違い 0 件」でどう読むか。

### 6/6 への申し送り

- 判定は厳密な比較なので、ずれが T_skew の内でも、境界からずれの幅以内の時刻ではインスタンスの間で結果が分かれる。
  食い違い 0 件は、境界から離れた事例でしか成り立たない。
- 遅れた時計は、期限や窓を過ぎたものをずれの分だけ長く通す（緩む向き）。
- 未実施の 2 つを「食い違い 0 件」に数えない。時計をずらした `OCL-26` の試験は `TASK-307` の 6/6（#3383）と重なる。

## 6/6 許容範囲内で判定の食い違いが0件であることの確かめ（#658）

未着手。

## 判定（人が記入。AI は埋めない）

- 判定:
- 判定した人・日付:
