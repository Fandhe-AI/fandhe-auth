# TASK-554 閾値の判定と知らせる口の記録（2/6・3/6）

前提と対象の行は `task-554-clock-offset.md` の冒頭による。本文は同ファイルから原文のまま移した。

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
