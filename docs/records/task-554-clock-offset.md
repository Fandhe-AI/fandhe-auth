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

未着手。

## 4/6 段階的にずらす注入（#656）

未着手。

## 5/6 3つの判定の結果を段ごとに調べる試験（#657）

未着手。

## 6/6 許容範囲内で判定の食い違いが0件であることの確かめ（#658）

未着手。

## 判定（人が記入。AI は埋めない）

- 判定:
- 判定した人・日付:
