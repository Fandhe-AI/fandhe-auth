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
- 測定中にインスタンスの時計が戻った場合と、差が `i64` に収まらない場合も不明にする。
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
| `Debug` に値が出ない | `secr23_debug_output_has_no_offset_or_time` |
| future が `Send` | `avlb31_sample_future_is_send` |

`cargo test -p fandhe-auth-core --lib --locked clock_offset` は 11 件が合格した。

検出力の確かめ（手元で一時的に変えて戻した。変更はコミットしていない）:

- DB の失敗を差 0 として記録する変更で、1 件が落ちた（`avlb31_db_failure_is_recorded_as_unknown`）。
- 読み取りの後の時計を使わず、前の値だけを使う変更で、2 件が落ちた（往復の幅と、時計の逆行・あふれの試験）。

### 限界

- 本番の呼び手は無い。受け入れ条件の「定期的に」は、組込み先が周期で呼ぶ形で、この repo に周期の実行は無い。
- 実物の DB の時刻では確かめていない（未検証）。合格は偽物を使った単体試験だけ。

### 未決（人が決める）

1. 上の食い違いの扱い（置き場、公開するか、組込み先に差を見せるか）。
2. 周期の値と、設定の項目にするか。
3. 記録の保存先と期間。
4. 差を幅で持つ形でよいか。
5. インスタンス ID を `status_observer` と同じ型で受ける形でよいか。

### 2/6 への申し送り

- 幅が閾値をまたぐときと、不明のときの扱いを決める。不明を「差なし」と読まない。
- 連番が尽きると最新の記録は古いまま残るので、`measured_at_ms` で古さを見る。

### 残り（組込み先の作業）

DB の時刻の口の実装、周期の実行、記録の保存、警報の道具への接続、運用担当に届くことの確かめ。

## 2/6 閾値の判定（#654）

未着手。

## 3/6 知らせる口（#655）

未着手。

## 4/6 段階的にずらす注入（#656）

未着手。

## 5/6 判定の試験

未着手。

## 6/6 判定の試験

未着手。

## 判定（人が記入。AI は埋めない）

- 判定:
- 判定した人・日付:
