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

## `AUDB-33` の更新案（2/2。#1449。下書き）

### 位置づけ

- これは下書きで、`AUDB-33` を置き換えも確定もしない。`AUDB-33` は検討中のままである（ACPT-7）。
- 規則 1 の確認の記録（`D-2026-12-03-20` の (4)(c)(i)）に当たらない。今の行の要求が有効である。
- 読んだ spec は `282746f`（この repo の pin。pin は変えていない）。
- 期待の文の書き換え案は作らない。期待の文を整える時期は `D-2026-12-22-10` の (3)(l) で決まっているため、追記の形で下書きする。

### 材料

上の「実行（2026-12-25）」の節が正である。

- 回数 10（仮置き）で、和の比は千分率（切り上げ）で 1425、デッドロックは全回 0 件、判定の行の出力は `result=pass`。
- 測ったのはコミット前の作業ツリー（土台は `39b41df3`）で、後から足した試行数の限定と文言の変更を含む版の実行は**未検証**である。
- 負荷は統制していない。この下書きの段はコードを変えず、試験を流し直していない。

### 要素の表

「要求値への影響」の欄は記録者の読みである。

| 要素 | 案 | 根拠 | 要求値への影響 |
| --- | --- | --- | --- |
| デッドロック 0 件 | 変えない | `AUDB-33`、`D-2026-12-22-7` の (3)(f) | なし |
| 比の上限と定義 | 既存の追記のまま。案は無し | 同上 | なし |
| 合否の付け方 | 参照実装の試験の事実として書く。比が 3 以内（ちょうど 3 倍は合格）かつ全回デッドロック 0 件。回数の不足・試行数の不一致・デッドロック数が不明・最小 0・桁あふれは不合格 | 上の「判定の規則」 | 要求値にはしない |
| 回数 10 | 仮置きのまま。要件の値として書かない | `D-2026-12-22-7` の (5)(i) | なし |
| 期待の文に残る「検討中」の語 | 今は変えない | `D-2026-12-22-10` の (3)(l) | なし |
| 優先度・ステータス・確定の範囲・分担・置き場の予定 | 変えない | ACPT-7 | なし |

### 既存の追記との重なりと差分

- 既に追記にあるので下書きの本題にしないもの: R の値と定義（`D-2026-12-22-7`）、反映の形（`D-2026-12-22-10`）、`TASK-31` の成果の受け入れと `TASK-596` の開始（`D-2026-12-23-2`）。
- 差分は、1/2 で R とデッドロック 0 件を参照実装の試験の合否の基準に入れたことと、その実行の結果だけである。

### 反映の文の下書き

> **（日付）追記（（決定 ID）。参照実装の試験の合否の基準と結果）**: 参照実装の試験で、比の上限 R（`D-2026-12-22-7` の (3)(f)）とデッドロック 0 件を 1 つの合否にした。10 回（仮置き）の実行は、和の比が千分率（切り上げ）で 1425、デッドロックは全回 0 件だった。測ったのはコミット前の版で、後の変更を含む版では流し直していない。負荷は統制していない。参照実装と試験用の DB の値で、本行の合格にも組込み先の合格にも数えない。測定の細目は `D-2026-12-22-7` の (5)(i) のとおり残る。期待・優先度・ステータス（検討中）・確定の範囲は変えない。規則 1 の確認の記録（`D-2026-12-03-20` の (4)(c)(i)）に当たらない。

### 伺う点（決める人は利用者）

1. この差分の追記を入れるか。既存の追記で足りるとして入れないか。
2. `D-2026-12-22-7` の (5)(i) の 4 点（生の記録の置き場、回数の確定、負荷を統制した測り直し、比の分母と分子の持ち方）。時期は、同項の記録者の案では `AUDB-33` のステータスを判定する前。
3. 1/2 で足した module・型・関数の名前（仮称）。
4. `TASK-596` の成果を受け入れて #1447 を閉じるか。

期待の文を整えるかは、組込み先の DB で測って確定へ変えるときに伺う。

### 反映の順序と採否

- `04-behavior/` が先で、`05-tasks.md` と `spec.md` は後で追随させる。spec repo への PR は、利用者の明示の指示を待つ。

採否: （利用者が記入する。空欄のまま）
