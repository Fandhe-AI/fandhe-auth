# TASK-594 refresh の回転と再利用の検知の記録

`TASK-594`（`AUDB-17`・`AUDB-18`）の記録。判定と「確定」への変更は人が行う（ACPT-7）。
参照実装・模擬での合格を、組込み先の実装の合格にも、`AUDB-17`・`AUDB-18` の確定の範囲の拡大にも数えない。

## 確定の範囲（この記録が言えること）

- PostgreSQL の参照実装（`crates/adapter-pg`。仮称・試験専用）と、`crates/db-tests` の試験専用の模擬に限る。
- 変異 M9-1・M10-1 の検知は模擬（`crates/db-tests/tests/mutation/token_m9_m10.rs`）だけで確かめた。PG での検知と全数の常設は `TASK-627`。

## 契約が持つもの

`crates/core/src/db_contract/token.rs` の `TokenStore::rotate_refresh`（名前・形は仮称）。

- 提示された値が未消費で期限内・系列が未失効のとき、旧い値の消費と新しい値の発行を同じトランザクションで行い `Rotated` を返す（`AUDB-17`）。
- 未知・期限切れ・失効済みの系列は、区別のつかない同じ拒否にし、何も書かない（`AUDB-16`）。
- 消費済みの値の再提示は `ReuseDetected` で、同じ操作で系列を失効させ、系列の全 jti の失効の記録と通知の記録を書き、新しい値を発行しない（`AUDB-18`）。

## 境界

- 再利用の検知と登録の失効の分離（`AUDB-55`）と各段の注入は `TASK-622` の範囲で、`rotate_refresh` に入れていない。
- 同時の提示（`AUDB-19`・`AUDB-33`・変異 M11-1）は `TASK-595`・`TASK-596`。
- 本人単位の失効（`AUDB-47`）は `TASK-608`。
- 通知の宛先の組み立てと系列の結び付けは `TASK-378`・`TASK-589`（どれを主にするかは人の判断）。

## 試験の置き場

| 層 | 置き場 | 確かめること | 対象 |
| --- | --- | --- | --- |
| core | `crates/core/tests/db_contract_token.rs` | 型・操作が crate の外から使える | `AUDB-17`・`AUDB-18` |
| 契約の表 | `crates/db-tests/src/contract/token.rs` | 回転・一様の拒否と境界・注入 3 点×100 回・5 回の連鎖・再提示 100 回 | `ADB-9`・`ADB-10` |
| 偽の実装 | `crates/db-tests/tests/token_fake.rs` | 表そのものの検知力 | `AUDB-17`・`AUDB-18` |
| 変異 | `crates/db-tests/tests/mutation/token_m9_m10.rs` | M9-1・M10-1 の検知 | `ADB-9`・`ADB-10` |
| PG | `crates/adapter-pg/tests/` | 契約の表を参照実装に流す（Docker が要る） | `ADB-9`・`ADB-10` |

- M9-1 は `ADB-9/injection` だけが検知する（消費だけが残り、同じ値での再回転が `Rotated` にならない）。回転・連鎖だけの表では検知できない。
- M10-1 は `ADB-10/reuse` だけが検知する（再提示の後の件数の読み返しで落ちる）。戻り値だけを見る回転の表では検知できない。

## 実行の結果（事実。合否の判定ではない）

実行日 2026-12-15。

- `cargo test -p fandhe-auth-db-tests --locked --test mutation`: 126 passed、終了コード 0（`token_m9_m10` の 11 件を含む）。
- `make lint`・`make test`・`make check` を続けて実行、終了コード 0。PG（Docker）の試験は変えていないので流していない。
- `make api-diff` は実行していない。

## 残り（未決。決める人は利用者）

- 仮称の名前（`RefreshSeed`・`RefreshInterruptedRotate`・`RotateInjection`・`RefreshReuseReadBack`・`RefreshReuseEffects`・M10-1 への `SkipsReplayRevocation` の流用）。
- `Recorded` に発行と失効の 2 つの種別を渡す形。
- 系列が失効済みのときの冪等の仮置き。
- PG の M9-1・M10-1 と全数の CI は `TASK-627`。
