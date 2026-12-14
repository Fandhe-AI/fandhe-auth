# TASK-592 招待の原子性の変異 M6-1 の検知の記録

`TASK-592`（`AUDB-14`・`ADB-6`）の記録。判定と「確定」への変更は人が行う（ACPT-7）。
参照実装・模擬での検知を、組込み先の実装の合格に数えない。

## 確定の範囲

- PostgreSQL（`dev/postgres` の 17 系）と、`crates/db-tests` の模擬に限る。
- 複数プロセスからの同時消費は `TASK-593`。

## 変異 M6-1 の検知

M6-1 は、招待の消費・本人の作成・credential の登録・記録を別々の自動 commit にする形（定義は spec の `02-poc-plan.md` の ADB-6 の行）。消費は条件付きの 1 文のまま残す。

| 層 | 置き場 | 表すもの | 不合格になるケース |
| --- | --- | --- | --- |
| 模擬 | `crates/db-tests/tests/mutation/invitation_m6_1.rs` | 別々の自動 commit の部分だけ | `ADB-6/injection` |
| PG | `crates/adapter-pg/tests/invitation_contract_pg.rs` | 4 文を自動 commit で流す試験内の包み | `ADB-6/injection` |

- `ADB-6/concurrent` は、消費が条件付きの 1 文なので M6-1 では合格する。同時消費のケースだけでは検知できない。
- 変異は `tests/` の中だけに置き、feature・環境変数・`src/` の切り替えを足していない（DPOL-30〜32）。
- 既存のケースの assert と回数は変えていない（AUDB-6）。

## 境界

- 連絡先・role・冪等の記録まで 1 つの操作に広げる拡張は `TASK-620`（`AUDB-53`）の範囲で、この TASK では扱わない。
- 外部ログインでの受諾の経路は `IDLK-12`・`AUDB-79`、登録状態は `IDLK-21`。
- 全数の常設は `TASK-627`、公開の提供形は `TASK-718`。
- trait・注入点の名前は仮称で、人の確認待ち。

## 実行の結果（事実。合否の判定ではない）

実行日 2026-12-14。

- `cargo test -p fandhe-auth-db-tests --locked --test mutation invitation`: 6 passed、終了コード 0。
- `cargo test -p fandhe-auth-adapter-pg --locked --features fault-injection --test invitation_contract_pg -- --ignored`（Docker）: 3 passed（`m6_1_is_caught_by_the_injection_case` を含む）、終了コード 0。不合格の位置は `ADB-6/injection` だけ。
