# TASK-632: 契約の実装の SQL への値の埋め込みの走査（記録）

親は #912（`TASK-632`・MS-2）。対象の ID は `AUDB-44`。`AUDB-43` は移管済みで、実行は組込み先。
走査は発見的なもので、人のレビュー（`TASK-83`）の代わりにならない（CG-2）。`TASK-632` の後続の段は節を足して追記する。

## 2/6 走査の実行（#914）

基準の commit: `0c90bba3`。実行日: 2026-12-22。

### 走査の対象

- `Cargo.toml` で `sqlx` 系への依存を宣言する crate は `crates/adapter-pg` の 1 つ（`sqlx` `=0.9.1`・`default-features = false`・feature は `runtime-tokio`・`postgres`・`tls-rustls`）。
- 対象の `*.rs` は 119（`src` 20、`tests/common` 14、それ以外の `tests` 85）。
- `Cargo.lock` の `sqlx`・`sqlx-core`・`sqlx-postgres`・`sqlx-macros`・`sqlx-macros-core` は各 1 件で 0.9.1。
  `sqlx-macros` は lock にあるが、`cargo tree -i sqlx-macros --target all`（adapter-pg。normal・build・dev）は出力する対象が無い。

### 規則

詳細は `scripts/check-sql-embed.sh` の冒頭。コメントと文字列の中身を除いたコードに当てる。

- P0: `sqlx` の版・依存の書き方・`macros` 無しの前提（外れたら検査不能で 2）。
- Q1: `AssertSqlSafe`。
- Q2: `leak`（`'static` への漏らし）。
- Q3: `QueryBuilder`・`Separated`。
- Q4: `copy_in_raw`・`copy_out_raw`・`PgListener`。

### 実行結果

| コマンド | 終了コード |
| --- | --- |
| `make sql-embed` | 0 |
| `bash scripts/check-sql-embed.sh` | 0 |
| `bash scripts/hooks/test-hooks-30.sh` | 0（`passed 13, failed 0`） |

`bash scripts/check-sql-embed.sh` の出力（`make sql-embed` も同じ 3 行）。

```text
[check-sql-embed.sh] selftest ok (Q1-Q4, negatives, P0, cannot-inspect)
[check-sql-embed.sh] scan: Q1=0 Q2=0 Q3=0 Q4=0
[check-sql-embed.sh] ok: no value-embedding path into SQL (AUDB-44; heuristic scan, not a confirmation of AUDB-43)
```

`sqlx` に依存する crate で、Q1〜Q4 に当たる箇所は 0 件。

### 陽性対照

`crates/adapter-pg/src/lib.rs` の末尾に Q1 の語を含む 1 行を一時的に足して流すと、終了コード 1。

```text
violation: Q1 crates/adapter-pg/src/lib.rs:188 [AssertSqlSafe]
[check-sql-embed.sh] scan: Q1=1 Q2=0 Q3=0 Q4=0
[check-sql-embed.sh] FAIL: value-embedding path into SQL (AUDB-44)
```

行を戻した後、`git status --short crates` は空で、再実行は終了コード 0（`Q1=0 Q2=0 Q3=0 Q4=0`）。

### 補足の確かめ（規則の外の口。合否には使わない）

- `git grep -nE '\bEXECUTE\b' -- crates/adapter-pg | grep -vE 'EXECUTE (FUNCTION|ON|PROCEDURE)'` は 4 件。
  `tests/credential_lifecycle_pg.rs:57,59` と `tests/profile_ops_pg.rs:41,43` の `EXECUTE format('… %I …', t)`。
  埋め込むのは `information_schema.tables` から読んだ表の名前（識別子）で、`%I` で引用する。外から受けた値ではない。
  文は `&str` の定数の中にあり、走査は文字列の中身を見ない。値の埋め込みに数えるかは人の判断。
- `LazyLock`・`OnceLock`・`OnceCell`・`lazy_static`・`transmute` は `crates/adapter-pg` に 0 件。
  `src/lib.rs` は `#![forbid(unsafe_code)]`。`static` の遅延初期化の文字列は、`leak` を使わずに `&'static str` を作れるので Q2 では見えない。
- `include!`・`#[path]` は 0 件で、`build.rs` は無い。
- `macro_rules!` は試験に 2 件。`target_test!`（`consume_once_multiprocess_pg.rs`）は試験関数を作り、
  `retry!`（`serializable_consume_once_pg.rs`）は式を再試行の包みに渡す。どちらも SQL の文字列を組み立てない。

### 限界と未決

- 見ないもの: psql 経由の SQL（`it-harness`・`scripts/dev-pg-check.sh`・`dev/`）、DB 側で組み立てる SQL、マクロが作るコード、依存先、組込み先の実装。
- psql 経由の SQL を範囲に入れるか、規則の語の一覧、ターゲット名の確定は人が決める。
- この記録は `AUDB-43` を確定にせず、参照実装の合格を組込み先の合格に数えない（ACPT-7）。DB を使う試験は流していない。

判定: （人が記入）
