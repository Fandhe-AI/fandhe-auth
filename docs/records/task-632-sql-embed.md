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

## 3/6 AssertSqlSafe の一覧（#915）

基準の commit: `904d76bb`。実行日: 2026-12-22。

### 一覧

`AssertSqlSafe` で包む箇所は、値を含まない構造（識別子の選択など）に限り、箇所ごとに理由を書く。

| 場所（パス:行） | 包む構造 | `$n` で渡せない理由 | 断片の出どころ | 値を含まない根拠 |
| --- | --- | --- | --- | --- |
| 該当なし（0 件） | — | — | — | — |

包む箇所が無いという事実の記録で、箇所を審査して合格とした記録ではない。

### 確かめ

| コマンド | 終了コード |
| --- | --- |
| `git grep -nE 'AssertSqlSafe\|SqlSafeStr\|SqlStr' -- crates` | 1（当たり 0 件。コメントと文字列も含めて数える） |
| `make sql-embed` | 0（`scan: Q1=0 Q2=0 Q3=0 Q4=0`） |

### 足すときの条件（Claude の案で、人の確認を待つ）

- 包めるのは、コードの中の定数から選ぶ識別子などの構造だけ。値と、外から受けた文字列は包まず `$n` で渡す。
- 先に、`&'static str` の定数の選択で書けないかを見る。
- 足すと Q1 で `make check` が失敗する。扱いは人が決め、同じ PR でこの一覧に理由を書く。走査を緩めて通さない（AUDB-6）。

### 補足: ラッパー無しで構造を選ぶ `src` の箇所（合否に使わない）

目で読んだ参考で、規則ではない。パスは `crates/adapter-pg/src/` から。

| 場所 | 選ぶ定数 | 値の渡し方 |
| --- | --- | --- |
| `auth_code.rs:498`（引数 `sql: &'static str`） | `INSERT_ISSUANCE_RECORD`・`INSERT_REVOCATION_RECORD` | `bind` |
| `revocation.rs:317`（引数 `owner_sql: &'static str`） | `SEED_LINEAGE_OWNER_SESSION`・`SEED_LINEAGE_OWNER_AGENT` | `bind` |
| `credential.rs:73`・`invitation.rs:129`・`principal.rs:60`・`revocation.rs:197`・`token.rs:128`（`for ddl in [..]`） | 表を作る定数（別モジュールの定数を含む） | 値を取らない |
| `invitation.rs:531`・`invitation.rs:593`・`recovery_flow.rs:264` | `credential::INSERT`（別モジュールの定数の再利用） | `bind` |

試験コードの箇所は列挙せず、個々には読んでいない。`AssertSqlSafe`・`SqlStr` が 0 件なので、型の上で渡せるのは `&'static str`（定数・引数・束縛・`concat!` など）に限られる。
`EXECUTE format` の 4 件は 2/6 の補足を参照し、ここでは判定し直さない。

### 限界と未決

- 走査は発見的で、人のレビュー（`TASK-83`）の代わりにならない（CG-2）。範囲と見ないものは 2/6 の節と `scripts/check-sql-embed.sh` の冒頭による。
- この記録は `AUDB-43` を確定にせず、参照実装の結果を組込み先の合格に数えない（ACPT-7）。DB を使う試験、`make lint`・`make test` は流していない。
- この一覧を許可リストとして走査に組み込むかは人が決める。今の走査は一覧を読まず、Q1 が 1 件でもあれば失敗する。

判定: （人が記入）
