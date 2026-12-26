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

## 4/6 $n が使えない位置の契約（#916）

基準の commit: `2d8d530d`。実行日: 2026-12-22。対象は `TASK-632`・`AUDB-44`・`AUDB-6`。根拠は `TASK-632` と `A-2026-10-16-10`。
spec は pin（`503b0ee`）を読んだ。

### 扱い

- `$n` が使えない位置に依る契約は、`fandhe-db:TASK-336` の実装の前は `fandhe-db` での充足に数えない。未充足のまま残し、満たしたと書かない。
- これは扱いの記録で、実測の判定ではない（未実測）。`docs/records/task-628-relax-check.md` の判定表には何も書かない。spec の下の ADB の行の「条件付き」も、実測していない読み取りである。
- `$n` が使えないことを理由に、値を SQL の文字列へ埋め込む回避策を採らない。`AssertSqlSafe` で包んで通すこともしない（3/6 の条件と同じ）。
- 相手側が実装しても自動では充足にしない。対象の版を記した実測の記録を基に人が判定する（`task-628-relax-check.md` の 5/8 の 2 節・3 節、CG-7）。
- 位置の定義は相手側が正本。相手側の提供の状況はここに書かない（同 7/8 の表に人が記入する）。

### 該当する契約

出典は `02-poc-plan.md` の ADB 一覧と、`01-brainstorm.md` の `Q-2026-10-15-15` の移行の判定の材料の表。
PostgreSQL の範囲の AUDB の行の区分は、この節で変えず、確かめてもいない。

| ADB | 主な AUDB | 待つ相手側の ID | 扱い |
| --- | --- | --- | --- |
| ADB-2 | AUDB-9 | `fandhe-db:TASK-336` | 未充足のまま残す（充足に数えない・未実測） |
| ADB-3 | AUDB-10・AUDB-11 | `fandhe-db:TASK-336` | 同上 |
| ADB-4 | AUDB-12 | `fandhe-db:TASK-336` | 同上 |
| ADB-5 | AUDB-13 | `fandhe-db:TASK-336` | 同上 |
| ADB-6 | AUDB-14 | `fandhe-db:TASK-336` | 同上 |
| ADB-8 | AUDB-16 | `fandhe-db:TASK-336` | 同上 |
| ADB-9 | AUDB-17 | `fandhe-db:TASK-336` | 同上 |
| ADB-11 | AUDB-19 | `fandhe-db:TASK-336` | 同上 |
| ADB-12 | AUDB-21 | `fandhe-db:TASK-336` | 同上 |
| ADB-13 | AUDB-62 | `fandhe-db:TASK-336` | 同上 |
| ADB-14 | AUDB-22 | `fandhe-db:TASK-336` | 同上 |

- ADB-8 以外の行は、`$n` について `fandhe-db:TASK-289`・`fandhe-db:TASK-263` も待つ。`$n` 以外の待ちはこの節の範囲外で、上の材料の表を見る。
- ADB-10（AUDB-18）は `$n` の待ちが `fandhe-db:TASK-289` だけで、`fandhe-db:TASK-336` を待つ行ではない。これも充足に数えない。
- `NULL` のパラメータは `TASK-633`（移管済み）の範囲で、ここでは扱わない。

### 参照実装の該当箇所（参考。合否に使わない）

PostgreSQL の参照実装で、`$n` を大小・不一致の比較に使う行を構文だけで拾った。

```bash
git grep -nE '\$[0-9]+(::[a-z]+)? *[<>]|[<>]=? *\$[0-9]' -- crates/adapter-pg/src \
  | grep -vE ':[0-9]+: *("|assert!|//)'
```

結果は 25 行で、SQL の定数は 22。パスは `crates/adapter-pg/src/` から。

| ファイル | 定数 | 定数の doc が引く ID | 近い契約（Claude の読み） |
| --- | --- | --- | --- |
| `auth_code.rs` | `EXCHANGE` | AUDB-10・AUDB-11・AUDB-48・AUDB-16・OPRV-32 | ADB-3・ADB-8 |
| `credential.rs` | `UPDATE_SIGN_COUNT` | AUDB-54・PKEY-31 | AUDB-45（ADB の行なし） |
| `device_request.rs` | `RELEASE_EXPIRED`・`TRANSITION` | — | ADB-5・ADB-8 |
| `flow_state.rs` | `CONSUME` | AUDB-2・SECR-30・SECR-33 | AUDB-73（ADB の行なし） |
| `invitation.rs` | `CONSUME`・`CONSUME_REINVITATION` | AUDB-2・AUDB-15・LIFE-18・IDLK-26・LIFE-5 | ADB-6・ADB-8 |
| `pending_authz.rs` | `INSERT_IF_ROOM`・`RESUME`・`PURGE` | — | AUDB-48（ADB の行なし） |
| `recovery_flow.rs` | `MARK_USED` | AUDB-2・AUDB-15・AUDB-16 | AUDB-54（ADB の行なし） |
| `revocation.rs` | `LEASE`・`REVOKE_OTHER_SESSIONS` | AUDB-2・AUDB-3（`LEASE`） | ADB-14。`REVOKE_OTHER_SESSIONS` は失効の操作 |
| `session.rs` | `LIST_PRINCIPAL`・`TOUCH`・`REAUTH`・`READ_AUTH`・`AUTHENTICATE`・`ASSIGN_SCOPE`・`CLASSIFY_SCOPE` | AUDB-2・AUDB-3・AUDB-16・AUDB-59・SESS-13・SESS-18・LIFE-29 | ADB-12 ほか |
| `token.rs` | `CONSUME` | AUDB-2・AUDB-16・AUDB-19・AUDB-33・AUDB-48・AUDB-55 | ADB-9・ADB-11 |
| `webauthn_state.rs` | `CONSUME` | — | ADB-2・ADB-8 |

- 相手側で使えない位置に当たるかの分類はしていない（人が決める）。`count(*)` の比較・`<>`・署名カウンタの比較も混ざる。
- ADB の行に出ない契約（AUDB-45・AUDB-48・AUDB-54・AUDB-73）にも同じ書き方がある。これらも満たしたとは書かない。上の該当の表に加えるかは人が決める。
- ADB-4 は、復旧コードの参照実装（`recovery_code.rs`）に当たりが無いが、spec の表に従って該当の表に残す。当たりが無いことを充足の根拠にしない。
- 見ないもの: 試験コードの SQL、`GREATEST` などの関数の引数、`SET`・`VALUES`・等価の `$n`。

### 確かめ

| 確かめること | コマンド | 終了コードと結果 |
| --- | --- | --- |
| 値を埋め込む回避策 | `make sql-embed` | 0（`Q1=0 Q2=0 Q3=0 Q4=0`） |
| 満たしたことにした記述 | `git grep -n -i 'fandhe-db' -- . ':!docs/spec' ':!.agents' ':!.claude/skills'` | 0（83 行。`fandhe-db` で契約を満たしたと書いた箇所は 0 件） |
| 相手側の ID の接頭辞 | `git grep -n 'fandhe-db:TASK-' -- . ':!docs/spec' ':!.agents' ':!.claude/skills'` | 0（28 行） |
| 同上（番号からの拾い） | `git grep -n -E 'TASK-3(3[3-9]\|4[01])\b' -- docs/records/task-632-sql-embed.md` | 0（当たる行はすべて `fandhe-db:` 付き） |
| 判定表が未記入のまま | `git diff --stat origin/main -- docs/records/task-628-relax-check.md` | 0（出力は空） |

- `fandhe-db` の行の読みは AI のもので、人のレビュー（`TASK-83`）の代わりにならない（CG-2）。`skills-lock.json` の行は名前とパスだけである。
- 番号からの拾いは `fandhe-db:TASK-263`・`fandhe-db:TASK-289` に当たらないので、この節の `TASK-N` は目でも確かめた。

### 限界と未決

- `fandhe-db` 向けの実装の枠は作らず（`D-2026-12-19-2` の (3)(b)(iv)）、実行は組込み先の担当。`fandhe-db` での実測は無い。
- `TASK-628` を前提に持つタスク（`TASK-632` を含む）の扱いは未決（`D-2026-12-19-2` の (5)(c)。決める人は利用者）。
- spec の中の食い違い: `01-brainstorm.md` の外部依存の表の `$n` の行は ADB-10 を含み ADB-11 を含まないが、行ごとの表では ADB-11 が ADB-2 と同じ待ちを持つ。上の表は行ごとの表に従った（Claude の読み）。どちらに揃えるかは人が決める。
- この記録は `AUDB-44`・`AUDB-6` を満たした・確定したとするものではなく、PostgreSQL の参照実装の合格を `fandhe-db` が契約を満たす根拠にしない（ACPT-7・`AUDB-6`）。
- 節の形と「扱い」の語の使い方は Claude の案で、採否は人が決める。DB を使う試験、`make lint`・`make test` は流していない。

判定: （人が記入）

## 5/6 契約と変異の分担（#917）

基準の commit: `c410db0d`。実行日: 2026-12-22。対象は `TASK-632`・`AUDB-44`。関連は `AUDB-4`・`AUDB-6`。
spec は pin（`503b0ee`）を読んだ。受け入れ条件の 2 つ目の「変異が DB ごとの実装に用意され全て検知される」は**未充足**のまま残す。

### 分担

| もの | 置き場 |
| --- | --- |
| 契約 trait | `crates/core/src/db_contract/` |
| 契約テストの本体 | `crates/db-tests/src/` |
| 変異の枠と模擬〔モック〕の変異 | `crates/db-tests/tests/`（主に `mutation/`） |
| PostgreSQL の実装に当てる変異 | `crates/adapter-pg/tests/` |
| PostgreSQL の全数の実行と CI の常設 | `TASK-627`（未実施） |
| `fandhe-db` 側の実装と実行 | 実行は組込み先（`AUDB-6` の 2026-10-30 の追記。`D-2026-10-30-1`）。`AUDB-44` の分は置き場の予定（表の下） |

`AUDB-44` の 2026-12-03 の追記（`D-2026-12-03-20`）では、DB ごとの書き分けと両 DB での実行を組込み先へ移すのは置き場の予定で、受け先の確認が記録されるまで今の行の要求値は有効である。`D-2026-12-19-2` の (3)(b)(iv) が決めたのは `fandhe-db` 向けの実装の枠を作らないことで、担当の移管ではない。

変異は試験の中で選び、feature・環境変数で切り替える口は置かない（`DPOL-30`〜`DPOL-32`）。

### 契約と本体

- 公開の `*Store` trait は 20。`crates/adapter-pg/src` に実装があるのは 16。無いのは `ExternalStore`・`IdentityLinkStore`・`PairwiseIdStore`・`RateLimitStore`。
- `fandhe-auth-db-tests` の通常の依存は core と secret で、DB のドライバは無い。
- `crates/db-tests/src` と `db_contract` に、feature・環境変数・DB の種別で分かれる箇所は見つからなかった。当たりは `cfg(test)` と、`dead_code` の扱いの `cfg_attr` 3 箇所だけである。
- `run_cases` の実装名の引数は、報告に載せる名前である。
- 同じ表の関数（`webauthn_state::cases`・`credential::cases`・`invitation::cases`・`signing_key::cases` など）を、PostgreSQL の試験と模擬の変異の両方が呼ぶ。
- 例外: `flow_state_contract_pg.rs` は自前のケース表を使い、core の試験と手で揃えている（機械では縛っていない）。共通の本体を通る例に数えない。

### 変異の置き場と検知

番号と総数（38）は `02-poc-plan.md` の一覧による。区分の分け方は Claude の読みである。

| 区分 | 変異 | 件数 |
| --- | --- | --- |
| PostgreSQL に当てた試験がある | M4-1・M4-2・M6-1・M7-1・M8-1・M11-1・M15-1・M16-1・M21-2・M22-1（相当）・M22-2（相当）・M25-1 | 12 |
| 模擬だけ（PostgreSQL は `TASK-627`） | M1-1・M2-1・M2-2・M3-1・M3-2・M3-3・M5-1・M9-1・M10-1・M12-1・M13-1・M14-1・M14-2・M17-1・M17-2・M23-1 | 16 |
| 番号で引ける試験が無い | M18-1・M19-1・M20-1・M20-2・M20-3・M21-1・M21-3・M24-1・M25-2・M26-1 | 10 |

PostgreSQL の 12 件は、今回の実行で各試験が合格した（試験は、変異が不合格・検知になることを assert する）。判定の通り道は次のとおり。

| 通り道 | 変異と試験（`crates/adapter-pg/tests/` の `*.rs`） |
| --- | --- |
| 共通の表を `run_cases` で流す | M4-1 `recovery_code_contract_pg`、M6-1 `invitation_contract_pg`、M21-2 `type_roundtrip_pg`、M22-1・M22-2 相当 `audit_contract_pg` |
| `db-tests` の共通の実行・判定の関数 | M7-1 `consume_once_multiprocess_pg`、M8-1 `expiry_boundary_pg`、M11-1 `refresh_concurrent_m11_1_pg` |
| `adapter-pg` の試験の側の判定 | M15-1 `issuance_disconnect_pg`、M16-1 `serialization_rollback_pg` |
| 全表のダンプの走査 | M4-2 `storage_dump_m4_2_pg`、M25-1 `storage_dump_m25_1_pg` |

番号の無い変異もある。`flow_state_contract_pg` の 2 操作に分けた消費も、今回の実行で合格した。

### 確かめ

| コマンド | 終了コードと結果 |
| --- | --- |
| `make db-contract` | 0（W1・G1〜G3 が 0 件） |
| `make crate-deps`・`make lib-deps` | どちらも 0 |
| `cargo tree -p fandhe-auth-db-tests -e normal --locked` | DB のドライバの名前の行が 0 |
| `cargo test -p fandhe-auth-db-tests --locked --test mutation` | 0（200 passed・0 failed） |
| `cargo test -p fandhe-auth-db-tests --locked --test audit_append_only_fake` | 0（3 passed・0 failed） |
| `cargo test -p fandhe-auth-adapter-pg --locked --test <上の表と flow_state> -- --ignored <試験名>` | 12 回とも 0（各 1 passed・0 failed。Docker の PostgreSQL） |

流した試験名: `m4_1_is_caught_by_the_delayed_cases`・`m4_2_plain_recovery_secret_is_detected`・`m6_1_is_caught_by_the_injection_case`・
`m7_1_state_is_detected_only_across_processes`・`m8_1_state_is_detected`・`split_read_then_write_is_detected_and_fixed_store_passes`・
`m15_1_is_detected_by_commit_then_cut`・`audb29_rolled_back_read_is_not_success_and_m16_1_is_detected`・`m21_2_is_detected`・
`audit_append_only_case_rejects_update_and_delete_from_app_role`・`m25_1_plain_refresh_is_detected`・
`flow_state_contract_cases_and_split_consume_mutation_on_postgres`

### 受け入れ条件との対応

- 契約 trait と契約テストの本体が DB に依らず同じ: 上の走査と突き合わせの範囲では、食い違いは見つからなかった。流せた DB は PostgreSQL と模擬だけである。
- 変異が DB ごとの実装に用意され全て検知される（`AUDB-44`）: **未充足**。PostgreSQL は模擬だけの 16 件と番号で引ける試験が無い 10 件が残り（`TASK-627`）、`fandhe-db` 側の実測は無い（実行は `AUDB-6` の 2026-10-30 の追記で組込み先。`AUDB-44` の分は置き場の予定で、今の行の要求値は有効）。

### 限界と未決

- 参照実装と模擬の検知は、組込み先の合格にも `AUDB-44`・`AUDB-4` の確定にも数えない（ACPT-7）。PostgreSQL の合格を `fandhe-db` が契約を満たす根拠にしない（`AUDB-6`）。
- 走査は発見的で、人のレビュー（`TASK-83`）の代わりにならない（CG-2）。PoC-1 の 38/38 は旧構成の結果で、今の構成の実測と読まない。
- 「番号で引ける試験が無い」は番号の検索の結果で、同じ性質を別の試験が見ている可能性は残る。
- `TASK-628` を前提に持つタスクの扱いは未決（`D-2026-12-19-2` の (5)(c)。決める人は利用者）。
- `make lint`・`make test` の全体は流していない。

判定: （人が記入）

## 6/6 書き分ける規約とそろえる規約（#918）

基準の commit: `89704401`。実行日: 2026-12-22。対象は `TASK-632`・`AUDB-44`。spec は pin（`503b0ee`）の該当の行を読んだ。

- 受け入れ条件 1（時刻の型・UPSERT の衝突対象・埋め込み禁止が両実装で同じ形）: **未充足**。PostgreSQL の UPSERT の 4 文が規約の文言と合わず、`fandhe-db` 側の実装が無く比べられない。
- 受け入れ条件 2（credential ID の列の型と HMAC の一意性の制約が書き分けとして記録されている）: 下の表に記録した。`AUDB-44` を満たした・確定したとはしない（ACPT-7）。

### そろえる規約

規約の根拠は `AUDB-44`・`D-2026-10-17-45` の (1)。パスは `crates/adapter-pg/` から。

| 規約 | PostgreSQL の側 | `fandhe-db` 側 |
| --- | --- | --- |
| 時刻の型は UTC ミリ秒の `bigint`（`AUDB-36`） | DDL の時刻の列の宣言は全て `bigint`（下の試験の穴あり） | 実装が無く未実測 |
| UPSERT の衝突対象（`AUDB-38`。移管済み） | 下の 6 文のうち 4 文が合わない | 同上 |
| 値を文へ埋め込まない（`AUDB-43`。移管済み） | 走査 Q1〜Q4 が 0 件 | 同上 |

### UPSERT の衝突対象

規約の文言は `A-2026-10-16-10` による（衝突対象は `UNIQUE` 制約の列にし、`PRIMARY KEY` に宣言した列にしない）。
同項は製品の実装と `fandhe-db` の実装の規約で、PoC-1 の実装の書き換えの提案ではないとする。参照実装に当てるのは Claude の読みである。`DO NOTHING` の文も数えた。

| 文（`src/`） | 表 | 衝突対象 | 対象の制約 | 文言との一致 |
| --- | --- | --- | --- | --- |
| `auth_code.rs` の `INSERT_REVOCATION_RECORD` | `auth_code_change_records` | `(code_sha256, kind)` | `UNIQUE` | 合う |
| `issuance.rs` の `INSERT` | `principal_client_issuances` | `ON CONSTRAINT principal_client_issuances_key` | `UNIQUE (principal_id, client_id)` | 対象は `UNIQUE`。指し方は列でなく制約名 |
| `credential.rs` の `INSERT` | `principal_enrollments` | `(principal_id)` | `PRIMARY KEY`（制約名は `_key`） | 合わない |
| `flow_state.rs` の `INSERT` | `flow_states` | `(state_key)` | `PRIMARY KEY` | 合わない |
| `recovery_flow.rs` の `REVOKE_ALL_CREDENTIALS` | `credential_revocations` | `(credential_id)` | `PRIMARY KEY` | 合わない |
| `revocation.rs` の `REVOKE_CREDENTIAL` | `credential_revocations` | `(credential_id)` | `PRIMARY KEY` | 合わない |

2026-12-25 の追記（`TASK-616` 5/8・#867。上の表は記録した時点のもので、書き換えない）: 参照実装の `credential_revocations` は `PRIMARY KEY` をやめ、`credential_id` の hash の排他制約に変えた（長い ID の再適用のため。`AUDB-68`）。制約名は `credential_revocations_credential_id_excl` で、上の表の 2 つの文は `ON CONFLICT ON CONSTRAINT` でその名前を指定する。下の「自然キーの持ち方」の `credential_revocations` も同じ。走査は流し直していない。

- 合わないのは書き方の規約で、一意性は各表の `PRIMARY KEY`・`UNIQUE` の宣言が持つ（下で流した `AUDB-8` の試験が見るのは `credentials` の `credential_id` だけ）。
- 加算式の UPSERT は `adapter-pg` に無い。試験コードの対象なしの `ON CONFLICT DO NOTHING`（障害注入の準備）は範囲外。

### 書き分けるもの

| 項目 | PostgreSQL の形 | `fandhe-db` 向けに決まっている扱い | 共通のまま保つもの |
| --- | --- | --- | --- |
| credential ID の列の型 | `bytea`（`credentials`・`registration_attempts`・`credential_revocations`） | 列の型を DB ごとに書き分ける（`D-2026-10-17-56` の (1)(2)）。形はここに書かない。未実装で比べていない | 契約の型 `CredentialId` は不透明なバイト列で列の型を決めない。一意性は `AUDB-8` |
| ユーザーコードの HMAC の一意性の制約 | 部分一意索引 `device_requests_user_code_hmac_active`。違反は `Rejection::Collision`（要求 ID の重複は `AlreadyRegistered`） | 制約の書き方を DB ごとに書き分ける（`D-2026-10-17-64` の (1)）。形はここに書かない。未実装 | 操作 `insert_unique_user_code` と契約テストの本体 `user_code_cases`（`DGRT-23`） |
| 自然キーの持ち方（`AUDB-37`。移管済み） | `principal_enrollments`・`flow_states`・`credential_revocations` は自然キーが `PRIMARY KEY`（上の UPSERT の表）。採番の列を `PRIMARY KEY` にする表もあり、全ての表は数えていない | `A-2026-10-16-10` で引く（`fandhe-db:TASK-241` の完了まで）。形はここに書かない。未実装で比べていない | 契約 trait の操作（`AUDB-44`） |

PostgreSQL の outbox の貸出は `FOR UPDATE SKIP LOCKED`、有効な署名鍵は部分一意索引 `signing_keys_active_alg_key` のまま（`D-2026-10-17-45` の (1)）。`fandhe-db` 向けの貸出と署名鍵の扱いは `A-2026-10-16-10` で引く（形はここに書かない。未実装で比べていない）。PostgreSQL の側は形を寄せていないので、PoC-1 の確かめ直しの条件には当たらないと読んだ（Claude の読み）。

### 確かめ

| コマンド（`cargo test` は `--locked`） | 終了コードと結果 |
| --- | --- |
| `make sql-embed` | 0（`Q1=0 Q2=0 Q3=0 Q4=0`） |
| `make db-contract` | 0（W1・G1〜G3 が 0 件） |
| `cargo test -p fandhe-auth-adapter-pg --lib` | 0（184 passed。`ddl_time_columns` と `device_request`・`credential` の分類の試験を含む） |
| `cargo test -p fandhe-auth-db-tests --test device_request_user_code` | 0（6 passed。模擬〔モック〕） |
| `-p fandhe-auth-adapter-pg --test type_roundtrip_pg -- --ignored time_columns_are_bigint_and_no_timestamp_types` | 0（1 passed。Docker の PostgreSQL） |
| 同 `--test device_request_contract_pg -- --ignored user_code_cases_leave_no_live_duplicates` | 0（1 passed。同上） |
| 同 `--test credential_contract_pg -- --ignored concurrent_registration_leaves_one_row_per_credential_id` | 0（1 passed。同上） |

### 限界と未決

- 時刻の型の試験の穴: `flow_state::SCHEMA` が `ALL_DDL` に無く（`*SCHEMA*` の名前の定数 40 のうち 39）、カタログの試験も `install_flow_state_schema` を呼ばない。`flow_states.expires_at_ms` が `bigint` であることは目で確かめた。
- 合わない 4 文を直すか例外にするかは未決（決める人は利用者）。この節では直さない。
- 列の型は名前が `credential_id` の列だけを拾った。走査と grep は発見的で、人のレビュー（`TASK-83`）の代わりにならない（CG-2）。
- `AUDB-38`・`AUDB-39`・`AUDB-43` は移管済みで、実行は組込み先。参照実装と模擬の結果を組込み先の合格に数えない（ACPT-7・`AUDB-6`）。
- `TASK-628` を前提に持つタスクの扱いは未決（`D-2026-12-19-2` の (5)(c)）。`make lint`・`make test` の全体は流していない。

### 注（2026-12-22）

- UPSERT の 4 文: 利用者の決定は「今の形で残し閉じる (推奨)」（選択肢への回答。伺ったのは Claude。記録は #912 の issuecomment-7948773970）。`adapter-pg` は試験専用の参照実装で、`A-2026-10-16-10` の UPSERT の規約の対象外として扱う。伺いでは、`D-2026-10-17-45` の (1) が両方の DB でそろえるとしていることも示した。決定は参照実装の 4 文に限り、製品の実装（組込み先）と `fandhe-db` の実装に当てる規約は変えない。
- 残りの追跡先: 変異は `TASK-627`（#3254）、`fandhe-db` の側は `TASK-91`（#4914）・`TASK-94`（#4939）・`TASK-96`（#4951）。
- 上の時刻の型の試験の穴について、`ALL_DDL` とカタログの試験に `flow_states` を足し、`ALL_DDL` への足し忘れで落ちる試験を足した。`cargo test -p fandhe-auth-adapter-pg --locked` に `--lib` を付けて 0（185 passed）、`--test type_roundtrip_pg -- --ignored` で 0（4 passed。Docker の PostgreSQL）。列の型を一時的に `timestamptz`・`integer` にすると両方とも 101。`ALL_DDL` から `flow_state::SCHEMA` を抜くと足し忘れの試験は 101（定数 40 に対して 39）。
- 受け入れ条件の未充足は変わらず、`AUDB-44`・`AUDB-36` を満たした・確定したとはしない（ACPT-7）。

判定: （人が記入）
