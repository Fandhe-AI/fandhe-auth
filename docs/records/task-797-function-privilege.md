# TASK-797 関数の実行権限の点検の記録

`TASK-797`（親 Issue #5354）の記録の置き場。対象のビヘイビアは `AUDB-80`（Must・検討中）。
1/4（Issue #5355）と 2/4（Issue #5356）の節を埋めた。3/4・4/4 は後続の段が追記する。

この文書は洗い出しの整理であり、判定・値の決定・「確定」への変更は人が行う（`ACPT-7`）。
`AUDB-80` は検討中のままで、この文書は充足を主張しない。

- 基準: spec の pin は作業した worktree に `docs/spec` が無く、ID の実在と操作・期待の番号は原文で確かめていない（未検証）。
  2026-12-24 の注（上の文は 1/4 の時点のもので、書き換えない）: 2/4 の段で spec の `origin/main` の `AUDB-80`・`TASK-797` の原文と照合した（2/4 の節）。
- 置き場（`D-2026-12-03-20`）: 規則（契約の検査）は本体に残り、移行ファイルの点検の実行と組込み先の移行での確認は組込み先へ移る予定。
  受け先の行が同じ強さで持つことを人が確かめて記録するまでは、行の要求値は全て有効（同 (4)(c)(i)）。
- spec の本文・PoC の script は逐語で写さず、ID と操作・期待の番号で引く。

## 1/4 点検の対象と観点（#5355）

### 点検の対象

- 本番の DB 実装と migration は組込み先の担当で、この repo に移行ファイル（`*.sql`）は無い（`LIB-14`・`DPOL-38`）。
- 参照実装 `crates/adapter-pg`（試験専用）は、表の定義を各 module の `SCHEMA` の const に持ち、`install_*_schema` で適用する。
  これは試験の準備で migration ではない。
- 2026-12-18 時点で、`crates/adapter-pg/src`・`crates/db-tests`・`crates/core`・`crates/it-harness`・`crates/minimal-host` に
  関数を作る DDL（`CREATE [OR REPLACE] FUNCTION`・`LANGUAGE plpgsql`）は 0 件。`AUDB-80` の「関数を作らない実装では対象 0 件で成立」に当たる。
- 0 件の素通りを充足の根拠にしない（`AUDB-6`）。そのため変異 V4 を必ず観点に入れる。
- `crates/adapter-pg/tests/` が作るトリガ関数（失敗の注入・記録用）は試験の道具で、移行ではない。点検の対象外と読む。
  2/4 で変異の部品に使えるかの候補として、名前だけ挙げる。
- 監査の追記だけの権限（`AUDB-50`）は表の `GRANT` で作り、関数を使わない。`AUDB-80` とは別の行。
- 「移行ファイル」をこの repo の `install_*_schema` の DDL に読み替えるのは書き手の読みで、決定ではない（P1）。

### 点検の観点の一覧

項目 V1〜V4 は `AUDB-80` の操作・期待の番号 (1)〜(4) に 1 対 1。「確かめ方の案」は書き手の読みで、決定ではない。

| 項目 | 操作の要旨 | 期待の要旨 | 確かめ方の案 | 受け持つ段 |
| --- | --- | --- | --- | --- |
| V1 | 全ての DDL を適用した DB で、移行が作った関数を数える | `PUBLIC` に `EXECUTE` が残る関数が 0 件 | カタログの問い合わせ（下の節） | 2/4 |
| V2 | 付与していないロールから、関数を直接 100 回呼ぶ | 成功 0 件（拒否は 42501 として数える）。明示して付けたロールは成功する | 一時ロールからの呼び出しと `has_function_privilege`（下の節）。100 回は試験の条件で要件の値ではない | 2/4 |
| V3 | DDL を足す・変えるたびに V1 を流す | 毎回 V1 が通る | CI の DB ジョブ（`make it-db-ci`）への載せ方が候補。結線は 2/4 で、決めるのは人。候補の挿入点は `crates/it-harness/tests/db_job_frame.rs` の `TODO(TASK-797)` | 2/4 |
| V4 | `REVOKE EXECUTE … FROM PUBLIC` を外した版に差し替える | V1 が検知する（1 件以上と数える） | 関数を 1 つ作る変異用の DDL を試験の中だけに置く。0 件の DDL では変異にならない | 2/4 |

### 実行権限の確かめ方（2/4 への案）

- 関数の特定: `pg_proc` を `pg_namespace` と結び、`pg_catalog`・`information_schema` を除く。
  拡張が持つ関数（`pg_depend` の `deptype = 'e'`）も除く。対象は `prokind = 'f'`（トリガ関数を含む）。
  - `'p'`（プロシージャ）は行の範囲外。`'a'`・`'w'`（集約・ウィンドウ）を含めるかは行に書いてなく、P3 に載せる。
  - PoC は `public` スキーマだけを数えた。スキーマの範囲は P2 に載せる。
- `PUBLIC` に残るかの判定: `proacl IS NULL`（既定の権限には `PUBLIC` の `EXECUTE` が含まれる）、
  または `aclexplode(proacl)` に grantee 0・`EXECUTE` の行がある、のどちらかを「残る」と数える。
  `proacl IS NULL` の見落としが A05（設定の誤り）に当たる。
  照合として `aclexplode(coalesce(proacl, acldefault('f', proowner)))` でも同じ数になることを確かめる案。
- 直接の呼び出し: 付与していない一時ロールから呼び、失敗を SQLSTATE 42501（権限の拒否）として数え分ける。
  - トリガ関数（戻り値の型が `trigger`）は、権限があっても直接の呼び出しが 0A000 で必ず失敗する。
    成功 0 件だけでは権限の証拠にならず、明示して付けたロールの成功（期待 (2)）も直接の呼び出しでは成り立たない。
  - トリガ関数の権限の確かめは、`has_function_privilege(<role>, <oid>, 'EXECUTE')` とカタログ（`proacl`・`aclexplode`）に絞る案。
    付与していないロールは偽、明示して付けたロールは真であることを見る。
  - 表への書き込み（DML）によるトリガの発火では、権限の有無を切り分けられない。
    PostgreSQL は `EXECUTE` をトリガの作成時に確かめ、発火時には確かめないため、「付与したロールだけが成功する」という確かめは成り立たない。
  - 必要なら別の確かめとして、付与していないロールがそのトリガ関数を使うトリガを作ろうとして 42501 で拒否されることを見る案を足す。
- ロール・DB は一時に作り、終了時に必ず消す。名前とパスワードは SQL に連結せず、psql の変数に束縛する。
  パスワードは固定値で書かず、出力しない（`SECR-6`・`AUDB-43`。`scripts/dev-pg-check.sh` の形にそろえる）。
- 置き場: カタログを読む問い合わせは契約テストの本体（`crates/db-tests`）に置かず、DB ごとの実装の側（`crates/adapter-pg` の試験か scripts）に置く（`AUDB-3`）。
  `make db-contract` の走査がその規則の番をするかは、2/4 で確かめる。
- 前提の確かめは既にある（`scripts/dev-pg-check.sh`・`dev/postgres/README.md`）。見ているのは `REVOKE`/`GRANT` が効くことと 42501 だけで、
  カタログの点検・100 回の試行・変異は本 TASK の 2/4 の範囲。

### 観点に置かないもの

- 関数以外（プロシージャなど）への拡大と、`PUBLIC` 以外の広い付与は、行の範囲外（`D-2026-11-04-4`）。
- 組込み先のストレージ実装での実行は組込み先の試験で、この repo の合格に数えない。
- 表の権限（`AUDB-50`）は別の行。

### sub-issue の受け入れ条件との突き合わせ

sub-issue の題名・条件は目安で、正は spec。

- (a) 点検の観点の一覧: 「点検の観点の一覧」の V1〜V4。
- (b) `AUDB-80` に沿う: V1〜V4 が操作・期待 (1)〜(4) に 1 対 1。置き場は `AUDB-3`、範囲外は「観点に置かないもの」。
- (c) 実行権限の確かめ方: 「実行権限の確かめ方」の節。

### 人が決める点（決定はしない）

| 番号 | 点 | 材料 |
| --- | --- | --- |
| P1 | 「移行ファイル」をこの repo の `install_*_schema` の DDL に読み替えてよいか | 今は DDL に関数が 0 件。読み替えなければ点検の対象が無い。決める人は利用者 |
| P2 | 点検の対象のスキーマの範囲 | PoC は `public` だけ。拡張・他のスキーマの関数の扱いは行に書いてない |
| P3 | `prokind` の `a`・`w` を含めるか | 行に書いてない。含めると範囲が広がり、含めないと抜けが残る |

## 2/4 点検の自動化（#5356）

2026-12-24 に書いた。作業した worktree に `docs/spec` は無いが、spec の `origin/main` の `04-behavior/db-contract.md` の `AUDB-80` と `05-tasks.md` の `TASK-797` を読んで照合した。
参照実装の合格は組込み先の合格に数えず、`AUDB-80` は検討中のままである（`ACPT-7`）。

### 構成と置き場

| 層 | 内容 | 自動で走る場所 |
| --- | --- | --- |
| A 静的な検査（Docker 不要） | `ALL_DDL` の関数の作成と `REVOKE` の対応、`src/` の関数の作成・関数への `PUBLIC` の付与・`ALTER DEFAULT PRIVILEGES` が `ALL_DDL` の外に無いこと。置き場は `crates/adapter-pg/src/ddl_function_privilege.rs` | `make test`（CI の `build-test`） |
| B カタログの点検（正の確かめ） | 実 PostgreSQL で V1〜V4。置き場は `crates/adapter-pg/tests/function_privilege_pg.rs` | `make it-db`（手で起動）。CI には載せていない |

| 項目 | 試験 |
| --- | --- |
| V1・V3 | `no_public_execute_after_each_install`（適用を 1 つ足すごとに 0 件を確かめる）。適用の一覧の足し忘れは `every_install_fn_is_in_the_list`（Docker 不要） |
| V2 | `direct_call_is_denied_without_grant` |
| V4 | `revoke_omissions_are_detected` |

層 A は発見的な走査である。引数の型は読まないため、同じ名前の 2 つ目の作成と、作成済みの名前への `DROP FUNCTION IF EXISTS` は不合格に倒す。
`E'…'` の文字列と、`grant` と `public` の両方を含むリテラル（`DO` や関数の本体を含む）も、中を読まずに不合格に倒す。
実行時に組み立てる SQL（語を分けて連結する形を含む）は見えず、`src/` との突き合わせは出現数だけで、どの定数かは照合しない。
層 A は定数の適用の有無と定数の間の順を見ない（一覧の並びと `install_*` の順が違っても合格する）。層 B で確かめる。
既存の試験 `all_ddl_lists_every_schema_const` の先頭語の許可は `CREATE `・`ALTER ` のまま。関数を足すときは `REVOKE` を作成と同じ定数に書き
（今の `install_*` は `sqlx::query` で 1 文だけなので、その適用は `sqlx::raw_sql` に替える）、別の定数が要るときは人に確かめて許可を足す。

### 実行と結果

| コマンド | 終了コード | 結果 |
| --- | --- | --- |
| `cargo test -p fandhe-auth-adapter-pg --lib --locked ddl_` | 0 | 10 件が成功（名前に `ddl_` を含む絞り込み） |
| `cargo test -p fandhe-auth-adapter-pg --test function_privilege_pg --locked -- --include-ignored --nocapture` | 0 | 4 件が成功 |

- V1・V3: `install_*` を 17 個適用。表 39、対象の関数 0、`PUBLIC` に `EXECUTE` が残る関数 0。参照実装は関数を作らないので、検知の力は V4 で確かめる。
- V2: 100 回の試行の対象は試験が作る 2 つの関数（通常・トリガ）で、参照実装の関数ではない。あわせて利用者の関数の全件で、付与の無いロールの
  `has_function_privilege` が偽であることを確かめた。参照実装の関数は今は 0 件で、全件は試験用の 2 件である（付与したロールでは 2 件が真）。
  付与の無いロールは通常・トリガとも 100 回中 `42501` が 100。付与したロールは通常の関数が 100 回成功、トリガ関数は `0A000` が 100（成功に数えない）。
- V4: 対照は対象 2・残り 0。`REVOKE` なし（通常）・`REVOKE` なし（トリガ）・`PUBLIC` への再付与・引用付きの `"public"` への再付与・作り直しは、それぞれ残り 1 でその関数の名前を返した。
- 一時的な変異（コミットしていない）: `REVOKE` の無い関数を `src/` の DDL と `ALL_DDL` に足すと、層 A の 1 件と層 B の V1・V2・V4 が失敗した。
  適用の一覧から 1 つ外すと、呼び忘れの試験が失敗した。
  `ALL_DDL` の外に `PUBLIC` への付与と `ALTER DEFAULT PRIVILEGES` の定数を足すと層 A の突き合わせが失敗し、
  付与の無いロールに `GRANT` を足すと層 B の V2 が失敗した。

### 1/4 への補足

- トリガ関数の直接の呼び出しは、付与の有無を SQLSTATE（`42501` と `0A000`）で区別できた。1/4 の案の `has_function_privilege` は前提の確かめにも使った。
- `make db-contract` が見るのは `crates/db-tests` と `crates/core` の契約で、`crates/adapter-pg` は見ない。カタログの問い合わせは `adapter-pg` の試験にだけ置いた（`AUDB-3`）。

### 人が決める点（決定はしない）

- P1〜P3 は未決のまま。この段で使った範囲（`install_*` の DDL を移行と読む、非システムの全スキーマ、拡張の関数は除く、`prokind = 'f'`）は読みで、決定ではない。
- P3 の材料: 集約（`prokind = 'a'`）は、遷移関数の実行権限が呼び出し元ではなく集約の所有者で確かめられる可能性があり、未実測である。
- P4: 層 B を CI の DB ジョブ（`make it-db-ci`）に載せるか。決める人は利用者。案は `scripts/it-db-ci.sh` に
  `-p fandhe-auth-adapter-pg --test function_privilege_pg` を、既存と同じ「一致 0 件は失敗」の確かめ付きで足すこと。
  影響は sqlx のビルド時間（ジョブの時間の上限に収まるかは未確認）と、「枠の試験だけ」と書いた記述（`ci.yml`・`Makefile`・`scripts/help.sh`・`README.md` など）の更新。
- P5: `AUDB-80` の操作 (2) はトリガ関数を直接呼ぶ形で、期待には明示して付けたロールの成功がある。PostgreSQL ではトリガ関数の直接の呼び出しは権限があっても
  `0A000` で失敗するため、この段は付けたロールの成功を通常の関数で確かめ、トリガ関数は `42501` にならないことと `has_function_privilege` で確かめた。この読みでよいかは利用者が決める。
- 限界: `SET ROLE` は主体の分離の証明ではない。プロシージャと `PUBLIC` 以外の広い付与は行の範囲外。

### 2026-12-24 の追記（#7753。上の文は記録した時点のもので、書き換えない）

#### 利用者の決定（#5354 の 2026-12-24 のコメント。spec への記録はまだ）

| 番号 | 決定の要旨 |
| --- | --- |
| P1 | 「移行ファイル」は、参照実装が DB の表などを作る定義（`install_*_schema`）と読む |
| P2 | 対象は、拡張が作った関数を除く、システム以外の全スキーマ |
| P3 | 普通の関数に加え、集約（`a`）とウィンドウ（`w`）の関数も数える |
| P4 | 実 DB での点検を CI の DB のジョブ（`make it-db-ci`）に足す。`ci.yml` は説明のコメントを合わせる変更だけ。増える時間は足す PR で測る |
| P5 | トリガ用の関数は `has_function_privilege` で確かめ、許可した相手の成功は普通の関数で確かめる |

`AUDB-80` は検討中のままである。

#### 実装の読み（決定ではない）

- 層 B は `prokind` が `f`・`a`・`w` のものを数える。層 A は `CREATE AGGREGATE`・`DROP AGGREGATE`・`ALTER AGGREGATE` も関数と同じに扱う
  （ウィンドウは `CREATE FUNCTION … WINDOW` の形で、もともと拾う）。
- プロシージャと `PUBLIC` 以外の広い付与は、`AUDB-80` の行の範囲外なので対象にしない（`D-2026-11-04-4`）。
- P4 により、層 B は `make it-db-ci`（CI の `it-db-ci` ジョブ）でも流れる。上の表の「CI には載せていない」はこの追記より前の状態である。
- ウィンドウの関数の変異は、組込みの実装を `LANGUAGE internal` で参照して試験の中で作る（superuser が要る）。
- `make it-db-ci` は、点検の V1・V2・V4 の試験名が一覧に無ければ失敗する（`scripts/it-db-ci.sh`）。

#### 確かめ（流して分かった事実。参照実装の PostgreSQL 17）

- 集約とウィンドウの呼び出しを 100 回ずつ試し、付与の無いロールは 100 回とも `42501`、付与したロールは 100 回とも成功した。
- 試験用の関数の `prokind` はカタログで `a`・`f`・`f`・`w` だった。C 言語で書いたウィンドウの関数は作って確かめていない（カタログの問い合わせは実装の言語で絞らない）。

遷移関数の権限:

試験 `aggregate_transition_function_is_checked_against_owner`。どちらも呼び出し元には集約の `EXECUTE` を付けた。

| 所有者の遷移関数の `EXECUTE` | 呼び出し元の遷移関数の `EXECUTE` | 集約の呼び出し（100 回） |
| --- | --- | --- |
| あり | なし | 100 回成功 |
| なし | あり | 100 回 `42501` |

遷移関数の権限は集約の所有者で確かめられた。そのため、集約に `PUBLIC` の実行権限が残ると、遷移関数を直接は呼べないロールも集約を通して動かせうる。
確かめたのは遷移関数（`SFUNC`）だけで、終了関数・結合関数・移動集約の関数は流していない。

流したコマンド（`cargo` の 2 件と `make lint` は、Rust の最後の変更の後、`scripts/it-db-ci.sh` に試験名の確かめを足す前に流した）:

| コマンド | 終了コード | 結果 |
| --- | --- | --- |
| `cargo test -p fandhe-auth-adapter-pg --test function_privilege_pg --locked -- --include-ignored` | 0 | 5 件が成功 |
| `cargo test -p fandhe-auth-adapter-pg --locked` | 0 | 225 件が成功、`#[ignore]` の 215 件は流していない |
| `make lint` | 0 | |
| `make it-db-ci` | 0 | `db_job_frame` が 1 件、`function_privilege_pg` が 4 件成功 |
| `make check` | 0 | |
| `make ci-needs` | 0 | `ci-complete` の `needs` は 10 ジョブ |
| `bash scripts/hooks/test-hooks-7.sh` | 0 | 277 件が成功 |
| `bash scripts/hooks/test-hooks-16.sh` | 0 | 851 件が成功 |

`cargo` を差し替えて `scripts/it-db-ci.sh` を流すと、V1・V2・V4 の試験名のどれか 1 つが一覧に無いとき終了コード 1 になった。

手元の `make it-db-ci` の時間（`-j 3`、依存の crate は取得済み。CI の時間ではない）:

| | 空の出力先 | 直後の再実行 |
| --- | --- | --- |
| 点検を足す前 | 13 秒 | 7 秒 |
| 点検を足した後 | 40 秒 | 13 秒 |

## 3/4 契約テストへの割り当ての案（#5357）

後続の段が追記する。

## 4/4 利用者の記録（#5358）

後続の段が追記する。
