# TASK-798 契約テストの本体の DB 固有の記述の記録

`TASK-798`（親 Issue #5359）の記録の置き場。対象のビヘイビアは `AUDB-81`（Must・検討中）で、`AUDB-3`（確定）を新しい構成で
確かめ直す範囲を定める行である。1/6（Issue #5360）の節を埋め、2/6〜6/6 は各 Issue で節を足す。

この文書は時点の記録で、規則の正本ではない。実行したコマンドと出力の事実、および「Claude の読み」と書いた分類だけを持つ。
範囲の決定・判定・「確定」への変更は人が行う（`ACPT-7`）。`AUDB-81`・`AUDB-3` の充足は主張しない。spec の本文は転記せず ID で引く。

## 1/6 DB 固有の記述の洗い出し（#5360）

### 1. 基準

- 実測日: 2026-12-31。base は `origin/main` の `944e27024bf9193ec90d16611194b6dd8732b247`。
- 読んだ spec: pin の `4f27db38456c7beba9852514baa7d4aff95d7bed`。spec の `origin/main`（`30fab29514f7754cd8c7e097e6038b5ae59ca224`）との
  差に、`AUDB-3`・`AUDB-5`・`AUDB-81` の行と `TASK-798` の欄の変更は無い。
- `grep` 系の終了コード 1 は該当 0 件を指す。パスはリポジトリのルートから。ただし `src/`・`tests/` で始まるパスは
  `crates/db-tests/` から（5 節の spec repo のパスを除く）。

### 2. 範囲と語の一覧

語の一覧は `AUDB-3` と同じで、範囲は `AUDB-81` の「走査の範囲」による。走査は `TASK-584` の
`scripts/check-db-contract.sh`（群 A）にあり、次のように対応する。

| `AUDB-81` の範囲 | 走査の定義 |
| --- | --- |
| 含める: (A) の全てのソース、(B) の実行されるコード | `crates/db-tests/` の `*.rs` の全部（`src/` と `tests/`。未追跡の新しいファイルも入る） |
| 除く (1) コメント | 文書のコメントを含むコメント。当たりは X1（参考） |
| 除く (2) `#[cfg(test)]` の項目 | 行頭の `#[cfg(test)]` の項目。当たりは X2（参考） |

走査は `AUDB-81` より広く数える箇所がある。`#[cfg(test)] mod x;` で分けたファイルは除かない
（`src/contract/pending_seal_port/mocks.rs` が 1、`src/contract/pending_start_store/{mocks,fault_mocks}.rs` が 2、
`src/contract/session_token_store/mocks.rs` とその下が 13 の、
計 16 ファイル）。走査の限界は script の冒頭にある。

### 3. ファイルの分類（Claude の読みで、決定ではない）

(A) は契約テストの本体、(B) は試験の道具（`AUDB-81` の前提）。件数は `git ls-files 'crates/db-tests/*.rs'` による。

| 置き場 | 件数 | 分類 |
| --- | --- | --- |
| `src/contract.rs`・`src/contract/` | 178 | (A)。`#[cfg(test)]` の模擬の 16 ファイルを含む |
| `src/suite.rs`・`src/suite/` | 10 | (B)。入口と報告の集計 |
| `src/runner.rs` | 1 | (B)。流す枠と結果の記録 |
| `src/mock.rs` | 1 | (B)。依存ポートの模擬の部品 |
| `src/lib.rs` | 1 | crate の根（module の宣言とコメント） |
| `tests/` | 141 | (B)。偽の実装・変異による道具と表の試験。行の (A)(B) に明示は無い |

合計 332（`src/` 191・`tests/` 141）。

### 4. DB 固有の記述の一覧

`bash scripts/check-db-contract.sh` の終了コードは 0。出力は、群 A の対象 332 ファイル、W1（範囲の中の語）0 件、走査の誤り 0 件、
X1 4 件、X2 0 件。対象の件数は `git ls-files` の件数と一致する。

`AUDB-3` の追記は、コメントと `#[cfg(test)]` の当たりも「直書き」と数えている。そこで直書きの箇所は、範囲の中と外を分けて示す。

- 範囲の中（W1）: **0 件**（332 ファイル）。
- 範囲の外（X1・X2）: 3 行の 4 件。全て X1（コメント）で、X2 は 0 件。spec の数えた 4 件と同じ種類（範囲の外の当たり）だが、
  別の記述である（5 節）。

| 箇所 | 語 | 分類 | 種別 | 範囲 |
| --- | --- | --- | --- | --- |
| `crates/db-tests/src/lib.rs:7` | `sqlx` | crate の根 | コメント | 外 |
| `crates/db-tests/src/lib.rs:7` | `sqlstate` | crate の根 | コメント | 外 |
| `crates/db-tests/src/runner.rs:5` | `sqlx` | (B) | コメント | 外 |
| `crates/db-tests/tests/mutation/credential_m1_1.rs:63` | `INSERT` | (B) | コメント | 外 |

### 5. `TASK-798` の「直書き 4 件」との対応

`TASK-798` の「内容」の「直書き 4 件」（`AUDB-3` の追記が数えた 4 件）は、PoC の `03-poc/library-boundary-remediation/crates/db-tests/src/lib.rs`
（spec repo）の記述である。この repo の X1 の 4 件とは別物である。

| PoC の行 | 記述の種類 | この repo |
| --- | --- | --- |
| 117 | 誤りの内訳の欄の文書のコメント | 対応する欄は無い |
| 120 | 誤りの種類の名前を返す関数の文書のコメント | 対応する関数は無い |
| 281 | `#[cfg(test)]` の試験の入力の文字列 | 対応する試験は無い |
| 288 | `#[cfg(test)]` の試験の期待の文字列 | 対応する試験は無い |

確かめ方: `git grep -nwE 'Tally|dberr|dberr_breakdown|error_kind' -- crates/db-tests` が終了コード 1。
`crates/core/src/db_contract/store_error.rs` の `StoreError` は `Retryable`・`Rejected`・`Unknown` の 3 つで、DB の説明の文字列を持つ
列挙子は無い。

### 6. 参考: 語の一覧・走査の限界の外（合否に数えない）

該当するかは判定しない。探した範囲は以下の検索だけで、網羅ではない。

**引用符の無い、SQLSTATE のコードと同じ数字**
（`git grep -nwE '(40001|40P01|23505|23503|23514|23502|25006|25P02|55P03|57014|57P01|08006|08003|42501|42P01|22001|53300)' -- crates/db-tests`）。
当たりは次の 2 件で、前後のコードからはどちらもケースの連番の起点である（Claude の読み）。

- `crates/db-tests/src/contract/revocation/principal_injection.rs:174`（`40001`）
- `crates/db-tests/src/contract/revocation/credential_delete.rs:346`（`22001`）

**デッドロックの件数**（`git grep -niE 'deadlock' -- crates/db-tests`）。当たりは `src/contract/token/concurrent.rs:11`（コメントの中の試験名）を除き
全て `crates/db-tests/src/contract/token/concurrent/ratio.rs`（(A)）にある。語の一覧の外の語だが、判定に使う実行されるコードである。

| 行 | 内容 |
| --- | --- |
| 31・41・58 | 標本の欄 `deadlocks` と、その受け渡し |
| 35 | 文書のコメント |
| 65・68 | 出力の行への書き出し |
| 104 | 合格の行の固定の文字列 |
| 134・136・137 | 判定と、不合格の理由の文字列 |
| 176・242・245・281・284・288 | `#[cfg(test)]` の試験 |

`AUDB-81` の行は、誤りの内訳の種類の名前を DB に依らない語にする規則を、(B) の実行されるコードに置いている。`ratio.rs` は
(A)（3 節の Claude の読み）なので、この文のままではその規則の対象の外に読める。当たるかは判定せず、2/6・3/6 への論点とする。

参考: 契約側（`crates/core` の `db_contract`）の走査 `crates/core/tests/db_contract_classify/contract_side.rs` は、`deadlock` と
`serializ` も DB 固有の語に数えている。対象は契約側だけで、`crates/db-tests` には掛かっていない。

**DB の型の名前**（`git grep -niE 'bytea' -- crates/db-tests`）。PostgreSQL の型名 `bytea` が、(A) の
`crates/db-tests/src/contract/type_roundtrip.rs` の実行されるコードにある（列挙子 `Bytea` が 23 行、文字列が 34 行、ケース ID
`ADB-21/bytea` が 44 行、操作の名前 `round_trip_bytea` が 152 行ほか）。`tests/` の偽の実装と試験にも、同じ操作・欄・列挙子の名前がある。
語の一覧の外の語で、型の往復の行（`AUDB-36`）に対応する。当たるかは判定せず、2/6・3/6 への論点とする。

**小文字の SQL の形**（`git grep -niE '\b(for update|skip locked|on conflict|returning|select [a-z_*]+ from|insert into|update [a-z_]+ set|delete from|begin;)' -- crates/db-tests`）
は終了コード 1。

**識別子と文字列の中の似た語**

- `begin|Begin`（`git grep -nE 'begin|Begin' -- crates/db-tests`。部分一致）: 409 行・38 ファイル。例は
  `src/contract/credential/lifecycle.rs:51` の `begin_write_watch` と、保存の口の操作の名前。
  SQL の `BEGIN` ではないと読む。
- `OnConflict|_ON_CONFLICT`（`git grep -nE 'OnConflict|_ON_CONFLICT' -- crates/db-tests`。部分一致）: 43 行・4 ファイル
  （`src/contract/session_token_store/mocks/logout.rs`・`tests/mutation/frame.rs`・
  `tests/mutation/identity_link_unlink_m74.rs`・`tests/session_own_revoke_fake.rs`）。型・定数の名前。
- `setup: insert not ok`・`setup insert not ok` の形の文字列。例は `src/contract/acting_idle.rs:122`・
  `src/contract/auth_code/session_scope.rs:158`。

**製品・概念の語**
（`git grep -nE 'PostgreSQL|Postgres|\bPG\b|fandhe-db|fandhe_db|adapter-pg|adapter_pg|SERIALIZABLE|MySQL|SQLite|sqlite|mysql|redb|Redis|redis' -- crates/db-tests`）。
39 行・28 ファイルで、全て `//` で始まるコメントの行である。例は `src/contract/recovery_flow/reissue_revokes.rs:86`・`147`、
`src/contract/type_roundtrip.rs:135`、`src/contract/device_request.rs:22`。

**`crates/db-tests` の外の `*contract_tests.rs`**（`crates/core/src/`・`crates/minimal-host/src/` の 19 ファイル）。
群 A と同じ語と、引用符で囲んだ 5 文字の大文字・数字の検索は、コメントを含めて終了コード 1。これらを `AUDB-81` の範囲に
入れるかは判定しない。

### 7. `AUDB-81` の操作の現況

| 操作 | 現況 |
| --- | --- |
| (1) 範囲の中を数える | W1 0 件（4 節） |
| (2) 範囲の定義の一致と、ファイルを足したときの取り込み | 出力の冒頭に含める・除くを出す。一覧は `git ls-files`（未追跡を含む）で作り、個別の除外は無い。(A)(B) の区別は出力に無い。足したファイルは自己試験 `newfile`（合成の見本）で確かめていて、実際の木には足していない |
| (3) 除いた対象を別の行で出す | X1 4 件、X2 0 件 |
| (4) 変異の検知 | 自己試験 `sqlbody`（`src/contract/x.rs` の SQL の語）と `sqlstatecode`（`src/runner.rs` のコード）が合成の見本で当たる。実行の冒頭で毎回流れる。実際の木を変えた版は流していない |
| (5) 本体から `#[cfg(test)]` の項目を参照する件数 | 走査は数えない。`#[cfg(test)]` の外のコードからの参照は、下の確かめでは 0 件。3 節で (A) に含めた模擬の 16 ファイル（それ自体が `#[cfg(test)]`）からの参照はあり、この 0 件に入らない（例: `src/contract/pending_seal_port/mocks.rs:16`）。模擬を (A) と数えるかは 2/6 の論点とする |

(5) の確かめ: `cargo check -p fandhe-auth-db-tests --lib --locked` が終了コード 0（cargo 1.100.0）。このビルドでは `#[cfg(test)]` の
項目が無いので、ライブラリの残りのコードから参照があればコンパイルに失敗する。`#[cfg(test)]` の属性は
`git grep -nE '^\s*#\[cfg\(test\)\]' -- crates/db-tests` で 23 件（全て `src/`）。`cfg(any(..test..))`・`cfg(all(..test..))` の形は無い。

### 8. 後続の段への申し送り

- 2/6（走査の定義）: 語の一覧と除外 2 つの走査は既にある。残る論点は、(A)(B) の区別を出力に持たせるか、(5) の数え方、
  実際の木で (2)(4) を確かめるか。
- 2/6・3/6: 6 節の `deadlocks` と `bytea`、`tests/` と `src/lib.rs` の分類、`crates/db-tests` の外の `*contract_tests.rs`。
- 4/6（範囲の決定）は人が行う。
- #8343（契約テストの入口が無い口）は open。入口の形が変われば、この一覧は取り直す。

## 2/6 走査の定義（#5361）

### 1. 基準

- 実測日: 2027-01-01。base は `origin/main` の `da572be46f1a77ceed6c4e7f030558af83241b72`。走査は本節と同じ PR の変更後のもの。
- spec の pin: `30fab29514f7754cd8c7e097e6038b5ae59ca224`。この段の作業では spec の行の原文を取得して照合していない（未確認）。
  1/6 の 1 節は、この SHA と 1/6 が読んだ pin の間に `AUDB-3`・`AUDB-81` の行の変更が無いと記録している。操作の番号は 1/6 の 7 節に拠る。
- 走査そのものは `TASK-584` の `scripts/check-db-contract.sh`（群 A）にある。この段は範囲の定義の文言と自己試験だけを足し、
  規則・語の一覧・終了コードは変えていない。

### 2. 範囲の定義（Claude の案で、範囲の決定は 4/6 で人が行う）

| 区分 | 内容 |
| --- | --- |
| 含める | 契約テストの本体の全ソースと、試験の道具の実行されるコード。実体は `git ls-files` が出す `crates/db-tests/` の `*.rs` の全部（未追跡を含む） |
| 除く (1) | 文書のコメントを含むコメント（X1 として参考に出す） |
| 除く (2) | `#[cfg(test)]` の項目（X2 として参考に出す） |
| `AUDB-81` より広く数える | `tests/` の全体と、`#[cfg(test)] mod x;` で分けたファイル。範囲を狭めるには spec の行の更新が先に要るので、除外を足していない |

ファイル名の個別の除外・許可リストは無い。自己試験 `newfile`・`toolscope`・`splitmod` が確かめるのは、渡されたファイルを awk が数えることだけである。
対象の一覧を作る処理（`TARGET_DIR`・`list_rs`）は自己試験を通らず、そこを狭めても自己試験では気づけない。一覧の確かめは 3 節の件数の照合（時点の記録）による。

### 3. 本体のファイルが対象に入っていることの確かめ

`git ls-files 'crates/db-tests/*.rs'` は 357 件で、走査の `files:` の 357 と一致する。分類は Claude の読みで、決定ではない。

| 置き場 | 件数 | 分類 |
| --- | --- | --- |
| `src/contract.rs`・`src/contract/` | 193 | 本体。`#[cfg(test)] mod x;` の模擬の 16 ファイルを含む |
| `src/suite.rs`・`src/suite/` | 11 | 道具 |
| `src/runner.rs`・`src/mock.rs` | 2 | 道具 |
| `src/lib.rs` | 1 | crate の根 |
| `tests/` | 150 | 道具 |

### 4. `AUDB-81` の操作との対応

実際の木の試行は、この PR の走査を含むコミットの `scripts/`・`crates/` を作業ツリーの外の一時の写しに展開して流した（写しは削除した）。

| 操作 | 規則・出力 | 自己試験 | 実際の木の写し |
| --- | --- | --- | --- |
| (1) 範囲の中を数える | W1 と `files:` | `sqlbody`・`sqlstatecode` ほか | 基準: 終了コード 0、W1 0 件、357 ファイル |
| (2) 範囲の定義の一致と、足したファイルの取り込み | 出力の `scope A:` の行。spec の行の原文との一致は、この段では照合していない（1 節） | `newfile`・`toolscope`・`splitmod`（awk の側だけ。2 節） | `src/contract/` に語の無い `.rs` を 1 つ足すと 358 ファイル、終了コード 0 |
| (3) 除いた対象を別の行で出す | X1・X2 の行 | `excluded`・`toolscope` | 基準: X1 5 件、X2 0 件 |
| (4) 変異の検知 | W1 と終了コード 1 | `sqlbody`・`sqlstatecode` | `src/contract/session.rs` に SQL の語の定数を足すと W1 1 件・終了コード 1。`src/runner.rs` に SQLSTATE のコードの定数を足すと W1 1 件・終了コード 1 |
| (5) 本体から `#[cfg(test)]` の項目を参照する件数 | 走査は数えない（5 節） | なし | なし |

### 5. 操作 (5) の数え方（Claude の案）

走査に足さず、コンパイルで数える。`cfg(test)` の付かないライブラリのビルドには `#[cfg(test)]` の項目が無いので、
本体からの参照が 1 件でもあればコンパイルに失敗する。文字列の走査で参照を推定するより強い。

- `cargo check -p fandhe-auth-db-tests --lib --locked` は終了コード 0（cargo 1.100.0）。
- `make lint` の `cargo clippy --workspace --all-targets --locked -- -D warnings` は、`tests/` のために同じライブラリを `cfg(test)` なしでもビルドする。
- `#[cfg(test)]` の属性は `git grep -nE '^\s*#\[cfg\(test\)\]' -- crates/db-tests` で 24 件（全て `src/`）。
- 限界: `cfg!(test)`・`cfg(not(test))` の分岐はコンパイルの失敗にならない。
  `git grep -nE 'cfg!\(test\)|cfg\(not\(test\)\)|cfg\((any|all)\([^]]*\btest\b' -- crates/db-tests` は終了コード 1（0 件）。
  展開されないマクロの中も見えない。
- 模擬の 16 ファイルはそれ自体が `#[cfg(test)]` の項目で、そこからの参照はこの数え方に入らない。模擬を本体と数えるかは下の論点とする。

### 6. 1/6 からの差

対象は 332 から 357 ファイル、X1 は 4 件から 5 件、`#[cfg(test)]` の属性は 23 件から 24 件になった。base が進んだためで、
W1 は 0 件のまま。増えた X1 は `src/contract/jwks_fetch/harness.rs:194`（`sqlstate`。コメント）。1/6 の節は時点の記録なので書き換えない。

### 7. 3/6・4/6 への論点（判定しない）

- `src/contract/token/concurrent/ratio.rs` の `deadlocks`（語の一覧の外。1/6 の 6 節）。
- `src/contract/type_roundtrip.rs` と `tests/` の `bytea`（語の一覧の外。同）。
- `tests/`・`src/lib.rs`・`#[cfg(test)]` の模擬のファイルの分類。
- `crates/db-tests` の外の `*contract_tests.rs`（`git ls-files` で数えて `crates/core/src/` に 16、`crates/minimal-host/src/` に 5 の計 21 ファイル）を範囲に入れるか。
- 本体のファイルの中に直に書いた `#[cfg(test)]` の項目（`src/contract/` の 8 ファイル）も除外 (2) で除いている。`AUDB-81` の「(A) の全てのソース」と合うか。今は X2 0 件で結果は変わらない。

`AUDB-81`・`AUDB-3` の充足・確定は主張しない。

## 3/6 移す案と走査の範囲を変える案（#5362）

### 1. 基準

- 実測日: 2027-01-01。base は `origin/main` の `8c04da257c7e5585b406d47bceee3bd64692685a`。spec の pin は 2/6 と同じ。
- pin の本文で読んだもの: `AUDB-3`・`AUDB-6`・`AUDB-33`・`AUDB-36`・`AUDB-81` の行、`TASK-798` の欄、`D-2026-12-22-8` の (5)(f)、
  `D-2026-12-24-8` の (5)(l)、`D-2026-12-05-4`。`AUDB-81` の含める・除くの 2 項目は、2/6 の 2 節の表の上 3 行と同じ読み。
- `bash scripts/check-db-contract.sh` は終了コード 0。W1 0 件、X1 5 件、X2 0 件、357 ファイル。W2 0 件（X1 5・X2 13・X3 194）。
  実測の時点で open だった #8416 は、その後 base に入った（`a51beb660`）。流し直しで群 A は 358 ファイルになり、ほかの件数は同じ。
- **今の範囲では、移さないと合格しない直書きは 0 件である。** 以下は範囲を見直す場合の案と影響だけで、範囲の決定はしない（`ACPT-7`）。
  「向き」は Claude の読み。

### 2. 論点ごとの案と影響

論点 1〜5 は 2/6 の 7 節の順。6・7 はこの段で足した。M は移す・言い換える案、R は走査の範囲・語の一覧の案（R0 は今のまま）。
状態は全て **未決**。

**1. `ratio.rs` の `deadlocks`**（状態: 未決）

- M1: DB に依らない名前に変える。出力の行の `deadlocks=` が変わり、`task-596-run-time-ratio.md` の記録の行と字面がつながらなくなる。
  欄は非公開で、公開の署名の型は変わらない。概念は `AUDB-33` の期待に残る。
- M2: 件数の判定を呼び出し側（DB ごとの試験）へ移す。`from_report` の引数が変わる破壊的変更で、使う側は
  `crates/adapter-pg/tests/refresh_concurrent_ratio_pg.rs`。件数と比を 1 つの判定にした形が崩れ、呼び出し側が件数を
  見落とせる（緩める向きになりうる。`AUDB-33`・`AUDB-6`）。
- R0: 今のまま（語の一覧の外）。R1: `deadlock` を語に足す（厳しくする向き）。M1 か M2 が先か同時に要る。

**2. `type_roundtrip.rs` と `tests/` の `bytea`**（状態: 未決）

- M1: 列挙子・欄・メソッド・ケース ID を中立の名前にする。`RoundTripKind::Bytea`・`RoundTripSamples::byteas`・
  `TypeRoundTrip::round_trip_bytea` は公開で、破壊的変更（`!` と版の上げ。`fandhe-auth-db-tests` は API 差分の検査の対象）。
  `crates/adapter-pg/tests/type_roundtrip_pg.rs`、`tests/` の偽の実装と試験、`t718-mutations-fakes.md` の `ADB-21/bytea` に及ぶ。
- M2: 型の往復の枠を DB ごとの試験へ移す。本体の一式から流せる契約テストが減る（**緩める向きになりうる**。受け先で流さなければ、型の往復の不一致を見逃す。`AUDB-36`・`AUDB-6`）。`AUDB-36` は確定の行で、外へ移る部分も、
  受け先の行が同じ強さで持つことを人が確かめて記録するまで今の行が有効（行の 2026-12-03 の追記）。
- R0: 今のまま。R1: `bytea` を語に足す（厳しくする向き）。M が先か同時に要る。`uuid`・`text` などほかの型名の扱いも決める必要がある。

**3. `tests/`・`src/lib.rs`・`#[cfg(test)]` の模擬の分類**（状態: 未決）

- M: 無し（W1 0 件で、移す記述が無い）。
- R0: 今のまま全部数える。R1: 出力に (A)(B) の内訳を足す（合否は不変。公開 API への影響は無い）。
- R2: 模擬や `tests/` を除く（**緩める向き**）。試験の側に足した語を見逃す。2/6 の 2 節のとおり、行の更新が先。

**4. `crates/db-tests` の外の `*contract_tests.rs`（21 ファイル）**（状態: 未決）

- この段の確かめ: 21 ファイルに `grep` で、W1 の語の一覧と引用符の 5 文字（大小を区別。終了コード 1）、`sqlstate`・
  `deadlock`・`bytea`（区別しない。`xargs` 経由で 123）を掛けて 0 件。参考: コメントに `PostgreSQL`・`ROLLBACK` が各 1 行。
- M: `db-tests` へ寄せる。21 ファイルは全て `use super::` か `use crate::` を持つ。`core` の偽の実装（`ports::fixed` など）は
  `#[cfg(test)]` の非公開で、使うものは公開が要る。依存の全量は未確認。
- R0: 今のまま。R1: 名前の形で範囲に足す（厳しくする向き。別の名前のファイルは入らない）。R2: `minimal-host` の 5 ファイルだけ
  足す（厳しくする向き）。`core` の 16 ファイルは群 C（W2）が同じ語で数えている。ただし引用符のコードは参考（X3）で、
  ファイル内の `#[cfg(test)]` の項目は除く。R1・R2 は `AUDB-81` の前提（契約テストの crate）の外で、行の文言の扱いが要る。

**5. 本体のファイルに直に書いた `#[cfg(test)]` の項目（`src/contract/` の 8 ファイル）**（状態: 未決）

- M: 別ファイルに分ける（今の走査では、分けたファイルは数えられる）。公開 API への影響は無い。
- R0: 今のまま除く（`AUDB-81` の除く (2)）。R1: (A) では除かずに数える（厳しくする向き。除く (2) の文言との関係を行で決める）。
- 今の語の一覧では X2 0 件なので、件数は変わらない。論点 1 の R1 と、この論点の M か R1 を合わせて採ると、`ratio.rs` の
  `#[cfg(test)]` の中の `deadlock` も範囲の中の当たりになる（先か同時に直す）。

**6. X1 のコメントの語**（状態: 未決）

- M: 言い換えて 0 件にする。動作と公開 API は変わらない。何に依存しないかを名前で示す説明（`src/lib.rs`・`src/runner.rs`）は薄くなる。
- R0: 今のまま除く（参考の件数）。R1: コメントも数える（厳しくする向き。`AUDB-81` の除く (1) が変わるので、行の更新が先。今の X1 の 5 件を先か
  同時に直す）。行が「他の案」として採らなかった全文の走査の一部で、`#[cfg(test)]` の項目は含まない。

**7. `src/contract/jwks_fetch/harness.rs` の組み立てた文字列**（2/6 に無い論点。状態: 未決）

- 195 行は、署名方式の名前が SQLSTATE の形の規則に当たらないよう `format!` で組み立てている。SQLSTATE ではない。
  同じ書き方で本物のコードも走査を通るという、限界の実例である。
  `git grep -nE 'format!\("[A-Z]+\{\}"' -- crates/db-tests` の当たりは、この行のほかに 2 件（`src/contract/invitation.rs:799`・
  `src/contract/principal.rs:156`）で、連絡先の大小の形を作るもの（網羅ではない。`src/contract/invitation/issue.rs:1626` は
  同じ連絡先の大小の形だが、この検索の外）。
- M: 公開の `fandhe_auth_core::signing_alg::SigningAlg::header_name()` から取る（置き換えたビルドは未確認）。
  194 行のコメントも不要になれば X1 が 1 件減る（論点 6）。
- R0: 今のまま。R1: 署名方式の名前をコードと区別して直書きを許す（値の許可リストになりうる。**緩める向き**）。3 節の
  「許可リストは作らない」に当たりうるので、採るならその条件の扱いを先に人が決める。

### 3. どの案にも掛かる条件

- 範囲を狭める変更は、`AUDB-81` の行の更新が先（行の期待）。
- 語の一覧は `AUDB-3`（確定）と共通。語を足すなら行の扱いを先に決め、当たる記述は先か同時に直す。
- 個別のファイルの除外・許可リストは作らない（`DPOL-30`〜`32`。走査の script の冒頭）。試験の期待を緩めない（`AUDB-6`）。

### 4. 4/6（#5363）で人が決めること

- 論点 1〜7 のそれぞれで、どの案にするか（今のままを含む）。全て未決で、Claude は答えを書かない。
- 参考（4/6 で決めることではない）: 契約 11 項目の担当表への当てはめで迷いが残る行としての `AUDB-81` の見直し
  （`D-2026-12-22-8` の (5)(f)。伺う時期は `LIB-20` の判定の前）は、未決のまま。走査の範囲を決めても、この項の答えにはならない。先行の読み
  （`D-2026-12-24-8` の (5)(l) は範囲を狭めない。`D-2026-12-05-4` は外へ出す部分が無い）は、この段では開き直さない。
- 範囲の記録は `04-behavior/`（spec repo）が先。

### 5. 5/6・6/6 への申し送り

- 5/6（#5364）: 選ばれた M と、R1 が要る M を行う。全て今のままなら、直す実行コードは 0 件。
- 6/6（#5365）: R1・R2 が選ばれたら、走査と自己試験を合わせる。

`AUDB-81`・`AUDB-3` の充足・確定は主張しない。
