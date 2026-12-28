# `console-iso` の契約

`.claude/rules/makefile.md` の「ターゲットの契約」の表の索引先。名前は暫定で、人が決める。

検査のみ。認証側の crate の `Cargo.toml`・Rust のソース・SQL に、console 固有の表の参照と console の stub への依存、認証セッションの識別子と AI の会話 session の識別子の混同が 0 件かを発見的に走査する（TASK-239 1/4〜3/4・SESS-41・SESS-42）。自己試験と、実物の陽性対照（`it-harness` を検査対象に入れると依存・名前・会話 session の語が出る。期待する名前の集合を空にすると `core` で C2・C3 が出る）を毎回先に流す。python3 3.11 以上と git が要り、cargo は使わない。`make check`（CI の `check` ジョブ）からも呼ばれる（TASK-239 3/4）。結線と違反の対照の回帰テストは `scripts/hooks/test-hooks-35.sh`。結果の記録と `TASK-88` への引き継ぎは `docs/records/task-239-console-iso.md`。

## 規則

| ID | 内容 |
| --- | --- |
| T1 | SQL の語（`FROM`・`JOIN`・`INTO`・`UPDATE`・`TABLE`・`REFERENCES`・`ONLY`・`TRUNCATE`・`COPY`・`ON`・`USING`・`LOCK`・`ANALYZE`・`VACUUM`・`OWNED BY`）の直後の表名（`.` の前後の空白を許す修飾名を含む。`FROM`・`JOIN`・`ONLY` は空白を挟んだ開き括弧も許す）が `questions`・`answers`・`attempts`・`delegations`・`memberships`（`*.rs`・`*.sql`。コメントや英文も当たる）。語の前が文字列内の `\n`・`\t`・`\r` の表記でも見る。`concat!` で分けた通常・raw の文字列は、間のコメントを飛ばしてつないでも見る。 |
| N1 | `console[-_]?stub`（大文字小文字を区別しない。`*.rs`・`*.sql` の全文） |
| N2 | 同じ語が検査対象の `Cargo.toml` とルートの `Cargo.toml` のキー・値にある（コメントは除く。ルートは `workspace.members`・`workspace.exclude` の値を除く） |
| D1 | console の stub への直接の依存の宣言（normal・build・dev・`target` 別） |
| D2 | workspace 内の normal・build の辺をたどった推移の依存 |
| D3 | 起点だけ dev の辺も含む推移の依存 |
| C1 | 会話 session の語（大文字小文字を区別しない。区切りは `-`・`_`・空白・なし）: `conversation` / `chat`・`dialog`・`dialogue` + `session`・`thread`・`id` / `ai`・`llm`・`assistant`・`agent`・`console` + `session`・`chat`・`thread`（`ai` は前の境界が要る） / `thread_id`・`thread-id`・`threadId`（std の `ThreadId` は当てない）。`*.rs`・`*.sql`（コメント・試験も含む）・`crates/` の `*.json`・`Cargo.toml` のキー・値（範囲は N2 と同じ）。日本語の語は見ない |
| C2 | 1 語の文字列（通常・raw・バイト・`\"…\"`）が `sid`・`sids`、または `session(s)`（+ `id`・`ref`・`key`・`token`・`value`・`handle`・`state`・`index`・`uuid` と、その末尾に `s` を足した形）で終わり、`sid` でない（例外は下の「C2 で認める通知のクレーム名」の 1 つ）（外に出る名前。クレーム名・form の引数名・JSON のキー）。member の `src/` の `*.rs`・`*.json` |
| C3 | 欄・引数の名前に `sid`・`sids`・`session`・`sessions` の区切りがあり、型が `String`・`str`・`SecretString`・`Vec<u8>`・`[u8]`・`Cow`・`Box<str>`・`Arc<str>`・`impl Into<…>`・`impl AsRef<…>`（`Option`・参照・スライス・`Vec`・`VecDeque`・`HashSet`・`BTreeSet`・`Box`・`Arc`・`Rc` で包んだ形を含む）で、名前が `sid`・`session_value` でない。member の `src/` の `*.rs` |

C1〜C3 の語・期待する名前・試験のファイルの判定は Claude の案で、人が決める。

C2・C3 の試験のファイルは除く。判定はパスで、`tests/` の下、`tests.rs`、`*_test.rs`・`*_tests.rs`、名前が `test_` で始まるファイル、`*_test_support.rs`。試験でないファイルの中の `cfg(test)` は合否に入る。

`crates/` の下で members に無い `Cargo.toml`（対象外の member の下を除く）にも N2・C1 と D1 を当てる。依存が `workspace = true` なら検査不能。

### C2 で認める通知のクレーム名

2026-12-24 の追記。

利用者の決定（Issue #1265。2026-12-24）:

- C2 は、通知のクレーム名 `/claims/sessions`（`RVPG-13`）だけを完全一致で認める。似た名前は今までどおり違反にする（issuecomment-8016822153）。
- 認める場所は、定数を置く 1 ファイルだけ。日付の期限は置かず、対象のファイル・名前を足すとき、移すか消すとき、もとの仕様の行が変わるときに改めて利用者に伺う（issuecomment-8018408833）。
- 日付の期限を置かない理由として示されたもの（issuecomment-8018408833）: 一時しのぎではなく、仕様どおりの作りを検査が拾っているだけなので、期限が来ても外せない。
- 代償（同じコメント）: 契機が来るまで、自動では見直されない。
- spec の記録: 例外は `D-2026-12-24-1` の (3)(o)。期限を置かないことはその後の決定で、spec への記録はまだ。（→ 2026-12-28: 期限を置かないことは `D-2026-12-24-2` の (3)(g) に記録された。上の文は記録した時点のもの）

実装側の扱い（Claude の案）:

- 定数を置くファイルは `crates/core/src/logout_token/notice_names.rs` とする（試験のファイルは元から C2 の対象外）。
- C3 は変えない。
- この名前は走査の起点にしない。無くても検査不能にせず、`sid` の起点の代わりにもしない。
- このファイルでは、この名前で始まる別の 1 語の文字列（`/claims/sessions/`・`/claims/sessions/x` など）も違反にする。`concat!` などで組み立てた形は見ない（発見的な走査の限界）。ほかのファイルの判定は変えない。

検査への結線と、認める例と違反のままの例を固定する自己試験は PR #7709 で入り、それまで検査は今までどおり違反にする。

## 走査の起点（SESS-42）

| 発行物・入力 | 起点（`crates/core/src`） | 規則 |
| --- | --- | --- |
| 認証 Cookie の値 | `IssuedSessionValue` | C1・C3 |
| `sid` | `derive_sid` | C1・C2・C3 |
| 本人トークン（Logout Token を含む） | `AccessTokenClaims`・`LogoutTokenClaims` | C1・C2・C3 |
| refresh | `NewRefresh` | C1 |
| 受け付ける入力 | `PresentedSession`・`read_session_value` | C1・C2・C3 |

起点の定義と、C2 の `sid`、C3 の `sid`・`session_value` が 1 件も取れないときは検査不能（空振りを合格にしない）。エージェントの資格情報を発行する型はまだ無いため起点に入れず、合格として数えない。

受け入れ条件の「DB 名」は、N1・N2 が stub の名前（`console[-_]?stub`）を含むものだけ受け持つ。

## 対象の区分（Claude の案。人が決める）

- 対象外（参考の件数だけ）: `console-stub`・`rp-stub`・`it-harness`・`e2e-harness`・`load-harness`・`trial-deps`
- `adapter-pg`: D3（経路を毎回出す）と C2・C3 は参考。他の規則は合否
- `db-tests`: C2・C3 は参考（表の種別・診断の名前のため）。他の規則は合否
- ほかの member は全て合否。表に無い新しい member も合否に入る
- crate の外の `*.rs`・`*.sql` は `.agents/`・`.claude/`・`docs/spec/` を除いて T1・N1・C1 を当てる

## 終了コード

0 合格 / 1 違反か自己試験の失敗 / 2 検査不能（直接実行のとき。`python3`・`tomllib` が無い、TOML・UTF-8 として読めない、ルートの `Cargo.toml` に `[package]`・`[patch]`・`[replace]` がある、シンボリックリンク、制御文字を含むパス、members の glob、必須の member の欠け、解決できない依存の形、対象のファイルが 0 件、`crates/adapter-pg/src/` から `CREATE TABLE` が 1 件も取れない、走査の起点が欠けている）。出力は規則 ID・相対パス:行・当たった語・依存の経路だけ。

## 限界

- 実行時に組み立てる SQL、マクロが作るコード、カンマ区切りの 2 つ目以降の表（`FROM a, b`・`DROP TABLE x, answers` など、どの語でも）は見ない
- 語の一覧に無い文（`CLUSTER` など）と、語と表名の間に別の語や括弧つきのオプションを挟む形（`VACUUM FULL x`・`VACUUM (ANALYZE) x` など）は見ない
- 開き括弧は `FROM`・`JOIN`・`ONLY` の後で、語との間に空白などがある形だけ見る。`FROM(x …)` と、`USING (x)`・`ON (x)` のような他の語の後の括弧は見ない（列名や関数の引数と区別しないため）
- `--` のコメントは最初の改行か `\n` の表記で終わるとみなす。コメントの本文に `\n` の表記があり、その後に表名が続く形は見ない
- 文字列のエスケープ（`\x20`・`\u{20}` など）を区切りに使う形と、入れ子のブロックコメントを区切りにした形は見ない
- T1 は SQL かどうかを区別せず、コメントや英文（`// read from answers` など）も違反にする（厳しい側。自己試験で固定）。当たったら文を書き換える
- stub の名前を含まない DB 名と、`*.rs`・`*.sql`・`Cargo.toml` の外のファイルに書いた DB 名は見ない（stub は現状 DB を持たない）
- members に無い `Cargo.toml` は推移の依存（D2・D3）をたどらない
- 起動中の DB の表の一覧は照会しない（認証 DB の実行時の確認は組込み先に分かれている）
- 会話の識別子を別の名前で運ぶ経路と、実行時に組み立てる名前（`concat!` で分けた形を含む）は C1〜C3 で見ない
- 区切りも大文字も無い連結（`authsession` 等）は C2・C3 で見ない
- 長い文字列に埋め込んだ名前（クエリ文字列・form 本文・パス。`"session_id={x}"`・`"a=1&session_id={}"`・`"session/{id}"` など）は C2 で見ない
- 総称の境界で受ける形（`<T: Into<String>>`・`where` 節の `AsRef<str>` など）は C3 で見ない
- derive マクロが欄の名前から作る外向きの名前は文字列が無いため C2 で見ない
- C3 はタプル・マップ・独自の型に包んだ形を見ない
- `SessionId::new` などに渡す値の由来は追わない
- エージェントの資格情報を発行する型はまだ無く、その発行物の確認は残り（型が入った時点で起点に足す）
- SESS-42 の失効の契機として受け付ける識別子は、本体の側を C2 が名前の範囲で見るだけ。実行の側（組込み先）の確認は残り
- 実物の console との照合は `TASK-88`
- `CREATE TABLE` の件数は文の数で、実際の DB の表の数ではない
- 人のレビュー（`TASK-83`）の代わりにならず、`SESS-41` の確定の範囲を広げず、`SESS-42` を確定にしない（ACPT-7）。検査を外す引数・環境変数・除外の一覧は作らない（DPOL-30〜32）（2026-12-24 追記: C2 で認める 1 件は利用者の決定による例外で、ほかには足さない）
