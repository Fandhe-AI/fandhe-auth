# `console-iso` の契約

`.claude/rules/makefile.md` の「ターゲットの契約」の表の索引先。名前は暫定で、人が決める。

検査のみ。認証側の crate の `Cargo.toml`・Rust のソース・SQL に、console 固有の表の参照と console の stub への依存が 0 件かを発見的に走査する（TASK-239 1/4・SESS-41）。自己試験と、実物の陽性対照（`it-harness` を検査対象に入れると依存と名前が出る）を毎回先に流す。python3 3.11 以上と git が要り、cargo は使わない。

## 規則

| ID | 内容 |
| --- | --- |
| T1 | SQL の語（`FROM`・`JOIN`・`INTO`・`UPDATE`・`TABLE`・`REFERENCES`・`ONLY`・`TRUNCATE`・`COPY`・`ON`・`USING`・`LOCK`・`ANALYZE`・`VACUUM`・`OWNED BY`）の直後の表名（`.` の前後の空白を許す修飾名を含む。`FROM`・`JOIN`・`ONLY` は空白を挟んだ開き括弧も許す）が `questions`・`answers`・`attempts`・`delegations`・`memberships`（`*.rs`・`*.sql`。コメントや英文も当たる）。語の前が文字列内の `\n`・`\t`・`\r` の表記でも見る。`concat!` で分けた通常・raw の文字列は、間のコメントを飛ばしてつないでも見る。 |
| N1 | `console[-_]?stub`（大文字小文字を区別しない。`*.rs`・`*.sql` の全文） |
| N2 | 同じ語が検査対象の `Cargo.toml` とルートの `Cargo.toml` のキー・値にある（コメントは除く。ルートは `workspace.members`・`workspace.exclude` の値を除く） |
| D1 | console の stub への直接の依存の宣言（normal・build・dev・`target` 別） |
| D2 | workspace 内の normal・build の辺をたどった推移の依存 |
| D3 | 起点だけ dev の辺も含む推移の依存 |

`crates/` の下で members に無い `Cargo.toml`（対象外の member の下を除く）にも N2 と D1 を当てる。依存が `workspace = true` なら検査不能。

受け入れ条件の「DB 名」は、N1・N2 が stub の名前（`console[-_]?stub`）を含むものだけ受け持つ。

## 対象の区分（Claude の案。人が決める）

- 対象外（参考の件数だけ）: `console-stub`・`rp-stub`・`it-harness`・`e2e-harness`・`load-harness`・`trial-deps`
- `adapter-pg`: D3 だけ参考（経路を毎回出す）。他の規則は合否
- ほかの member は全て合否。表に無い新しい member も合否に入る
- crate の外の `*.rs`・`*.sql` は `.agents/`・`.claude/`・`docs/spec/` を除いて T1・N1 を当てる

## 終了コード

0 合格 / 1 違反か自己試験の失敗 / 2 検査不能（直接実行のとき。`python3`・`tomllib` が無い、TOML・UTF-8 として読めない、ルートの `Cargo.toml` に `[package]`・`[patch]`・`[replace]` がある、シンボリックリンク、制御文字を含むパス、members の glob、必須の member の欠け、解決できない依存の形、対象のファイルが 0 件、`crates/adapter-pg/src/` から `CREATE TABLE` が 1 件も取れない）。出力は規則 ID・相対パス:行・当たった語・依存の経路だけ。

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
- 実物の console との照合は `TASK-88`
- `CREATE TABLE` の件数は文の数で、実際の DB の表の数ではない
- 人のレビュー（`TASK-83`）の代わりにならず、`SESS-41` の確定の範囲を広げない（ACPT-7）。検査を外す引数・環境変数・許可リストは作らない（DPOL-30〜32）
