# TASK-659 認証コアの依存の純度の記録

`TASK-659`（親 Issue #1668）の記録の置き場。根拠は `DPOL-1`（認証コアの依存を `cargo tree -e normal` で列挙し、非同期ランタイム・DB ドライバ・
HTTP サーバー・`fandhe-backend`・`fandhe-frontend`・`web-sys` への依存が 0 件）。1/8（Issue #1669）の節を埋め、2/8 以降は各 Issue で追記する。

この文書は時点の記録で、規則の正本ではない。実行したコマンドと出力の事実だけを書き、判定・「確定」への変更・例外の承認は人が行う（`ACPT-7`）。
「検証済み」とは書かない。判定の欄は空けてある。spec の本文は転記せず ID で引く。出力中の絶対パスは書かない。

## 1/8 列挙の手順と禁止する依存の一覧（#1669）

### 1. 目的と範囲

- 対象は `fandhe-auth-core`（推移の依存を含む。`fandhe-auth-secret` は `core` の依存として木に入る）。
- 後続の検査（2/8 #1670 の依存の検査、3/8 #1671 のソース走査）の土台として、列挙の手順と禁止する依存の一覧を定める。
- 範囲外: 検査スクリプト（#1670）、ソースの走査（#1671）、make・CI（#1672・#1673）、property test（#1674・#1675）、期限の根拠（#1676）。
- `DPOL-1` の合否は `TASK-659` が主に持つ。`TASK-714`（`make lib-deps`）の結果は材料で、合否を重ねて判定しない（`D-2026-12-19-2` の (3)(c)(i)・(4)(f)。この決定は spec の pin より後で、pin には入っていない）。

### 2. 基準

- 実行時の base: `origin/main` の `28be1ad5`。
- spec の pin: `6a17f4069c6ab89936aeb2e00c7778b5df679d5e`（`docs/spec`）。
- `cargo 1.100.0`・`rustc 1.100.0`。
- `scripts/check-lib-deps.sh` の最終変更 commit: `077057b6`。

### 3. 列挙の手順

全て `--locked` を付け、`Cargo.lock` の外を解決しない。`--target all` は実行した OS で有効な依存だけを見て見落とすのを防ぐために付ける。

| 記号 | コマンド（`cargo tree --locked -p fandhe-auth-core` に続く引数） | 役割 | 終了コード・件数 |
| --- | --- | --- | --- |
| A | `-e normal` | `DPOL-1` の操作の字句どおりの形 | 0・5 行 |
| B | `-e normal --target all --prefix none --format '{p}'` | 一覧を取る基準の形 | 0・5 件 |
| C | `-e features,normal,build --target all --prefix none` | `check-lib-deps.sh` と同じ厳しい側 | 0・B と同じ 5 件（feature の行 2 を除く） |
| D | `-e normal,build --all-features --target all --prefix none --format '{p}'` | 参考（合否の案に入れない） | 0・B と同じ 5 件 |
| E | `-e normal,build,dev --target all --prefix none --format '{p}'` | 参考（試験の依存） | 0・`ring` とその推移が加わる |
| F | `-e normal,build --target all -i <名前>` | 1 つの名前の逆引き | `web-sys` は 101・`did not match any packages` |

- B の 5 件: `fandhe-auth-core`・`fandhe-auth-secret`・`psl`・`psl-types`・`subtle`。直接の依存は `fandhe-auth-secret`・`psl`・`subtle`。
- 読み方: path 依存の行はローカルの絶対パスを含むので、先頭の名前と版だけを使う。根の行（`fandhe-auth-core v…`）が無い出力、終了コードが 0 以外の A〜E は「0 件」と読まず検査不能とする。F の 101 は、診断が `did not match any packages` のときだけ「一致なし」と読む。
- stdout と stderr は分けて取り、パイプの後ろの終了コードを使わない。

### 4. 禁止する依存の一覧（`DPOL-1`）

名前の正は `scripts/check-lib-deps.sh` の `FORBIDDEN` の表とする（〔提案〕・暫定）。ここには分類の対応・行数・代表名だけを書き、名前を二重に持たない。

| `DPOL-1` の分類 | 表の区分 | 行数 | 当たった代表名 |
| --- | --- | --- | --- |
| 非同期ランタイム | `runtime` | 8 | `tokio`・`async-std` |
| DB ドライバ | `db` | 14 | `sqlx`・`tokio-postgres` |
| HTTP サーバー | `http` | 13（`fandhe-backend` の 2 行を含む） | `axum`・`hyper` |
| `fandhe-backend` | `http`（完全一致と前方一致 `fandhe-backend-`） | 上に含む | `fandhe-backend` |
| `fandhe-frontend` | `host` の `family` の行 `fandhe-` | `host` 7 のうち 1 | `fandhe-frontend` |
| `web-sys` | `browser` | 1 | `web-sys` |

- `fandhe-frontend` に専用の行は無く、末尾の `host|family|fandhe-` の行だけで当たる。この行を消す・狭めると `DPOL-1` の分類が 1 つ抜ける。
- 同じ表の `plugin`（4）・`sdk`（9）・`http-client`（4）と `host` の残りは `LIB-2`・`HOST-7` 由来で、`DPOL-1` の 6 分類の外。`core` には今も `make lib-deps` で効いており、緩めない。
- 表の採用と `web-sys` の追加の出どころは `D-2026-12-12-1` の (3)(c)、`DPOL-1` を `TASK-714` の対象に足したのは `D-2026-12-12-3`。
- 時刻・乱数を直接読む呼び出しの 0 件は依存の表に入らず、#1671 のソース走査が受け持つ。

### 5. 今の結果

- B の 5 件を表に照合した結果: 当たり 0 件（`match_forbidden` を各名前に呼んだ。表の読み込みは `source scripts/check-lib-deps.sh` で、本体は走らない）。
- 6 分類の代表名（上の表の列）は全て表に当たることを同じ方法で確かめた。当たらない名前の例: `mio`・`h2`・`tiny_http`・`tonic`（足すかは人が決める。表の候補は `TASK-668` の一覧を作るとき等に見直す扱い。`D-2026-12-12-4`）。
- `make lib-deps`: 終了コード 0（`ok: no forbidden dependency in body crates`）。

この範囲でこのコマンドが 0 件だった、という事実のみを記録する。

### 6. #1670 への引き継ぎ（Claude の案。決定ではない）

- 表を二重に持たず、`check-db-deps.sh` と同じく `check-lib-deps.sh` を `source` して `DPOL-1` の分類の行を導く。導いた分類に行が 0 件なら検査不能（2）にする。
- `fandhe-frontend` が `family` の行で当たることを自己試験に入れる。
- 既存の `lib-deps` が `core` を同じ表で見ているので、新しいスクリプトにするか既存の検査に分類の確かめを足すかは、重なりを見て #1670 の計画で決める。

### 7. 未決（人が決める）

- dev の依存（E）と `--all-features`（D）を合否に入れるか（今は見ない。`DPOL-1` の字句は normal）。
- `build` を含める厳しい側（C）の範囲の確認。
- 表に当たらない名前を足すか。
- 判定: （人が記入）

## 2/8 依存の禁止を検査するスクリプト（#1670）

### 1. 目的と範囲

- `scripts/check-core-deps.sh`（名前は暫定）を足した。`fandhe-auth-core` の木に `DPOL-1` の分類の禁止の依存が 0 件かを検査する。
- 範囲外: ソースの走査（#1671）、make・`scripts/help.sh`・`make check` への結線（#1672）、`scripts/lint.sh`・CI（#1673）、property test（#1674・#1675）。
- `DPOL-1` の合否は `TASK-659` が主に持つ（`D-2026-12-19-2` の (3)(c)(i)・(4)(f)。spec の pin より後の決定）。

### 2. `make lib-deps` との重なり

- `make lib-deps`（`TASK-714`）は `core` を含む 4 crate をより広い表で既に検査している。このスクリプトは検出力を増やさない。
- 足したのは 3 点: `DPOL-1` の群が表から抜けたら検査不能（2）にする確かめ、`core` だけの `DPOL-1` の結果、依存の名前と件数の出力。
- 表は `check-lib-deps.sh` を `source` して導く（二重に持たない）。導いた群: runtime・db・http・browser の全行と、`fandhe-frontend` に当たる `host` の行。

### 3. 基準

- base: `origin/main` の `a161dc8c`。spec の pin: `6a17f4069c6ab89936aeb2e00c7778b5df679d5e`。

### 4. 実行したコマンドと結果

| コマンド | 終了コード・結果 |
| --- | --- |
| `scripts/check-core-deps.sh`（repo ルート・別の cwd） | 0。自己試験 C1〜C8 ok、依存 4 件（`fandhe-auth-secret`・`psl`・`psl-types`・`subtle`）、`scan fandhe-auth-core: 0` |
| 陽性対照: 複製した repo で `core` に `tokio` の path 依存を足し lock を更新 | 検出（`violation: fandhe-auth-core -> tokio [runtime]`・`scan: 1`・`FAIL`） |
| 引数を渡す | 2 |
| `make lib-deps`・`make db-deps`・`make check`・`make lint` | いずれも 0 |
| `make test-hooks` | `failed: 0`（part 12 に core-deps の試験を追加） |

### 5. 自己試験（毎回先に流す）

C1 normal の直接・C2 推移・C3 `package =` の別名（実名で検出）・C4 build は検出。C5 dev だけ・C6 依存なしは 0 件。C7 壊れた manifest と C8 群が 1 つ欠けた表（群ごと）は 2。

### 6. 限界と未決（人が決める）

- dev の依存・既定でない feature は合否に入らない。`secret` の本番 feature の後ろの依存は `lib-deps` が見る。表に無い名前は見つけない。
- 辺に `build` を含める厳しい側（`DPOL-1` の字句は normal だけ）の確認、dev・`--all-features` の扱い、禁止の名前の追加は未決のまま。
- `host` の `fandhe-` 前方一致の行を導くため、`core` が `fandhe-frontend` 以外の `fandhe-*`（本体の 4 crate を除く）に依存しても失敗する（`lib-deps` と同じ強さ）。
- #1672 で結線すると `core` の木を `lib-deps` と二重に見る。時間を測って判断する。
- 判定: （人が記入）

## 3/8 ソースの走査（#1671）

### 1. 目的と範囲

- `scripts/check-core-calls.sh`（名前は暫定）を足した。`fandhe-auth-core` の本番のソースに、時刻・乱数・ファイル・ネットワークの直接の呼び出しが 0 件かを走査する。
- 根拠 ID: Issue は `DPOL-2` を引くが、「直接読む呼び出しが 0 件」の期待を持つ行は `DPOL-1`。`DPOL-2`・`DPOL-3` は関連として扱う（事実の記録。Issue は編集していない）。
- 範囲外: make・`scripts/help.sh`・`make check` への結線（#1672）、`scripts/lint.sh`・CI（#1673）、property test（#1674・#1675）。

### 2. 規則（〔提案〕で暫定。決めるのは人）

K1 時刻 / K2 乱数（`RandomState`・`HashMap`・`HashSet`）/ K3 ファイル（`std::fs`・`std::os`・実ファイルを読むメソッド名）/ K4 ネットワーク（アドレスの値の型以外の `std::net`）/ K5 外部 crate（`Cargo.toml` の通常・build の依存。`package =` の実名・`target.*` を含む）/ K6 分類外（純粋と分類した表に無い std のモジュール・glob・ルートの別名）。表は `scripts/check-core-calls.sh` の中にあり、個別の違反を見逃す例外リストではない（`DPOL-30`〜`DPOL-32`）。

### 3. 試験の範囲

正確に `#[cfg(test)]`・`#[cfg(all(test, ...))]` が付いた項目だけを除く。`any(test, ...)`・`not(test)`・`cfg_attr`・`cfg(doctest)`・名前だけが `_tests` のファイルは除かない。`lib.rs` から `mod` をたどり、本番から到達するファイルは本番、試験の宣言からしか到達しないファイルは試験専用。どちらからも到達しないファイル・`#[path]`・`include!`・`extern crate`・未分類の依存・番兵（`src/ports.rs` の `trait Clock`・`trait Rng`）の欠けは検査不能（2）。

### 4. 実行したコマンドと結果

基準: base `0ac80c9e`。

| コマンド | 終了コード・結果 |
| --- | --- |
| `scripts/check-core-calls.sh`（repo ルートと別の cwd） | 0。自己試験 ok、core は本番 128・試験専用 132 ファイル、K1〜K6 が各 0 件。試験の範囲の当たりは参考で 108 件 |
| 引数を渡す | 2 |
| 複製した木で `ports.rs` の本番に `SystemTime::now()` を足す | 1（K1=1） |
| 複製した木で同じものを `#[cfg(test)]` の中に足す | 0 |
| 複製した木に `mod` の無い `*.rs` を足す | 2 |
| `make check`・`make test-hooks` | いずれも 0（part 24 は 21 件・失敗 0） |

`fandhe-auth-secret` は参考（`I:`）で合否に入れない。`serde`（optional）が未分類の依存として出る。

### 5. 限界と未決（人が決める）

- 限界: 依存の中の読み取り・外部マクロが作るコード・型の解決が要るメソッド呼び出し・`build.rs`・組込み先の実装は見えない。メソッド名の形（K3）は今の本番で当たらない名前に限る。
- 未決: スクリプト名・規則 ID・表の中身 / `HashMap`・`HashSet` を K2 に入れるか / `std::env`・`std::process`・`std::thread`・`std::io` を K6 で合否に入れるか / 出力マクロとコンパイル時の読み取り（`include_str!`・`env!`）の扱い（今は参考の件数だけ）/ `fandhe-auth-secret` を合否に入れるか / Issue の `DPOL-2` と `DPOL-1` の食い違いの扱い。
- 発見的な走査で人のレビュー（`TASK-83`）の代わりにならず、`DPOL-1` を確定にしない。
- 判定: （人が記入）

### 6. 追記（2026-12-20。#7141 の AI レビューと監査で足した方式。上の 1〜5 は記録した時点のもので、書き換えない）

以下は 〔提案〕で暫定。決めるのは人。発見的な走査で、人のレビュー（`TASK-83`）の代わりにならず、`DPOL-1` を確定にしない（`ACPT-7`）。

- → 2 の規則 K3: `std::path` の型のファイルを読む関連関数（`metadata`・`exists`・`is_file` など。`PATH_FS`）は、関数名を起点に `::` の前の修飾子を分類する。`<T>::f`・`<T as Tr>::f`・先頭 `::`・`crate`／`self` 経由の別名を含む。修飾子が別名・std の根に解けない形（`super`・`Self`・型の別名・自分の型・ジェネリクス・射影・参照・配列・タプル）と、別名が同名の別の項目に隠される形は、合格にせず検査不能（2）にする。
- → 1 の範囲・5 の限界（外部マクロが作るコード）: マクロの展開は字句の走査では追えないので、走査対象の本番コード（gate の crate。今は core）の `macro_rules!` の定義を許可表 `scripts/check-core-calls-macros.allow`（crate・ファイル・名前・指紋 [・注記]）で縛る。許可表に無い定義・定義の中身の変更・件数の増加・実体の無い行・`macro`（decl_macro）・定義の形でない `macro_rules`・`cfg_attr` で隠した `path` 系の属性・許可表の欠けと形の誤りは検査不能（2）。新しいマクロは人が許可表に足すまで通らない。指紋は定義の語（直前の属性・文字リテラル・ライフタイム名・raw 識別子の印を含む）を `repr` で曖昧さなく書いた sha256。今の許可表は本番の 6 件で、指紋は機械的に取り直したもの。定義の中身は人が確かめる点（記入者の判定欄とは別）。マクロ変数がパスの区切りと隣り合う形（`::$x`・`.$x`・`$x::`・繰り返し `$( … )` の前後・区切り語・`$x!`・`${…}`）は、許可表と別の層として検査不能にする（`$crate::` と関数名が固定の `<$t as Tr<_>>::名前` は通す）。
- → 3 の試験の範囲: `cfg(test)` を試験の範囲にするのは、`#` の直前がファイル先頭・`;`・`{`・`}`・`]` で、後ろが項目（`fn`・`mod`・`struct`・`enum`・`impl`・`trait`・`use`・`type`・`const`〔`const {` を除く〕・`static`〔閉包を除く〕・`union`・`macro_rules!`・`extern` ブロック）か `let` の形のときだけ。それ以外の位置・形（match の腕・構造体式の欄・ジェネリクス・閉包の引数・配列の要素など）と、範囲の終わりを決められない形は `cfg-test-item-end` の検査不能（2）。raw 識別子（`r#fn` など）はキーワードとして読まず、識別子としては同じに扱う（`r#exists` を `exists` として拾う）。
- → 3 の試験の範囲の走査: 試験の範囲（`cfg(test)` の項目・試験専用ファイル）の走査は参考で、当たりの件数（`test-range hits`）に加え、追えない形の件数（`test-range cannot-inspect`）を出す。これらは合否に入れない（試験を合否から除く）。範囲の境界そのものの判定は上のとおり検査不能のまま。→ 5 の「試験コードでも `PATH_FS` と同名の呼び出しが検査不能になる点」は、この変更で解消した。
- → 4 の結果の更新: `scripts/check-core-calls.sh` は 0（core は本番 139・試験専用 141 ファイル、K1〜K6 が各 0 件、試験の範囲の当たりは参考で 113 件）。`make check`・`make test-hooks` はいずれも 0（part 24 は 83 件・失敗 0）。
- 未決（人が決める）: 許可表の行の追加・修正の担い手と手順 / `cfg(test)` を許す形の範囲（構造体のフィールド・enum の variant・マクロ呼び出しは今は検査不能）/ `std::path::absolute` の分類 / `fandhe-auth-secret` の `Cargo.toml` の分類エラー（別 issue に切り出す）/ 許可表の指紋の確かめ方。
- 限界（2026-12-20 の追記。10 回目の監査）: マクロ変数の名前のモジュール（`mod $x;`）は、どのファイルを取り込むか字句の走査では追えない。宣言を数えないまま、別の経路（`#[cfg(test)] mod x;`・`#[cfg(all(test, <必ず偽>))] mod x;`）で同じファイルが試験専用と分類されると、本番のマクロの展開で取り込まれるファイルの禁止の呼び出しが、参考の件数に回って rc=0 で通る。本番の語に `mod $x` があれば、理由名 `mod-macro-variable` の検査不能（2）にした。
- 人の確認の観点（2026-12-20 の追記）: 試験専用と分類したファイルが、本番のマクロの展開（許可表に載せたマクロの本体）で取り込まれうるかを、許可表の行を足す・直すときに人が確かめる。字句の走査はこの経路を `mod $x;` の形に限って検査不能にするだけで、`include!`・`#[path]` などほかの取り込みは従来どおり検査不能（2）で、ほかの経路が無いことまでは確かめていない。
- → 上の「4 の結果の更新」の更新（2026-12-20 の追記。11 回目の監査）: part 24 の件数は、その後の追加で 86 件・失敗 0 になった（83 件は追記した時点の数）。あわせて、本番の語で `mod` の直後が識別子でない形（マクロの引数として渡した `m!(mod, x)` が `$k $n;` に入る形など。`.`・`::` の後ろの `mod` と raw 識別子は除く）も、理由名 `mod-form` の検査不能（2）にした。上の `mod $x;` の限界と同じ経路で、`mod-macro-variable` とは理由名が違う。
- → 上の `mod $x;` の限界の追記（2026-12-20。12 回目の監査）: マクロ呼び出しの引数（`名前!` の直後の括弧 `()`・`[]`・`{}` の中）と `macro_rules!` の本体の中の `mod` は、形によらず理由名 `mod-in-macro` の検査不能（2）にした（引数の中の `mod x {}`・`mod x;` を宣言と読むと、マクロが組み立てる宣言と別の経路で同じファイルが試験専用に分類されうるため）。`mod $x`・`mod` の直後が識別子でない形は、この検査より先に `mod-macro-variable`・`mod-form` になる。
- → 限界（2026-12-20 の追記。12 回目の監査）: 依存先（`fandhe-auth-secret`・`psl`・`subtle`）のマクロや proc-macro が `mod` を作る経路は、字句の走査では見えない。許可表は本 crate の `macro_rules!` の定義だけを縛り、依存先のマクロの展開は対象外。依存の分類（`CONFIRMED`）と人のレビュー（`TASK-83`）に委ねる点で、この走査はその経路が無いことを確かめない。
- → part 24 の件数の更新（2026-12-20 の追記。12 回目の監査）: 88 件・失敗 0（`make test-hooks` は `# passed: 2704, failed: 0`）。件数は追記した時点の数で、試験を足すたびに増える。

## 4/8 make ターゲットへのまとめ（#1672）

目的と範囲: 2/8・3/8 の検査を make から流せるようにする（`DPOL-1`・`D-2026-12-19-2`）。範囲外は `scripts/lint.sh`・CI の明示の結線（#1673）、property test（#1674・#1675）、期限の根拠（#1676）。

足したもの:

- `make core-deps`（`scripts/check-core-deps.sh`）・`make core-calls`（`scripts/check-core-calls.sh`）。`Makefile`・`scripts/help.sh`・README・`.claude/rules/makefile.md` に載せた。名前は暫定（人が決める）。
- `make check`（`scripts/check.sh`）の末尾に `core-calls` を結線した。結線の試験は `scripts/hooks/test-hooks-24.sh`（stub の列挙は part 22・23 にも足した）。
- `core-deps` は cargo が要り、CI の `check` ジョブに Rust が無いため `check` に入れない。結線は #1673。
- CI の `check` ジョブ（`make check`）が `core-calls` を流すようになる。`.github/` は変えていない。
- `.claude/rules/makefile.md` は 30,413 バイトから 28,801 バイトへ縮めた（here-string の注記ありの表を `docs/rules/makefile/here-string-annotated.md` へ原文のまま移した。移した先は 2,876 バイト）。

実行した検査（ローカル、温かいキャッシュ。CI の値ではない）:

| コマンド | 結果 |
| --- | --- |
| `make core-deps` | 終了コード 0（`scan fandhe-auth-core: 0`） |
| `make core-calls` | 終了コード 0（K1〜K6 が 0 件。約 0.5 秒） |
| `make check` | 終了コード 0 |
| `make test-hooks` | `# passed: 2772, failed: 0` |
| `make lint` | 終了コード 0 |
| 陽性対照（複製した木の core に `SystemTime::now()` を足す） | `check-core-calls.sh` が 1 |
| 引数つきの直接実行 | 2 スクリプトとも 2 |

未決（人が決める）: ターゲット名、両検査を 1 つで流す集約ターゲットの要否、`core-deps` と `lib-deps` の二重走査の扱い（#1673）。

走査は発見的で、通っても `DPOL-1` を満たしたとも「確定」とも読まない（`ACPT-7`・`CG-2`）。

判定: （人が記入）

## 5/8 CI への結線（#1673）

目的と範囲: `core-deps` を CI で流す（`DPOL-1`・`D-2026-12-19-2`）。`core-calls` は 4/8 で `make check` に入っており、CI の `check` ジョブで既に流れる。範囲外は property test（#1674・#1675）、期限の根拠（#1676）。

足したもの:

- `scripts/lint.sh` の末尾に `check-core-deps.sh` を裸の行で結線した（fail-closed。1・2 のどちらでも lint が失敗する）。CI の `lint` ジョブは `make lint` を呼ぶため、`.github/` は変えていない（ジョブ名・required の登録も変えない）。
- `scripts/hooks/test-hooks-12.sh` に、stub の 0・1・2 の試験と lint.sh の行一致の試験を足した。
- `Makefile`・`scripts/help.sh`・README・`.claude/rules/makefile.md` の説明を直した。

実行した検査（ローカル。CI の値ではない）:

| コマンド | 結果 |
| --- | --- |
| `make lint` | 終了コード 0（`selftest ok (C1-C8)`・`scan fandhe-auth-core: 0`・ok 行あり。温かいキャッシュで約 26 秒、うち core-deps は数秒） |
| `make test-hooks` | `# passed: 2891, failed: 0` |
| `make check` | 終了コード 0 |

CI で流れた証拠: 未検証（PR の CI の `lint` ジョブのログの `ok: no DPOL-1 forbidden dependency in fandhe-auth-core` と、`check` ジョブの `core-calls` の行を見るまで）。

陽性対照: lint.sh の複製から core-deps の行を消すと、行一致の検査（`grep -Fxq`）が不一致になる（試験が fail になる条件）。実行後に `target/` に `core-deps.*` の作業ディレクトリは残らない。

未決（人が決める）: `core-deps` と `lib-deps` の二重走査の扱い（今回は両方流す）、集約ターゲットの要否、ターゲット名（暫定）。

走査は発見的で、通っても `DPOL-1` を満たしたとも「確定」とも読まない（`ACPT-7`・`CG-2`）。

判定: （人が記入）

## 6/8 property test の枠（#1674）

目的と範囲: 時刻・乱数・ID を引数で受ける判定を、同じ入力から 2 回流して出力が一致することで確かめる枠を置く（`DPOL-3`）。範囲外は 10,000 例の実行と反例 0 件の記録（#1675）、期限の判定と時刻の列の根拠（#1676。`TASK-593` から引く）、継続（`TASK-116`）。この段では 10,000 例の設定・「反例 0 件」の主張・`TASK-593` の参照は足していない。

足したもの（いずれも試験ビルドだけ。本番の型・関数の可視性と derive は変えていない）:

- 枠 `purity_frame`（名前は暫定）: 例数の置き場 `PURITY_CASES`・設定 `config()`・失敗の表示を固定文字列にする包み型 `Generated`・2 回流して比べる `same_output`。
- 乱数の再生器 `ScriptedRng`（`ports/fixed.rs`）: 生成したバイト列を乱数の出力として入れる。予測できる値で、暗号論的な乱数ではない。
- 対象 4 つ: 招待の判定（`invitation::decide_reason`。時刻・期限・一度だけの消費）、貸出の期限（`db_contract::outbox_lease_expires_at_ms`）、乱数から作る ID（`access_claims::jti::new_access_jti`）、外部ログインの期限（`FlowTtl::expires_at`。private の module のため `external_login` の子の試験に置いた）。
- 扱わなかった対象（7/8 以降か `TASK-116` で足すかを人が決める。Claude の案）: `passkey_state::StateId::generate`（比較に `expose()` が要り `SECR-16` の呼び出し箇所に関わる）、`api_key` の ID 生成、外部ログインの state・nonce・`code_verifier` の生成、再使用の検知・再認証の要否の判定関数。

守り方（`SECR-23`・`SECR-26`）: `failure_persistence: None`（回帰の記録ファイルを木にもディスクにも残さない）、生成値は `Generated` に入れる、assert は固定の文言で値を書式に入れない。

例数: 256 を `PURITY_CASES` の 1 箇所に置いた。proptest の既定と同じで、PoC のパラメータであり要件の値ではない。

依存の追加: core の dev-dependencies に proptest 1.12.0（feature `std` だけ）。理由は `DPOL-3` の property test。承認は `D-2026-12-14-1` の (3)(c) の常設で、期限は 2027-06-14。`Cargo.lock` の差分は core の依存の並びの 1 行だけ（新しい package・版の追加なし）。本番の依存の木は 1/8 と同じ 4 件のまま。

実行した検査（ローカル。CI の値ではない）:

| コマンド | 結果 |
| --- | --- |
| `cargo test --locked -p fandhe-auth-core --lib purity` | 10 件成功（自己試験 5・対象 5） |
| `make lint`（`core-deps` を含む） | ok |
| `make core-calls` | ok（K1〜K6 が 0 件。新しい 3 ファイルは試験専用） |
| `make secret-impl`・`make crate-deps` | ok |
| `cargo tree --locked -i proptest -e normal,build --target all` | 本番の辺からの逆依存なし |

陽性対照: `same_output` が、隠れたカウンタと、閉包の外で共有した状態を持つ乱数で不一致（`false`）を返すことを自己試験で確かめた（`f(x) == f(x)` が常に通る空振りの検査になっていないこと）。

限界: core に `IdGen` は無く、ID は `&dyn Rng` から作る生成器で扱った。proptest の入力の生成は試験側の乱数で、本番の純粋性とは別。この枠があっても `DPOL-3` を満たしたことにはならない（`ACPT-7`・`CG-2`）。

未決（人が決める）: 対象の広げ方、module 名、例数（7/8）。

判定: （人が記入）
