# TASK-515 秘密値の型の取り出しの経路の記録

`TASK-515`（親 Issue #591）の記録の置き場。対象のビヘイビアは `SECR-16`（Should・検討中）。
1/4（Issue #592）の節を埋めた。2/4（#593）・3/4（#594）・4/4（#595）は各段で記入する。

この文書は検索結果の整理であり、判定・値の決定・「確定」への変更は人が行う（`ACPT-7`）。
`SECR-16` のステータスは検討中のまま変えない。この記録を `SECR-16` を満たしたことと読まない（CG-2）。
spec の本文は写さず、ID で引く。

- 基準: `docs/spec` の pin は `fbc28b7`。検索の基準のコミットは `b8557b0`（`origin/main`）。
- 検索は発見的で、人のレビュー（`TASK-83`）の代わりにならない。値・ソースの行の中身は書かない。

## 1/4 取り出しの経路の一覧（#592）

### 1. 検索の方法

全て `git grep` を `-- crates/` に限って実行した（追跡ファイルだけが対象）。

| 記号 | 目的 | 検索 |
|---|---|---|
| a | 一次の経路の impl | `git grep -nE 'impl.*SecretString' -- crates/` |
| b | 暗黙の取り出しの impl | `git grep -nE '^\s*impl(<[^>]*>)?\s+(std::\|core::)?[a-z:]*(Deref\|DerefMut\|AsRef\|AsMut\|Borrow\|BorrowMut)\b' -- crates/`、および a の結果の `From`・`TryFrom` の向き |
| c | 明示の取り出しメソッド | `git grep -nE 'fn expose\w*' -- crates/` と `git grep -n 'opaque_secret!' -- crates/` |
| d | 公開の欄 | `git grep -nE 'pub\s+\w+\s*:\s*(Option<)?\s*([A-Za-z]+::)*SecretString\|\(\s*pub\s+([A-Za-z]+::)*SecretString' -- crates/` |
| e | 呼び出し箇所 | `git grep -nE '\.expose\(\)\|::expose\b\|expose_compact' -- crates/` を、試験の側（`tests/`・`*_tests.rs`・`#[cfg(test)]` 以降・試験専用の crate）と本番に分けて数えた |

### 2. 一次の経路

`SecretString`（`crates/secret`）の値を取り出す経路は `SecretString::expose(&self) -> &str` の 1 つ。欄 `inner` は非公開。
`SecretString` の impl は `crates/secret` の `impl SecretString`・`Drop`・`Debug`・`Clone`（derive）・`Deserialize`（feature `serde` のとき）だけ。
`crates/secret` の外で `for SecretString` を実装する箇所は 0 件（a。ほかの a の行は関数の引数・試験の否定の表明）。

### 3. 暗黙の取り出し

| 種類 | 件数 | 根拠 |
|---|---|---|
| `Deref`・`DerefMut`・`AsRef`・`AsMut`・`Borrow`・`BorrowMut` を `SecretString` に実装 | 0 | b。`Deref` の impl は試験用の harness の型 3 件（`ChromeHandle`・`FirefoxHandle`・`RunBound`）だけで、秘密値の型ではない |
| `From<SecretString>`・`Into` を `SecretString` から他の型へ | 0 | a・b。`core` の `assert_not_impl!`（`api_key` の各 `*_tests.rs`）が一部の入れ物で否定を表明している |
| `TryFrom<SecretString>` | 試験の中に 1 件 | `crates/core/tests/recovery_notice_contract.rs` の `impl TryFrom<SecretString> for B<6>`。走査の対象の型の見本で、本番には入らない。本体は `_` で値を捨てる |
| `Display`・`ToString`・`PartialEq`・`Serialize` | 0 | `compile_fail` の doctest（`str` を対象とする取り出し・`Display`・`==`・`Serialize`）で押さえている |
| `str`／`String` 以外の対象（`[u8]`・`OsStr`・`Path`・`Vec<u8>`・`Box<str>`・`Cow`）への暗黙の取り出し | 0 | 今回の追加の試験 `no_implicit_extraction_beyond_str`（`crates/secret/src/lib.rs`）。実装があるとコンパイルが落ちる形で、陽性対照は `deref_positive_control`（`compile_fail`）。仮に `AsRef<[u8]>` を足すと落ちることを手元で確かめて戻した |

### 4. 入れ物の明示のメソッド（二次の経路）

`SecretString` を包む型が、独自の取り出しメソッドを持つ（c）。いずれも内部では `SecretString::expose` を経る。

| 型・ファイル | 可視性 | 戻り値 |
|---|---|---|
| `SessionId`（`crates/core/src/db_contract/session.rs`） | `pub` | `&str` |
| `PendingAuthzNonce`・`PendingAuthzState`（`crates/core/src/db_contract/pending_authz.rs`。`opaque_secret!` が作る型 2 つ） | `pub`（マクロ生成） | `&str` |
| `WebauthnStatePayload`（`crates/core/src/db_contract/webauthn_state.rs`） | `pub` | `Vec<u8>`（内部の 16 進を復号した新しいバッファ） |
| `StateToken`（`crates/core/src/external_login.rs`） | `pub` | `&str` |
| `IssuedBrowserBinding`・`BindingDigest`（`external_login/binding.rs`） | `pub(crate)` | `&str` |
| `StateKey`（`external_login/flow_store.rs`） | `pub(crate)` | `&str` |
| `IssuedNonce`・`NonceDigest`（`external_login/nonce.rs`） | `pub(crate)` | `&str` |
| `CodeVerifier`・`SealedCodeVerifier`（`external_login/pkce.rs`） | `pub(crate)` | `&str` |
| `PgFlowPayload`（`crates/adapter-pg/src/flow_state.rs`） | `pub` | `&str` |
| `ClientAssertion::expose_compact`（`crates/rp-stub/src/assertion.rs`） | `pub` | `&str` |
| 試験用の `expose`（`crates/e2e-harness/src/webdriver.rs`） | 非公開 | `&str` |

メソッド名は `expose` と `expose_compact` の 2 種類。入れ物の型で `Deref`・`AsRef` を実装するものは 0 件（b）。

### 5. 公開の欄

| 場所 | 分類 |
|---|---|
| `crates/it-harness/src/database.rs` の `pub password: SecretString` | 欄の型が秘密値の型。値の取り出しは `expose` を経る。試験用 harness の crate |
| `crates/trial-deps/src/scan.rs` の文字列中の例 | 走査の試験の入力の文字列で、型の定義ではない |

`SecretString` の欄が公開の構造体で、生の `String` を公開の欄に持つ入れ物の検索（d の拡張）は、この段では網羅していない。

### 6. 呼び出し箇所（e）

crate 別の件数。本番は `src/` で `#[cfg(test)]` の外、試験は `tests/`・`*_tests.rs`・`#[cfg(test)]` 以降・試験専用の crate。
doc コメントの中の例も数に含む（`crates/secret` の本番の 3 件は rustdoc の例）。

| crate | 本番 | 試験 |
|---|---|---|
| `core` | 63 | 258 |
| `adapter-pg` | 16 | 185 |
| `db-tests` | 0 | 138 |
| `e2e-harness` | 0 | 15 |
| `secret` | 3 | 11 |
| `trial-deps` | 0 | 7 |
| `rp-stub` | 0 | 9 |
| `it-harness` | 0 | 3 |
| `load-harness` | 0 | 1 |
| 合計 | 82 | 627 |

本番の箇所の分布（ファイルごとの件数。行番号の全一覧は 3/4 の CI 生成に任せる）:

- `core`: `db_contract/*`（入れ物の `expose` の定義と保存の契約）・`external_login/*`（入れ物の `expose` と、`binding`・`nonce`・`pkce` の照合）・
  `api_key*`・`dpop/*`・`invitation.rs`・`secret_provider.rs`
- `adapter-pg`: `auth_code`・`flow_state`・`invitation`・`pending_authz`・`recovery_code`・`session`・`token`・`webauthn_state`（保存の直前）

用途（ハッシュ化・照合・保存・外への送信・入れ物の委譲）の行ごとの分類は、この段では機械的に確かめていない。3/4 で生成の対象と形を決める。

### 7. 検索の限界

- マクロが作る型（`opaque_secret!` は 2 回の呼び出し）、`use ... as` の別名、`trait` の既定メソッド経由、生成コードは `git grep` では見えない。
- 関数参照の形（`map(SecretString::expose)`）は `::expose\b` で拾うが、別名・再エクスポート越しは見えない。
- 試験の側と本番の側の分け方は、ファイル名と `#[cfg(test)]` 以降を試験とみなす近似で、`#[cfg(test)]` の後に本番のコードが続くファイルでは本番が少なく数えられる。
- 暗黙の取り出しが 0 件であることの検査は、`crates/secret` の `SecretString` 自身を対象とする。入れ物の型への同じ型の試験は無い。

### 8. 後段へ渡す点

- 2/4（#593）: 入れ物ごとの `expose`／`expose_compact` の名前の揃え方と、入れ物の明示のメソッドを一覧の対象に含めるか。未定（#593 で決める）。
- 3/4（#594）: 関数参照と入れ物を含めた生成の範囲、本番／試験の分け方。未定（#594 で決める）。
- 4/4（#595）: 一覧の変更の承認の様式。未定（#595 で決める）。
- 満たしていない期待: 呼び出し箇所の一覧の CI 生成（#594）と承認の記録（#595）。

## 2/4（#593）

各段で記入する。

## 3/4（#594）

呼び出し箇所の一覧を `make check`（CI の `check` ジョブ）で照合する形にした。下の範囲・定義・欄の形・名前は書き手の提案で、決定ではない。
最初の一覧は機械が生成したもので、人の確認・承認を経ていない。行ごとの用途（ハッシュ化・照合・保存・送信・委譲）の分類もしていない。

- 基準: 走査したコミットは `d6748986`（`origin/main`）。`docs/spec` の pin（`origin/main` の submodule の commit）は `503b0ee`。
- 走査: `scripts/check-secret-expose.sh`（`make secret-expose`。名前は暫定）。一覧: `scripts/secret-expose-list.txt`。試験: `scripts/hooks/test-hooks-32.sh`。

### 範囲と定義

- 合否: workspace の全 member の `src/` のうち `lib.rs` から `mod` でたどれて `cfg(test)` の外にある呼び出しと、`build.rs`。harness・stub の `src/` も含む。
- 参考（件数だけ）: `cfg(test)` の範囲、試験専用のファイル、`tests/`・`benches/`・`examples/`・`crates/trial-deps/fuzz/`。
  試験の範囲の呼び出しは一覧に入っていない。一覧は「全ての呼び出し」ではない。
- 呼び出し: 識別子 `expose`・`expose_*`・`reveal`・`reveal_*` で直前が `fn` でないもの。関数参照と `macro_rules!` の本体の中も 1 件。定義は一覧に入れない。
- 一覧の欄: 相対パス・囲む項目・メソッド名・件数。行番号とソースの行の中身は持たない。
- 照合: 一覧に無い呼び出し・件数の違い・実体の無い行は終了コード 1、読めない・たどれない・形の崩れ・番兵の欠けは 2。

### 件数

本番の範囲の呼び出しは 142 件（131 行）。

| crate | 件数 |
|---|---|
| `core` | 58 |
| `adapter-pg` | 18 |
| `client` | 18 |
| `db-tests` | 14 |
| `it-harness` | 14 |
| `e2e-harness` | 8 |
| `plugin-oidc` | 8 |
| `rp-stub` | 4 |
| `backend`・`console-stub`・`load-harness`・`minimal-host`・`secret`・`trial-deps` | 0 |

1/4 の「本番 82」とは数え方と基準コミットが違う（1/4 は `git grep` の近似で、doc コメントの例を含み、試験専用の crate を試験の側に数えた）。

### 限界

- 発見的な走査で、人のレビュー（`TASK-83`）の代わりにならない。
- 外部マクロの展開、名前が `expose`／`reveal` で始まらない取り出しメソッド、別名での再公開の先は見えない。
  名前が始まらず一覧に出ない取り出し口が、現にある（気づいた例で、網羅していない）。これらを呼ぶ箇所を足しても `make secret-expose` は通る。
  内部の `expose` の呼び出しは一覧に載る。
  - `crates/rp-stub/src/assertion.rs` の `AssertionRequest::params`・`AssertionRequest::param`（`pub`。値を `&str` で返す）
  - `crates/adapter-pg/src/flow_state.rs` の `PgFlowKey::db_bytes`・`PgFlowPayload::db_bytes`（非公開。復号した生バイトを返す）
  - `crates/it-harness/src/secret_scan/needle.rs` の `Needle::bytes`（`pub(super)`。生バイトを返す）
- 名前で数えるため、秘密値の型でない同名のメソッド・識別子も 1 件になる。
- 同じ項目の中で件数を変えずに取り出す対象だけを差し替えた変更は、一覧に出ない。
- PR が一覧と走査の script を同時に書き換えることは防げない。
- macOS の bash 3.2 での実行は未確認。

### 人が決めること

- 合否の範囲（試験の呼び出しを参考にとどめるか、harness・stub の `src/` を含めるか）。
- 一覧の置き場・欄の形と、ターゲット名 `secret-expose`。
- 「限界」に挙げた、名前が `expose`／`reveal` で始まらない取り出し口の扱い（名前を揃える・走査の対象に足す・対象外とする）。

### 後段へ渡す点

- 4/4（#595）: 一覧の変更の承認の様式は未定。
- 満たしていない期待: 一覧の変更の承認の記録（#595）。`SECR-16` は検討中のまま。

## 4/4（#595）

各段で記入する。
