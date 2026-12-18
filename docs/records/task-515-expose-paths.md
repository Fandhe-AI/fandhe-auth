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
| `rp-stub` | 6 | 3 |
| `it-harness` | 0 | 3 |
| `load-harness` | 0 | 1 |
| 合計 | 88 | 621 |

本番の箇所の分布（ファイルごとの件数。行番号の全一覧は 3/4 の CI 生成に任せる）:

- `core`: `db_contract/*`（入れ物の `expose` の定義と保存の契約）・`external_login/*`（入れ物の `expose` と、`binding`・`nonce`・`pkce` の照合）・
  `api_key*`・`dpop/*`・`invitation.rs`・`secret_provider.rs`
- `adapter-pg`: `auth_code`・`flow_state`・`invitation`・`pending_authz`・`recovery_code`・`session`・`token`・`webauthn_state`（保存の直前）
- `rp-stub`: `assertion.rs`（外への送信の直前）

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

各段で記入する。

## 4/4（#595）

各段で記入する。
