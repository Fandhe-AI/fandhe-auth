# TASK-515 秘密値の型の取り出しの経路の記録

`TASK-515`（親 Issue #591）の記録の置き場。対象のビヘイビアは `SECR-16`（Should・検討中）。
1/4（Issue #592）の節を埋めた。2/4（#593）・3/4（#594）・4/4（#595）は各段で記入する。（→ 2026-12-22: 4/4 の節に承認の記録の様式を置いた。上の文は記録した時点のもので、書き換えない）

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

追記（2026-12-30。上の表は記録した時点のもの）: `SealedCodeVerifier` は無くなり、暗号文の型は `SealedValue`（`external_login/flow_seal.rs`。取り出しは `as_secret` で借りてから）になった（`t743-sealed-flow.md`）。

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
- 4/4（#595）: 一覧の変更の承認の様式。未定（#595 で決める）。（→ 2026-12-22: 4/4 の節で様式の案を置いた。上の文は記録した時点のもので、書き換えない）
- 満たしていない期待: 呼び出し箇所の一覧の CI 生成（#594）と承認の記録（#595）。（→ 2026-12-22: 4/4 の節で承認の記録の様式を置いた。人の承認の記録は 0 件のまま。上の文は記録した時点のもので、書き換えない）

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

- 4/4（#595）: 一覧の変更の承認の様式は未定。（→ 2026-12-22: 4/4 の節で様式の案を置いた。上の文は記録した時点のもので、書き換えない）
- 満たしていない期待: 一覧の変更の承認の記録（#595）。`SECR-16` は検討中のまま。（→ 2026-12-22: 4/4 の節で様式を置いた。人の承認の記録は 0 件のまま。上の文は記録した時点のもので、書き換えない）

## 4/4（#595）

一覧の変更に対する人の承認を記録する様式。〔提案〕・暫定で、値と採否は人が決める。
これは空の様式で、記入済みの記録ではない。`SECR-16` を満たした・確定したとは述べない（`ACPT-7`・CG-2）。

- 基準: `docs/spec` の pin は `503b0ee`。`SECR-16` の原文は別の checkout で読み、その commit が pin と同じかは確かめていない。

### 対象になる変更

- `scripts/secret-expose-list.txt` のデータ行の追加・削除・件数の変更。`#` 始まりの行と空行だけの変更は対象外。
- ファイルの移動や項目名の変更だけで行が動く場合も、データ行が変わるので対象とし、区分「移動・改名」で書く。

### 空の表（一覧を変える PR の本文に写す）

変更の内容（変更を出す側が書いてよい）:

| 欄 | 書くこと |
|---|---|
| 基準と対象のコミット | 比べた 2 つのコミット。承認の後にデータ行が変わったら取り直す |
| 変わる行 | 相対パス・囲む項目・メソッド名・件数（前 → 後） |
| 区分 | 追加・削除・件数の変更・移動や改名 |
| 用途 | ハッシュ化・照合・保存・署名・外への送信・入れ物の委譲・その他（理由） |
| 取り出しが要る理由 | 取り出さずに済む形を採れない理由 |
| 取り出した値の行き先 | ログ・誤りの応答・監査の記録に出ないことの根拠（試験名など。値は書かない） |
| `make secret-expose` の結果 | 終了コードと呼び出しの総数 |

承認（人だけが書く。変更を出す側は空のまま残す）:

| 欄 | 書くこと |
|---|---|
| 判定 | 承認・差し戻し |
| 承認した人の役割 | 「利用者」か「利用者が指名した人」。個人の名前は書かない |
| 指名の根拠 | 指名された人のときだけ |
| 承認日（UTC） | `YYYY-MM-DD` |
| 承認したコミット | 承認の対象のコミット |
| 記録の参照 | 承認が残っている場所（決定 ID と項、または PR のコメント） |
| AI・自動処理による承認 | 0 件であること（欄として固定する） |

### 規則

- 承認するのは人に限る。AI・自動処理・Claude Code・implement-issue-tree のランのエージェントは承認者にならず、承認の欄を埋めない（`ACPT-7`）。得ていない承認は書かない。
- `make check` の合格、AI レビューの合格、PR のマージは、どれもこの承認の代わりにならない（CG-2）。
- 承認の範囲は表に書いた行と対象のコミットに限る。後でデータ行が変わったら、新しい承認が要る。
- 承認が無いまま入った変更は「未承認」と扱う。後から承認するときも同じ表で、基準のコミットからの差分をまとめて書く。
- 書かないもの: 秘密値とその一部・長さ・ハッシュ、ソースの行の中身、絶対パス、ホスト名、個人の名前、spec の本文、組込み先の名前・ID。

### 限界

- 様式だけで、承認の欄が空の PR を止める機械的な検査は無い。
- 件数を変えない差し替えと、名前が `expose`／`reveal` で始まらない取り出し口は一覧に出ず、この様式の対象にもならない（3/4 の「限界」）。承認する人はソースの差分も見る。
- 最初の一覧（142 件・131 行）は機械が生成したもので、未承認のまま。この様式を置いても承認したことにならない。

### 人が決めること

- 記入済みの承認の正の置き場（案: 承認の正は spec の決定の記録、この repo には PR 本文の表と参照だけ。別の案は PR 上の人のコメントを正とする）。
- 承認が無い変更をマージ前に止めるかと、止める方法（検査・ラベル・CODEOWNERS）。自動マージのランで承認をどう取るかを含む。
- 最初の一覧の承認を行うかと、行う時期。
- 承認者と変更を出した側を分けるか。
- 移動・改名だけの変更で承認を省けるか（決まるまで省かない）。

### 残り

- 満たしていない期待: 一覧の変更に対する人の承認の記録は 0 件。`SECR-16` は検討中のまま。
- `TASK-515` の成果の判定と #591 を閉じる判断は人が行う（`ACPT-7`）。

### 2026-12-26 の追記（上の文は記録した時点のもので、書き換えない）

利用者の 2026-12-26 の一括の答え「推奨で」による（個々の問いへの答えではない。`D-2026-12-26-1` の (3)(o)。本人のコメントの記録は同 (3)(q)。そのうち一覧の承認は下の 3 件）。承認の欄はここでは埋めず、所在と範囲だけを書き、正はコメントとする。この追記は承認ではない。

- 「人が決めること」の 2 番目（承認が無い変更をマージ前に止めるか、#7973 の受け入れ条件の 2 番目）への答え: データ行を変える PR は、利用者本人の承認コメントがあるまでマージしない。方法として `AGENTS.md` の観点に P1 を足した。自動マージのランで承認をどう取るかは、この答えに含まれない。取り方が決まるまで、自動マージのランの PR も承認が無ければマージしない。
- 承認の正は、PR・issue 上の利用者本人のコメントとして運用している。本人のコメントを正とする運用は、「人が決めること」の 1 番目（正の置き場）の決定ではない。
- 承認が無いまま入っていた 24 行は、#7973 の本人のコメントで承認された（対象のコミット `fc366857`。最初の一覧の 131 行は含まない）: https://github.com/Fandhe-AI/fandhe-auth/issues/7973#issuecomment-8081310124
- #7843 で足した行の承認の所在: https://github.com/Fandhe-AI/fandhe-auth/pull/7843#issuecomment-8080770930
- #7959 で足した行の承認の所在: https://github.com/Fandhe-AI/fandhe-auth/pull/7959#issuecomment-8080771846
- 残り: 最初の一覧の 131 行は未承認のまま。
- 限界: 機械的な検査は無く、止めるのは AI レビューの指摘と人の確かめによる。承認コメントの投稿者のアカウントは Claude の作業と同じで、アカウントだけでは本人の投稿と区別できない。AI レビューは本人が投稿したことを自分では確かめられない。本人の投稿の見分け方と機械の検査は `D-2026-12-26-1` の (5)(j) で未決。これらの承認で `SECR-16` を満たしたとは読まない。
