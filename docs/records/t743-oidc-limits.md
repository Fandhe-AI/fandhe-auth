# TASK-743: plugin-oidc の設定を検査済みの接続から作る・件数と長さの上限（#8202）

対象の行は `PLG-8`・`PLG-9`・`PLG-42`。どの行も満たした・確定したとは扱わない（`ACPT-7`・`CG-2`）。版は変えていない。

## 1. 置いた形（Claude の案）

- `ConnectionAlg`・`ConnectionIssuer`・`ConnectionClientId`・`ConnectionKeySource`・`ConnectionTokenClient` の公開の作り口は
  `from_valid` だけ。検査済みの接続 `ValidConnection` を受ける。
- 本体には読む口 `oidc_config`（`ValidConnection` の固有の設定）だけを足した。
- `from_valid` は、接続 ID と設定を crate の中の `from_oidc` へ渡すだけにする。`from_oidc` は公開しない。
- 各型の `new` と `JwksUri` の `new` は crate の中だけ。`TokenEndpoint`・`RedirectUri`・`JwksUriLimits` は公開の名前から外した。
- URL と ID の長さは、登録の検査の定数で先に拒否されるので、plugin-oidc では値を持たず、確かめ直さない。
- 署名方式の候補は、接続に登録した 1 つ。候補の集合は登録の検査が持つ。
- `ConnectionAlg` も接続 ID を持つ。`SignatureInput` の `new` は接続 ID を受けず、`alg` が持つ値を使う。
- ID トークンの検証は、鍵を取得する前に `alg`・issuer・`client_id`・交換した接続の ID を、鍵の取得元の接続 ID と
  1 か所で照らす。違えば拒否する（署名・issuer・claim の種別）。署名の検証の側にも、`alg` の接続と受け取った鍵の接続の照合が残る。
- `jwks_uri`・`token_endpoint`・戻り先には、素の `https` の URL の条件（クエリなどを含まない）を残した。
  同じ形は登録の検査が先に拒否する（クエリ・`#`・userinfo・空白。本体の接続の検査の試験で見る）。ここは二重の締め。
- 公開鍵の一覧は 100 件まで（`D-2026-12-29-1` の (3)(x)）。使えない鍵も数え、超えたら一覧ごと拒否する。
  定数は plugin-oidc の署名の検証の側に 1 つ置き、取得と検証の両方が同じ解析を通る。
- `JwksDocument` の `new` は `JwksFetchLimits` を受け、本文が上限を超えれば値を返さない。

`task-726-config-items` で始まる記録の `JwksUriLimits` の行は、記録した時点のもので書き換えていない。型は無くなり、
`jwks_uri` の長さは登録の検査の上限になる。数値の欄を持つ型の一覧（`config_item_list_scan.rs`）からは、この型の行を外した。

## 2. 試験の置き場

`scripts/check-plugin-args.sh` の P3 は、plugin の crate で登録簿の型を使うと違反にする。P3 も、状態を持つ語の走査
（`plugin_stateless.rs` の例外の表を含む）も変えていない。

- 模擬が状態を持つ 5 本は、`third-party-host` の `tests/oidc_plugin/`（試験の実行ファイルは 1 つ）へ移した。
  値は公開の `ConnectionRegistry` の検査を通した接続から `from_valid` で作る。
- そのために `third-party-host` の開発依存に `plugin-oidc` を足し、`scripts/check-crate-deps.sh` の開発依存の表に
  加えた（緩める向き）。利用者の決定 `D-2026-12-30-3` の (3)(b)（2026-12-30。一括の答え。以前の決定 `D-2026-12-24-9` の (3)(a) を改めた）で、試験（dev）だけの辺として許可された。
  通常の依存にすると表の検査が失敗にする。`Cargo.lock` の差は workspace 内の辺 1 行。
- 登録の検査を通らない値で締めを見る試験と、項目の対応の単体試験は、`plugin-oidc` の
  `src/connection_values_tests.rs`（模擬は状態を持たない）に置いた。

移す前（`plugin-oidc` の結合試験 5 本）と後の対応。件数は `#[test]` の数。

| 移す前のファイル（件数） | `third-party-host` | `plugin-oidc` の crate 内 |
|---|---|---|
| `discovery`（21） | 21（安全でない issuer の 7 値の確認を分けた） | 分けた 1 件（送ると失敗する模擬で、同じ 7 値と拒否の種別を見る） |
| `google_settings`（8） | 8 | 0 |
| `jwks_fetch`（10 と、この変更で足した 1） | 11 | 0 |
| `jwks_source`（9） | 6 | `jwks_uri` の拒否の 2 件 |
| `token_exchange`（12） | 11（`Debug` の確認のうち、公開でなくした 2 型の分を分けた） | 素の `https` でない URL の 1 件と、分けた `Debug` の 1 件 |

`jwks_source` の減りの残り 1 件は、呼び出し側が渡す URL の長さの上限の試験で、型を外したので消した。同じ性質は
本体の接続の検査の試験が持つ。

## 3. 限界

- 本文の上限の値は、呼び出し側が渡すままで、既定値は無い。`JwksFetch` を実装する側が大きい値を渡すことは防げない
  （変更の前から。設定の 1 つの値にそろえることと最大の値は #8216）。
- 件数と本文の上限は、受信した後の検査である。受信中の打ち切りは外向き通信の実装が持つ。
- 時計のずれの許容値と上限を `OidcPlugin` の `new` が受ける形は、この変更に入れていない（#8216）。
- 本体の `alg`・`azp` の照合への結線は残る（#8217）。
- P3 は行の先頭がコメントの行を読まないので、doctest に書いた登録簿の型は数えない。この抜けは使っていない。
- `third-party-host` の依存を列挙した `.claude/rules/coding-rust.md` の表の文は、`plugin-oidc` を載せていない
  （規約の表の更新は、この変更のマージの後の文書の変更で行う）。

## 4. 壊して確かめたこと（2026-12-30。実行した後に元へ戻した）

| 壊し方 | 落ちた試験 |
|---|---|
| `new`・`from_oidc`・2 つの型を公開にする | `compile_fail` の 13 件 |
| 件数の検査を外す・100 件を拒否する・101 件を受ける（3 通り） | 件数の試験 2 件（両方の crate に 1 件ずつ）。検査を外すと 101 件の取り直しの試験も落ちる |
| `JwksDocument` の本文の上限を外す | `jwks` の doctest 1 件 |
| 5 つの型の `from_valid` が値を返さない（型ごと） | `third-party-host` の試験 2〜40 件 |
| 署名方式・issuer・`client_id`・`jwks_uri`・戻り先・認証の方式の取り違えと固定（6 通り） | `third-party-host` の試験 1〜27 件 |
| `token_endpoint` に戻り先を使う | 対応の単体試験 2 件と、交換の試験 8 件 |
| `alg`・issuer・`client_id`・交換した接続の照合を 1 つずつ外す（4 通り） | 各 1 件（別の接続の値の試験か、別の接続の交換の試験） |
| 署名の検証の側の接続の照合を外す | 署名と鍵の保持の試験 4 件 |
| 開発依存を通常の依存へ移す | `make crate-deps` が失敗 |
| 登録の検査の URL の長さの上限を外す | 本体の OIDC・OAuth 2.0 の接続の検査の試験 4 件 |
| `oidc_config` が値を返さないようにする | 本体の登録簿の公開の試験 1 件 |

## 5. 版（2026-12-30。`task-717-version-bump.md`）

版は上げない（0.0.22 のまま）。CI の差分検査の対象の 4 crate に破壊的変更が無く、`plugin-oidc` だけの破壊的変更では
版を上げない決まりのため（`AGENTS.md` の 2026-12-25 の追記の条件 2・`D-2026-12-25-5` の (3)(c)）。
`cargo semver-checks -p <crate> --baseline-rev <base> --release-type minor` の結果は次のとおり。base
`0680a5fda194796bb5d5ddf93e30a6f7924a1246`・head `df3cf99c45ba20c1d4a1d46bcbc2a5b1099fce16`。この後のコミットは
記録とコメントだけを変える（一度上げた版は、レビューの指摘で戻した）。版を戻した後の head
`5224dfc67371b294bcc59c66c62481ac6793c002` でも同じ結果になった。

- `plugin-oidc`: 10 件。どれも意図した変更で、`CHANGELOG.md` に移行を書いた
  - `inherent_method_missing` 6 件: `ConnectionAlg`・`ConnectionIssuer`・`ConnectionClientId`・`ConnectionKeySource`・
    `ConnectionTokenClient`・`JwksUri` の `new`
  - `struct_missing` 3 件: `TokenEndpoint`・`RedirectUri`・`JwksUriLimits`
  - `method_parameter_count_changed` 1 件: `JwksDocument` の `new`
- `core`・`secret`・`client`・`db-tests`: 0 件
- `SignatureInput` の `new` の引数の減（3 → 2）も意図した破壊的変更だが、差分検査には出なかった。`CHANGELOG.md` に
  移行を書いた

`plugin-oidc` は CI の差分検査の対象ではないので、この変更の意図しない破壊は CI では止まらない。上の結果は手元で流した。
版上げを受け入れる利用者の決定 `D-2026-12-30-2` の (3)(e) は、版を上げる必要があるという誤った前提で伺ったもので、
使っていない。
