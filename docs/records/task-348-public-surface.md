# TASK-348 8/8（#1189）: 鍵管理の部品の公開面と秘密値の扱い

事実と案の記録で、決定ではない。判定と「確定」への変更は人が行う（`ACPT-7`）。規則 1 の確認の記録に当たらず、どの行の要求値も変えない。
spec の本文は写さず、ID と項で引く。名前は全て仮称。1/8〜7/8 の記録は `docs/records/task-348-key-management.md` と `docs/records/task-348-ext-scan.md`。

## 1. 基準と変更

- base: `origin/main` の `d635b18a8`。spec の pin: `6c34124a`（動かしていない）。
- 行のステータスは主の作業ツリーの `docs/spec` のファイルで読んだ。pin との版の照合はしていない。
- 変えたのは module の doc コメントと記録だけ（動くコード・試験・公開 API・依存・CI の変更 0）。
- 足した文書: このファイル。`task-348-key-management.md` には案内の 1 行だけを足した。

## 2. 公開面の一覧

`signing_key_management` は `lib.rs` の非公開の module で、全て crate の中だけ。後で公開を判断するための材料で、公開の提案ではない。

| 区分 | 項目 | 見える範囲 | 使う側 | 秘密の材料 |
|---|---|---|---|---|
| 入口 | `generate_signing_key` | `pub(crate)` | 試験だけ | 受け取らず返さない |
| 入口 | `SigningKeyRing`（`publish`・`switch`・`retire`・`active`・`entries`・`entry`） | `pub(crate)` | 部品の中と試験 | 持たない（鍵の参照は持つ） |
| 入口 | `load_ring`・`save_ring` | `pub(crate)` | 試験だけ | 受け渡さない |
| 入口 | `PublishedKeySet::from_ring`（`keys`） | `pub(crate)` | 試験だけ | 持たない（参照の欄も無い） |
| 外の実装が満たす口 | `SigningKeyGeneratePort`（同期） | `pub(crate)` | 本番の実装は無い | 戻り値は公開の成分と参照 |
| 外の実装が満たす口 | `SigningKeyRingPort`（非同期） | `pub(crate)` | 本番の実装は無い | 受け渡さない |
| 口の実装が組み立てる型 | `GeneratedEs256Parts`・`GeneratedRs256Parts`・`SigningKeyRecord` | 型も欄も `pub(crate)` | 口の実装 | 欄が無い |
| 口の実装が組み立てる型 | `SigningKeyRef`・`SigningPublicKey`（欄は非公開で、検めるコンストラクタを通す） | `pub(crate)` | 口の実装と部品 | 参照は秘密ではない |
| 欄が非公開で外から組めない型 | `GeneratedSigningKey`・`SigningKeyEntry`・`PublishedKey`・`PublishedKeySet` | `pub(crate)` | 部品と試験 | 持たない |
| 状態と誤り | `SigningKeyPhase`・`PublicKeyView`・`PublicKeyRejected`・`SigningKeyTransitionRejected`・`SigningKeyGenerateFailed`・`SigningKeyGeneratePortFailed`・`SigningKeyRingPortFailed`・`SigningKeySaveError`・`SigningKeyLoadError` | `pub(crate)` | 部品・口の実装・試験 | 持たない |
| `kid` の導出 | `derive_kid` | `pub(crate)`（使うのは部品の中だけ） | 部品 | 持たない |
| 部品の中だけ | `SigningKeyRing::restore`・`records`、`SigningKeyPhase::order`、`rsa_canonical_input` | `pub(super)` | 部品 | 持たない |

- 試験専用の module `test_support`（`cfg(test)`・`pub(crate)`）は表に含めていない。`TestKeyVault`・`CountingRs256` は実行時に作る署名鍵の口を持つ（`docs/rules/secret-values/type-list-test-only-signing.md`）。
- `SigningKeyPhase::is_published` は `pub(crate)` で、使うのは部品の中だけ。
- 口にはどちらも既定の実装が無い（`HOST-23`）。`pub(crate)` なので、今は crate の外から実装できない。
- 部品の外からの利用は `jws_verify` の試験 4 ファイル（`generated_key_tests`・`reloaded_key_tests`・`key_rotation_order_tests`・`rs256_key_range_tests`）だけで、本番の呼び出し元は 0。
- 親から `pub(crate) use` でまとめ直す形は採らなかった。使うのが試験だけなので、本番のビルドで未使用の取り込みの警告になる見込み（試していない）。

## 3. 秘密値の扱い

| 口・型 | 渡る値 | 渡らない値 |
|---|---|---|
| `SigningKeyGeneratePort` の戻り値 | 公開鍵の成分・鍵の参照 | 秘密鍵（`SECR-5`・`SIGN-18`） |
| `SigningKeyRingPort` の `load`・`save` | `kid`・公開鍵・鍵の参照・状態・`since_ms` | 秘密の材料 |
| `PublishedKeySet` | `kid`・公開鍵（方式は公開鍵の型で決まる） | 鍵の参照・秘密の材料 |

`Debug` を見る試験（`SECR-23`）。確かめているのは下の範囲だけ。

| 試験 | 確かめている範囲 |
|---|---|
| `public_key_tests` の `secr23_debug_does_not_show_key_material` | 両方式の `SigningPublicKey` と `PublicKeyRejected` が固定の文字列 |
| `generate_tests` の `secr23_debug_does_not_show_key_kid_or_reference` | ES256 の `GeneratedSigningKey`・参照・`kid` と、生成の 2 つの誤りが固定の文字列 |
| `lifecycle_tests` の `secr23_debug_does_not_show_kid` | ES256 の集まり・1 本・有効な鍵の出力に `kid` が出ない（参照は見ていない） |
| `store_tests` の `secr23_debug_does_not_show_key_values` | 両方式の保存値と集まりの出力に `kid` と参照が出ない |
| `published_tests` の `secr23_published_set_debug_does_not_show_refs` | 両方式の公開鍵の集合の出力に参照と `kid` が出ない |

型で縛れず、口の実装の契約に残るもの: 秘密鍵は KEK で包んだ形だけを保存する（`SECR-5`）、包む前の値を持つバッファは使い終えたら消す（`SECR-22`）、秘密の材料を戻り値・誤り・ログに出さない、接続・SQL・DB の誤りの詳細を出さない。

鍵の差し替えや古い控えからの復元を見つけられない限界は、`task-348-key-management.md` の 9 節の「検査しないこと」のとおりで、残る危険である。

## 4. `SIGN-41` の対応（spec のステータスは確定。変えない）

| 行の内容 | 部品 | 試験（〔モック〕） | 確かめていない範囲 | 判定 |
|---|---|---|---|---|
| 生成と `kid` の採番 | `generate`・`kid` | `generate_tests`・`generate_contract_tests`・`kid_tests` | 本番の生成の口 | |
| 事前公開・切替・退役 | `lifecycle` | `lifecycle_tests` | 期間と猶予の検査 | |
| 保存・読み戻し | `store` | `store_tests` | DB・再起動・2 インスタンス | |
| 署名・検証（`SIGN-1`・`SIGN-2`） | 公開鍵の集合と既存の発行・検証 | `jws_verify` の `generated_key_tests` | 保存と読み戻しは通らない | |
| 読み戻した後の検証（`SIGN-21`） | `store`・`published` | `jws_verify` の `reloaded_key_tests` | JWKS の文書と配信 | |
| 更新の順序（`SIGN-29`） | `lifecycle`・`store`・`published` | `jws_verify` の `key_rotation_order_tests` | 同時の切替 | |
| HTTP の層と DB の接続を持たない | module 全体 | `make sign-deps`（HTTP の枠組み）・`make lib-deps`（DB のドライバーほか） | 依存の有無だけを見る（`sign-deps`・`lib-deps` のどちらも dev の依存を見ない） | |

- 受け先: JWKS の文書・配信・再起動・2 インスタンスは `TASK-356`、契約への接続と DB は `TASK-349`。
- `TASK-348` の成果物は「crate」と書かれ、今は module である差が残る（`D-2026-12-31-3` の (4)(d)。記録者の読み）。

## 5. `SIGN-42` の対応（spec のステータスは検討中）

- 方針は `task-348-key-management.md` の 11 節（6/8）、走査は `crates/core/tests/extension_point_scan/`（7/8）。
- **拡張点の実装は 0 件なので、走査の合格は `SIGN-42`・`SIGN-62` を満たした証拠ではない。** 見えない形は `task-348-ext-scan.md` の 4 章。

11 節の式を `d635b18a8` で流し直した件数（区分は 11 節と同じ。語の照合で、(iv) は本番の経路）。

| 照合 | 行数 | (i) 定義と doc | (ii) 試験 | (iii) `db-tests` の契約テストの部品 | (iv) |
|---|---|---|---|---|---|
| E1 | 30 | 0 | 30（全て `extension_point_scan`） | 0 | 0 |
| E2 | 26 | 0 | 26 | 0 | 0 |
| E3 | 16 | 0 | 16 | 0 | 0 |
| E4 | 85 | 0 | 66 | 19 | 0 |

## 6. 残り（受け先は人が決める）

- `SIGN-62` の「鍵の読み込みと状態の変更は鍵管理部だけ」の走査は含めていない。本番の呼び出し元が 0 で、今足しても対象が無い。候補は最初の呼び出し元ができる `TASK-349`（#2814）。
- 公開・名前・別の crate への切り出し（`LIB-15`・`TASK-686`）。
- 本番の生成・署名の口（`TASK-350`・#1191）、契約への接続（`TASK-349`）。
- `.claude/rules/coding-rust.md` の「位置が未定」の行への反映（ファイルの上限のため、この段では触っていない）。追跡先は #8461。

## 7. 受け入れ条件と検証

| 受け入れ条件 | 今の状態 | 判定 |
|---|---|---|
| 部品の公開面と秘密値の扱いが doc コメントにある | `signing_key_management.rs` の冒頭を書き換えた | |
| `SIGN-41`・`SIGN-42` と部品・試験・走査の対応が記録にある | 4・5 節 | |

検証（ローカル）:

- `cargo test -p fandhe-auth-core --locked`: 終了コード 0（成功 4889・失敗 0・除外 2）。
- `RUSTDOCFLAGS="-D warnings" cargo doc -p fandhe-auth-core --no-deps --document-private-items --locked`: 終了コード 101。エラーは変えていないファイルのリンクで、`signing_key_management` は 0 件。
- `make lint`（`sign-deps` を含む）・`make check`: 終了コード 0。
- `security-auditor` の監査: 未実施（実装の担当から呼べない）。差分の自己確認だけで、監査の代わりにならない。
