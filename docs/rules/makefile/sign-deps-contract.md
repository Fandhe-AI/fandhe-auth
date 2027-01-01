# `sign-deps` の契約

`.claude/rules/makefile.md` の「ターゲットの契約」の表の索引先。名前・区分・部品の表は暫定で、人が決める。

検査のみ。署名鍵の部品を持つ crate の推移の依存に、HTTP の枠組みが 0 件かを `cargo tree` で確かめる（TASK-792 1/6・`SIGN-62`。関連 `SIGN-41`・`DPOL-1`・`LIB-2`）。`make lint` の末尾から流れる。cargo が要るため `make check` には入れない。回帰テストは `scripts/hooks/test-hooks-36.sh`。

## 走査

- 禁止の名前は `scripts/check-lib-deps.sh` の `FORBIDDEN` の区分 `http` の行だけを導く（名前を二重に持たない）。行の追加は利用者の判断
- crate ごとに `cargo tree --locked -p <crate> --all-features -e features,normal,build --target all`。`--all-features` は解決を見るだけでビルドしない（`DPOL-31` の本番の監査ではない）。全 feature を合否に入れるのは厳しい側の案
- 毎回、走査の前に自己試験（G1〜G8）と表の代表名の確認を流す

## 対象の区分

| 区分 | crate（接頭辞 `fandhe-auth-` を除く） |
| --- | --- |
| `gate`（合否に入れる） | `core`・`db-tests`・`adapter-pg`・`minimal-host` |
| `out`（対象外） | `secret`・`client`・`plugin-oidc`・`rp-stub`・`console-stub`・`it-harness`・`e2e-harness`・`load-harness`・`trial-deps`・`backend` |

`backend` は HTTP の枠組みへの接続部品の置き場（`SIGN-42`）。`client`・`plugin-oidc` の JWKS は検証側の公開鍵で、署名鍵の部品ではない。表に無い member は検査不能（2）。

## 署名鍵の部品の所在

ファイルが無い・シンボリックリンク・固定の文字列が無いときは検査不能（2）。部品を移す・改名する PR は、この表と script の `SENTINELS` を直す。

| crate | ファイル（`src/` から） | 固定の文字列 |
| --- | --- | --- |
| `core` | `db_contract/signing_key.rs` | `pub trait SigningKeyStore` |
| `core` | `es256_sign.rs` | `trait Es256SignPort` |
| `core` | `rs256_sign.rs` | `trait Rs256SignPort` |
| `core` | `jws_issue.rs` | `fn issue_compact` |
| `core` | `signing_key_management/generate.rs` | `trait SigningKeyGeneratePort` |
| `core` | `signing_key_management/kid.rs` | `fn derive_kid` |
| `core` | `signing_key_management/lifecycle.rs` | `fn switch` |
| `core` | `signing_key_management/store.rs` | `trait SigningKeyRingPort` |
| `db-tests` | `contract/signing_key.rs` | `S: SigningKeyStore` |
| `adapter-pg` | `signing_key.rs` | `impl SigningKeyStore for PgSigningKeyStore` |
| `minimal-host` | `memory_store/ops.rs` | `impl SigningKeyStore for MemoryStore` |

`crates/*/src/` の `*.rs` で `SigningKeyStore for ` を持つファイルが `gate` 以外の crate にあれば、区分の見直しが要るため検査不能（2）。

## 終了コード

0 合格 / 1 違反か自己試験の失敗 / 2 検査不能（直接実行のとき）。出力は crate 名・件数・区分だけ。検査を外す引数・環境変数は作らない（`DPOL-30`〜`32`）。

## 限界

- 見るのは依存の有無だけ。`SIGN-62` の拡張点の中の DB・ネットワークへの接触については、枠組みに依存しなければ拡張点を実装できないという間接の根拠にとどまる。呼び出しの走査はしていない。状態の変更を鍵管理部だけが行うことも見ない
- 表に無い名前の枠組み、dev の依存、組込み先の実装と最終バイナリは見えない
- 署名鍵の部品のうち表に無いもの（新しい型・新しい crate へ移した署名の口の実装）は、所在の表を直すまで気付けない場合がある
- 合格は `SIGN-62` を確定にしない（ACPT-7）。人のレビュー（`TASK-83`）の代わりにならない
