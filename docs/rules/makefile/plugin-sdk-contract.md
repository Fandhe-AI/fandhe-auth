# `plugin-sdk` の契約

`.claude/rules/makefile.md` の「ターゲットの契約」の表の索引先。名前・表は暫定で、人が決める。

検査のみ。OIDC 共通部品が接続先ごとの SDK に依存しないことを `cargo tree` で確かめる（TASK-739 8/10・`PLG-27`。関連 `LIB-2`）。`make lint` の末尾から流れる。cargo が要るため `make check` には入れない。回帰テストは `scripts/hooks/test-hooks-38.sh`。

## 対象と分担

| crate | 見る検査 |
| --- | --- |
| `fandhe-auth-plugin-oidc` | `plugin-sdk` |
| 本体の 4 crate（`core`・`secret`・`db-tests`・`client`） | `lib-deps`（区分 `sdk`。既定でない feature の後ろの依存は参考の警告だけ） |

`fandhe-auth-plugin-` で始まる member が対象の一覧（script の `TARGET_PKGS`）に無いとき、`plugin-oidc` が workspace に無いときは検査不能（2）。

## 禁止の表

- `scripts/check-lib-deps.sh` の `FORBIDDEN` の区分 `sdk` の行を導く（名前を二重に持たない）。0 件、`exact`・`prefix` 以外が混じる場合は検査不能（2）。共有の表への行の追加は利用者の判断
- このスクリプトだけの補いの行（`EXTRA_ROWS`）: 接頭辞 `gcloud-`・`google_`、完全一致 `firestore`。区分 `sdk` の行が当たらない Google 向けのクライアント（`gcloud-sdk`・`google_maps`・`firestore`）を拾う
- `openidconnect`・`oauth2`（区分 `plugin`）は接続先ごとの SDK ではないため入れない

## 走査

- crate ごとに `cargo tree --locked -p <crate> --all-features -e features,normal,build -e dev --target all`。`--all-features` は解決を見るだけでビルドしない（`DPOL-31` の本番の監査ではない）
- dev の依存と全 feature を合否に入れるのは厳しい側の案
- 毎回、走査の前に自己試験（S1〜S10）と表の代表名の確認を流す

## 終了コード

0 合格 / 1 違反か自己試験の失敗 / 2 検査不能（直接実行のとき）。出力は crate 名・件数・区分だけ。検査を外す引数・環境変数は作らない（`DPOL-30`〜`32`）。

## 限界

- 名前の照合だけで、表に無い名前の SDK、改名した crate、ソースへの写し込みは見えない
- 直接の通信の語の走査は `crates/core/tests/plugin_stateless/network.rs` が持ち、この検査はその代わりにならない
- 合格は「表の名前が 0 件」という証拠で、`PLG-27` を確定にしない（ACPT-7）。人のレビュー（`TASK-83`）の代わりにならない
