# TASK-753 最後のログイン手段を解除できない規則の記録

`TASK-753`（親 Issue #5530）の記録の置き場。2/6 以降はこのファイルに追記する。対象のビヘイビアは `IDLK-8`（関係: `AUDB-74`）。
試験はメモリ実装の〔モック〕の確認で、`IDLK-8`・`AUDB-74` の充足や確定の根拠にしない（`ACPT-7`・`CG-2`）。名前は全て仮称〔提案〕。

## 1/6 解除の残る認証手段の数え方（#5531）

### 規則の所在

規則の本体は `TASK-794`・`TASK-716` で `main` に入っている（契約 `IdentityLinkStore::unlink_external_identity`、
`Rejection::LastLoginMethod`、解除の表、メモリ実装）。1/6 は契約テストと変異の穴を埋めた。`crates/core/src/` は変えていない。

### `IDLK-8` の期待と、ケース・変異の対応

ケース id は接頭辞 `AUDB-74/` を略す。変異は `crates/db-tests/tests/mutation/identity_link_unlink_m74.rs`。

| 期待 | ケース | 変異 |
| --- | --- | --- |
| 最後の 1 つの解除を拒否し、何も変えない | `unlink-last-method-rejected` | `m74u-skips-last-method` |
| passkey と有効な連結の合計で数える | `unlink-with-passkey`・`unlink-other-active-link` | なし |
| 失効した passkey を数えない（今回追加） | `unlink-revoked-passkey-not-counted` | `m74u-counts-revoked-passkey` |
| 別の本人の手段を数えない（今回追加） | `unlink-other-principal-methods-not-counted` | `m74u-counts-other-principals` |
| 無効化した接続を数えない | `unlink-inactive-connection-not-counted` | `m74u-counts-inactive-connection` |
| 有効と確認していない接続を数えない | `unlink-unconfirmed-connection-not-counted` | `m74u-counts-unconfirmed-connection`（今回追加） |

失効の表は `unlink_revoked_passkey_cases`。失効は試験専用の `IdentityLinkPasskeyRevocationSeed` で直接作る。

### 流した確認

| コマンド | 結果 |
| --- | --- |
| `make build`・`make test`・`make lint`・`make check`・`make secret-scan`・`make db-contract` | 終了コード 0（`make test` は 7122 passed・0 failed・338 ignored） |
| `cargo test -p fandhe-auth-db-tests --locked` | 823 passed・0 failed |
| `make api-diff` | 未検証（`cargo-public-api` が無く終了コード 2） |

上の確認は、base（`f0ed6abd`）の `fandhe-auth-minimal-host` の試験がコンパイルできないため、PR #8080 の差分を
作業ツリーに一時的に当てて流した。その差分はこの変更に含めていない。

### 残り

- `IDLK-8` の passkey の削除の側と、`IDLK-20` (2)（解除と passkey の最後の削除の同時）: 削除の契約に拒否が無い（`TASK-614`）。
- 削除の側の数え方の確認（人の判断）: `AUDB-66` は passkey が 1 本以上残ることを求め、`IDLK-8` は合計で数える。`TASK-614` の着手時に確かめる。
- `TASK-614` で拒否が入ると、minimal-host の `idlk_8_unlink_does_not_count_revoked_passkey` は準備の直しが要る見込み。
- 拒否の外向きの形（`THRT-25`）は `TASK-752`。実 DB の原子性と接続の有効の読み方は組込み先。人のセキュリティレビューは `TASK-83`。

## 人の判定

| 項目 | 判定 |
| --- | --- |
| `IDLK-8` の充足・確定 | |
