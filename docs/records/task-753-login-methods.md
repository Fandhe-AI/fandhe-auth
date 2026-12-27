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
| `make build`・`make test`・`make lint`・`make check`・`make secret-scan`・`make db-contract` | 終了コード 0（`make test` は 7157 passed・0 failed・339 ignored） |
| `make api-diff` | 未検証（`cargo-public-api` が無く終了コード 2） |

上の確認は、`origin/main` の `056faf66`（#8080〜#8082）を取り込んだ木で流した。

### 残り

- `IDLK-8` の passkey の削除の側と、`IDLK-20` (2)（解除と passkey の最後の削除の同時）: 削除の契約に拒否が無い（`TASK-614`）。
- 削除の側の数え方の確認（人の判断）: `AUDB-66` は passkey が 1 本以上残ることを求め、`IDLK-8` は合計で数える。`TASK-614` の着手時に確かめる。
- `TASK-614` で拒否が入ると、minimal-host の `idlk_8_unlink_does_not_count_revoked_passkey` は準備の直しが要る見込み。
- 拒否の外向きの形（`THRT-25`）は `TASK-752`。実 DB の原子性と接続の有効の読み方は組込み先。人のセキュリティレビューは `TASK-83`。

## 2/6 同時の解除で 0 件にならない（#5532）

### 同時の期待と、ケース・変異の対応

`IDLK-8`・`IDLK-20` (1)・`AUDB-74` (3)・(5)。規則の本体は変えず、`crates/core/src/` に変更は無い。

| 同時の期待 | ケース | 変異 |
| --- | --- | --- |
| 有効な連結 2 件の同時の解除で、成立は 1 件 | `unlink-concurrent-two-identities` | `m74u-split-unlink` |
| 同じ解除の重なりは 1 件だけ成立 | `unlink-concurrent-same` | なし |
| 連結と解除の同時が直列の順と一致 | `unlink-and-link-serial` | なし |
| 無効化した接続の連結だけが残らない（今回追加） | `unlink-concurrent-inactive-remains` | `m74u-recheck-counts-inactive`・`m74u-split-unlink` |
| 手段が残るなら、競合だけで拒否しない（今回追加） | `unlink-concurrent-with-passkey` | `m74u-rejects-on-conflict` |

- 新しい変異 2 種は、ケースを足す前の解除の表（13 件）では 13 件が全て合格した（すり抜けの実測）。足した後は、それぞれ狙いのケース 1 件だけが不合格になる。
- 契約の表の同時のケースの試行は 10 回で、行の 100 回との差は試験の値である（写しを作る実装では、件数を増やすと費用が大きい）。
- 実スレッドの試験は `identity_link_memory/unlink.rs` に足した（有効な連結 64 件の全件の同時の解除を 100 回。無効化した接続・passkey の形を各 1 件）。

### 流した確認

| コマンド | 結果 |
| --- | --- |
| `cargo test -p fandhe-auth-db-tests --locked --test identity_link_memory` | 60 passed・0 failed |
| `cargo test -p fandhe-auth-db-tests --locked --test mutation identity_link` | 32 passed・0 failed（解除の変異 11 種の未検知 0） |
| `cargo test -p fandhe-auth-minimal-host --lib --locked unlink` | 8 passed・0 failed |
| `make build`・`make test`・`make lint`・`make check`・`make db-contract`・`make secret-scan` | 終了コード 0 |
| `make api-diff` | 未検証（`cargo-public-api` が無く終了コード 2） |

`security-auditor` は流していない（実装者の自己確認）。

### 残り

- 解除と passkey の最後の削除の同時（`IDLK-20` (2)）: 扱っていない。削除の契約に最後の 1 つの拒否が無く、検証できる期待が立たない（受け先は `TASK-752`〔#5527〕。削除の契約の拒否は `TASK-614` が前提）。
- 1/6 の「残り」の `IDLK-20` (2) の行も、同時の試験の受け先は `TASK-752`（#5527）と読む（上の行は記録した時点のもので、書き換えない）。
- 拒否の台帳の記録と復元の後の再適用は `TASK-752`・`TASK-560`。実 DB・複数プロセスの原子性は組込み先。人のセキュリティレビューは `TASK-83`。

## 人の判定

| 項目 | 判定 |
| --- | --- |
| `IDLK-8` の充足・確定 | |
