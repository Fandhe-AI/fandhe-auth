# TASK-739 の記録（OIDC の共通部品）

判定・値の決定・「確定」への変更は人が行う（`ACPT-7`）。この記録は行の要求値・ステータスを変えない。spec の本文は写さず ID で引く。
名前・置き場は全て〔提案〕。

## 6/10（#5716）: `code_challenge` の計算と、ID トークンの検証の入口

### 足したもの

| ファイル（`crates/plugin-oidc/src/`） | 内容 |
|---|---|
| `pkce.rs` | `code_verifier` から `S256` の `code_challenge` を計算する。SHA-256 は口 `Sha256Port` で受け、本番の実装は置かない。方式は S256 だけで、`plain` を表す型・引数・feature は置かない（`PLG-6`・`PLG-26`） |
| `id_token_verify.rs` | 鍵の保持（`jwks/cache.rs`）・署名・`iss`・`aud`・`azp`・`exp`・`iat`/`nbf` を順に呼ぶ 1 本の非同期関数 |

どちらも crate 内だけで、呼ぶ本番コードはまだ無い。公開 API は足していない。

### 呼び出しの順と時刻

1. `issuer`・`client_id` の接続 ID を、鍵の保持の接続 ID と照合する
2. `requested_kid`（`alg` の不一致・壊れた形はここで拒否）
3. 鍵の取得（保持があれば送信しない）
4. 署名 → `iss` → `aud` → `azp`
5. 時刻を 1 回読み、同じ値を `exp` と `iat`/`nbf` に渡す

- 1・2 の拒否では鍵を取得しない。
- 時刻は `Fn() -> i64`（UTC ミリ秒）で受ける。core の `Clock` の公開の形は #5234 で人の判断待ち。
- 使える鍵の一覧が無い間の取得の扱いは 5/10 のまま変えていない（`D-2026-12-24-2` の (3)）。

### `HAPR-9` の走査の表に足した行（分類は Claude の案で、人の確認待ち）

`crates/core/tests/free_text_judgement_scan.rs` は、`verify_id_token` の引数から届く型が表に無いと失敗する。次の 4 行を足した。走査の規則は変えていない。

| 表 | 型 | 分類 |
|---|---|---|
| `EXTERNAL` | `JwksFetch` | 文字列を運ばない（port の trait） |
| `EXTERNAL` | `AtomicU64`・`Waker` | 文字列を運ばない（std の型） |
| `CARRIER_CLASSES` | `HeldKeys` | `PUBLIC`（取得した公開鍵の `kid` の一覧） |

### 保持の 10 分・間隔の 30 秒（案。決定ではない）

- Claude の案: 定数のままにする。値は `D-2026-12-23-3` の (3)(b)。
- 将来設定で受けるなら、厳しくする向き（保持を短く、間隔を長く）だけを許す型にする。緩められる形は利用者に伺う。

コードの値と挙動は変えていない。

### 限界と残り

- 試験の範囲は〔モック〕・ES256 だけ（試験専用の `ring`）。`PLG-6`・`PLG-8`〜`PLG-10`・`PLG-21`・`PLG-26` は検討中のまま。
- 署名の検証の本番の実装は無い（#7561）。入口の公開と開始・完了への結線は `TASK-714` と #7561 の後。
- `code_challenge` を本体と Plugin のどちらが計算するかは未決（`task-730-pkce-nonce.md` の 7 章の 1）。
- 認可要求の URL の組み立て・コード交換・ID トークンからの `nonce`・`sub` の取り出しは未実装。
- 本体の `alg`・`azp` の照合は `TASK-743`。

### 実行した確認

| コマンド | 終了コード |
|---|---|
| `cargo test -p fandhe-auth-plugin-oidc --locked` | 0 |
| `cargo test -p fandhe-auth-core --test plugin_stateless --locked` | 0 |
| `make lint` | 0 |
| `make build` | 0 |
| `make test` | 0 |
| `cargo test -p fandhe-auth-core --test free_text_judgement_scan --locked` | 0 |
| `make check` | 0 |
| `make secret-scan` | 0 |

手元で `id_token_verify.rs` を一時的に変え、試験が失敗することを確かめて戻した（コミットしていない）。

| 変更 | 失敗した試験 |
|---|---|
| 時刻の読み取りを鍵の取得の前へ移す | `plg_10_a_token_that_expires_during_the_key_fetch_is_rejected` |
| 接続 ID の照合を外す | `plg_21_expected_values_of_another_connection_do_not_fetch` |
| `aud` の照合を飛ばす | `plg_9_and_10_each_claim_check_is_in_the_chain` |
