# TASK-347 (8/8) 鍵長・署名方式の試験を一式で流した記録

`TASK-347`（親 Issue #436、8/8 は #444）の記録。対象の行は `SIGN-1`・`SIGN-2`・`SIGN-3`・`SIGN-4`・`SIGN-8`。
根拠は `ACPT-7`・`CG-2`。

全て〔モック〕の範囲で、署名の口（port）の後ろの合成の実装を使う。試験が通っても、SIGN の行を満たした・確定したことにはならない。
判定は人が行う。spec の本文は転記せず、ID で引く。値（トークン・鍵・署名）・ホームのパス・マシン名は書かない。

## 1. 一式の範囲と件数

| 場所 | 件数 |
| --- | --- |
| `crates/core/src/es256_sign/tests.rs` | 7 |
| `crates/core/src/rs256_sign/tests.rs` | 8 |
| `crates/core/src/jws_issue/tests.rs` | 8 |
| `crates/core/src/jws_issue/alg_allowlist_tests.rs` | 4 |
| `crates/core/src/jws_issue/header_jwks_tests.rs` | 6 |
| `crates/core/src/jws_issue/key_binding_tests.rs` | 7 |
| `crates/core/tests/signing_alg.rs` | 8 |
| `signing_alg` の doctest | 1 |

## 2. 試験の意図の対応

充足の判定ではなく、試験が何を確かめようとしているかの対応である。

- `SIGN-1`: 既定が ES256 であること、署名が 64 バイト（r‖s）であること、3 種 x 1,000 件の ES256 の署名が JWKS の鍵で検証できること。
- `SIGN-2`: 登録の指定で RS256 が選ばれること、3 種 x 1,000 件の RS256 の発行の形。
- `SIGN-3`: 3072 bit の境界。拒否した鍵が署名にも JWKS にも届かないこと。6,000 件の行列の RS256 の鍵も `accept_rs256_key` から `Rs256SigningKey` を通ることは型で縛られている。
- `SIGN-4`: 方式と鍵の取り違えが 0 件であること、6,000 件の `(kid, alg)` と JWKS の照合。
- `SIGN-8`: ES256・RS256 以外の `alg` が出ないこと、口の失敗の扱い。

登録の署名方式の欄（`id_token_alg`）は `TASK-303`（#3699）の範囲で、この記録の対象外。コードの注記は `crates/core/src/signing_alg.rs` の冒頭。

## 3. 実行の証拠（新規に実行）

| コマンド | 結果 |
| --- | --- |
| `cargo test -p fandhe-auth-core --locked --lib -- es256_sign:: rs256_sign:: jws_issue::` | 終了コード 0。40 passed・0 failed・0 ignored |
| `cargo test -p fandhe-auth-core --locked --test signing_alg` | 終了コード 0。8 passed・0 failed |
| `cargo test -p fandhe-auth-core --locked --doc signing_alg` | 終了コード 0。1 passed・0 failed |

## 4. 未充足・未検証（追跡先は #436）

- RS256 は合成の口で、実鍵での暗号の検証をしていない。
- `openidconnect` の client との比較をしていない（#436・#425）。
- 本番の口の実装と置き場（`DPOL-1`・`LIB-15`）。
- modulus のビット長の上限と公開指数 `e` の検査。
  （追記: 範囲の検査は #8367 で足した。`docs/records/task-348-key-management.md` の 11 節）
- `D-2026-12-17-5` の (3)(c)・(5)(c) の伺いは開いたまま。署名 crate の依存・版の確かめ手順・FIPS の feature はこの段で足していない。
- 親 #436 の成果物の判定は人が行う（`ACPT-7`）。
