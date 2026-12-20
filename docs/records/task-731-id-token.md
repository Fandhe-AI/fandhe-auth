# TASK-731 ID トークンの検証の記録

`TASK-731`（親 Issue #5464、MS-4）の記録の置き場。対象のビヘイビアは `PLG-8`・`PLG-9`・`PLG-10`（いずれも検討中）。
spec の pin は `2598f1f`、実装の base は `f1ab4208`。spec の本文は写さず ID で引く。
合格は `PLG-8`〜`PLG-10` を満たした証拠ではなく、確定にもしない（`ACPT-7`・`CG-2`）。

## 9/10（Issue #5473）攻撃入力の負の試験

### 足したもの

- `crates/plugin-oidc/src/id_token_negative_tests.rs`（`#[cfg(test)]` の module。名前は〔提案〕）。署名（本物の `ring` の ES256）から
  `iss` → `aud` → `azp` → `exp` → `iat`/`nbf` まで実際の関数をそのまま順に通す。負の入力は、正しく署名した正しい入力から 1 点だけ変える。
- 試験の部品（`Pair`・`RingEs256`・`jwks_of`）の `pub(crate)` 化と再公開。いずれも `#[cfg(test)]` の範囲だけで、本番のビルドに入らない。
- 本番の判定は変えていない。依存の追加なし（`Cargo.toml`・`Cargo.lock` は変わらない）。

### 操作 ↔ 試験

| 根拠の操作 | 試験（`id_token_negative_tests::`） | 期待 | 既にある試験 |
|---|---|---|---|
| `PLG-8` 対照 | `plg_8_valid_token_passes_full_chain_100` | 100 件とも通る | `signature/tests.rs` の `plg_8_valid_es256_signature_is_accepted` |
| `PLG-8` 改竄 | `plg_8_tampered_token_rejected_100` | `Signature` | `plg_8_tampered_or_foreign_signature_is_rejected` |
| `PLG-8` `alg: none` | `plg_8_alg_none_rejected_100` | `Signature` | `signature/tests.rs` の `plg_8_*`（`alg`） |
| `PLG-8` `alg` の差し替え・鍵種別の取り違え | `plg_8_swapped_alg_rejected_100` | `Signature` | 同上 |
| `PLG-8` 未知の `kid` | `plg_8_unknown_kid_rejected_100` | `Signature` | `plg_8_malformed_tokens_and_kid_cases_never_reach_the_port` |
| `PLG-8` 別の鍵・別の接続の JWKS | `plg_8_other_connection_key_rejected_100` | `Signature` | `plg_8_tampered_or_foreign_signature_is_rejected` |
| `PLG-8` ヘッダの鍵の差し込み | `plg_8_header_supplied_key_ignored_100` | `Signature` | `plg_8_token_header_keys_never_supply_the_key` |
| `PLG-9` 別の `iss` | `plg_9_foreign_issuer_rejected_100` | `Issuer` | `claims/tests.rs` の `plg_9_mismatching_issuer_is_rejected` |
| `PLG-9` 別の `aud` | `plg_9_foreign_audience_rejected_100` | `Claim` | `claims/aud_tests.rs` |
| `PLG-9` `azp` | `plg_9_multi_audience_azp_missing_or_mismatch_rejected_100` | `Claim` | `claims/azp_tests.rs` |
| `PLG-9`/`PLG-10` 重複キー | `plg_9_duplicate_claim_keys_rejected` | `InvalidResponse` | 各段の重複キーの試験 |
| `PLG-10` 期限切れ | `plg_10_expired_token_rejected_100` | `Claim`（1 ms 前は通る） | `claims/exp_tests.rs` |
| `PLG-10` 未来の `iat`/`nbf` | `plg_10_future_iat_or_nbf_rejected_100` | `Claim`（許容ちょうどは通る） | `claims/iat_tests.rs` |
| `PLG-10` 欠落・非整数 | `plg_10_missing_exp_or_iat_rejected` | `Claim` | 同上 |
| `SECR-23` | `negative_rejections_do_not_carry_values` | 値を含まない | 各段の試験 |

負の試験は 13 本（対照 1 本・`SECR-23` 1 本を除く）。`alg` の差し替え・期限切れ・別の `aud` を含む。

### 変異の確認

本番の判定を 1 か所ずつ壊して試験を流し、戻した（コミットしていない）。

| 変異 | 結果 |
|---|---|
| ヘッダの `alg` と接続の固定値の一致の検査を外す | 終了コード 101、failed 2（`plg_8_swapped_alg_rejected_100`・`plg_8_alg_none_rejected_100`） |
| `exp` の比較 `>=` を `>` にする | 終了コード 101、failed 1（`plg_10_expired_token_rejected_100`） |
| `aud` の含有の検査だけを外す | 終了コード 0（`azp` の段が同じ含有を再検査し、同じ `Claim` で拒否するため） |
| `aud` と `azp` の段の含有の検査を両方外す | 終了コード 101、failed 2（`plg_9_foreign_audience_rejected_100`・`negative_rejections_do_not_carry_values`） |

### 結果

cargo 1.100.0・rustc 1.100.0。`cargo test -p fandhe-auth-plugin-oidc --lib --locked id_token_negative`
は 15 passed、0 failed、終了コード 0。ほかのコマンドの結果は PR 本文に書く。

### 受け入れ条件との対応

1. 負の試験が 5 件以上あり、`alg` の差し替え・期限切れ・別の `aud` を含み通る: 13 本（上の表）。
2. 負の入力はすべて拒否される: 各試験が受理 0 件を確かめる。
3. 結果の出力を記録する: 上の「結果」。

### 限界・残り

- ES256 だけの範囲で、本物の IdP ではない（RS256 の実署名と `Clock` からの結線は `TASK-739`、本物の IdP は MS-10）。
- `alg`・`azp` は Plugin の照合までで、本体の照合と候補の集合（G10）は `TASK-743`（`D-2026-12-19-4`）。
- 使い方の文書と全体の確かめは 10/10（#5474）。

## 10/10（Issue #5474）

見出しだけ。未着手。

## 判定（人が記入）

未記入。
