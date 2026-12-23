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

## 10/10（Issue #5474）使い方と全体の確かめ

### 段ごとの対応

置き場は `crates/plugin-oidc/` 下。「ID トークンの検証」は 1/10〜8/10、「攻撃入力の負の試験」は 9/10 と各段の負の場合に当たる。

| 段 | Issue | PR | 置き場 | 主な試験 |
|---|---|---|---|---|
| 1/10 入力と鍵の取得の口 | #5465 | #7045 | `src/id_token.rs`・`src/jwks.rs` | `tests/jwks_source.rs`・doctest |
| 2/10 署名の検証 | #5466 | #7050 | `src/signature.rs`・`src/jose/` | `src/signature/tests.rs` |
| 3/10 `alg` の接続の固定値との照合 | #5467 | #7150 | `src/signature.rs`・`src/id_token.rs` | `src/signature/tests.rs` |
| 4/10 `iss` | #5468 | #7167 | `src/claims.rs` | `src/claims/tests.rs` |
| 5/10 `aud` | #5469 | #7190 | `src/claims.rs` | `src/claims/aud_tests.rs` |
| 6/10 `azp` | #5470 | #7193 | `src/claims.rs` | `src/claims/azp_tests.rs` |
| 7/10 `exp` | #5471 | #7206 | `src/claims.rs` | `src/claims/exp_tests.rs` |
| 8/10 `iat`・`nbf` | #5472 | #7212 | `src/claims.rs`・`src/id_token.rs` | `src/claims/iat_tests.rs` |
| 9/10 負の試験 | #5473 | #7214 | 試験のみ | `src/id_token_negative_tests.rs` |

### 使い方

組込み先が今すぐ呼べる手順ではない。今呼べるものと、結線されたときの役割分担・呼び出しの順を分けて書く。名前・置き場・誤りの対応付けは全て〔提案〕。

今の公開の範囲:

- 公開: `id_token` の `IdToken`・`ConnectionAlg`・`ConnectionIssuer`・`ConnectionClientId`・`SignatureInput`・`ClockSkewTolerance`。
  `jwks` の `JwksUriLimits`・`JwksUri`・`ConnectionKeySource`・`JwksDocument`・`ConnectionJwks`・`JwksFetch`・`fetch_connection_jwks`。
- crate 内に限る（`pub(crate)`）: `signature`（`JwsVerifyPort`・`verify_id_token_signature`）・`claims`（`verify_id_token_*` と各段の印の型）・`jose`。
  本番では `expect(dead_code)` で、結線は `TASK-739`。本番の `JwsVerifyPort` の実装は無い。暗号 crate の採否は `DPOL-10`・`DPOL-11`・`LIB-15` で未決。

結線されたときの役割分担（`dyn` での持ち方は `TASK-714` で未決）:

- 組込み先: `Clock`（時刻を 1 回読んで渡す。公開の形は #5234）、`JwksFetch` の実装（外向き通信の口を通す・リダイレクトを追わない・上限と打ち切りを持つ。`HOST-7`〜`HOST-9`）、
  許容の設定値の受け取り（`ClockSkewTolerance`。既定 60 秒、0〜300 秒、範囲外は拒否。`D-2026-12-19-13`）。
- Plugin: 鍵の取得の結果を接続に結ぶこと、各段の照合、`JwsVerifyPort` の方式を 1 つに固定すること。
- 本体: 判定と型。本体の `alg`・`azp` の照合と候補の集合（G10）は `TASK-743`。

呼び出しの順（結線されたときの想定）:

1. `fetch_connection_jwks(&ConnectionKeySource, &fetcher)` で `ConnectionJwks` を得る。登録した `jwks_uri` から 1 回だけ取得し、接続に結ぶ。
2. `verify_id_token_signature(&SignatureInput, &ConnectionJwks, &port)`。接続 ID・固定の `alg`・口の方式・ヘッダの `alg` が全て一致し、
    `kid` が完全一致する 1 件の鍵で検証するときだけ通る。ヘッダの `jku`・`jwk`・`x5u`・`x5c` は読まず、`alg` をトークンから選ばない（`SIGN-6`・`PLG-8`）。
3. `verify_id_token_issuer` → `verify_id_token_audience` → `verify_id_token_authorized_party` の順に照合する。
4. `verify_id_token_expiry(…, now_unix_ms)`。許容は当てず、ちょうどは拒否する。
5. `verify_id_token_issued_at(…, now_unix_ms, &ClockSkewTolerance)`。`nbf` は無ければ通す。
6. 各段は前段の印の型だけを受けるので、段を飛ばせない。
7. 誤りは値を運ばない `PluginError`（`Signature`・`Issuer`・`Claim`・`InvalidResponse`・`IdpUnavailable`）で、対応付けは〔提案〕（`PLG-38`・`SECR-23`）。

鎖を通っても受理ではない:

- 本体の `alg`・`azp` の照合と G10 は `TASK-743`（`D-2026-12-19-4`）。それまで照合が全部済んだとは数えない。
- `nonce` の照合は core 側の別の段（`TASK-730`）。`auth_time`・`max_age` は `TASK-746`。
- RS256 の実署名と `Clock` からの結線は `TASK-739`。`HOST-8` の許可リストの検査は #5264。本物の IdP での確かめは MS-10。

試験の流し方: `cargo test -p fandhe-auth-plugin-oidc --locked`（lib・`tests/*.rs`・doctest。`compile_fail` を含む）。
絞り込みの例は `--lib claims::`・`--lib signature::`・`--lib id_token_negative`。どれも `make test` に入る。

変えるとき:

- 段を足すときは前段の印の型を受ける形にする。
- `JwsVerifyPort` の実装を足すときは、方式の固定・鍵種別の検査・既存の暗号 crate だけを使うことを守る（`DPOL-47`・`LIB-21`）。
- 落ちた試験を通すために期待を緩めない（`AUDB-6`）。緩める変更は人に伺う。

### 結果

base は `3324db6e`。cargo 1.100.0・rustc 1.100.0。9/10 の変異の確認はこの段で流し直していない。

| 順 | コマンド | 終了コード | 要点 |
|---|---|---|---|
| 1 | `cargo test -p fandhe-auth-plugin-oidc --locked` | 0 | test result 7 行（79・9・2・5・5・6・15 passed）、合計 121 passed、0 failed、警告 0 |
| 2 | `cargo test -p fandhe-auth-plugin-oidc --lib --locked id_token_negative` | 0 | 15 passed、0 failed |
| 3 | `make build` | 0 | 警告 0 |
| 4 | `make test` | 0 | test result 306 行の合計 3963 passed、0 failed、警告 0 |
| 5 | `make lint` | 0 | 警告 0 |

文書を `git add` した後に `make check` は終了コード 0、`make secret-scan` は終了コード 0（指摘 0 件）。

### 受け入れ条件との対応

| 条件 | 対応 |
|---|---|
| 使い方の文書 | 上の「使い方」 |
| `cargo test` が通る | 「結果」の 1・2・4 |
| 結果の出力の記録 | 「結果」 |

### 限界・残り

- 合格は〔モック〕・ES256 だけの範囲で、`PLG-8`〜`PLG-10` を満たした証拠ではない。ステータスは検討中のまま（`ACPT-7`・`CG-2`）。この文書は規則 1 の確認の記録ではない。
- 受け先: `TASK-739`（結線・RS256・JWKS の取得）、`TASK-743`（本体の照合・G10）、`TASK-746`（`auth_time`・`max_age`）、#5264（`HOST-8`）、
  `TASK-739`・`TASK-740`（未知の `kid` を取り直すか。未決）、`TASK-714`（`dyn` の持ち方）、MS-10（本物の IdP）。
- 未決のまま残る: `aud` が 1 つで `azp` が不一致のものを拒否するのは〔提案〕（6/10）。`jose` を core の `dpop` の部品から写したこと（統合するかは `TASK-83` で人の確認待ち）。
  `plugin-oidc` の `ring` の dev 依存が本体の dev 依存の範囲に当たるかは人の確認待ち。
- `crates/plugin-oidc/src/lib.rs` の `TODO(TASK-731)` が 1 件残る。この段では消さず付け替えもしない。親 #5464 が閉じると追跡先を失うので、付け替えの要否は人が判断する。
- この Issue が閉じても上の残りは解消しない。追跡は親 #5464。

（→ 2026-12-23 追記。上の文と下の利用者の判定の書き写しは記録した時点のもので、書き換えない。Claude の記録で、決定ではない）
`HOST-8` の受け先として挙げた #5264 は、許可リストの型と検査を足すまでで、JWKS・ID トークンの経路には結線しない。
残りの受け先は #5265（結線）と `TASK-743`（登録の検査）。

## 判定（人が記入）

未記入。

（→ 2026-12-23: 下の節に、利用者の判定を書き写した。上の「未記入」は記録した時点のもので、書き換えない）

### 利用者の判定（2026-12-23。#5464 の issuecomment-7976599039）

選択肢への回答。伺ったのは Claude で、問いと説明の文も Claude が書いた。人が安全を確認した記録ではない（`CG-2`・`TASK-83`）。

- **「受け入れる・差は後続で」**。#5464 は閉じる。検証が全部そろったとは記録しない。
- spec との差のうち、要求の一部が無い 8 行は `TASK-739`（#5710・#5714）と #5264 で追う。行の一覧は #5464 の 2026-12-21 のコメントにある。
- spec より厳しくした 4 行は、今の形を認める。問いで示したのは、`kid` を必須にする、`aud` が 1 つでも `azp` が違えば拒否する、`aud` の型違いや重複したキーを拒否する、時刻は整数だけを受ける、の 4 つ。
- 代償として示したこと: `aud` と `azp` が違うトークン（スマートフォンのアプリで取った Google の ID トークンなど）は拒否される。使いたくなったら改めて伺う。
- Claude の読み（決定ではない）: ヘッダの行には、ほかに `crit`・`b64` の拒否、`typ` は `JWT` だけ、JWKS の `kid` の重複の拒否もある。問いでは名前を挙げていない。
- 材料: main `829390fd` で `cargo test -p fandhe-auth-plugin-oidc --locked` を流し、121 件合格・失敗 0。範囲は〔モック〕・ES256 だけ。`PLG-8`〜`PLG-10` のステータスは変えない（`ACPT-7`）。
- この判定で決まっていないこと: `jose` の写しを統合するかと、`plugin-oidc` の `ring` の dev 依存の扱い。上の「追跡は親 #5464」に代えて、#5710 で追う（issuecomment-7976682507。追跡先は Claude の案）。

### 利用者の判定の追記（2026-12-23 の 2 回目。#5710 の issuecomment-7979432628）

選択肢への回答。伺ったのは Claude で、問いと説明の文も Claude が書いた。人が安全を確認した記録ではない（`CG-2`・`TASK-83`）。

- **「今の形で認める」**。上の「Claude の読み」に挙げた残りの 4 点: ヘッダに `crit` があれば拒否、`b64` があれば拒否、`typ` は無いか `JWT` のときだけ受ける、JWKS に同じ `kid` が 2 つあれば一覧ごと拒否。
- 示した根拠: RFC 7515 の 4.1.11 は、理解できない拡張が `crit` にあれば JWS を無効とする。RFC 7519 の 5.1 は `typ` を書くなら `JWT` を、RFC 7517 の 4.5 は鍵ごとに別の `kid` を勧める。
- 補足（問いでは示していない。Claude が足した）: `b64` を使うときは `crit` に含めることが必須（RFC 7797 の 6）なので、`crit` の拒否と向きがそろう。`typ` の照合は大文字小文字を区別しない（`parse_header`）。
- 代償として示したこと: `typ` に `application/jwt` と書く提供元や、種類の違う鍵に同じ `kid` を付ける提供元は使えない。つなぎたくなったら改めて伺う。
- 伺う時期は `TASK-739` の着手の前だったが、1/10 の着手の後になった。コードは伺う前からこの形で、この記録では変えていない。

## 追記: 鍵の取得の口の引数と絞った口（2026-12-23。TASK-723 3/10・#5265）

上の文は記録した時点のもので、書き換えない。この追記は実装の記録で、判定ではない。

- 「限界・残り」の受け先のうち結線は、core の `ConnectionOutbound` を `verify_connection_discovery` と `OutboundJwksFetch` が受ける形で足した。
- `JwksFetch::fetch` の引数は `&JwksUri` から `&ConnectionKeySource` に変わった。使い方は、接続の許可リストから `ConnectionOutbound::new` を作って渡す。
- 登録時に `jwks_uri` が許可リスト内かの検査と、登録から許可リストを作る結線は `TASK-743` のまま。
