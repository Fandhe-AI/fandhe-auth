# TASK-733 (8/8): 認証強度と `acr`・`amr`・`auth_time` の決定規則と全体の確認

段ごとの経緯と暫定の理由は `task-733-authn-strength.md`（以下「段の記録」）が持つ。ここは実装済みの規則のまとめと、全体の確認の結果を持つ。

## 1. 位置づけ

- 対象: `TASK-733`（#5405）の 8/8（#5413）。行は `PLG-16`・`PLG-17`（どちらも検討中）。
- base: `a6b4083c`。spec の pin: `70fde470`。実行日（UTC）: 2026-12-26。`cargo 1.100.0`・`rustc 1.100.0`。
- 名前は仮称、規則は〔提案〕、結果は〔モック〕の範囲。判定と「確定」への変更は人が行う（`ACPT-7`・`CG-2`）。
  この文書があることは、両行を満たした・確定したことを表さない。spec は写さず ID で引く。

| 段 | Issue / PR | 内容（`crates/core/src/external_login/`） | 試験の数 |
| --- | --- | --- | --- |
| 1/8 | #5406 / #7923 | 規則の下書き（記録のみ） | - |
| 2/8 | #5407 / #7940 | `oidc_strength.rs` の `decide_oidc_strength` | 10 |
| 3/8 | #5408 / #7949 | `saml_strength.rs` の `decide_saml_strength` | 9 |
| 4/8 | #5409 / #7969 | `session_acr.rs` の `decide_session_acr` | 9 |
| 5/8 | #5410 / #7974 | `session_amr.rs` の `decide_session_amr` | 9 |
| 6/8 | #5411 / #7988 | `session_auth_time.rs` の `decide_session_auth_time` | 9 |
| 7/8 | #5412 / #8001 | `strength_negative_tests.rs` | 6 |

## 2. 全体の形

- 規則は 2 つある。(A) 外部の値から自社の認証強度を決める（`PLG-16`）。(B) 確立したセッションから自社トークンの
  `acr`・`amr`・`auth_time` を決める（`PLG-17`）。
- (A) の結果は (B) の入力にならない。強度が対応表の値になっても、自社の `acr`・`amr` は上がらない。
- 判定は 5 つとも `pub(crate)` で、本番の呼び出し元が無い。

## 3. (A) 認証強度の規則

- 信頼の設定の既定は「しない」。条件を 1 つでも外れれば「不明」。比べ方は完全一致で、正規化しない。
- 対応表は接続ごとの設定で、空の外部値と重複を作成時に拒む。空の自社の強度も作れない。本体は意味も順序も読まない。
- 「不明」は誤りではなく、ログインを拒む理由にしない。

| 方式 | 対応表の値になる条件 | 不明になる主な場合 |
| --- | --- | --- |
| OIDC | 信頼の設定があり、存在するクレーム（`amr`・`acr`）が全て同じ 1 つの強度に写る。`amr` は全要素が表に載る。`amr` 用と `acr` 用の表は別 | 両方無い、型違い、空の配列、`amr` の重複、表に無い値（空文字を含む）の混在、`amr` と `acr` の食い違い |
| SAML | 信頼の設定があり、署名の内の `AuthnContextClassRef` がちょうど 1 つで表に載る | 0 個・2 個以上、署名の外だけにある、読めない、表に無い |
| OAuth 型 | なし | 常に不明（`PLG-13` に基づく読みで、暫定） |

`PLG-16` の 5 つの入力と結果:

| 入力 | OIDC | SAML | OAuth 型 |
| --- | --- | --- | --- |
| (1) 値が無い | 不明 | 不明 | 不明 |
| (2) 署名で守られていない | 不明 | 不明 | 不明 |
| (3) 信頼の設定が無い | 不明 | 不明 | 不明 |
| (4) 守られていて信頼の設定がある | 対応表の値 | 対応表の値 | 不明 |
| (5) 対応表に無い値 | 不明 | 不明 | 不明 |

OIDC の (2) は型で判定せず、署名で守られていない値を入力に入れない呼び出し元の契約に依る（5 章）。

## 4. (B) 自社トークンの規則

`acr`・`amr` は確立の手段を先に見る。`auth_time` はスコープを先に見る。

| 確立の手段 | スコープ | 認証時刻 | `acr` | `amr` | `auth_time` |
| --- | --- | --- | --- | --- | --- |
| 外部ログイン | 未保存 | 問わない | 決められない | 決められない | 決められない |
| 外部ログイン | 通常 | なし | 決められない | 決められない | 確立の時刻 |
| 外部ログイン | 通常 | あり | 決められない | 決められない | その時刻 |
| 外部ログイン | 復旧（起きない組） | なし | 決められない | 決められない | 決められない |
| 外部ログイン | 復旧（起きない組） | あり | 決められない | 決められない | その時刻 |
| その他 | 未保存 | 問わない | 決められない | 決められない | 決められない |
| その他 | 通常 | あり | `<iss>/acr/passkey-uv` | `["pop","mfa"]` | その時刻 |
| その他 | 通常 | なし | 決められない | 決められない | 決められない |
| その他 | 復旧 | あり | `<iss>/acr/recovery` | 載せない | その時刻 |
| その他 | 復旧 | なし | `<iss>/acr/recovery` | 載せない | 決められない |

- `acr`・`amr`・`auth_time` のうち要るものが「決められない」なら、発行しない（呼び出し元の契約）。
- `acr` の値は 2 つだけ（`CLM-21`）。`iss` が空、または `/` で終わるときは値を作らない。
- `auth_time` は秒未満を切り捨て、負の時刻を拒む。確立の時刻で代えた値を、再認証の鮮度の起点に使わない（`IDLK-24`）。
- 外部ログインの行の値と、確立の時刻で代える扱いは暫定（段の記録の 4/8〜6/8）。

## 5. してはいけないことと、型で保証していない前提

してはいけないこと:

- 「不明」や障害を MFA 済みとして扱う（`PLG-31`）。
- 本体に既定の対応表や個別 IdP の分岐を置く（`PLG-41`）。
- 外部の値を自社の `acr`・`amr` に転記する。外部の認証を passkey と同じ強さで発行する（`PLG-17`）。
- 強度で、重要な操作の再認証や step-up を満たす（`IDLK-17`・`PLG-39`）。
- 強度を、最初の passkey の登録の許可の発行の入力にする（`PLG-16` の 2026-10-31 の追記）。
- 外部の値をログ・誤り・`Debug` に出す。

`pwd` のような弱い外部値を強い強度へ写す設定は、弱い認証を強く扱うことになる。

型で保証していない前提（呼び出し元の契約）:

- userinfo の値を、署名で守られた値として渡さない。署名の検証はこの層で行わない。
- SAML の署名の内外の申告が正しい。
- 判定に渡す設定が、結果を返した接続のものである。
- 確立の手段の申告が正しい。
- 認証の記録と確立の時刻が同じセッションのもので、行の作成時刻が `Clock` の値である。
- `AuthnClaimParts` の `acr`・`amr` は任意の文字列を受けるため、判定を通さない発行を型では防いでいない
  （`TASK-341`・`TASK-342`）。

## 6. 規則と試験の対応

| 規則 | 試験 |
| --- | --- |
| 5 つの入力と 3 方式、未知の値、食い違い、既定と空の表（`PLG-16`） | `plg_16_five_cases_by_three_kinds`・`plg_16_unknown_values_never_raise_strength`・`plg_16_disagreement_is_unknown`・`plg_16_default_is_not_trusted_and_empty_table_is_unknown` |
| 形の崩れ、完全一致、表の作成、`Debug` | `plg_16_malformed_values_are_unknown`・`plg_16_comparison_is_exact_and_tables_are_separate`・`plg_16_table_rejects_empty_and_duplicate_values`・`plg_16_debug_hides_values` |
| SAML の対応表の 3 項目（順に ア・イ・ウ） | `plg_16_saml_covered_value_in_table_maps`／`plg_16_saml_unlisted_or_missing_value_is_unknown`・`plg_16_saml_value_outside_signature_is_unknown`／`plg_16_saml_without_trusted_table_is_unknown` |
| 弱い主張に強い値を混ぜる・方式の取り違え | `strength_negative_tests` の 6 件（段の記録の 7/8） |
| 外部の値を受けない・自社の値を上げない（`PLG-17`） | `session_acr`・`session_amr`・`session_auth_time` の `plg_17_signature_takes_no_external_value`、`plg_17_amr_agrees_with_acr`、`plg_17_mapped_strong_external_login_gets_no_own_acr_or_amr` |
| 外部ログインの値（暫定） | `plg_17_external_login_is_undecided`（`session_acr`・`session_amr`）・`plg_17_external_login_after_reauth_is_not_passkey_uv`・`plg_17_external_login_uses_establishment_time` |
| `acr` の 2 値と復旧（`CLM-21`・`CLM-37`） | `clm_21_passkey_session_gets_passkey_uv`・`clm_21_claim_values_are_the_two_fixed_strings`・`clm_21_bad_issuer_is_refused`・`clm_37_recovery_session_stays_recovery` |
| `amr`（`CLM-23`） | `clm_23_passkey_session_gets_pop_mfa`・`clm_23_recovery_session_omits_amr`・`clm_23_claim_values_are_a_closed_set` |
| `auth_time`（`CLM-19`） | `clm_19_reauthentication_time_wins_over_establishment`・`clm_19_claim_value_truncates_to_seconds`・`clm_19_claim_value_rejects_negative_time` |

確かめていないこと: 完了の処理と発行を通した確認、転記の経路のソース全体の走査、IdP の障害の注入（`TASK-740`）、実 IdP。

## 7. 結果（新規に実行。base `a6b4083c`）

| コマンド | 終了コード | 結果 |
| --- | --- | --- |
| `cargo test -p fandhe-auth-core --lib --locked external_login::<module>_tests`（6 module） | 各 0 | passed は `oidc_strength` 10・`saml_strength` 9・`session_acr` 9・`session_amr` 9・`session_auth_time` 9・`strength_negative` 6（計 52、`#[test]` の数と一致）。failed 0・ignored 0 |
| `make build` | 0 | `warning` で始まる行 0 |
| `make lint` | 0 | `warning` で始まる行 0 |
| `make test` | 0 | 420 の `test result` の合計で passed 6707・failed 0・ignored 316。`warning` で始まる行 0 |

ignored の 316 件は実行していない。`make check`・`make secret-scan` は文書を書いた後に流すため、PR 本文に書く。

## 8. 未決と残り（決める人は利用者）

| 事項 | 状況・受け先 |
| --- | --- |
| 外部ログインだけのセッションの `acr`・`amr` の値と、その後に passkey で再認証したときの扱い | 未決 |
| 外部ログインの `auth_time` を確立の時刻で代える扱い | 暫定 |
| 強度の値の集合、`amr` の複数値、`acr` と `amr` の食い違い、OAuth 型、SAML の複数値 | 暫定（段の記録の 2/8・3/8） |
| `TASK-733` が `acr` の文字列を `TASK-14` の固定値とする点と `CLM-21`、`CLM-2` と `CLM-23` の食い違い | 未決（段の記録の 5 章・#2359） |
| 判定を完了の処理・発行から呼ぶ作業 | 受け先は未定（#5535 は候補） |
| 保存の契約から確立の手段を読めるようにするか | 未決（公開の契約の変更になりうる） |
| Assertion から `AuthnContext` を読む作業 | 受け先は未定 |
| 型・欄の追加、XML 署名、受け入れの試験、発行 | `TASK-743`（#5430）・`TASK-742`・`TASK-734`（#5703）・`TASK-341`・`TASK-342`・`TASK-282` |

答えの確認の範囲: #5405〜#5413 のコメント（0 件）、spec の pin の `PLG-16`・`PLG-17` の行（検討中）、pin から spec の main の
`bd590591` までの差分の追加行（`acr`・`amr` の語は無い）。見た範囲では答えは見当たらない。ほかは未確認。

### 親 #5405 を閉じる前に要ること

- `TASK-733` は `CG2-3` の (c) を持つ。CG を持つ TASK は閉じる前に追跡先を確かめる対象に入る（`D-2026-12-07-5`）。
  同 (3)(f) は本体の分を auth で追う形を選んでいる。`06-roadmap.md` の表は (c) を `TASK-733` と `TASK-734` で受けている。
  `TASK-733` を閉じた後の追跡先を明示した記録は、今回見た範囲では見当たらない。候補は `TASK-734`（#5703）。
  未決。決める人は利用者。
- `TODO(TASK-733)` が `oidc_strength.rs`・`saml_strength.rs`・`session_acr.rs`・`session_amr.rs`・
  `session_auth_time.rs` に残る。親を閉じると追跡先を失うため、閉じる前に付け替え先を決める必要がある。

2026-12-26 追記（上の文は記録した時点のもので、書き換えない）:

- 利用者の決定（一括の答え「推奨で」。記録したのは Claude。spec への記録はまだ）: 残りを追う issue を 1 件作ってから
  #5405 を閉じる。`CG2-3` の (c) は `TASK-734`（#5703）で追う。満たしたかの判定ではない（`ACPT-7`）。（→ 2026-12-28: この利用者の決定は `D-2026-12-26-2` の (3)(g) に記録された（`CG2-3` の (c) と読むのは同 (4)(g) の記録者の読み）。上の文は記録した時点のもの）
- 作業の記録: 残りの issue は #8018。この章の表の未決・暫定の値、結線の受け先、4 章・5 章の呼び出し元の契約を渡した。
  5 ファイルの印 `TODO(TASK-733)` に番号を足した。外部ログインのセッションに passkey の値を発行しない条件は、
  発行の側の #2291・#2358 の受け入れ条件にも足した。
- Claude の案: 受け先が決まったら、印をその issue の番号に付け替える。

## 9. 変えるときの手順

- 根拠の種別（`EvidenceKind`）を足すときは、`oidc_strength.rs`・`saml_strength.rs` の `match` と試験の種別の一覧を直す。
  他の箇所は `task-732-usage.md` の 5 章。
- `acr`・`amr` の値を足すのは、人の決定と記録の後に限る。
- 試験の期待は緩めない。

## 10. 判定の欄（人が記入する）

| 項目 | 判定 |
| --- | --- |
| 規則の文書 | 未記入 |
| 7 章の結果の扱い | 未記入 |
| 8 章の残りの扱い | 未記入 |
| 親の成果物が spec の記載とそろうか | 未記入 |
