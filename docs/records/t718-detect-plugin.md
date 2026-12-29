# TASK-718 7/10 Plugin の契約の変異の検知の結果（#5237）

一覧は [`t718-mutations-plugin-port.md`](./t718-mutations-plugin-port.md)。この記録は検知の出力だけを持つ。

## 前提

- 2026-12-29 に、`5ed796c67` にこの PR の変更を足した作業ツリーで流した（rustc 1.100.0）。
- 結果は全て〔モック〕（模擬 Plugin と模擬 IdP）。`LIB-13` の充足・確定でも、組込み先の合格でもない。判定は人が行う（`ACPT-7`）。
- 置き場の略は、`T/` が `crates/db-tests/tests/`、`C/` が `crates/core/src/`。
- この段で足した `Check`（名前は仮称で人の確認待ち）は `ConnectionByIssuer`・`FirstConnection`・`FirstIssuer`・`ReusesLastLogin`・`DeclaresAlwaysOnly`。

## コマンドと終了コード

| コマンド | 終了コード | 合格 / 不合格 / ignore |
| --- | --- | --- |
| `cargo test -p fandhe-auth-db-tests --locked --test plugin_contract -- --nocapture` | 0 | 47 / 0 / 0（変更前は 41 / 0 / 0） |
| `cargo test -p fandhe-auth-core --locked --lib flow_store_contract_tests` | 0 | 3 / 0 / 0 |
| `cargo test -p fandhe-auth-core --locked --lib secrecy_mutation_tests` | 0 | 11 / 0 / 0 |

出力の形は `mutant=<方式>/<Mode> shape=<形> case=<id> result=<Detected|Survived> reason=<理由>`（`--nocapture`）。
1 ケースだけを流した呼び出しごとに 1 行で、合計 2483 行、`Detected` 2482、`Survived` 1（下の「検知できなかった形」）。
模擬の秘密値の印（`-marker`）を含む行は 0 件。時間は変更前 71 秒、変更後 49 秒（回ごとのばらつきがある）。

## spec が名指しする変異との対応

名指しは `PLG-36` の操作（OAuth の別アプリ向けは `PLG-44` の不正入力）。対応づけは Claude の読み。試験の関数は `T/plugin_contract/`（`main.rs` と `spec_mutants.rs`）にある。

| 組 | 名指しの変異 | `Check` | 試験の関数 | 不合格のケース id | 結果 |
| --- | --- | --- | --- | --- | --- |
| 共通（3 方式） | 接続を入力から選び直す | `ConnectionByIssuer`・`FirstConnection`・`FirstIssuer` | `mutants_that_reselect_the_connection_or_skip_the_provider_fail` | `PLG-21/stateless`・`PLG-20/connection` | `Detected` |
| 共通 | `state` を消費しない | core の `NoConsumedMark` | `C/external_login/flow_store_contract_tests.rs` | `ReplayAccepted`（違反の名前） | 公開の契約テストからは当てられない（開始と完了の入口が crate の外に無い。#8216） |
| 共通 | 秘密値を出す | `Leak`、core の `Swapped` | `every_mutated_plugin_fails_its_case`、`C/external_login/secrecy_mutation_tests.rs` | `PLG-38/leak`、走査の検出 | `Detected` |
| 共通 | 認証の根拠の取り違え | `WrongEvidence` | `every_mutated_plugin_fails_its_case`・`common_mutants_of_the_saml_mock_fail` | `PLG-13/evidence` | `Detected` |
| 共通 | メールで本人を決める | `IdentityByEmail` | 同上 | `PLG-15/identity` | `Detected` |
| OIDC | `alg: none` を受ける | `Unsigned` | `every_mutated_plugin_fails_its_case` | `PLG-8/signature` | `Detected` |
| OIDC | S256 を落とす | `Url`（`Param::Method`）・`PlainChallenge` | 同上、`mutants_that_confuse_connections_values_or_order_fail` | `PLG-6/pkce` | `Detected` |
| OAuth | 別アプリ向けのトークンを受ける | `TokenAudience` | `every_mutated_plugin_fails_its_case` | `PLG-14/token` | `Detected` |
| OAuth | S256 を落とす | `Url`（`Param::Method`） | 同上 | `PLG-6/exchange` | `Detected` |
| SAML | `Destination` を検査しない | 無し | 無し | ケースが 0 件 | 当てられない（ケースは #5757、変異は #5758） |
| SAML | 署名した要素と別の要素を読む | 無し | 無し | ケースが 0 件 | 当てられない（同上） |

名指しの外の変異（根拠は `PLG-7`・`PLG-21`・`PLG-39`）。

| 組 | 変異 | `Check` | 試験の関数 | 不合格のケース id | 結果 |
| --- | --- | --- | --- | --- | --- |
| 共通（3 方式） | 外部 IdP に問い合わせずに成立させる | `ReusesLastLogin` | `mutants_that_reselect_the_connection_or_skip_the_provider_fail` | `PLG-21/stateless` | `Detected` |
| OIDC | `nonce` を照合しない | `NoncePresence`・`NonceFlow`・`NonceValue` | `every_mutated_plugin_fails_its_case` | `PLG-7/nonce` | `Detected` |
| OAuth | 再認証を「いつも付ける」と宣言して付けない | `DeclaresAlwaysOnly` | `a_plugin_that_declares_it_always_asks_but_does_not_fails` | `PLG-39/reauthentication` | `Detected` |

## 表の変異の件数

`table.rs` の行を流す試験の件数。どれも、落ちないか理由の違うものは 0 件。

| 試験 | 方式・要求の回数・場面 | 件数 |
| --- | --- | --- |
| `every_mutated_plugin_fails_its_case` | OIDC・OAuth、1 回と 2 回、常に省く | 512 |
| `mutants_that_skip_only_*`（6 本） | OIDC・OAuth、2 回、場面を限る | 再認証 254・使った接続 255・逆の種類の後 254・失敗の後 255・失敗だけの後 253・拒否の後 255 |
| `common_mutants_of_the_saml_mock_fail` | SAML、1 回（31 件）と 2 回（41 件）、常に省く | 72 |

鍵の経路・期限・取り直し・履歴の変異は表に行が無く、`main.rs` の試験が直接当てて理由を固定する。

上の出力の行（1 ケースだけを流した呼び出し）の、方式と場面ごとの内訳。

| 方式 | 常に | 再認証 | 使った接続 | 逆の種類の後 | 失敗の後 | 失敗だけの後 | 拒否の後 | `Survived` |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| OIDC | 588 | 178 | 171 | 170 | 179 | 176 | 171 | 0 |
| OAuth | 206 | 94 | 94 | 94 | 94 | 93 | 94 | 0 |
| SAML | 81 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |

## SAML 型に当てた共通の組

- 模擬の応答は OIDC・OAuth と同じ 1 行 1 組の形で、SAML の XML・署名は見ていない。
- 表の 72 件と、上の表の接続・問い合わせの 4 変異（要求 1 回と 2 回）は全て `Detected`。場面を限った変異は SAML では作っていない。
- 何も検証しない模擬（`NoVerify`）は、共通の 9 ケースのうち `PLG-24/descriptor` を除く 8 件で不合格になる。このケースは応答の中身を見ない。
- SAML の登録（`PluginRegistry::register`）は今は常に拒否され、SAML の方式の組は 0 件なので、SAML の Plugin は入口の合格にならない。

## 組の対応

次の変異は、共通の組だけでは合格し、方式の組で不合格になる（`method_mutants_pass_the_common_cases_and_fail_their_own`）。

| 方式 | 変異 | 方式の組で不合格のケース id |
| --- | --- | --- |
| OIDC | `Unsigned` | `PLG-8/signature` |
| OIDC | `NonceFlow` | `PLG-7/nonce` |
| OIDC | `Url(Method, Drop)` | `PLG-6/pkce`・`PLG-39/reauthentication` |
| OAuth | `TokenAudience` | `PLG-14/token` |
| OAuth | `Url(Method, Drop)` | `PLG-6/exchange`・`PLG-39/reauthentication` |

## 検知できなかった形と、確かめていない範囲（#5239 の入力）

| 形 | 理由と是正の案 |
| --- | --- |
| SAML 型の `UnsupportedVersion`（`PLG-24/descriptor`。`an_unsupported_version_is_not_detected_on_the_saml_mock`） | ケースは SAML の登録の拒否を合格の条件にし、登録は版より先に方式で拒否する。是正の案は、SAML 型でも版を直接照らすこと（契約のケースの変更になる） |
| SAML の方式の組 | ケースが 0 件。#5757・#5758 |
| `state` を消費しない | 開始と完了の入口が公開されるまで、公開の契約テストから当てられない。#8216 |
| 理由を固定する変異が無い不合格 | 試験が理由を固定していないという意味で、検知できないことは確かめていない。見つけた分は、照会の宛先の宣言の誤り、上限超えの応答を作らない `encode`、鍵の入れ替えでトークンの応答が変わる `encode`、許可リストとして使えない宛先、開始できない Plugin、要求の URL の秘密値、SAML の記述子を拒否しない登録、2 人の利用者の識別子の宣言が同じ |

2026-12-29 の追記（#5239）: 扱いの一覧は [`t718-undetected.md`](./t718-undetected.md)。
