# TASK-743 (10/10): 外部ログインの検査表と照合の使い方と全体の確認の記録（#5440）

## 1. 位置づけ

- 対象: 方式ごとの検査表、接続の登録の検査、自己申告で省けない照合、契約テストの組の割り当て（`PLG-41`〜`PLG-44`。#5430）。
- base は `origin/main` の `1e1a4f63a`、spec の pin は `e9731554`。実行日は 2026-12-28。`cargo`・`rustc` はどちらも 1.100.0。
- `D-2026-12-28-3` が pin に含まれるかは、本段で確かめていない。#7788 に記録された 2026-12-28 の答えの一部は、spec への記録が未了（#7788）。
- 型・関数・ファイルの名前は仮称で、人の確認待ち。この文書は `TASK-743`・`PLG-41`〜`PLG-44` を満たした記録ではなく、確定でもない（`ACPT-7`・`CG-2`）。
- コード例は置かず、実物と試験の場所を示す。

## 2. 段ごとの対応

| 段 | Issue | PR | 主な置き場 |
|---|---|---|---|
| 1/10 | #5431 | #7995 | `external_login/method_check.rs` |
| 2/10 | #5432 | #8039 | `external_login/oidc_connection_check.rs` |
| 3/10 | #5433 | #8045 | `external_login/oauth_connection_check.rs`・`saml_connection_check.rs` |
| 4/10 | #5434 | #8066 | `external_login/connection_validate.rs`・`connection_registry.rs` |
| 5/10 | #5435 | #8141 | `external_assertion/verified_evidence.rs` |
| 6/10 | #5436 | #8157 | `external_login/evidence_match.rs` |
| 7/10 | #5437 | #8172 | `db-tests` の `suite/plugin/assignment.rs` |
| 8/10 | #5438 | #8179 | `db-tests` の `suite/plugin.rs` |
| 9/10 | #5439 | #8193 | 照合と登録の入口の試験の `mod negative_tests` |
| 関連 | #7168 | #8178 | 完了の入口（`external_login/complete.rs`） |
| 関連 | #7788 の一部 | #8185 | 接続の必須項目と OAuth 2.0 の照合 |

`external_login/` と `external_assertion/` は `crates/core/src/` の下。各段の実行結果と読みは、TASK-743 の `-method-check-table` の記録と `-registration-check` の記録にある。9/10 の試験の内訳は、#8195 が入ると `docs/records/t743-negative-tests.md` に移る。

## 3. 今使えるもの

**検査表・`validate_connection`・`ConnectionRegistry`・`verify_evidence`・完了の入口は全て crate 内で、本番の呼び出し元が無い。組込み先は、接続の登録の検査も照合もまだ呼べない。** 公開の `RegisteredConnection::new`・`ExternalRegistration::new` は検査を通らないので、これらで作った値は登録済みの保証にならない。（→ 2026-12-29: `ExternalRegistration::new` は削除した。`from_stored` で作る値は今も未検査で、接続の登録の検査は `ConnectionRegistry` が公開の口になった。#8201）（→ 2026-12-29: 接続の登録と検査は公開した。`RegisteredConnection` は公開から外した〔#8201 の 4 本目〕。開始と完了の入口と照合は crate 内のまま）

Plugin の作者と組込み先が使える公開のもの:

| 公開のもの | 用途 |
|---|---|
| `fandhe_auth_db_tests::suite::plugin`・`suite::plugin_report` | 方式に割り当てた組を流す |
| `PluginReport::assert_clean`・`missing`・`assert_clean_for` | 合否・抜け・登録するものとの照合 |
| `fandhe_auth_db_tests::contract::plugin::PluginUnderTest`・`CodeChallengeSource` | Plugin の作者が自分の Plugin を包むために必ず実装する trait（後者は前提の trait）。`plugin_report` に渡す factory はこれを実装した型を返す |
| 同じ module の `PluginFlow`・`PluginOutcome`・`ReauthenticationParameter`・`Idp*` | 上の trait の引数と戻り値の型 |
| `plugin_registry` の `PluginDescriptor`・`ExternalAuthMethod`・`PluginContractVersion`、`external_login` の `PluginId` | 記述子を作る型 |
| `external_assertion` の `ExternalIdentityKey`・`AssertionIssuer`・`ExternalSubject`・`AuthEvidence`・`EvidenceKind` | Plugin の結果（`PluginOutcome`）の部品 |
| `PluginRegistry::register` | 記述子の登録 |
| `external_login` の `ClientSecretMethod`・`CompleteError`・`PluginError` | 型 |

この表は主なものだけで、全部ではない。実装に要る型の全体は、`db-tests` の `contract/plugin.rs` の trait の定義と、実例の `crates/third-party-host/tests/plugin_contract.rs` の `use` を見る。

公開した版はまだ無いので、path の依存でしか確かめていない（`docs/records/t718-items.md`）。

登録の前の流れ（例は `crates/third-party-host/tests/plugin_contract.rs` の `register_if_clean`）:

1. 試験のビルドで `suite::plugin_report` を流す。
2. 登録に渡す記述子そのものと、組込み先が登録先と決めた本体の版で `assert_clean_for` を呼ぶ。
3. 通ったものだけを `PluginRegistry::register` に渡す。

注意:

- `report.core_version()` をそのまま渡すと版の照合にならない。
- `assert_clean_for` が比べるのは、契約の版・本体の版・Plugin の ID・方式の 4 項目だけ。Plugin の crate の版・subject の出所・能力は見ないので、別の版の Plugin の報告でも 4 項目が合えば通る。
- 本体の登録の口は合否を見ない。失敗したら登録しないのは呼び出し側。
- 見るケースが無い行は失敗にならない（一覧は `-method-check-table` の記録の 7/10）。合格は行を満たしたことではない。
- 方式の組が 0 件の SAML は必ず失敗し、`PluginRegistry::register` も拒否する。
- 照合は取り違えを見つけるもので、悪意のある Plugin からの隔離ではない（`PLG-22`）。
- 組込み先への求め方（版の比較、取得の形、本番に混ざらないことの確かめ）は #5240 の文書で扱い、ここには書かない。

## 4. crate の中での使い方

### 4.1 接続の登録の検査

`ConnectionConfig` を `validate_connection(config, plugins, own_issuers)` に渡すと `ValidConnection` が返り、`ConnectionRegistry::register` はそれだけを受ける。

- `own_issuers` は自社の発行者と、その許可リストの値を合わせた並び。空か、空白の要素を含むと方式によらず拒否する（`PLG-29`）。
- 同じ接続 ID の 2 回目の登録は拒否し、集合を変えない。上書き・削除の口は無い。登録簿はメモリ上だけ。
- `identity_namespace` は登録の後に変えない。外部の利用者を見分ける鍵の一部なので、変えると同じ人が別人として扱われる。変更を見つける仕組みはまだ無い（#7788）。（→ 2026-12-29: 登録簿の `load_next` が変更を拒否する〔#8201〕。再起動をまたぐ変更の検出は、これには含まれない）

方式ごとの項目の正は `method_check.rs` の表。違いの要点は次のとおり。

| 方式 | 固有の登録の項目の特徴 |
|---|---|
| OIDC | `issuer`・`jwks_uri` が要る。ID トークンの署名方式は `RS256`・`ES256` から 1 つ（`D-2026-12-19-6`）。認可の宛先と戻り先が要る。`token_endpoint` も要る（固有の行は無く、宛先の許可リストの行で確かめる） |
| OAuth 2.0 | 署名方式は求めない。`identity_namespace`・取得元・token と userinfo の宛先・認可の宛先・戻り先が要る |
| SAML | 署名方式の候補が空で、登録は常に拒否（`D-2026-12-19-12`） |

### 4.2 照合

`verify_evidence` の引数は次の順。接続は、流れが固定した接続 ID で登録簿から引く。期待値や検査を省く旗は引数に無い。

| 引数 | 内容 |
|---|---|
| `bound` | ブラウザとの結び付けを確かめた印 |
| `active` | 接続が有効だと確かめた印。`bound` と同じ流れに限る |
| `exchanged` | コード交換の印。渡すなら同じ流れに限る。OAuth 2.0 は必須。**印は Plugin の結果と結び付いていない**（9 章の限界） |
| `nonce_port`・`connections`・`plugins`・`assertion` | `nonce` の照合の口、開始と同じ登録簿、記述子、Plugin の結果 |

通ると印 `EvidenceMatched` が返る。**完了の入口は交換の印を渡さないので、入口を通した OAuth 2.0 は今は `EvidenceMissing` で拒否する**（#7788）。（→ 2026-12-29: #7788 は閉じた。追う先は #8217）

## 5. 拒否の読み方

- 登録の `ConnectionConfigError` は、最初の 1 件の項目（`item`）と種類（`kind`）だけを持ち、値は持たない。種類は `Unset`・`NotAllowed`・`NotImplemented`・`MethodNotRegistrable`。
- 登録簿の失敗は `ConnectionRegisterError::DuplicateConnectionId`。
- 完了の内部の分類のうち照合に関わるもの: `EvidenceMissing`・`EvidenceMismatch`・`MethodConfused`・`DescriptorMethodMismatch`・`FlowMismatch`・`ConnectionMismatch`・`ConnectionUnknown`・`PluginRejected`（`nonce` の不一致・欠けもここ）。
- 外向きの `CompleteError` は 1 種類で、分類は crate の外から見えない（`PLG-32`）。分類を監査に残す処理はまだ無い（#5524）。

## 6. 変えるときの手順

期待を緩めない。検査を省く引数・設定・feature を足さない（`DPOL-30`〜`DPOL-32`）。

項目を足すとき:

1. `method_check.rs` の `CheckId` と、方式の表の行。
2. 登録の行は方式の `*_connection_check.rs`（共通の行は `connection_validate.rs`）の `match`。検査の無い行は拒否になる。
3. 本体の実行時の行は `evidence_match.rs` の `row_owner` と、コンパイル時の下限（`has_runtime_row`）。
4. `method_check_tests.rs` の期待値の試験と、欠けの試験。
5. 文字列を運ぶ型を足すなら `crates/core/tests/free_text_judgement_scan.rs` の表。
6. 契約テストの行なら `suite/plugin/assignment.rs` とケース。

方式を足すとき（人の決定の後に限る）:

- 検査表の行と組の割り当てを同じ変更で足し、目印 `// method-check: table`・`// method-check: suite` を保ち、`make method-add` を流す（`make check`・CI には入っていない）。
- コンパイラが知らせないことがある手書きの箇所（方式の並びの定数や配列、登録できる方式だけの並び、`EvidenceKind` の並び、SAML だけを分ける比較、`_` の腕を持つ `match`）。直し漏れると、新しい方式が試験の対象から黙って抜ける。下は代表だけで全部ではないので、次の式で探して 1 件ずつ確かめる。
  - 式: `git grep -nE '(ExternalAuthMethod|EvidenceKind|Method)::(Oidc|OAuth|Saml|\{)' -- crates`
  - 方式の並び: `method_check_tests.rs`、`db-tests` の `suite/plugin.rs`・`suite/plugin/assignment.rs`、`core/tests/third_plugin_no_core_branch.rs`、`plugin_registry.rs` の中の試験の並び。
  - 登録できる方式だけの並び: `evidence_match_tests.rs`、`db-tests` の `tests/plugin_contract/main.rs`・`tests/unit_suite/mod.rs`、`core/tests/mock_third_plugin.rs`。
  - `EvidenceKind` の並び: `external_login/accepted_login.rs`、`external_assertion/secrecy_tests.rs`、`crates/trial-deps/fuzz/fuzz_targets/external_assertion_inputs.rs`。
  - SAML だけを分ける比較: `db-tests` の `contract/external.rs`・`contract/plugin/bench.rs`・`contract/plugin/common.rs`・`tests/external_fake.rs`、`crates/trial-deps/fuzz/fuzz_targets/plugin_registry_register.rs`。

署名方式の候補を足すのは、利用者の決定を記録した後に限る（`D-2026-12-19-6`）。

## 7. 要件と試験の対応

| 行 | 確かめたこと（代表の試験） | 所在 | 確かめていないこと |
|---|---|---|---|
| `PLG-41` | 段の欠け・重複・方式の混在が無いこと、行の受け持ち（`plg41_every_method_has_all_stages_without_duplicates`・`plg41_every_runtime_row_has_the_expected_owner`） | `method_check_tests.rs`・`evidence_match_tests.rs` | 操作 (2)（不変条件を 3 方式の模擬 Plugin で流す件数） |
| `PLG-42` | 欠けた項目・S256 なし・自社の発行者・許可リスト外が登録されないこと（`plg42_2_*`・`plg42_3_saml_with_a_missing_item_is_never_registered`） | `connection_validate_tests.rs` と方式の検査の試験 | 項目の揃った SAML の接続が登録を通る期待 |
| `PLG-43` | 根拠の欠け・1 項目の不一致・別の流れの `nonce`・方式の取り違え・記述子の不一致・申告だけ（`plg43_1_*`〜`plg43_5_*`） | `evidence_match_tests.rs` | SAML の照合、分類が監査に残ること、完了の入口を通した同じ件数の試験、(3) の OAuth の根拠を OIDC の強度の経路へ渡す例の経路の件数分 |
| `PLG-44` | 方式ごとに共通の組と方式の組が割り当たること、壊した Plugin と合わない報告が登録に進まないこと（`plg44_every_method_gets_the_common_suite_and_its_own`・`a_broken_plugin_does_not_reach_the_registry`・`a_report_that_does_not_match_does_not_reach_the_registry`） | `assignment.rs`・`third-party-host/tests/plugin_contract.rs` | 期待 (3) の本物の組込み先での確かめ、SAML の組（0 件）、操作ごとの件数の照合 |

照合と登録の試験は `crates/core/src/external_login/` にある。件数を指定の量にそろえた負の試験の内訳は `-registration-check` の記録の 9/10。

## 8. TASK-743 全体の照合

| spec の成果物 | 証拠の場所 | 判定 |
|---|---|---|
| 方式ごとの検査表 | 2 章の 1/10、7 章の `PLG-41` | （空欄。人が記録する） |
| 接続の登録の検査 | 2 章の 2/10〜4/10、7 章の `PLG-42` | （空欄。人が記録する） |
| 自己申告で省けない照合 | 2 章の 5/10・6/10、7 章の `PLG-43` | （空欄。人が記録する） |
| 契約テストの組の割り当て | 2 章の 7/10・8/10、7 章の `PLG-44` | （空欄。人が記録する） |

## 9. 残りと追跡先

`git grep -n "TODO(TASK-743)" -- crates` は 17 件。対応づけは本段の読みで、人は確認していない。

| 印（件数） | 内容 | 追跡先 |
|---|---|---|
| `external_assertion/untrusted.rs`・`minimal-host/src/mock_plugin.rs`（2） | Plugin の口と検証済みの印の受け渡し | #7788 （→ 2026-12-29: #8217） |
| `external_login/oidc_strength.rs`・`saml_strength.rs`（2） | 強度の判定に渡す欄 | #8018（値と結線） |
| `external_assertion.rs`（1） | 確かめられないものを「不明」と表す欄 | #8203 （→ 2026-12-29: #8018） |
| `external_login.rs`・`external_login/registration.rs`（2） | `RegisteredConnection::new`・`ExternalRegistration::new` の置き換え（→ 2026-12-29: `ExternalRegistration` は置き換え済み。`RegisteredConnection` は残る） | #8201 （→ 2026-12-29: `RegisteredConnection` は #8201 の 4 本目で外した） |
| `plugin-oidc` の `id_token.rs`（4）・`jwks.rs`（3）・`token_exchange.rs`（1） | 設定の型を検査済みの接続から作る形（候補の絞り込み・本文の長さの上限を含む） | #8202 |
| `plugin-oidc` の `lib.rs`（1） | 署名方式の候補（G10）の `plugin-oidc` の側 | #8202 |
| `plugin-oidc` の `signature.rs`（1） | JWKS の鍵の件数の上限 | #8202 |

印の無い残り:

| 内容 | 追跡先 |
|---|---|
| Plugin の型の公開、交換の印の結線、登録した認可の宛先と戻り先の利用（開始の URL の照合は #8199、コード交換での利用はその後） | #7788 （→ 2026-12-29: 開始の側は #8216、完了の側は #8217） |
| 交換の印と Plugin の結果を同じ 1 回の呼び出しから得ること | #7788 （→ 2026-12-29: #8217） |
| 登録の後の `identity_namespace` の変更の検出 | #7788 （→ 2026-12-29: `load_next` の拒否は #8201 で入った） |
| 開始から完了までの通し | #7844 |
| 開始と完了の入口を公開する形 | #7917 （→ 2026-12-29: 案への答えは出た。公開は #8216・#8217） |
| 分類を監査に残す | #5524 |
| 別の処理の `state` の照合 | #7169 |
| 独立の確認の記録が無い間の SAML の登録の拒否 | #6381 |
| 接続の無効化の経路 | #5537 |
| 組込み先への求め方 | #5240 |
| 人のセキュリティレビュー（未実施） | `TASK-83` |
| 接続の登録・有効化の公開 API、保存先から読み直した接続の再検査 | #8201 |
| `PLG-41` の操作 (2) | #8203 （→ 2026-12-29: 残りは #8232・#5741） |
| `PLG-43` (3) の OAuth の根拠を OIDC の強度の経路へ渡す例の、経路の件数分は未実施（照合の拒否と、単発の `plg_13_method_swap_does_not_raise` だけ。`-registration-check` の記録の 9/10） | #8203 （→ 2026-12-29: 結線した強度の経路は #8018） |

限界: 同じプロセスの Plugin が偽の観測値を作ることは防げない（`PLG-22`）。開始と別の登録簿を完了に渡すことは、呼び出し元の責務。交換の印が示すのは「同じ流れでコードの交換が受け付けられたこと」だけで、同じ接続の別の流れの Plugin の結果を渡しても、OAuth 2.0 では照合を通りうる。入口を公開する前と、OAuth 2.0 の完了を開ける前に塞ぐ（#7788）。

2026-12-30 の追記（#8271 の後。上の文と表は記録した時点のもので、書き換えない）: `git grep -n "TODO(TASK-743)" -- crates` は 7 件。対応づけは印の文を読んだもので、人は確認していない。

| 印（件数） | 内容 | 追跡先 |
|---|---|---|
| `core` の `external_assertion/untrusted.rs`・`minimal-host` の `mock_plugin.rs`（2） | 完了の入口と検証済みの印の受け渡し | #8217 |
| `core` の `external_login/oidc_strength.rs`・`saml_strength.rs`・`external_assertion.rs`（3） | 強度の判定に渡す欄と、確かめられないものを「不明」と表す欄 | #8018 |
| `plugin-oidc` の `id_token.rs`（1） | `OidcPlugin::new` が受ける形 | #8216 |
| `plugin-oidc` の `lib.rs`（1） | 検証で観測した `alg`・`azp` を本体の根拠の照合へ渡す結線 | #8217 |

上の表の `external_login.rs`・`external_login/registration.rs`、`jwks.rs`・`token_exchange.rs`・`signature.rs` の印は、今は無い。

## 10. 結果（新規に実行）

base に、`method_check.rs` の module の doc の 1 行の変更を加えた木で流した。絞り込みの実行は、件数が 0 でないことを確かめた。ignored は実行していない。

| コマンド | 終了コード | passed / failed / ignored |
|---|---|---|
| `cargo test -p fandhe-auth-core --lib --locked external_login` | 0 | 456 / 0 / 0 |
| `cargo test -p fandhe-auth-core --lib --locked negative_tests` | 0 | 59 / 0 / 0（名前に `negative_tests` を含むもの） |
| `cargo test -p fandhe-auth-db-tests --lib --locked suite::plugin` | 0 | 14 / 0 / 0 |
| `cargo test -p fandhe-auth-db-tests --locked --test plugin_contract` | 0 | 41 / 0 / 0 |
| `cargo test -p fandhe-auth-third-party-host --locked --test plugin_contract` | 0 | 4 / 0 / 0 |
| `make test` | 0 | 7777 / 0 / 407 |
| `make build`・`make lint` | 0 | |
| `make method-add` | 0 | 違反 0・検査不能 0 |

文書を直した `763300af` で `make check` の中身 16 種と `make secret-scan` を流し、終了コード 0（この段落と `method_check.rs` の参照先だけは、その後に直した）。

模擬の組込み先の結果〔仮想〕〔モック〕: 合格した模擬 Plugin は登録に進み、失敗を握りつぶす版と、4 項目のどれかが合わない報告は登録に進まなかった。判定の欄: （空欄。人が記録する）

本段は実装を専門の subagent へ委譲する手段が無く、実装者が行った。その後、`security-auditor` の監査（AI による一次監査。安全の確定ではない。`CG-2`）を `b4aab312` に対して行い、この文書の分は高 0・中 0・低 4 で、低は直した。以前からの中 2 件（どちらも #7788。9 章の限界と `identity_namespace` の行）は残り、この文書は悪化させていない。人のセキュリティレビューは未実施（`TASK-83`）。

## 追記（2026-12-29・#7788。上の文は記録した時点のもので、書き換えない）

`identity_namespace` は登録の後に変えられない（2026-12-29 の利用者の答え）。crate 内に変更を拒否する検査
`check_connection_change` を置いた。本番の呼び出し元はまだ無い（#8201）。詳細は `./7788-complete-port.md`。

## 追記（2026-12-29・#8203。上の文は記録した時点のもので、書き換えない）

7 章の `PLG-41` の操作 (2) と、`PLG-43` (3) の経路ごとの件数は、OIDC・OAuth 2.0 の分の試験を足した。
SAML 型の入口の件数、安定した識別子の件数、完了の入口に結線した強度の経路は残る。9 章の `external_assertion.rs` の
「不明」を表す欄は、形の案を書いたところまでで未決。詳細は `./t743-negative-tests.md` の同じ日付の追記。

## 追記（2026-12-29・#8201 の 1 本目。上の文は記録した時点のもので、書き換えない）

4 章と 5 章の接続の登録の説明は、次のとおり変わった（crate の中だけ。詳細と限界は `./t743-connection-checks.md`）。

- 接続を登録簿に載せる口は `ConnectionRegistry::load`・`load_next`（全件を渡し、1 件でも落ちれば全体を拒否する）。
  `validate` は 1 件の合否だけを返す。1 件ずつ足す `register` は本番のコードから外した。
- OIDC・OAuth 2.0 の接続は `allowed_scopes` が要る。戻り先は接続どうしで重ねられない。`issuer`・
  `identity_namespace`・方式は、登録の後に変えられない。
- `ConnectionConfigError` の種類に `Duplicate`・`Changed` を足した。`ConnectionRegisterError` は無くなった。
  `load`・`load_next` の誤りは、落ちた接続が入力の何件目か（0 始まり）も持つ。

## 追記（2026-12-29・#8201 の 2 本目。上の文は記録した時点のもので、書き換えない）

接続の設定の型・検査済みの型・登録簿・誤りは、`fandhe_auth_core::external_login` の公開の名前になった
（一覧と限界は `./t743-connection-checks.md` の 6 章）。「crate の中だけ」という上の説明は、この 4 種類には当たらない。
開始と完了の入口は crate の中のままである。
