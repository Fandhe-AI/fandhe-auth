# TASK-732 (8/8): 外部ログインの検証結果の型の使い方と全体の確認の記録

## 1. 位置づけ

- 対象: `TASK-732`（#5396）の 8/8（#5404）。行は `PLG-11`・`PLG-12`・`PLG-15`。
- base: `b55f38a9`。spec の pin: `282746f`。実行日（UTC）: 2026-12-25。`cargo 1.100.0`・`rustc 1.100.0`。この段では spec の原文を読み直していない。
- 事実の記録で、判定・「確定」への変更は人が行う（`ACPT-7`・`CG-2`）。`PLG-11`・`PLG-12`・`PLG-15` は検討中のまま。
- 型・関数の名前は、利用者が決めた `SubjectSource`・`OidcSub`・`OauthStableId`（`D-2026-12-19-4` の (3)(c)）を除き仮称。
- コード例は書かない。コンパイルされる rustdoc の例（`crates/core/src/external_assertion.rs`・`external_assertion/untrusted.rs`・
  `external_assertion/identity_key.rs`・`plugin_registry.rs`）を読む。

## 2. 段ごとの対応

| 段 | Issue | PR | 内容 |
| --- | --- | --- | --- |
| 1/8 | #5397 | #6263 | `ExternalAssertion` の型 |
| 2/8 | #5398 | #7216 | `UntrustedExternalInput` |
| 3/8 | #5399 | #7221 | `SubjectSource` と登録時の検査 |
| 4/8 | #5400 | #7224 | 組み立ての正の試験 |
| 5/8 | #5401 | #7347 | 不正入力の負の試験 |
| 6/8 | #5402 | #7356 | fuzz の 2 対象 |
| 追加 | #7362 | #7866 | 登録の拒否時の誤り種の検査 |
| 7/8 | #5403 | #7869 | 秘密値が出ない走査の試験 |
| 8/8 | #5404 | この段 | 使い方と全体の確認 |

## 3. 今使えるもの

**組込み先と Plugin は、今は `ExternalAssertion` を作れない。** 作るのに要る `VerificationScope` は crate の外から作れず、
印を渡す完了の入口はまだ無い（`TASK-743`）。今使えるのは次の範囲である。

### 3.1 Plugin の作者

- 外部の応答は、受けた時点で `UntrustedExternalInput::new(種別, SecretString)` に入れる。種別は ID トークン・アクセストークン・userinfo・SAML の応答の 4 つ。作るときは何も検証せず、空も受ける。
- 値の取り出しは `expose_for_verification` だけ。検証にだけ使い、ログ・誤り・識別の組に渡さない（`SECR-16`・`SECR-23`）。
- `AssertionIssuer`・`ExternalSubject`・`ConnectionId` は空文字だけを拒否し、正規化しない。空白だけ・制御文字・長さは検査しない。
- subject には、外部 IdP が再割り当てしない識別子だけを入れる。メール・表示名・ログイン名を入れない（`PLG-15`・`IDLK-1`）。
- 記述子で出所を宣言する。明示は `PluginDescriptor::new_with_subject_source` で、`new` は方式から決める。
  受ける組は OIDC と `OidcSub`、OAuth と `OauthStableId`（組の対応は提案）。

### 3.2 組込み先

- `PluginRegistry::register` の誤りは 4 種（`MethodNotRegistrable`・`SubjectSourceNotAllowed`・`UnsupportedContractVersion`・`DuplicatePluginId`）。
  拒否では登録簿が変わらない。欠陥が複数のときに、どの誤りになるかに依存しない。
- SAML は暫定で登録できない（`D-2026-12-02-4`・`D-2026-12-19-4` の (5)(c)）。
- 本体は出所の宣言を信じるだけで、IdP が実際に再割り当てしないかは確かめない。提供元の文書での確認は Plugin と組込み先が行う。
- 識別は `ExternalIdentityKey` の 3 つ組（接続 ID・issuer・subject）の完全一致。`new` は保存した行から戻すときと契約テスト用で、
  ログインの経路では `ExternalAssertion::identity_key` を使う。連結の保存は、`docs/records/` の 接頭辞 `task-751-` を付けた
  `external-identity.md` と、接頭辞 `task-794-` を付けた `identity-link-usage.md` に委ねる。
- 登録の手順は `docs/records/` の 接頭辞 `task-738-` を付けた `plugin-registry.md` に、信頼の範囲は README の
  「外部ログイン Plugin の信頼の範囲」（`PLG-22`）に委ねる。登録の成功は、監査・契約テストへの合格を意味しない。

## 4. まだ使えないもの

- 検証済みの印の受け渡し・`ExternalAssertion` の作成・完了の入口・方式と根拠の種別の照合・「不明」の欄（`TASK-743`）。
- 属性（`TASK-756`）、必須の能力（`TASK-745`）。
- 提供元ごとの項目の対応（`D-2026-12-19-4` の (5)(d)。各提供元の Plugin・設定の着手前に利用者へ伺う）。
- `crates/minimal-host/src/mock_plugin.rs` の結果（`MockCompletion`）は `ExternalAssertion` ではなく、本体は受け入れない。

## 5. 変えるときの手順

期待は緩めない。`Default`・`Deserialize`・文字列からの変換・検証を外す feature を足さない（`DPOL-28`・`DPOL-30`〜`DPOL-32`）。

出所（`SubjectSource`）を足すのは、人の決定と記録の後に限る。次を同じ PR で直す。

- `plugin_registry.rs` の `subject_source_allowed`、同ファイルの試験の `expected_source` と手書きの `ALL_SOURCES`
- `crates/core/tests/external_assertion_negative.rs` の出所の一覧と拒否の行
- `crates/trial-deps/fuzz/fuzz_targets/plugin_registry_register.rs` の `SOURCES` と `pair_ok`
- `external_assertion/secrecy_tests.rs` の `register_errors`

入力の種別・根拠の種別・欄を足すときは、次を合わせる。

- `secrecy_tests.rs` の `INPUT_KINDS`・`EVIDENCE_KINDS`・`response`
- `assembly_tests.rs` の `ALL_KINDS`・`covered`
- `untrusted.rs` の試験の `KINDS`
- `external_login/reauth_check_tests.rs` の根拠の種別の一覧と件数の期待（`assert_eq!(ok, 2)`。根拠の種別を足すとき）。
  `external_login/reauth_check.rs` の `check_step_up_result` の `match` でも、新しい種別の扱いを選ぶ
- `crates/trial-deps/fuzz/fuzz_targets/external_assertion_inputs.rs` の `INPUT_KINDS`・`EVIDENCE_KINDS`
- `Debug` の伏せ字
- `external_login/oidc_strength.rs`・`external_login/saml_strength.rs` の `match`（根拠の種別を足すとき）と、それぞれの試験の種別の一覧

手書きの一覧は、列挙子の追加を型で検知できないものがある。

## 6. 要件と試験の対応

| 行 | 確かめたこと | 試験の所在 | 確かめていないこと |
| --- | --- | --- | --- |
| `PLG-11` | crate の外から作れない。4 項目が保たれる。空の値の拒否 | `external_assertion.rs` の `compile_fail` と単体試験、`assembly_tests.rs`、`external_assertion_negative.rs` | 完了の入口での受理 |
| `PLG-12` | 検証前の型を検証後の型・識別の組へ変換する口が無い | `untrusted.rs` の `compile_fail` | 完了の入口への直接の入力と、再発行の経路が 0 件であること |
| `PLG-15` | 方式と出所の組の外の登録の拒否 | `plugin_registry.rs` の単体試験、`external_assertion_negative.rs`、fuzz の `plugin_registry_register` | 外部側のメール・ログイン名を変えた後の再ログイン、IdP が再割り当てしないこと |

## 7. 結果（新規に実行）

出力の全体は記録せず、終了コードと件数だけを書く。

| コマンド | 終了コード | passed / failed / ignored | `warning` で始まる行 |
| --- | --- | --- | --- |
| `cargo test -p fandhe-auth-core --lib --locked external_assertion` | 0 | 26 / 0 / 0 | 0 |
| `cargo test -p fandhe-auth-core --lib --locked plugin_registry` | 0 | 7 / 0 / 0 | 0 |
| `cargo test -p fandhe-auth-core --locked --test external_assertion_negative --test plugin_registry --test plugin_registry_negative --test plugin_descriptor_check` | 0 | 37 / 0 / 0（7・11・7・12） | 0 |
| `cargo test -p fandhe-auth-core --doc --locked external_assertion` | 0 | 27 / 0 / 0 | 0 |
| `cargo test -p fandhe-auth-core --doc --locked plugin_registry` | 0 | 10 / 0 / 0 | 0 |
| `make build` | 0 | - | 0 |
| `make lint` | 0 | - | 0 |
| `make test` | 0 | 6229 / 0 / 285 | 0 |

- `make test` の ignored 285 件は実行していない。
- 上の表は base の Rust のコードで流し、module doc の 1 行（使い方の文書の参照先）を直した後に `make build`・`make lint`・`make test`・
  `--doc` の `external_assertion` を流し直した（終了コード・件数は同じ）。
- fuzz の 2 対象（各 300 秒）の結果は `docs/records/task-732-fuzz.md` の「2026-12-25 の追記（8/8 の全体の確認）」。
- `make check`・`make secret-scan` はこの文書を書いた後に流すため、結果は PR 本文に書く。

## 8. 受け入れ条件との対応

| 条件 | 対応 |
| --- | --- |
| 使い方の文書がある | この文書の 3〜5 章 |
| `cargo test` が通る | 7 章の `make test`（`cargo test --workspace --locked`） |
| 結果の出力を記録している | 7 章と fuzz の記録（終了コードと件数） |

## 9. 限界と残り

- 4 章の「まだ使えないもの」。
- 結果は〔仮想〕〔モック〕の範囲。`compile_fail` は別の誤りでも合格になりうる。実 IdP では未実行で、ログの実経路は見ていない。
- `AssertionIssuer`・`ConnectionId` の単体の `Debug` は値を出す。
- `plugin_descriptor_check.rs` の 1 件（重複と範囲外の版）は、現在の検査の順に固定している。
- fuzz の CI への常設と本番の置き場は `TASK-117`。人のレビューは `TASK-83`。
- #5404 を閉じても上の残りは解消しない。親 #5396 を閉じるかは人が決める。

## 10. 人が決めること

- 仮称の名前
- 方式と出所の組の対応
- `Debug` で issuer・接続 ID を伏せるか
- `register` の検査の順を契約にするか

## 11. 判定の欄

| 項目 | 判定 |
| --- | --- |
| 使い方の文書 | 未記入 |
| 結果の扱い | 未記入 |
| 残りの扱い | 未記入 |
| 親 #5396 の成果物が spec とそろっているか | 未記入 |
