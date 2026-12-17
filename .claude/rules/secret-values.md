---
paths:
  - "crates/**"
  - "**/*.rs"
description: >
  秘密値（セッション値・refresh・認可コード・デバイスコード・招待トークン・復旧コード・client secret・署名鍵・KEK・
  DB パスワード等）を扱う Rust コードの規約。秘密値の型は fandhe-auth-secret の 1 つだけ（SECR-31）、Debug/Display/
  Serialize の出力、expose() 以外で取り出さないこと、置き場所（公開 crate）、保存時のハッシュの種類（SECR-34 ほか）、
  ログ・応答・ダンプ・試験記録に出さないこと（SECR-23・24・26・27・AAUD-30。前段のログの SECR-25 は移管済みで、実行は組込み先）を定める。
---

# 秘密値の扱い（コーディング規約）

正本は `docs/spec/04-behavior/secret-handling.md`（SECR）。多くは「検討中」だが守る規則として扱う。
ここに無い判断（値の種類の追加・例外）は原文を確かめ、決まっていなければ利用者に伺う。

## 秘密値の型は 1 つ

- 秘密値の型の実装は `fandhe-auth-secret`（`crates/secret`）に 1 つだけ置く（SECR-31・SECR-15）。
  PoC の 3 実装（PoC-1・PoC-11 の `Secret`、PoC の複製の `Token`）を写さない。新しい秘密値の型を別 crate に作らない。
  実装の数は `make secret-impl` で発見的に数える（TASK-511 7/8。人のレビューの代わりにならない）。
- `fandhe-auth-secret` は HTTP・DB・非同期ランタイムに依存しない小さな crate にする（DPOL-41。段階 1 の crate。`./library-boundary.md`）。
- 秘密値を持つ全ての型（設定の型・入れ物の型・試験の入れ物を含む）が対象（SECR-10・SECR-29）。生の `String`・`Vec<u8>`・`[u8; N]` の
  フィールドに秘密値を持たせず、専用の秘密値の型で包む（SECR-30・SECR-21・SECR-33）。
- 対象の型の一覧（SECR-10・SECR-29）を保つ。CI の構文木の走査で秘密値らしい欄を持つ型を見つけ、その型が一覧に無い、または欄が
  専用の秘密値の型でなければ CI を失敗させる（SECR-21。検討中。道具は `syn` を使う自前の検査〔`D-2026-11-20-10`。置き場は未定〕）。走査は人のコードレビューの確認項目で補う（SECR-21）。
- 型を足す変更で、一覧と試験の片方だけを更新したものも CI を失敗させる（SECR-32。検討中）。
- 一覧の暫定の記録（一覧の置き場と形は未定で、TASK-512 で作る。作るまでは型を足す変更がここへ 1 行足す）:
  - `fandhe-auth-e2e-harness` の `SessionId`（`crates/e2e-harness/src/webdriver.rs`。非公開。`SecretString` を持つ）と、それを持つ `WebDriverSession`（SECR-10・SECR-29。試験専用の入れ物）
  - `fandhe-auth-e2e-harness` の `LoginTarget`（`crates/e2e-harness/src/conformance_login.rs`。公開。POST の欄の値を `SecretString` で持ち、`expose` は送信の直前だけ。`Debug` は固定の文字列で、試験で値が出ないことを確かめる。SECR-10・SECR-29・SECR-30。試験専用の入れ物）
  - `fandhe-auth-e2e-harness` の `CurrentUrl`（`crates/e2e-harness/src/webdriver.rs`。公開。認可コードを含みうる URL を `SecretString` で持つ。値は crate 内の `as_str` だけで借りる。SECR-10・SECR-29・SECR-30。試験専用の入れ物。`Debug` は固定の文字列で、試験で値が出ないことを確かめる）
  - `crates/core/src/invitation/tests/redeem_tests.rs` の `FakeLookup`（crate 内の試験 module の非公開の型。`SecretString` を `seed`・`received` に持つ。SECR-10・SECR-29・SECR-32。試験専用の入れ物。`Debug` は固定の文字列の手書きで、試験で値が出ないことを確かめる〔SECR-13・SECR-30〕）
  - `fandhe-auth-core` の `WebauthnStatePayload`・`WebauthnState`（`crates/core/src/db_contract/webauthn_state.rs`。公開。challenge を含みうる state の本体を `SecretString`（16 進）で持ち、`expose` だけで取り出す。`Debug` は固定の文字列、`PartialEq` は実装しない。TASK-588・SECR-10・SECR-29・SECR-30。秘密値扱いは暫定で、一覧に含めるかは人の判断待ち〔ACPT-7〕）
  - `fandhe-auth-adapter-pg` の `ConsumeRow`（`crates/adapter-pg/src/webauthn_state.rs`。非公開。取得した state の payload を取得直後に `WebauthnStatePayload` へ包んで持つ。`Debug` は実装しない。TASK-588・SECR-10・SECR-29・SECR-30・SECR-33。試験専用の入れ物）
  - `fandhe-auth-adapter-pg` の `PgFlowKey`・`PgFlowPayload`（`crates/adapter-pg/src/flow_state.rs`。公開。進行中の状態の保存の鍵と不透明な本体を 16 進にして `SecretString` で持つ。取り出しは `PgFlowPayload::expose` に一本化し、DB への bind の直前だけ crate 内の非公開の関数で戻す。`Debug` は固定の文字列。TASK-793 4/6・SECR-10・SECR-29・SECR-30・SECR-32。試験専用の参照実装の入れ物）
  - `fandhe-auth-adapter-pg` の `PgConsumeOutcome`・`ConsumeRow`（同ファイル。`PgConsumeOutcome` は公開で `PgFlowPayload` を運び、`Debug` は固定の文字列。`ConsumeRow` は非公開で、取得した本体を取得直後に `PgFlowPayload` へ包んで持ち、`Debug` は実装しない。更新が成立しなかったときは SQL が本体を返さない。TASK-793 4/6・SECR-10・SECR-29・SECR-32・SECR-33。試験専用の入れ物）
  - `fandhe-auth-core` の `ClientRegistration`（`crates/core/src/client_registry.rs`。crate 内。`client_secret_hash` に `SecretString` を持つ。SECR-10・SECR-29）
  - `fandhe-auth-core` の `PrincipalSessionsRevocation`（`crates/core/src/db_contract/revocation.rs`。公開。`SessionId` を `keep_session` に持ち、`Debug` は値を出さない。TASK-608 2/8・SECR-10・SECR-29・SECR-30）
  - `fandhe-auth-core` の `PresentedSession`・`AuthenticatedSession`（`crates/core/src/db_contract/session.rs`。公開。`PresentedSession` は値を `SecretString` で持ち `Debug` は固定の文字列、`AuthenticatedSession` は `SessionId` を持ち `Debug` は値を出さない。TASK-625 1/6・SECR-10・SECR-29・SECR-30）
  - `fandhe-auth-core` の `PresentedInvitation`・`InvitationRedemption`（`crates/core/src/db_contract/invitation.rs`。公開。招待の値を `SecretString` で持ち、`Debug` は固定の文字列。TASK-592・SECR-10・SECR-29・SECR-30。追記（TASK-620 2/4）: `InvitationRedemption` は `RegistrationBinding`（秘密値）も欄に持つ。`Debug` は固定の文字列のまま）
  - `fandhe-auth-core` の `PresentedReinvitation`・`ReinvitationRedemption`（`crates/core/src/db_contract/invitation.rs`。公開。再招待の値を `SecretString` で持ち、`Debug` は固定の文字列。TASK-610・SECR-10・SECR-29・SECR-30）
  - `crates/core/tests/db_contract_registration_attempt.rs` の `Vals`（試験の非公開の型。招待と結び付けの値を `SecretString` で持つ。SECR-10・SECR-29・SECR-30・SECR-33。試験専用の入れ物）
  - `fandhe-auth-adapter-pg` の `Ctx`（`crates/adapter-pg/tests/consume_once_multiprocess_pg.rs`。試験の非公開の型。試行ごとの seed を `SecretString` で持ち、`expose` は入力の導出と子への送信の直前だけ。`Debug` は実装しない。TASK-593 2/8・SECR-10・SECR-29・SECR-32。試験専用の入れ物）
  - `fandhe-auth-core` の `PresentedRecoveryCode`（`crates/core/src/db_contract/recovery_code.rs`。公開。秘密部を `SecretString` で持ち、`Debug` は固定の文字列。SECR-10・SECR-29・SECR-30）
  - `fandhe-auth-core` の `NewRecoveryCode`・`RecoveryCodeReissue`（`crates/core/src/db_contract/recovery_code.rs`。公開。秘密部を `SecretString` で持ち、`Debug` は固定の文字列。TASK-610・SECR-10・SECR-29・SECR-30）
  - `fandhe-auth-core` の `RecoveryStart`・`RecoveryCompletion`（`crates/core/src/db_contract/recovery_flow.rs`。公開。`RecoveryStart` は提示された復旧コード（`PresentedRecoveryCode`）と復旧セッションの `SessionId`、`RecoveryCompletion` は `SessionId`・`NewCredential`・`NewRecoveryCode` の組を持ち、`Debug` は固定の文字列で、`crates/core/tests/db_contract_recovery_flow.rs` で値が出ないことを確かめる。TASK-621 2/6・SECR-10・SECR-29・SECR-30・SECR-32）
  - `fandhe-auth-core` の `PresentedRefresh`・`NewRefresh`・`RefreshRotation`（`crates/core/src/db_contract/token.rs`。公開。refresh の値を `SecretString` で持ち、`Debug` は固定の文字列。TASK-594・SECR-10・SECR-29・SECR-30）
  - `fandhe-auth-core` の `AuthCodeValue`・`NewAuthCode`（`crates/core/src/db_contract/auth_code.rs`。公開。`SecretString` を持ち、`Debug` は固定の文字列。TASK-589・SECR-10・SECR-29・SECR-30）
  - `fandhe-auth-core` の `IssuedTokenSet`（`crates/core/src/db_contract/token.rs`。公開。refresh を `SecretString` で持ち、`Debug` は固定の文字列。TASK-589・SECR-10・SECR-29・SECR-30）
  - `crates/core/tests/db_contract_auth_code.rs` の `Row`（`SecretString` を持つ試験専用の模擬。非公開で `Debug` を実装しない。SECR-32）
  - `crates/db-tests/tests/mutation/invitation_m6_1.rs` の `Row`（`SecretString` を持つ試験専用の模擬の行。非公開で `Debug` は実装しない。TASK-592 4/4・SECR-10・SECR-29・SECR-32）
  - `crates/db-tests/tests/mutation/token_m9_m10.rs` の `Pair`・`Row`・`State`・`Refreshes`（`Pair` は refresh の値を `SecretString` で持ち、取り出しは `expose` だけ。ほかの 3 つは値の印（ハッシュ）と jti だけを持ち、値は持たない。試験専用の模擬。非公開で `Debug` は実装しない。TASK-594 6/6・SECR-10・SECR-29・SECR-32・SECR-33）
  - `fandhe-auth-core` の `RegistrationBinding`・`RegistrationAttempt`・`RegistrationReplay`（`crates/core/src/db_contract/invitation.rs`。公開。結び付けの値と招待を `SecretString` で持ち、`Debug` は固定の文字列。TASK-610 4/8・SECR-10・SECR-29・SECR-30）
  - `crates/core/tests/db_contract_registration_attempt.rs` の `Row`（`SecretString` を持つ試験専用の模擬の行。非公開で `Debug` は実装しない。SECR-10・SECR-29・SECR-32）
  - `crates/core/tests/db_contract_invitation.rs` の `Inv`（`SecretString` を持つ試験専用の模擬の行。非公開で `Debug` は実装しない。SECR-10・SECR-29・SECR-32）
  - `crates/core/tests/db_contract_reinvitation.rs` の `Re`（`SecretString` を持つ試験専用の模擬の行。非公開で `Debug` は実装しない。TASK-610 2/8・SECR-10・SECR-29・SECR-32）
  - `crates/core/tests/db_contract_recovery_code.rs` の `Row`（`SecretString` を持つ試験専用の模擬の行。非公開で `Debug` は実装しない。SECR-10・SECR-29・SECR-32）
  - `crates/core/tests/db_contract_recovery_code_reissue.rs` の `Row`（`SecretString` を持つ試験専用の模擬の行。非公開で `Debug` は実装しない。TASK-610 1/8・SECR-10・SECR-29・SECR-32）
  - `crates/core/tests/db_contract_token.rs` の `Row`（`SecretString` を持つ試験専用の模擬の行。非公開で `Debug` は実装しない。TASK-594・SECR-10・SECR-29・SECR-32）
  - `crates/core/tests/db_contract_principal_sessions.rs` の `Row`・`Model`（`Row` は `SessionId` を持ち、`Model` は `Row` を入れる。どちらも試験専用の模擬。非公開で `Debug` は実装しない。TASK-608 2/8・SECR-10・SECR-29・SECR-32）
  - `crates/core/tests/db_contract_session_principal.rs` の `Row`・`Model`（`Row` は提示された値を `SecretString`、識別子を `SessionId` で持ち、`Model` は `Row` を入れる。どちらも試験専用の模擬。非公開で `Debug` を実装しない。TASK-625 1/6・SECR-10・SECR-29・SECR-32）
  - `crates/db-tests/src/contract/recovery_flow.rs` の `RecoveryFlowFixture`（非公開。旧い復旧コードの秘密部を実行時に作って `SecretString` で持つ試験専用の入れ物。`Debug` は固定の文字列の手書き。TASK-621 3/6・SECR-10・SECR-29・SECR-32）
  - `crates/db-tests/src/contract/recovery_flow.rs` の `RecoverySeedPlan`（公開。`PresentedRecoveryCode` と `SessionId` を持つ試験の準備専用の入れ物。`Debug` は実装しない。TASK-621 3/6・SECR-10・SECR-29・SECR-32）
  - `crates/db-tests/tests/recovery_code_concurrent.rs` の `Entry`（`SecretString` を持つ試験専用の模擬の行。非公開で `Debug` は実装しない。SECR-10・SECR-29・SECR-32）
  - `crates/db-tests/tests/invitation_concurrent.rs` の `Row`（`SecretString` を持つ試験専用の模擬の行。非公開で `Debug` は実装しない。TASK-592・SECR-10・SECR-29・SECR-32）
  - `crates/db-tests/tests/recovery_code_reissue_fake.rs` の `Row`（`SecretString` を持つ試験専用の模擬の行。非公開で `Debug` は実装しない。TASK-610 6/8・SECR-10・SECR-29・SECR-32）
  - `fandhe-auth-core` の `NonceKey`（`crates/core/src/dpop/nonce_key.rs`。crate 内。`SecretString` を持つ。DPoP の nonce の HMAC の鍵。`Debug` は固定の文字列。AGCR-25・SECR-9。SECR-10・SECR-29）
  - `fandhe-auth-core` の `KeyMode`・`ConfiguredNonceKey`（`crates/core/src/dpop/port_fakes.rs`。crate 内の試験用の非公開の型。nonce の鍵材料を `SecretString` で持つ。`ConfiguredNonceKey` の `Debug` は固定の文字列の手書きで、`KeyMode` は `Debug` を実装しない。AGCR-25・SECR-10・SECR-29・SECR-32。試験専用の入れ物）
  - `fandhe-auth-core` の `MutKey`（`crates/core/src/dpop/port_contract_tests.rs`。crate 内の試験用の非公開の型。インスタンスごとの鍵材料を `SecretString` で持つ。`Debug` は実装しない。AGCR-25・SECR-10・SECR-29・SECR-32。試験専用の入れ物）
  - `fandhe-auth-core` の `OutboundRequest`・`OutboundResponse`（`crates/core/src/outbound_http.rs`。ヘッダの値と本文に `SecretString` を持つ。SECR-10・SECR-29）
  - `fandhe-auth-core` の `BrowserBinding`（`crates/core/src/external_login.rs`。`SecretString` を持つ）と、それを持つ `BeginRequest`（SECR-10・SECR-29）
  - `fandhe-auth-core` の `IssuedBrowserBinding`・`BindingDigest`（`crates/core/src/external_login/binding.rs`。crate 内。`SecretString` を持つ。結び付けの値の発行と比較用の保存形。`BindingDigest` は `FlowState`・`BeginOutcome` が持つ。SECR-10・SECR-29）
  - `crates/core/src/external_login/binding_tests.rs` の `MapPort`（`SecretString` で提示された値を保持する試験専用の代替の口。`Debug` は実装しない。試験 module 内。SECR-10・SECR-29・SECR-32）
  - `fandhe-auth-core` の `CodeVerifier`（`crates/core/src/external_login/pkce.rs`。crate 内。`SecretString` を持つ。認可コードフローの `code_verifier`。`PLG-6`・`HOST-4`。SECR-10・SECR-29）
  - `fandhe-auth-core` の `IssuedNonce`・`NonceDigest`（`crates/core/src/external_login/nonce.rs`。crate 内。`SecretString` を持つ。OIDC の `nonce` の平文と比較用の保存形。`NonceDigest` は `FlowState` が持ち、`IssuedNonce` は `BeginOutcome` が持つ。`PLG-7`・`PLG-5`・`AUDB-73`・`HOST-13`。SECR-10・SECR-29）
  - `crates/core/src/external_login/nonce_tests.rs` の `MapNoncePort`（`SecretString` で nonce の平文を `seen` に保持する試験専用の代替の口。`Debug` は実装しない。試験 module 内。SECR-10・SECR-29・SECR-32）
  - `fandhe-auth-core` の `SealedCodeVerifier`（`crates/core/src/external_login/pkce.rs`。crate 内。`SecretString` を持つ。暗号化した `code_verifier` の保存形。`FlowState` が持つ。`PLG-6`・`AUDB-73`。SECR-10・SECR-29）
  - `crates/core/src/external_login/pkce_tests.rs` の `MapCipher`（`SecretString` で渡された平文を保持する試験専用の代替の口。`Debug` は実装しない。試験 module 内。SECR-10・SECR-29・SECR-32）
  - `crates/core/src/external_login/pkce_tests.rs` の `Recording`（`SecretString` で受けた入力を保持する試験専用の代替の口。`Debug` は実装しない。試験 module 内。SECR-10・SECR-29・SECR-32）
  - `crates/core/src/external_login/pkce_exchange_tests.rs` の `MapDigest`（`SecretString` で受けた入力を保持する試験専用の代替の口。SHA-256 を計算しない。試験 module 内の非公開の型。SECR-10・SECR-29・SECR-32）
  - `crates/core/src/external_login/pkce_exchange_tests.rs` の `MockIdp`（`SecretString` で受けた verifier を `received` に保持する試験専用の模擬の IdP。試験 module 内の非公開の型。SECR-10・SECR-29・SECR-32）
  - `crates/core/src/external_login/pkce_exchange_tests.rs` の `Rig`（`MapDigest` 経由で秘密値を持つ試験専用の入れ物。試験 module 内の非公開の型。SECR-10・SECR-29・SECR-32）
  - `fandhe-auth-core` の `StateToken`（`crates/core/src/external_login.rs`。`SecretString` を持つ。外部ログインの `state`。PLG-5・HOST-4）と、それを持つ `BeginOutcome`（SECR-10・SECR-29）
  - `fandhe-auth-core` の `StateKey`（`crates/core/src/external_login/flow_store.rs`。crate 内。`SecretString` を持つ。進行中の状態の保存の鍵。`Debug` は固定の文字列。SECR-10・SECR-29・SECR-34）と、`FlowState` を運ぶ `ConsumeOutcome`（同ファイル。`Debug` は固定の文字列。SECR-10・SECR-29）
  - `crates/core/src/external_login/memory_flow_store.rs` の `MemoryFlowStateStore`（`FlowState` と `StateKey` を持つ試験専用の保存先。`Debug` は実装しない。`#[cfg(test)]`。SECR-10・SECR-29・SECR-32）
  - `crates/core/src/external_login/memory_flow_store.rs` の `Entry`（`FlowState` を持つ試験専用の行。非公開で `Debug` は実装しない。`MemoryFlowStateStore` の内側。SECR-10・SECR-29・SECR-32）
  - `crates/core/src/external_login/flow_store_tests.rs` の `KeyMap`（`SecretString` で提示された `state` を保持する試験専用の代替の口。`Debug` は実装しない。試験 module 内。SECR-10・SECR-29・SECR-32）と `IgnoresExpiry`（`FlowState` を持つ試験専用の保存先。`Debug` は実装しない。試験 module 内。SECR-10・SECR-29・SECR-32）
  - `crates/core/src/external_login/flow_state_tests.rs` の `Holder`（`BrowserBinding` 経由で秘密値を持つ試験専用の入れ物。関数内の非公開の型。SECR-10・SECR-29・SECR-32）
  - `fandhe-auth-core` の `ConnectionSecrets`（`crates/core/src/secret_provider.rs`。`SecretString` を持つ。SECR-10・SECR-29）
  - `fandhe-auth-core` の `Swapped<T>`（`crates/core/src/external_login/secrecy_mutation_tests.rs`。試験 module の非公開の型。実行時に作るダミー値だけを入れ、`SecretString` の版は 0 件、生の型の版は走査の陽性対照。SECR-10・SECR-29・SECR-32。試験専用の入れ物）
  - `crates/core/src/secret_provider.rs` の試験内の `Holder`（`ConnectionSecrets` 経由で秘密値を持つ試験専用の入れ物。関数内の非公開の型。SECR-10・SECR-29・SECR-32）
  - `crates/core/src/secret_provider.rs` の試験内の `Two`（`SecretString` を 2 つ持つ試験用プロバイダー。試験 module 内の非公開の型。SECR-10・SECR-29・SECR-32）
  - `crates/core/tests/plugin_stateless.rs` の `Flow`・`FakeIdp`（`Flow` は `SecretString` を 3 つ持ち、`FakeIdp` は `Flow` を持つ試験専用の入れ物。試験ファイル内の非公開の型。`Debug` は実装しない。SECR-10・SECR-29・SECR-32）
  - `crates/secret/src/lib.rs` の試験内の `Holder`・`Wrapped`・`Nested`（`SecretString` を包む試験専用の入れ物。試験 module 内の非公開の型。SECR-10・SECR-29・SECR-32）
  - `crates/secret/src/tests/serialize_paths.rs` の `ResponseBody`・`LogRecord`・`AuditEntry`（`SecretString` を持つ試験専用の入れ物。手書きの `Serialize` は秘密の欄を書き出さない。試験 module 内の非公開の型。SECR-10・SECR-17・SECR-29・SECR-32）
  - `crates/secret/src/tests/serialize_paths.rs` の `RawResponseBody`（`SecretString` を持つ陽性対照の試験専用の入れ物。`expose()` で書き出す。試験 module 内の非公開の型。SECR-10・SECR-17・SECR-29・SECR-32）
  - `crates/db-tests/src/contract/session.rs` の `Seeded`（非公開。`SecretString` を包む `SessionId` を `ids` に持つ試験専用の入れ物。接続 ID の失効の契約テストで置いたセッションの束を保持する。SECR-10・SECR-29・SECR-32）
  - `crates/db-tests/src/contract/revocation/principal_scope.rs` の `PrincipalScopeFixture`（公開。`SessionId` と `SecretString`（refresh の値）を持つ試験専用の束。欄は private で、`Debug` は固定の文字列。TASK-608 3/8・SECR-10・SECR-29・SECR-30。値は実行時に作る）
  - `crates/db-tests/tests/session_revocation_race.rs` の `Row`（非公開。`SecretString` を包む `SessionId` を `id` に持つ試験専用の模擬の行。契約テストの検知力を確かめる試験の模擬の保存先で使う。SECR-10・SECR-29・SECR-32）
  - `crates/db-tests/tests/session_reauth_fake.rs` の `Row`（非公開。`SecretString` を包む `SessionId` を `id` に持つ試験専用の模擬の行。再認証・スコープの契約テストの検知力を確かめる試験の模擬の保存先で使う。TASK-610 7/8・SECR-10・SECR-29・SECR-32）
  - `crates/db-tests/tests/reinvitation_fake.rs` の `Reinvitation`・`Invitation`（非公開。`SecretString` を持つ試験専用の模擬の行。`Debug` は実装しない。再招待の契約テストの検知力を確かめる試験の模擬の保存先で使う。TASK-610 7/8・SECR-10・SECR-29・SECR-32）
  - `crates/db-tests/src/contract/auth_code.rs` の `Seeded`（非公開。`SecretString` を包む `AuthCodeValue` を `value` に、`SessionId`（`SecretString` を包む）を `session` に持つ試験専用の入れ物。同時交換と再提示の契約テストで発行したコードを保持する。TASK-589・SECR-10・SECR-29・SECR-32）
  - `crates/db-tests/tests/auth_code_concurrent.rs` の `Entry`・`Fake`（`Entry` は `SecretString` を持つ試験専用の模擬の行、`Fake` は `Entry` を持つ模擬の保存先。非公開で `Debug` は実装しない。TASK-589・SECR-10・SECR-29・SECR-32）
  - `crates/db-tests/tests/auth_code_injection_fake.rs` の `Entry`・`Fake`（`Entry` は `SecretString` を持つ試験専用の模擬の行、`Fake` は `Entry` を持つ模擬の保存先。非公開で `Debug` は実装しない。TASK-619・SECR-10・SECR-29・SECR-32）
  - `fandhe-auth-adapter-pg` の `Seeded`（`crates/adapter-pg/tests/auth_code_injection_pg.rs`。試験の非公開の型。`SecretString` を包む `AuthCodeValue` を `value` に持つ試験専用の入れ物。`Debug` は実装しない。TASK-619 3/4・SECR-10・SECR-29・SECR-32）
  - `crates/db-tests/tests/auth_code_session_validity.rs` の `Session`・`Code`・`State`・`Fake`（`Session`・`Code` は `SecretString` を持つ試験専用の模擬の行、`State` は両方の行を持ち、`Fake` は `State` を持つ模擬の保存先。非公開で `Debug` は実装しない。TASK-589・SECR-10・SECR-29・SECR-32）
  - `crates/db-tests/tests/mutation/auth_code_m3.rs` の `SessionRow`・`CodeRow`・`State`・`Sim`（`SecretString` を持つ試験専用の模擬の行と保存先。非公開で `Debug` は実装しない。TASK-589 7/8・SECR-10・SECR-29・SECR-32）
  - `fandhe-auth-db-tests` の `NoticeFixture`（`crates/db-tests/src/contract/revocation/notice.rs`。公開。`SessionId` を 2 件持つ試験専用の入れ物で、欄は private。`Debug` は固定の文字列。TASK-602・SECR-10・SECR-29・SECR-32）
  - `fandhe-auth-core` の `ApiKeyValue`（`crates/core/src/api_key.rs`。crate 内限定の `pub(crate)`。API Key の値を `SecretString` で持ち、`Debug` は固定の文字列。TASK-766 1/10・SECR-10・SECR-29・SECR-30）
  - `fandhe-auth-core` の `Recording`（`crates/core/src/api_key/format_tests.rs`。crate 内の試験 module の非公開の型。乱数部を含む入力を `SecretString` で記録する試験専用の入れ物で、`Debug` は実装しない。TASK-766 1/10・SECR-10・SECR-29・SECR-32）
- 例外: 試し実装の crate（`fandhe-auth-trial-deps`。試験専用で消す前提）の中の次の型は、その crate を消すまで一覧（SECR-10・SECR-29）の対象外
  （SECR-29 の 2026-11-20 追記・`D-2026-11-20-14` の (4)(e)）。対象の型の範囲は (4)(e) を超えず、他の crate の型には広げない。どれも秘密値の型を包まない間に限る。
  - `crates/trial-deps/tests/prop_debug.rs` の `Input`: `Debug` が固定の文字列を返す間（手書きの実装）
  - `crates/trial-deps/tests/secr23_tracing.rs` の `Capture`・`CaptureWriter`・`CapturedEvent`・`FieldVisitor`・`EventSink`（`SECR-23` の試験の捕獲の型 5 つ）: `Debug` を実装しない間
  外すのは型の一覧だけである。SECR-21 の走査が例外の型を見つけたときの判定は、未定（TASK-514 で人に確かめる。`D-2026-11-20-14` の (4)(e)）。
  扱いが決まるまで、走査と失敗の条件（上の SECR-21・SECR-32 の箇条）を緩めない。例外の型を走査から外さない。

## 出力（Debug・Display・Serialize）

- `{:?}`・`{:#?}` は固定の文字列だけを出す。値・値の一部・長さ（`len=N` も不可）・ハッシュを含めない（SECR-11）。
- `Display` は実装しないか、`Debug` と同じ固定の文字列にする（SECR-12）。
- 秘密値を持つ構造体に `#[derive(Debug)]` を付けても値が出ないことを試験で確かめる（SECR-13・SECR-30）。
  `Debug` を付けていないから出ないだけの状態に頼らない（SECR-21 の根拠）。
- `Serialize` は値を出さないか、実装しない。外から受け取る値の `Deserialize` は妨げない（SECR-17。検討中）。

## 取り出し

- 値の取り出しは `expose()` のような明示の名前のメソッドだけ（SECR-16）。
- 暗黙の型変換・`Deref`・`AsRef<str>`・`From<Secret> for String`・公開フィールドで取り出せる経路を作らない（SECR-16）。
- 呼び出し箇所の一覧を CI で作り、一覧の変更には人のレビューの承認を要する（SECR-16。検討中。メソッド名と形は実装の段階で決める）。
  取り出しは、ハッシュ化・署名・外への送信の直前に限る（spec の ID が無い推奨。SECR-16 はこれらの用途で取り出す箇所を前提にする）。
- 消去は Could（SECR-22、検討中）。共有の型の `Drop` が持つ（標準ライブラリだけの最善努力）。別の型や別の場所に消去を作らない。`zeroize` の採否は未定（決める人は利用者）。

## 置き場所

- 秘密値を持つ型は公開の crate に置き、外から名前を指して試験を掛けられるようにする（SECR-19・SECR-33）。
- 非公開の型・bin crate の中の型に秘密値を持たせない。持たせるなら専用の秘密値の型で包む（SECR-33）。

## 保存の形

| 値 | 保存の形 | 根拠 |
| --- | --- | --- |
| 128 ビット以上の値（セッション値・refresh・認可コード・デバイスコード・招待トークン・復旧コードの秘密部） | 鍵なし SHA-256 | SECR-1・SECR-2・SECR-4・SECR-7・SECR-34 |
| ユーザーコード・確認コード（低エントロピー） | HMAC。鍵は認証 DB と別の保管先（SECR-9） | SECR-7・SECR-34 |
| client secret（採る場合。OCL-18・OCL-19） | `argon2` のハッシュ | SECR-8（検討中） |
| 署名鍵 | KEK で包んだ形 | SECR-5 |
| KEK・DB パスワード | 認証 DB の表に入れない | SECR-6 |

- 平文・可逆な形で保存する列を作らない。復旧コードは 1 コード 1 行（SECR-3）。
- 暗号・ハッシュは既存の crate を使い、自前で実装しない（DPOL-4・DPOL-47。`./dependency-policy.md`）。
- 低エントロピーの値（ユーザーコード・確認コード）の扱いと NIST SP 800-63B-4 の逐語は、`SECR-34`（選ばれた説明文）と `SECR-4`（記録者の読み）を実装・試験する TASK に着手する前に、人が原文を確かめて伺う（`D-2026-12-09-2` の (3)(V-16)。利用者の一括の答え「全て推奨で」（個々の問いへの答えではない。範囲は選ばれた選択肢の題と説明文まで。同 (4)(a)。記録者の読み））。NIST の節の読みは人が未確認（同 (4)(l)）。128 ビット以上の値は上の表の形〔鍵なし SHA-256〕で食い違いは無いと記録された。どの行の要求値も変わらず、規則 1 の確認の記録に当たらない（同 (4)(d)）。
- 秘密の保管先の具体の構成は持ち越し（SECR-9。保管と更新は組込み先の担当で、本体は `SecretProvider`〔仮称。HOST-3〕で受ける）。決まるまで保管先を推測で固定しない。

## 出してはいけない場所

次の場所に秘密値（JWT の形の文字列を含む）が出る件数を 0 にする（SECR-23・SECR-24・SECR-26・SECR-27・AAUD-30）。
本体が他へ渡すデータに秘密値を入れない範囲が本体の規則で、走査・バックアップの実行は組込み先（SECR-23・SECR-24）。

- ログ・誤りの応答・監査の記録・DB のダンプ・バックアップ・結果のファイル・stub の記録・console のコーパス（SECR-23・SECR-24・SECR-26・SECR-27・AAUD-30）
- 前段のリバースプロキシのアクセスログ・URL のクエリ・転送先のログ・エラーページ（SECR-25。移管済みで、本体の規則から外れた。
  本体は URL のクエリに秘密値を載せる設計を作らない〔`POST`・ヘッダ・一度だけの短期限の経路を使う〕）

走査は生・base64・base64url・16 進の形でも一致を探す（AAUD-30）。

次は spec の ID が無い補足（守る規則として扱う）。

- 誤り型のメッセージ・`panic!`・`expect()` のメッセージ・構造化ログのフィールドにも出さない（ログの出す口は `tracing`、計測は `metrics`。本体が持つのは出す口だけで、受ける側は組込み先。試験用の `tracing-subscriber` は `SECR-23` の試験のためだけに dev-dependencies へ置く。`D-2026-11-20-5`・`D-2026-11-20-8`）。
- 新しい出力先を足したら走査の対象に加える。
- Git・サンプル・試験の記録・フィクスチャへの混入防止は `./security.md`（05-tasks.md の方針）に従う。試験は実行時に
  生成した値を使い、コミットしない。

2026-12-14 の追記（利用者の決定。会話での回答「例外を承認する」。この決定はspec の `D-2026-12-14-1`（Fandhe-AI/fandhe-auth-spec #171。2026-12-14 の利用者の回答の記録）の (3)(a) に記録された。上の文は記録した時点のもので、書き換えない）:
RFC 9449 の既知解の試験（PR #6737、TASK-428）の試験ファイルに、RFC 9449 の図 13 に載る公開の例の値（アクセストークンの例・jkt・証明の JWT）を置くことを、
上の「試験は実行時に生成した値を使う」の例外として認める。本物の資格情報ではない。値はここに書かず、RFC と図の番号で引く。

- 理由: 署名した DPoP 証明の `ath` がこの値に結び付いているため、実行時に生成すると既知解の試験として成り立たない。
- 範囲: RFC 9449 の図 13 の公開の例の値を、TASK-428 の既知解の試験に置く場合に限る（ほかの RFC の例は、利用者が改めて決めるまで含まない）。本番のコード・ほかの試験の値には広げず、実行時生成の要求は変えない。
- 人が確認したという記録ではなく、利用者の決定の記録である。
- 期限と見直しの契機: 期限は置かず、この既知解の試験が存在する間の恒久の例外とする。RFC 9449 の改訂で図 13 が変わるとき、TASK-428 の試験を変えるとき、ほかの RFC の例の値を足すときは、改めて利用者に伺う（足すのは利用者の決定の後）。

2026-12-14 の追記（2 回目。利用者の決定。spec の `D-2026-12-14-1`（Fandhe-AI/fandhe-auth-spec #171。2026-12-14 の利用者の回答の記録）の (3)(b) に記録された。上の文は記録した時点のもので、書き換えない）:
上の例外の範囲を、RFC 9449 の図 2 の公開の例の値（DPoP 証明）にも広げる。利用者が選んだ選択肢の説明文は「例外の範囲は、この試験ファイルの RFC の値に限ります」で、
図 2 の値も同じ試験ファイル（TASK-428 の既知解の試験）に置く RFC 9449 の公開の例である。上の範囲を図 13 に絞ったのは記録者の判断で、利用者の決定ではなかった。
値はここに書かず、RFC と図の番号で引く。

- 理由: 図 2 の DPoP 証明は署名済みの公開の例で、RFC の値と一致するかを見る既知解の試験にするには固定値で置くしかない（実行時に生成すると既知解にならない。図 13 と同じ理由）。本物の資格情報ではない。
- 1 回目との関係: 1 回目の範囲の差し替えではなく追記で、図 13 の範囲は変わらない。1 回目の「ほかの RFC の例は含まない」は変えない（図 2 は同じ RFC 9449 の例）。利用者の承認の所在は、spec の `D-2026-12-14-1` の (3)(a)（2026-12-14 に選ばれた選択肢「例外を承認する」の説明文）。
- 範囲: RFC 9449 の図 2 と図 13 の公開の例の値を、TASK-428 の既知解の試験に置く場合に限る。ほかの RFC・ほかの試験ファイル・本番のコードには広げず、実行時生成の要求は変えない。
- 利用者の決定: 根拠は `D-2026-12-14-1` の (3)(a)(b)（範囲は同決定の (4)(a)）。2026-12-14 に、図 2 の値を含めるかを伺い、利用者が「含める」と答えた（人が確認したという記録ではなく、利用者の決定の記録である）。
- 期限: 日付の期限は置かない。利用者は図 2・図 13 の例外に日付の期限を指定しておらず（`D-2026-12-14-1` の (3)(a)(b)）、記録者もそれを足さない（足せば利用者の決定を作ることになる）。例外は TASK-428 の既知解の試験ファイルの RFC 9449 の値に限るので、その試験ファイルが無くなれば例外も働かない（対象の範囲が期限の代わり）。見直しの契機は上の 1 回目と同じ（図 2・図 13 が RFC の改訂で変わるとき、TASK-428 の試験を変えるとき、ほかの RFC の例の値を足すときは、改めて利用者に伺う）。日付の期限を置くかは、利用者が望んだときに決める。

## 関連 rule

- crate 構成・誤り応答: `./coding-rust.md`
- DB の列と SQL: `./db-layer.md`
- Git・PR・Issue への秘密情報の混入防止: `./security.md`
- 境界（本体と組込み先の分担）: `./library-boundary.md`
