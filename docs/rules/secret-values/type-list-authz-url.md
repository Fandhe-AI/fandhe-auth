# 秘密値を持つ型の一覧（認可要求の URL の照合）

索引は `./type-list.md`。型を足す変更はここへ 1 行足す（SECR-10・SECR-29）。

- `fandhe-auth-core` の `VerifiedAuthorizationUrl`（`crates/core/src/external_login/authorization_url.rs`。crate 内。照合を通った認可要求の URL を `SecretString` で持ち、秘密値の型のまま取り出す。`Debug` は固定の文字列）、復号した写しを `SecretString` で持つ `Component`（同ファイルの非公開の型。`Debug` を実装しない）、`StateToken`・`IssuedNonce` を借りる `ExpectedAuthorizationRequest`（`Debug` を実装しない）（TASK-739・#7788・SECR-10・SECR-29）
- `fandhe-auth-core` の `BeginInput`（`crates/core/src/external_login/start.rs`。crate 内。開始の口へ `StateToken`・`IssuedNonce` を借りて渡す。`Debug` を実装しない）、`StartedExternalLogin`（同ファイル。crate 内。`BeginOutcome`（`StateToken`・`IssuedNonce` を持つ）と `VerifiedAuthorizationUrl` を持つ。`Debug` は中の型の固定の表示）（TASK-739・#7788・SECR-10・SECR-29）
- 試験専用: `crates/core/src/external_login/start_url_tests.rs` の `UrlPlugin`（返した URL を `SecretString` の `Vec` で持つ）・`Replay`（最初の URL を `SecretString` で 1 件持つ）・`StartEnv`（`FakeSecretProvider` を持つ）。非公開か `pub(super)` で、`Debug` は実装しない（TASK-739・#7788・SECR-10・SECR-29・SECR-32。試験専用の入れ物）
- 試験専用: `crates/core/src/external_login/complete_tests.rs` の `Env`（認可コードの役と受けた `code_verifier` を `SecretString` で持つ。`pub(super)` で、`Debug` は実装しない。#7788・SECR-10・SECR-29・SECR-32。試験専用の入れ物）
