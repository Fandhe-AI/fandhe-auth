# 秘密値を持つ型の一覧（認可要求の URL の照合）

索引は `./type-list.md`。型を足す変更はここへ 1 行足す（SECR-10・SECR-29）。

- `fandhe-auth-core` の `VerifiedAuthorizationUrl`（`crates/core/src/external_login/authorization_url.rs`。crate 内。照合を通った認可要求の URL を `SecretString` で持ち、秘密値の型のまま取り出す。`Debug` は固定の文字列）、復号した写しを `SecretString` で持つ `Component`（同ファイルの非公開の型。`Debug` を実装しない）、`StateToken`・`IssuedNonce` を借りる `ExpectedAuthorizationRequest`（`Debug` を実装しない）（TASK-739・#7788・SECR-10・SECR-29）
