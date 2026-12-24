# 秘密値を持つ型の一覧（試験専用の入れ物・`fandhe-auth-plugin-oidc`）

`fandhe-auth-plugin-oidc` の試験専用の入れ物の行（SECR-10・SECR-29）。`type-list-test-only.md` が 30 KB を超えないように分けた（`.claude/rules/context-budget.md`）。`fandhe-auth-plugin-oidc` の試験専用の入れ物を足すときはここへ 1 行足す。

- `crates/plugin-oidc/tests/token_exchange.rs` の `Sent`（偽の外向き通信の口が受けた要求。ヘッダの値（認証ヘッダを含む）と本文（認可コード・`code_verifier`・client secret）を `SecretString` で持つ。`Debug` は実装しない。TASK-739・SECR-10・SECR-29・SECR-30・SECR-33。試験専用の入れ物）
- `crates/plugin-oidc/tests/token_exchange.rs` の `Fake`（偽の外向き通信の口。受けた要求を `Sent` で、返す応答の本文（アクセストークン・refresh トークン・ID トークン）を `SecretString` で持つ。`Debug` は実装しない。TASK-739・SECR-10・SECR-29・SECR-33。試験専用の入れ物）
- `crates/plugin-oidc/tests/token_exchange.rs` の `Case`（1 回の交換の入力。client secret・認可コード・`code_verifier` を `SecretString` で持つ。`Debug` は実装しない。TASK-739・SECR-10・SECR-29・SECR-30・SECR-33。試験専用の入れ物）
- `crates/plugin-oidc/src/id_token_verify/tests.rs` の `Reply`（交換の応答を返す偽の口。アクセストークンと ID トークンを含む本文を `SecretString` で持つ。関数内の非公開の型で、`Debug` は実装しない。TASK-739・SECR-10・SECR-29・SECR-33。試験専用の入れ物）
