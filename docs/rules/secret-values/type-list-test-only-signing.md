# 秘密値を持つ型の一覧（試験専用の入れ物。署名鍵の管理）

`./type-list-test-only.md` が 30 KB を超えないように分けた（`.claude/rules/context-budget.md`）。署名鍵の管理の試験専用の入れ物を足すときはここへ 1 行足す。

- `fandhe-auth-core` の `TestKeyVault`・`CountingRs256`（`crates/core/src/signing_key_management/test_support.rs`。試験専用の `pub(crate)` の型。`TestKeyVault` は実行時に作る署名鍵の口と参照の対を持つ代替の保管、`CountingRs256` は `AwsLcRs256` を包んで呼び出しを数える。`Debug` は実装しない。TASK-348 2/8・SECR-10・SECR-29・SECR-32）
- `fandhe-auth-core` の `Generated`（`crates/core/src/jws_verify/generated_key_tests.rs`。試験 module 内の非公開の型。生成の結果と、参照から引いた署名の口を持つ。`Debug` は実装しない。TASK-348 2/8・SECR-10・SECR-29・SECR-32）
- `fandhe-auth-core` の `Issued`・`Rotation`（`crates/core/src/jws_verify/key_rotation_order_tests.rs`。試験 module 内の非公開の型。`Issued` は実行時に作る鍵で発行したトークンを `SecretString` で持ち、`Rotation` は `TestKeyVault` と保存の口を持つ。`Debug` は実装しない。TASK-348 5/8・SECR-10・SECR-29・SECR-32）
