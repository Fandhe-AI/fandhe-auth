# 秘密値を持つ型の一覧（試験専用の入れ物・本人の停止と再開）

本人の停止と再開の試験専用の入れ物の行（SECR-10・SECR-29）。`type-list-test-only.md` が 30 KB を超えないように分けた（`.claude/rules/context-budget.md`）。

- `crates/core/src/principal_state_change/tests/entry_bridge_tests.rs` の `Bridge`（`fandhe-auth-core` の試験の非公開の型。本物のセッションでない代わりの値を `SecretString` で持つ。`Debug` は実装しない。TASK-266・#8385・SECR-10・SECR-29）
