# 秘密値を持つ型の一覧（試験専用の入れ物・`fandhe-auth-adapter-pg`）

`fandhe-auth-adapter-pg` の試験専用の入れ物の行（SECR-10・SECR-29）。`type-list-test-only.md` が 30 KB を超えないように分けた（`.claude/rules/context-budget.md`）。ほかの一覧に既にある `fandhe-auth-adapter-pg` の行は移していない。

- `crates/adapter-pg/tests/common/storage_dump.rs` の `IssuedRun`（`recovery_probe`・`invitation_probe` を `SecretString` で持つ試験専用の入れ物。`Debug` は実装しない。TASK-245 1/8・SECR-10・SECR-29・SECR-32）
