# 秘密値を持つ型の一覧（試験専用の入れ物・復旧の開始の入口）

`crates/core/src/recovery_code_redeem/tests/entry_tests.rs` の行（SECR-10・SECR-29）。`type-list-test-only.md` が 30 KB を超えないように分けた（`.claude/rules/context-budget.md`）。

- `EntryStore`・`World`（`EntryStore` は秘密部を持つ `RedeemModelStore` を入れ、`World` はそれと平文の復旧コードを `SecretString` で持つ。非公開で `Debug` は実装しない。TASK-257 1/10・SECR-10・SECR-29・SECR-32）
