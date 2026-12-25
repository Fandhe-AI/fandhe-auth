# 秘密値を持つ型の一覧（試験専用の入れ物: e2e-harness）

`./type-list-test-only.md` が 30 KB に近いため分けた（`.claude/rules/context-budget.md`）。

- `fandhe-auth-e2e-harness` の `Phase` と、それを持つ `Ledger`（`crates/e2e-harness/tests/support/invite_finish.rs`。模擬の台帳。出した state と期待する challenge を `SecretString` で持ち、`expose` は照合だけ。`Debug` は実装しない。TASK-247 7/8・SECR-10・SECR-29・SECR-30。試験専用の入れ物）
