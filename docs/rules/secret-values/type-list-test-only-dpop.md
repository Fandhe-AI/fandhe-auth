# 秘密値を持つ型の一覧（試験専用の入れ物・DPoP）

DPoP の試験専用の入れ物の行（SECR-10・SECR-29）。`type-list-test-only.md` が 30 KB を超えないように分けた（`.claude/rules/context-budget.md`）。DPoP の試験の入れ物を足すときはここへ 1 行足す。

- `fandhe-auth-core` の `RecordedFailure`（`crates/core/src/dpop/failure_record.rs`。失敗応答の模型。D10 の記録では `DPoP-Nonce` の値を `nonces` に `SecretString` で持つ。`Debug` は実装しない。TASK-429 3/8・SECR-10・SECR-29。試験専用の入れ物）
