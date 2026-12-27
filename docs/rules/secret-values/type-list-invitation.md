# 秘密値を持つ型の一覧（招待の発行）

招待の発行の型の行（SECR-10・SECR-29）。`type-list.md` が 30 KB を超えないように分けた（`.claude/rules/context-budget.md`）。招待のほかの型の行は `type-list.md` から移していない。

- `fandhe-auth-core` の `InvitationIssuance`（`crates/core/src/db_contract/invitation.rs`。公開。`ActingSessionCondition` と `PresentedInvitation` を欄に持つ。`Debug` は固定の文字列。TASK-245 1/8・SECR-10・SECR-29・SECR-30）
- `fandhe-auth-core` の `VerifiedInvitation`（`crates/core/src/invitation.rs`。公開。検証した `PresentedInvitation` を欄に持つ。`Debug` は固定の文字列で、`invitation/tests/verify_tests.rs` で値が出ないことを確かめる。#7982・SECR-10・SECR-29・SECR-30）
