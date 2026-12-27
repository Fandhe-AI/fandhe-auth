# 秘密値を持つ型の一覧（招待の発行）

招待の発行の型の行（SECR-10・SECR-29）。`type-list.md` が 30 KB を超えないように分けた（`.claude/rules/context-budget.md`）。招待のほかの型の行は `type-list.md` から移していない。

- `fandhe-auth-core` の `InvitationIssuance`（`crates/core/src/db_contract/invitation.rs`。公開。`ActingSessionCondition` と `PresentedInvitation` を欄に持つ。`Debug` は固定の文字列。TASK-245 1/8・SECR-10・SECR-29・SECR-30）
- `fandhe-auth-core` の `IssuedInvitation`（`crates/core/src/invitation_issue.rs`。crate 内。招待の平文を `SecretString` で持ち、所有権を消費して 1 回だけ取り出す。`Debug` は固定の文字列。TASK-245 2/8・SECR-10・SECR-29・SECR-30）
- `fandhe-auth-core` の `StoreIssue`（同ファイル。非公開。成功した平文の受け渡し先として `IssuedInvitation` の欄への参照を持つ。`Debug` は実装しない。SECR-10・SECR-29・SECR-33）
- `crates/core/src/invitation_issue/store_tests.rs` の `IssueStore`（試験専用の模擬の保存先。受けた `InvitationIssuance` を持つ。非公開で `Debug` は実装しない。SECR-10・SECR-29・SECR-32）
