# 秘密値を持つ型の一覧（招待の発行）

招待の値の型と発行の行（SECR-10・SECR-29。発行の試験専用の入れ物を含む）。`type-list.md` が 30 KB を超えないように分けた（`.claude/rules/context-budget.md`）。`PresentedInvitation`・`PresentedReinvitation`・`RegistrationBinding` の行は `type-list.md` から原文のまま移した。

- `fandhe-auth-core` の `InvitationIssuance`（`crates/core/src/db_contract/invitation.rs`。公開。`ActingSessionCondition` と `PresentedInvitation` を欄に持つ。`Debug` は固定の文字列。TASK-245 1/8・SECR-10・SECR-29・SECR-30）
- `fandhe-auth-core` の `IssuedInvitation`（`crates/core/src/invitation_issue.rs`。crate 内。招待の平文を `SecretString` で持ち、所有権を消費して 1 回だけ取り出す。`Debug` は固定の文字列。TASK-245 2/8・SECR-10・SECR-29・SECR-30）
- `fandhe-auth-core` の `StoreIssue`（同ファイル。非公開。成功した平文の受け渡し先として `IssuedInvitation` の欄への参照を持つ。`Debug` は実装しない。SECR-10・SECR-29・SECR-33）
- `crates/core/src/invitation_issue/store_tests.rs` の `IssueStore`（試験専用の模擬の保存先。受けた `InvitationIssuance` を持つ。非公開で `Debug` は実装しない。SECR-10・SECR-29・SECR-32）
- `fandhe-auth-core` の `PresentedInvitation`・`InvitationRedemption`（`crates/core/src/db_contract/invitation.rs`。公開。招待の値を `SecretString` で持ち、`Debug` は固定の文字列。TASK-592・SECR-10・SECR-29・SECR-30。追記（TASK-620 2/4）: `InvitationRedemption` は `RegistrationBinding`（秘密値）も欄に持つ。`Debug` は固定の文字列のまま）
- `fandhe-auth-core` の `PresentedReinvitation`・`ReinvitationRedemption`（`crates/core/src/db_contract/invitation.rs`。公開。再招待の値を `SecretString` で持ち、`Debug` は固定の文字列。TASK-610・SECR-10・SECR-29・SECR-30）
- `fandhe-auth-core` の `RegistrationBinding`・`RegistrationAttempt`・`RegistrationReplay`（`crates/core/src/db_contract/invitation.rs`。公開。結び付けの値と招待を `SecretString` で持ち、`Debug` は固定の文字列。TASK-610 4/8・SECR-10・SECR-29・SECR-30）
- `fandhe-auth-core` の `VerifiedInvitation`（`crates/core/src/invitation.rs`。公開。検証した `PresentedInvitation` を欄に持つ。`Debug` は固定の文字列で、`invitation/tests/verify_tests.rs` で値が出ないことを確かめる。#7982・SECR-10・SECR-29・SECR-30）
- `fandhe-auth-core` の `ReinviteIssueRequest`・`ActingReinvite`（`crates/core/src/reinvite_issue.rs`。crate 内。前者は `PresentedSession` への参照と再招待の本文（注記の ID を含む）、後者は `ActingSessionCondition` と注記を欄に持つ。`Debug` は実装しない。TASK-263 1/10・SECR-10・SECR-29）
- `fandhe-auth-core` の `ReinvitationIssuance`（`crates/core/src/db_contract/invitation.rs`。公開。`ActingSessionCondition` と `PresentedReinvitation` を欄に持つ。`Debug` は固定の文字列。#8333・SECR-10・SECR-29・SECR-30）
- `fandhe-auth-core` の `IssuedReinvitation`・`StoreReinvite`（`crates/core/src/reinvite_issue.rs`。crate 内。前者は再招待の平文を `SecretString` で持ち、所有権を消費して 1 回だけ取り出す。`Debug` は固定の文字列。後者は受け渡し先への参照を持ち、`Debug` は実装しない。#8333・SECR-10・SECR-29・SECR-33）
- `crates/core/src/reinvite_issue/tests/store_tests.rs` の `IssueStore`（試験専用の模擬の保存先。受けた `ReinvitationIssuance` を持つ。非公開で `Debug` は実装しない。#8333・SECR-10・SECR-29・SECR-32）
