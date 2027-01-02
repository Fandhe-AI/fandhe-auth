# 秘密値を持つ型の一覧（本人の停止と再開ほか）

`type-list.md` が 30 KB を超えないように分けた（`.claude/rules/context-budget.md`）。

- `fandhe-auth-core` の `PrincipalSuspension`・`PrincipalResumption`（`crates/core/src/db_contract/principal_state.rs`。公開。`ActingSessionCondition` 経由で `SessionId` を持つ。`Debug` は欄の型の固定の文字列を通し、値を出さない。内部の `StateChange` も同じ。TASK-266・SECR-10・SECR-29・SECR-30）
- `fandhe-auth-core` の `PrincipalStateChangeRequest`（`crates/core/src/principal_state_change.rs`。crate 内。提示されたセッションを借用で持ち、`Debug` を実装しない）と `PrincipalStateEffect`（同じファイル。非公開。`ActingSessionCondition` を欄に持ち、`Debug` を実装しない。TASK-266・SECR-10・SECR-29。一覧に含めるかは人の判断待ち〔ACPT-7。#1870〕）
- `fandhe-auth-core` の `CompleteInput`（`crates/core/src/external_login/complete.rs`。crate 内。Plugin の完了の操作へ `ConnectionSecrets`・認可コード（`SecretString`）・`CodeVerifier` を借りて渡す。`Debug` を実装しない。#7788・SECR-10・SECR-29・SECR-30）
- `fandhe-auth-core` の `PrincipalDeletion`（`crates/core/src/db_contract/principal_state.rs`。公開。`PrincipalSuspension` と同じ持ち方と `Debug`。TASK-266・SECR-10・SECR-29・SECR-30）
- `fandhe-auth-core` の `OwnPrincipalDeleteRequest`（`crates/core/src/principal_state_change.rs`。crate 内。提示されたセッションを借用で持ち、`Debug` を実装しない。TASK-266・SECR-10・SECR-29。一覧に含めるかは人の判断待ち〔ACPT-7。#1870〕）
