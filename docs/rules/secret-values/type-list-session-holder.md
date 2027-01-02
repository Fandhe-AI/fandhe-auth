# 秘密値を持つ型の一覧（ログイン状態を欄に持つ型）

`type-list.md` が 30 KB を超えないように分けた（`.claude/rules/context-budget.md`）。`SessionHolder` の行は `type-list.md` から原文のまま移した。

- `fandhe-auth-core` の `SessionHolder`（`crates/core/src/reauth_gate.rs`。crate 内。照会で得た `AuthenticatedSession`（本人と `SessionId`）を持ち、`Debug` は固定の文字列で、`Clone` は無い。`SessionId` は操作中のセッションを残す操作と、書き込みの条件にする操作へ渡すときだけ取り出す。TASK-234 4/6・SECR-10・SECR-29）
- `fandhe-auth-core` の `NewLoginSession`（`crates/core/src/external_login/first_passkey_reissue.rs`。crate 内。`AuthenticatedSession`（本人と `SessionId`）を持ち、`Debug` は固定の文字列で、`Clone` は無い。TASK-759 4/10・#5571・SECR-10・SECR-29・SECR-32）
