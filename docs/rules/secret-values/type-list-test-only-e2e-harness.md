# 秘密値を持つ型の一覧（試験専用の入れ物: e2e-harness）

`./type-list-test-only.md` が 30 KB に近いため分けた（`.claude/rules/context-budget.md`）。

- `fandhe-auth-e2e-harness` の `Phase` と、それを持つ `Ledger`（`crates/e2e-harness/tests/support/invite_finish.rs`。模擬の台帳。出した state と期待する challenge を `SecretString` で持ち、`expose` は照合だけ。`Debug` は実装しない。TASK-247 7/8・SECR-10・SECR-29・SECR-30。試験専用の入れ物）
- `fandhe-auth-e2e-harness` の `Reply`（`crates/e2e-harness/tests/invite_finish_host.rs`。非公開。options の応答（state・challenge を含む）の本文を `SecretString` で持ち、`expose` は解析と照合だけ。`Debug` は実装しない。TASK-247 7/8・SECR-10・SECR-29・SECR-30・SECR-33。試験専用の入れ物）
- `fandhe-auth-e2e-harness` の `Pending`・`Resp` と、`Pending` を持つ `Shared`・`SameSiteHost`（`crates/e2e-harness/tests/support/same_site_host.rs`。`SameSiteHost` のほかは非公開。`Pending` は試験用の `state` と Cookie の値を `SecretString` で持ち、`Resp` はそれらを含むヘッダの行を `SecretString` で持つ。`expose` は比較と送信の直前だけで、`Debug` は実装しない。TASK-538・SECR-10・SECR-29・SECR-30・SECR-33。試験専用の入れ物）
- `fandhe-auth-e2e-harness` の `Entry` と、それを持つ `Table`・`Shared`・`TwoTabsHost`（`crates/e2e-harness/tests/support/two_tabs_host.rs`。`TwoTabsHost` のほかは非公開。`Entry` は試験用の Cookie の値を `SecretString` で持つ。`expose` は比較と送信の直前だけで、`Debug` は実装しない。TASK-538・SECR-10・SECR-29・SECR-30・SECR-33。試験専用の入れ物）
- `fandhe-auth-e2e-harness` の `Started`（`crates/e2e-harness/tests/two_tabs_host.rs`。非公開。Cookie の `name=value` を `SecretString` で持つ。続行と戻りの path は開始の番号だけで秘密値を含まない。`expose` は送信と照合だけで、`Debug` は実装しない。TASK-538・SECR-10・SECR-29・SECR-30・SECR-33。試験専用の入れ物）
- `fandhe-auth-e2e-harness` の `Issued` と、それを持つ `Table`・`Responder`・`LoopbackCookieHost`（`crates/e2e-harness/tests/support/loopback_cookie_host.rs`。`Responder`・`LoopbackCookieHost` のほかは非公開。`Issued` は試験用の Cookie の値を `SecretString` で持つ。`expose` は比較と送信の直前だけで、`Debug` は実装しない。TASK-538・SECR-10・SECR-29・SECR-30・SECR-33。試験専用の入れ物）
- `fandhe-auth-e2e-harness` の `SessionId`（`crates/e2e-harness/src/webdriver.rs`。非公開。`SecretString` を持つ）と、それを持つ `WebDriverSession`（SECR-10・SECR-29。試験専用の入れ物）
