# 秘密値を持つ型の一覧（試験専用の入れ物・`fandhe-auth-core` の認証セッションの値の試験）

`fandhe-auth-core` の認証セッションの値の試験の模擬と、ログアウトの試験の入れ物の行（SECR-10・SECR-29）。`type-list-test-only.md` が 30 KB を超えないように分けた（`.claude/rules/context-budget.md`）。`crates/core/src/session_value/completion_tests.rs` の模擬の行は原文のまま移して追記した。

- `crates/core/src/session_value/completion_tests.rs` の `Row`・`Model`・`Unsupported`（`Row` は値のハッシュの 16 進を `SessionId` で持ち、`Model` は `Row` を、`Unsupported` は `Model` を入れる。平文の値は持たない。試験専用の模擬。`Model` は crate 内の試験から使え、`Unsupported` は `session_value` 内の試験から使え、`Row` は非公開。`Row` は認証時刻とスコープの欄も持つ。復旧の開始と完了の模擬も持ち、復旧コードは保持しない。復旧の値の拒否の試験と固定化の試験も使う。`Model` は再認証の時刻の記録も模擬し、復旧セッションと再認証の試験が使う。`Debug` は実装しない。TASK-218 1/6・2/6・3/6・4/6・6/6・SECR-10・SECR-29・SECR-32。TASK-230 3/8 の追加: `Model` は通知つきの失効も模擬し（`end_session`・`revoke_error`・`revokes_whole_principal`。`RevocationStore` の実装は `crates/core/src/session_logout/old_value_tests.rs` に置く）、`session_logout` の試験からも使う）
- `crates/core/src/session_logout/old_value_tests.rs` の `Sessions`（実行時に作ったセッション値の平文 3 件を `SecretString` で `current`・`other`・`stranger` に持つ試験専用の入れ物。非公開で `Debug` は実装しない。TASK-230 3/8・SECR-10・SECR-29・SECR-32）
