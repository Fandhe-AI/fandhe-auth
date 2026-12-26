# 秘密値を持つ型の一覧（試験専用の入れ物・登録の完了の DB の試験）

登録の完了を参照実装の DB につなぐ試験の、試験専用の入れ物の行（SECR-10・SECR-29）。`type-list-test-only.md` が 30 KB を超えないように分けた（`.claude/rules/context-budget.md`）。この試験の入れ物を足すときはここへ 1 行足す。

- `crates/core/src/invitation/tests/finish_bridge_tests.rs` の `Attempt`・`Verifier`・`Bridge`（`Attempt` は開始の値と state の本体を `SecretString` で持つ。`Verifier` は本体を借りる。`Bridge` は応答の行を `SecretString` で運ぶ受け口を持つ）。非公開で `Debug` は実装しない。#7970・SECR-10・SECR-29・SECR-32。試験専用の入れ物
- `crates/adapter-pg/tests/registration_finish_pg.rs` の `ChildProcess`（子からの行を `SecretString` で受ける）。非公開で `Debug` は実装しない。#7970・SECR-10・SECR-29・SECR-32。試験専用の入れ物
