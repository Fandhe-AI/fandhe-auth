# 秘密値を持つ型の一覧（試験専用の入れ物・`fandhe-auth-client`）

`fandhe-auth-client` の試験専用の入れ物の行（SECR-10・SECR-29）。`type-list-test-only.md` が 30 KB を超えないように分けた（`.claude/rules/context-budget.md`）。`fandhe-auth-client` の試験専用の入れ物を足すときはここへ 1 行足す。

- `crates/client/src/thin_verifier/tests/id_token_fakes.rs` の `Val`・`Segments`・`FakeToken`・`Setup`・`Decoder`・`Signature`・`Rig`（`Val` は偽の ID トークンの文字列のクレームを `SecretString` で持ち、`Segments` は `Val` を、`Setup` は `Segments` を持つ。`Decoder` は偽の解析の口で `Segments` を持つ。結線の試験では `nonce`・`at_hash` が入る。組み立てた後の `Rig` は検証部の中の偽の口として `Segments` を持つ。`FakeToken` は実行時に作る偽のトークンとその部分を `SecretString` で持ち、`Setup`・`Decoder`・`Signature`・`Rig` は `FakeToken` を持つ。`Debug` は実装しない。TASK-320 4/8・SECR-10・SECR-29・SECR-30・SECR-32。試験専用の入れ物）
