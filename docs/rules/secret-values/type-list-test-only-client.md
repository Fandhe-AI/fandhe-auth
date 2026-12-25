# 秘密値を持つ型の一覧（試験専用の入れ物・`fandhe-auth-client`）

`fandhe-auth-client` の試験専用の入れ物の行（SECR-10・SECR-29）。`type-list-test-only.md` が 30 KB を超えないように分けた（`.claude/rules/context-budget.md`）。`fandhe-auth-client` の試験専用の入れ物を足すときはここへ 1 行足す。

- `crates/client/src/thin_verifier/tests/id_token_fakes.rs` の `Val`・`Segments`・`FakeToken`・`Setup`・`Decoder`・`Signature`・`Rig`（`Val` は偽の ID トークンの文字列のクレームを `SecretString` で持ち、`Segments` は `Val` を、`Setup` は `Segments` を持つ。`Decoder` は偽の解析の口で `Segments` を `Rig` と共有して持つ。結線の試験では `nonce`・`at_hash` が入る。組み立てた後の `Rig` は検証部の中の偽の口と共有する `Segments` を持つ。`FakeToken` は実行時に作る偽のトークンとその部分を `SecretString` で持ち、`Setup`・`Decoder`・`Signature`・`Rig` は `FakeToken` を持つ。`Debug` は実装しない。TASK-320 4/8・SECR-10・SECR-29・SECR-30・SECR-32。試験専用の入れ物）
- `crates/client/src/thin_verifier/tests/downstream_negative_run.rs` の `Val`・`Input`・`ExactDecoder`・`Parts`（`Val` は偽のクレームの文字列の値を `SecretString` で持ち、`ExactDecoder` は偽の解析の口で、偽のトークンのヘッダ・ペイロードの部分を `SecretString` で、クレームを `Val` で持つ。`Input` は提示する偽のトークンを `SecretString` で持ち `ExactDecoder` を持つ。`Parts` は `Val` を持つ。値は試験の中で組む合成の値。4 型の `Debug` は手書きで型名と `<redacted>` の固定の文字列だけを出し、試験で完全一致を確かめる。TASK-371 2/8・SECR-10・SECR-13・SECR-29・SECR-30。試験専用の入れ物）
- `crates/client/src/authorization_start/callback/tests/mismatched_callbacks.rs` の `Harness`（`Rig` と開始の口を持つ。秘密値は `Rig` が持つ偽のトークンだけで、自分の欄には持たない。`Debug` は実装しない。TASK-320 6/8・SECR-10・SECR-29・SECR-30。試験専用の入れ物）
