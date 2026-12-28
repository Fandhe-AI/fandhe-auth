# 秘密値を持つ型の一覧（外部ログインの根拠）

`type-list.md` が 30 KB を超えないように分けた（`.claude/rules/context-budget.md`）。

- `fandhe-auth-core` の `ObservedNonce`・`OidcEvidence`・`VerifiedEvidence`（`crates/core/src/external_assertion/verified_evidence.rs`。crate 内）と、それを運ぶ `AuthEvidence`・`ExternalAssertion`（`crates/core/src/external_assertion.rs`。公開）。ID トークンから観測した `nonce` を `SecretString` で持つ。`ObservedNonce`・`OidcEvidence`・`VerifiedEvidence` の `Debug` は固定の文字列で、公開の 2 つの `Debug` は値を出さない。`Display`・`Serialize` は実装しない。`nonce` の `==` は値を比べず、同じ観測値の複製だけを等しいとする（ほかの欄は値で比べる）。`PLG-43`・`PLG-7`・SECR-10・SECR-29。
