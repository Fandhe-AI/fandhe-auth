# 秘密値を持つ型の一覧: client の認可要求の保存の値（`D-2026-12-30-2` の (3)(a)）

`./type-list.md` に足すと 30 KB を超えうるので分けた（SECR-10・SECR-29・SECR-30）。秘密値扱いは暫定で、一覧に含めるかは人の判断待ち（ACPT-7）。

- `fandhe-auth-client` の `SealedPending`（`crates/client/src/authorization_start/pending_store/sealed.rs`。crate 内。保存の口に渡す暗号文を `SecretString` で持つ。取り出しは `as_secret` で型を返し、値は `expose` だけ。`Debug` は固定の文字列で、`Display`・`PartialEq` は実装しない。`Clone` は持つ）
- 同じファイルの `PendingContext`（暗号の関連データ。用途の語・発行者・`client_id`・保存の鍵を `SecretString` で持つ。`Debug` は固定の文字列で、`Display`・`Clone`・`PartialEq` は実装しない）
- `./type-list.md` の `PendingKey`・`CallbackGuard`・`PeekOutcome`・`ConsumeOutcome` と `BrowserBindingValue` の行との違い: `CallbackGuard` と `BrowserBindingValue` は `Clone` を持たなくなった。`PeekOutcome`・`ConsumeOutcome` が持つのは `SealedPending` だけになった。`BrowserBindingValue` の取り出しに、暗号の口へ渡す平文を作る `expose` が加わった。
- 2026-12-30 の追記（#8097。上の文は記録した時点のもので、書き換えない）: `SealedPending`・`PendingContext` は `crates/client/src/pending_port.rs` に移し、公開した。`PendingKey`・`PeekOutcome`・`ConsumeOutcome` は、同じファイルの公開の `PendingStartKey`・`PendingPeek`・`PendingConsume` に改めた。どれも `Debug` は固定の文字列で、`Display`・`PartialEq` は実装しない。`Clone` を持つのは `SealedPending` だけ。`PendingStartKey`・`SealedPending`・`PendingContext` の取り出しは `as_secret` で型を返す。
