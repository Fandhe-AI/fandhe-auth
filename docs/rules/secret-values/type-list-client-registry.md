# 秘密値を持つ型の一覧の暫定の記録（登録とその認証）

`./type-list.md` を 30 KB 以内に保つため分けた。先の 2 行は原文のまま移した。型を足す変更はここへ 1 行足す（SECR-10・SECR-29）。

- `fandhe-auth-core` の `ClientRegistration`（`crates/core/src/client_registry.rs`。crate 内。`client_secret_hash` に `SecretString` を持つ。SECR-10・SECR-29）
- `fandhe-auth-core` の `RegistrationValue`・`RegistrationEntry`・`LoadedRegistrations`（`crates/core/src/client_registry/load.rs`。公開。読み出しは件数だけ。`RegistrationValue::Secret` が `client_secret_hash` を `SecretString` で運ぶ。`RegistrationValue`・`RegistrationEntry` の `Debug` は値を出さない固定の文字列、`LoadedRegistrations` の `Debug` は登録件数 `len` だけを出し、`Display`・`Serialize`・`PartialEq` は実装しない。TASK-296 2/8・SECR-10・SECR-29・SECR-30）
- `fandhe-auth-core` の `AuthenticatedClient`（`crates/core/src/client_registry/client_secret_auth.rs`。crate 内。秘密値の欄は持たず、ハッシュを持つ `ClientRegistration` を借用する。`Debug` は固定の文字列。TASK-305 2/6・SECR-10・SECR-29・SECR-30）
- `fandhe-auth-core` の `client_secret_auth/tests.rs` の `ClientSubject`（試験専用。`LoadedRegistrations` を持つ。`Debug` は実装しない。TASK-305 2/6・SECR-10・SECR-29）
