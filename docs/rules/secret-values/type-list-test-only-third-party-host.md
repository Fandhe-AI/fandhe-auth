# 秘密値を持つ型の一覧（試験専用の入れ物・`fandhe-auth-third-party-host`）

`fandhe-auth-third-party-host` の試験専用の入れ物の行（SECR-10・SECR-29）。`type-list-test-only.md` が 30 KB を超えないように分けた（`.claude/rules/context-budget.md`）。`fandhe-auth-third-party-host` の試験専用の入れ物を足すときはここへ 1 行足す。

- `fandhe-auth-third-party-host` の `Tables`・`HostStore`（`src/lib.rs`）と `UnderTest`・`IgnoresConsumption`（`tests/contracts.rs`）。`WebauthnState` を持つ。`HostStore` の `Debug` は固定の文字列で、他は実装しない。TASK-718・SECR-10・SECR-29・SECR-32。試験専用の入れ物
- `fandhe-auth-third-party-host` の `HostFlow`（`src/plugin.rs`。公開。`ConnectionSecrets` と流れの試験の値の参照を持ち、`Debug` は固定の文字列）。TASK-718 3/10・SECR-10・SECR-29・SECR-32。試験専用の入れ物
- `fandhe-auth-third-party-host` の `Capture`（`tests/plugin_contract.rs`。試験の非公開の入れ物。送った要求の本文を `SecretString` で持ち、`Debug` は実装しない）。TASK-718 3/10・SECR-10・SECR-29・SECR-30・SECR-32。
- `fandhe-auth-third-party-host` の `HostSecrets`（`tests/port_contract.rs`。試験の非公開の模擬。接続ごとの秘密を `SecretString` で持ち、`Debug` は実装しない）。TASK-718 4/10・SECR-10・SECR-29・SECR-32。
- `fandhe-auth-third-party-host` の `Row`・`Backend`（`tests/session_token_store.rs`。試験の非公開の保存先の役。合成の refresh とアクセストークンを `SecretString` で持ち、`Debug` は実装しない）。TASK-325・SECR-10・SECR-29・SECR-32。
- `fandhe-auth-third-party-host` の `Link`・`Port`（`tests/session_token_store.rs`。試験の非公開の接続の役。`Link` は止めた保存の処理の中に合成の refresh とアクセストークンの `SecretString` を持ち、`Port` は `Link` を持つ。`Debug` は実装しない）。TASK-325・#8240・SECR-10・SECR-29・SECR-32。
- `fandhe-auth-third-party-host` の `Message`・`Row`・`Store`・`Helper`・`Link`・`Shared`・`Port`・`Writing`・`Guard`・`Environment`・`Process`（`tests/session_token_store_processes.rs`。試験の非公開の通信の形と保存先の役。合成の refresh とアクセストークンを `SecretString` で持つか、持つ型を欄に持つ。`Debug` は実装しない）。TASK-325・SECR-10・SECR-29・SECR-32。#8265。
- `crates/third-party-host/tests/port_duties/clients.rs` の `Provider`・`Port`（試験の非公開の模擬。`Provider` は受けた値・値の対応・有効な値を、`Port` はその `Provider` を持つ。値は `SecretString` で持つ。`Debug` は実装しない。`TASK-718`・#8343・SECR-10・SECR-29・SECR-32。試験専用の入れ物）
