# 秘密値を持つ型の一覧（試験専用の入れ物・`fandhe-auth-db-tests`）

`fandhe-auth-db-tests` の試験専用の入れ物の行（SECR-10・SECR-29）。`type-list-test-only.md` が 30 KB を超えないように分けた（`.claude/rules/context-budget.md`）。認証セッションの値の入れ替えの偽の実装の行と、`fandhe-auth-db-tests` の新しい試験専用の入れ物はここへ 1 行足す。

- `crates/db-tests/tests/session_renewal_fake.rs` の `Row`・`Fake`（`Row` は値の代わりの印〔試験用のハッシュ〕と本人を持ち、値は持たない。`Fake` は `Row` を持つ模擬の保存先。非公開で `Debug` は実装しない。TASK-219 2/8・SECR-10・SECR-29・SECR-32。試験専用の入れ物）
- `crates/db-tests/tests/session_renewal_tokens_fake.rs` の `Session`・`Owner`・`Lineage`・`Code`・`State`・`Fake`（`Session` は値の代わりの印〔試験用の摘要〕と本人を持ち、`Owner`・`Code` は値の摘要から導いた ID を `SessionId`〔秘密値の型〕で持つ。`Lineage` は `Owner` を持ち、`State` は `Session`・`Lineage`・`Code` を、`Fake` は `State` を持つ模擬の保存先。値そのものは持たない。非公開で `Debug` は実装しない。TASK-219 3/8・SECR-10・SECR-29・SECR-32。試験専用の入れ物）
- `crates/db-tests/tests/session_renewal_notice_fake.rs` の `Row`・`State`・`Fake`（`Row` は値の代わりの印〔試験用のハッシュ〕・本人・系譜 ID・時刻を持ち、値は持たない。`State` は `Row` と記録の種別・時刻を、`Fake` は `State` を持つ模擬の保存先。非公開で `Debug` は実装しない。TASK-219 4/8・7/8・SECR-10・SECR-29・SECR-32。試験専用の入れ物）
- `crates/db-tests/tests/session_renewal_record_fake.rs` の `Row`・`State`・`Fake`（`Row` は値の代わりの印〔試験用のハッシュ〕と本人を持ち、値は持たない。`State` は `Row` を、`Fake` は `State` を持つ模擬の保存先。非公開で `Debug` は実装しない。TASK-219 5/8・SECR-10・SECR-29・SECR-32。試験専用の入れ物）
- `crates/db-tests/tests/session_write_record_fake.rs` の `Row`・`State`・`Fake`（`Row` は値の代わりの印〔試験用のハッシュ〕と本人を持ち、値は持たない。`State` は `Row` を、`Fake` は `State` を持つ模擬の保存先。非公開で `Debug` は実装しない。TASK-718・SECR-10・SECR-29・SECR-32）
- `crates/db-tests/src/contract/session/renew_tabs.rs` の `TabAttempt`・`TabRace`（公開。`TabAttempt` は入れ替え先の値、`TabRace` は旧い値を `PresentedSession` で持ち、`TabRace` は `TabAttempt` を 2 件持つ。欄は private で、`Debug` は固定の文字列の手書き。値は実行時に作る。TASK-221 1/4・SECR-10・SECR-29・SECR-30。試験専用の入れ物）と `Prepared`（非公開。旧い値 1 件と入れ替え先の値 2 件を `PresentedSession` で持ち、`Debug` は実装しない。TASK-221 2/4・SECR-10・SECR-29・SECR-32。試験専用の入れ物）
- `crates/db-tests/tests/session_renewal_tabs_fake.rs` の `Row`・`Arrival`・`Fake`（`Row` は値の代わりの印〔試験用のハッシュ。2/4 で足した 2 つ目の有効な値の印と入れ替え済みの印を含む〕と本人・行の印・系譜 ID・時刻を持ち、`Arrival` は印と時刻だけを持ち、どちらも値は持たない。`Fake` は両方を持つ模擬の保存先。非公開で `Debug` は実装しない。TASK-221 1/4・2/4・SECR-10・SECR-29・SECR-32。試験専用の入れ物）
- `crates/db-tests/tests/session_list_fake.rs` の `Row`・`Fake`（`Row` は値の代わりの印〔試験用のハッシュ〕と本人を持ち、値は持たない。`Fake` は `Row` を持つ模擬の保存先。非公開で `Debug` は実装しない。TASK-231 1/8・SECR-10・SECR-29・SECR-32。試験専用の入れ物）
- `crates/db-tests/src/contract/session/list.rs` の `Ids`（非公開。`SecretString` を包む `SessionId` を 5 件持つ試験専用の入れ物。`Debug` は実装しない。TASK-231 1/8・SECR-10・SECR-29・SECR-32）
- `crates/db-tests/src/contract/token/session_revoked_tokens.rs` の `Issued`（非公開。`SecretString` を包む `SessionId`・`NewAuthCode` と、refresh の値を `SecretString` で持つ `Refresh` を持つ試験専用の入れ物。`Debug` は実装しない。値は実行時に作る。TASK-232 1/4・SECR-10・SECR-29・SECR-32）
- `crates/db-tests/src/contract/session/own_revoke.rs` の `Login`（非公開。`PresentedSession` と `SessionId`（どちらも `SecretString` を包む）を持つ試験専用の入れ物。`Debug` は実装しない。TASK-231 5/8・SECR-10・SECR-29・SECR-32）
- `crates/db-tests/tests/session_own_revoke_fake.rs` の `Row`・`Fake`（`Row` は値の代わりの印〔試験用のハッシュ〕と、識別子を `SecretString` で持つ。`Fake` は `Row` を持つ模擬の保存先。非公開で `Debug` は実装しない。TASK-231 5/8・SECR-10・SECR-29・SECR-32）
- `crates/db-tests/src/contract/invitation/replay.rs` の `ReplayRegistration`（非公開。招待の値と結び付けの値を `SecretString` で持つ試験専用の入れ物。`Debug` は実装しない。値は実行時に作る。TASK-718・SECR-10・SECR-29・SECR-32）
- `crates/db-tests/tests/invitation_replay_fake.rs` の `Invitation`・`Attempt`・`Tables`・`Fake`（`Invitation` は招待の値を、`Attempt` は招待と結び付けの値を `SecretString` で持つ。`Tables` は両方を、`Fake` は `Tables` を持つ模擬の保存先。非公開で `Debug` は実装しない。TASK-718・SECR-10・SECR-29・SECR-32。試験専用の入れ物）
