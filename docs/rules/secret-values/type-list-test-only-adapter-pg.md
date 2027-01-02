# 秘密値を持つ型の一覧（試験専用の入れ物・`fandhe-auth-adapter-pg`）

`fandhe-auth-adapter-pg` の試験専用の入れ物の行（SECR-10・SECR-29）。`type-list-test-only.md` が 30 KB を超えないように分けた（`.claude/rules/context-budget.md`）。ほかの一覧に既にある `fandhe-auth-adapter-pg` の行は移していない。

- `crates/adapter-pg/tests/common/storage_dump.rs` の `IssuedRun`（`recovery_probe`・`invitation_probe` を `SecretString` で持つ試験専用の入れ物。`Debug` は実装しない。TASK-245 1/8・SECR-10・SECR-29・SECR-32）
- `crates/adapter-pg/tests/common/minimal_host_wire.rs` の `Op`（セッション値・保留の鍵・発行の seed を `SecretString` で持つ、子への操作。`Debug` は実装しない。行にするのは送る直前だけ。TASK-716・#7890・#8209・SECR-10・SECR-11・SECR-29）
- `crates/adapter-pg/tests/common/minimal_host_db.rs` の `Value`（試験の 1 回分のセッション値・保留の鍵・発行の seed を `SecretString` で持つ。`Debug` は実装しない。TASK-716・#7890・#8209・SECR-10・SECR-29）
- `crates/adapter-pg/tests/common/minimal_host_db.rs` の `Db`（接続情報〔`DatabaseEndpoint`〕と親の `PgPool` を持つ試験の入れ物。`Debug` は実装しない。TASK-716・#7890・#8209・SECR-10・SECR-29）
- `crates/adapter-pg/tests/auth_code_lineage_pg.rs` の `Seeded`（コードの値を `AuthCodeValue`、セッション ID を `SessionId` で持つ試験専用の入れ物。非公開で `Debug` は実装しない。値は実行時に作る。TASK-594・SECR-10・SECR-29）
- `crates/adapter-pg/tests/recovery_start_concurrent_pg.rs` の `Seeded`（実行時に作った復旧コードの秘密部を `SecretString` で持つ試験の非公開の型。`expose` は提示の形を作る直前だけ。`Debug` は実装しない。TASK-256 4/6・SECR-10・SECR-29・SECR-32）
- `crates/adapter-pg/tests/recovery_code_session_race_pg.rs` の `Prepared`（実行時に作ったセッション値を `PresentedSession` で 2 件と、`SessionId` を持つ試験の非公開の型。`Debug` は実装しない。TASK-236・#8065・SECR-10・SECR-29・SECR-32）
- `crates/adapter-pg/tests/ledger_multiprocess_pg.rs` の `Parent`（接続情報〔`DatabaseEndpoint`・`PgConnectOptions`〕と親の `PgPool` を持つ試験の入れ物。`Debug` は実装しない。TASK-617 2/8・#1548・SECR-10・SECR-29）
- `crates/adapter-pg/tests/ledger_first_pg.rs` の `Env`（台帳の接続の設定（`PgConnectOptions`。DB のパスワードを含む）と接続プールを持つ試験の非公開の入れ物。`Debug` は実装しない。TASK-617・#8163・SECR-10・SECR-29）
- `crates/adapter-pg/tests/refresh_idle_pg.rs` の `Refresh`（試験の非公開の型。実行時に作る refresh の値を `SecretString` で持つ。`Debug` は実装しない。TASK-224 4/8・SECR-10・SECR-29・SECR-32）
- `fandhe-auth-adapter-pg` の `Prepared`（`crates/adapter-pg/tests/issuance_transfer_await_pg.rs`。試験の非公開の型。実行時に作る認可コード・refresh の値を `SecretString` で持ち、`expose` は入力の組み立ての直前だけ。`Debug` は実装しない。`Env` はこれを列で持つ。TASK-483 2/6・SECR-10・SECR-29・SECR-32。試験専用の入れ物）
- `crates/adapter-pg/src/principal_state.rs` の `Transition`（非公開。`ActingSessionCondition` を借りる。`Debug` は実装しない。TASK-266・#1872・SECR-10・SECR-29）
- `crates/adapter-pg/tests/principal_state_race_pg.rs` の `Scenario`（接続の設定〔`PgConnectOptions`。DB のパスワードを含む〕と、操作者の通常のセッション〔`AuthenticatedSession`〕を持つ試験の非公開の入れ物。`Debug` は実装しない。TASK-266・#8385・SECR-10・SECR-29）
- `crates/adapter-pg/tests/principal_state_entry_pg.rs` の `Env`（実行時に作ったセッションの提示の値と、その ID を `SecretString` で持つ試験の非公開の入れ物。値は子のプロセスへ渡さない。`Debug` は実装しない。TASK-266・#8385・SECR-10・SECR-29）
- `crates/adapter-pg/tests/common/transfer_stop_run.rs` の `Env`（業務の DB と保存先の接続情報〔`DatabaseEndpoint`〕・接続プール・バックアップと復元の口を持つ試験の入れ物。`Debug` は実装しない。TASK-483 4/6・5/6・#1968・#1969・SECR-10・SECR-29）
- `crates/adapter-pg/tests/common/transfer_store.rs` の `PgSink`（保存先の接続プールを持つ試験の入れ物。`Debug` は実装しない。TASK-483 4/6・#1968・SECR-10・SECR-29）
