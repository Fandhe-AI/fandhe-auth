# TASK-718 6/10 ストレージ契約の変異の検知の結果（#5236）

一覧は [`t718-mutations.md`](./t718-mutations.md)・[`t718-mutations-fakes.md`](./t718-mutations-fakes.md)・[`t718-mutations-plugin-port.md`](./t718-mutations-plugin-port.md)。この記録は検知の出力だけを持つ。

## 前提

- 2026-12-29 に、`b38a0e6ad` にこの PR の変更を足した作業ツリーで流した（rustc 1.100.0）。
- `M/`・`T/`・`C/` は〔モック〕、`A/` は PostgreSQL 参照実装（Docker）。`LIB-13` の充足・確定でも、組込み先の合格でもない。判定は人が行う（`ACPT-7`）。
- 置き場の略は一覧と同じ（`M/` は `crates/db-tests/tests/mutation/`、`T/` は `crates/db-tests/tests/`、`A/` は `crates/adapter-pg/tests/`、`C/` は `crates/core/src/`）。

## コマンドと終了コード

| コマンド | 終了コード | 合格 / 不合格 / ignore |
| --- | --- | --- |
| `cargo test -p fandhe-auth-db-tests --locked --test mutation -- --nocapture` | 0 | 220 / 0 / 0 |
| `cargo test -p fandhe-auth-db-tests --locked`（`T/` と `src/` の模擬を含む全体） | 0 | 1158 / 0 / 0 |
| `cargo test -p fandhe-auth-core --locked --lib api_key` | 0 | 158 / 0 / 0 |
| `cargo test -p fandhe-auth-core --locked --lib flow_store_contract_tests` | 0 | 3 / 0 / 0 |
| `cargo test -p fandhe-auth-core --locked --lib session_list_display` | 0 | 32 / 0 / 0 |
| `cargo test -p fandhe-auth-adapter-pg --locked --test <下の表の名前> -- --include-ignored` | 全て 0 | 下の表 |

時間: `--test mutation` は、足した試験を除くと 40 秒、全体は 61 秒と 79 秒の回があった。`agent_reuse_audb55` の 5 件だけは 1 秒未満。回ごとのばらつきが大きく、長いのは `outbox_lease_m14`。

## `M/` の変異ごとの出力

出力の形は `mutant=<ID> shape=<形> result=<Detection>`（`--nocapture`）。下は全 90 件で、結果は全て `Detected`。右の欄は不合格になったケース id の全部。
一覧の 82 件は、一覧の「不合格になるべきケース id」が全部この欄に含まれることを機械的に照らした。末尾の 8 件がこの段で足した分（ID は仮称で人の確認待ち）。
`example-` の見本と、`frame_tests.rs` の合成の行は除いた。

| 変異の ID | 不合格になったケース id |
| --- | --- |
| `M23-1` | `ADB-23/rollback`・`ADB-23/success-count` |
| `M3-1` | `ADB-3`・`ADB-3` |
| `M3-2` | `ADB-3`・`ADB-3` |
| `M3-3` | `ADB-3` |
| `M1-1` | `ADB-1` |
| `counter-race/split-update` | `AUDB-45/counter-race` |
| `counter-race/update-touches-state` | `AUDB-45/counter-race` |
| `counter-race/split-consume` | `AUDB-45/counter-race` |
| `M5-1` | `ADB-5`・`ADB-5`・`ADB-5`・`ADB-5` |
| `idlk21-derive-from-count` | `IDLK-25/zero-credentials-stays-enrolled` |
| `idlk21-revert-on-last-revocation` | `IDLK-25/zero-credentials-stays-enrolled` |
| `idlk21-skip-update` | `IDLK-21/register-marks-enrolled`・`IDLK-25/zero-credentials-stays-enrolled`・`IDLK-21/rejected-registration-keeps-state` |
| `idlk21-update-on-rejection` | `IDLK-21/rejected-registration-keeps-state` |
| `idlk21-unknown-as-not-enrolled` | `IDLK-21/unknown-principal` |
| `audb79-split-consume-read-then-write` | `AUDB-79/concurrent-consume-exactly-one`・`AUDB-79/reissue-consume-race` |
| `audb79-consume-separate-autocommit` | `AUDB-79/consume-injection` |
| `audb79-unconditional-enrollment` | `AUDB-79/duplicate-credential-rolls-back` |
| `audb79-reissue-separate-autocommit` | `AUDB-79/reissue-injection` |
| `audb79-reissue-keeps-old` | `AUDB-79/reissue-at-most-one-pending`・`AUDB-79/reissue-consume-race`・`AUDB-79/find-binding` |
| `audb79-store-clock` | `AUDB-79/consume-roundtrip`・`AUDB-79/consume-once`・`AUDB-79/concurrent-consume-exactly-one`・`AUDB-79/expiry-boundary`・`AUDB-79/binding-mismatch-uniform`・`AUDB-79/enrolled-rejects`・`AUDB-79/duplicate-credential-rolls-back`・`AUDB-79/reissue-at-most-one-pending`・`AUDB-79/reissue-consume-race`・`AUDB-79/inactive-binding-rejects`・`AUDB-79/find-binding`・`ORST-23/revoke-all-then-consume-zero` |
| `audb79-inclusive-expiry` | `AUDB-79/expiry-boundary` |
| `audb79-revoked-still-consumable` | `AUDB-79/reissue-at-most-one-pending`・`AUDB-79/reissue-consume-race`・`ORST-23/revoke-all-then-consume-zero` |
| `audb79-find-ignores-binding` | `AUDB-79/find-binding` |
| `m83-drop-map` | `AUDB-83/reput-idempotent`・`AUDB-83/concurrent-put`・`AUDB-83/roundtrip` |
| `m83-drop-plugin` | `AUDB-83/reput-idempotent`・`AUDB-83/concurrent-put`・`AUDB-83/roundtrip` |
| `m83-drop-method` | `AUDB-83/reput-idempotent`・`AUDB-83/concurrent-put`・`AUDB-83/roundtrip` |
| `m83-list-drop-last` | `AUDB-83/reput-idempotent`・`AUDB-83/concurrent-put`・`AUDB-83/list-all`・`AUDB-83/roundtrip`・`AUDB-83/no-secret-form` |
| `m83-list-drop-saml` | `AUDB-83/reput-idempotent`・`AUDB-83/concurrent-put`・`AUDB-83/list-all`・`AUDB-83/roundtrip`・`AUDB-83/no-secret-form` |
| `m83-split-put` | `AUDB-83/concurrent-put` |
| `m74-split-link` | `AUDB-74/concurrent-other-principals`・`AUDB-74/relink-idempotent`・`AUDB-74/same-connection-second-key` |
| `m74-reassign` | `AUDB-74/concurrent-other-principals`・`AUDB-74/other-principal-no-reassign` |
| `m74-drop-key-unique` | `AUDB-74/concurrent-other-principals`・`AUDB-74/other-principal-no-reassign` |
| `m74-drop-connection-unique` | `AUDB-74/same-connection-second-key` |
| `m74-relink-appends` | `AUDB-74/relink-idempotent` |
| `m74u-split-unlink` | `AUDB-74/unlink-concurrent-two-identities`・`AUDB-74/unlink-concurrent-inactive-remains` |
| `m74u-skips-last-method` | `AUDB-74/unlink-last-method-rejected`・`AUDB-74/unlink-other-active-link`・`AUDB-74/unlink-inactive-connection-not-counted`・`AUDB-74/unlink-unconfirmed-connection-not-counted`・`AUDB-74/unlink-other-principal-methods-not-counted`・`AUDB-74/unlink-concurrent-two-identities`・`AUDB-74/unlink-concurrent-inactive-remains` |
| `m74u-counts-inactive-connection` | `AUDB-74/unlink-inactive-connection-not-counted`・`AUDB-74/unlink-concurrent-inactive-remains` |
| `m74u-counts-revoked-passkey` | `AUDB-74/unlink-revoked-passkey-not-counted` |
| `m74u-counts-other-principals` | `AUDB-74/unlink-last-method-rejected`・`AUDB-74/unlink-other-active-link`・`AUDB-74/unlink-inactive-connection-not-counted`・`AUDB-74/unlink-unconfirmed-connection-not-counted`・`AUDB-74/unlink-other-principal-methods-not-counted`・`AUDB-74/unlink-concurrent-two-identities`・`AUDB-74/unlink-concurrent-inactive-remains` |
| `m74u-counts-unconfirmed-connection` | `AUDB-74/unlink-unconfirmed-connection-not-counted` |
| `m74u-unlink-by-key-only` | `AUDB-74/unlink-other-principal-not-linked` |
| `m74u-unlink-separate-commit` | `AUDB-74/unlink-injection-no-partial` |
| `m74u-links-inactive-principal` | `AUDB-74/link-inactive-principal-rejected` |
| `m74u-recheck-counts-inactive` | `AUDB-74/unlink-concurrent-inactive-remains` |
| `m74u-rejects-on-conflict` | `AUDB-74/unlink-concurrent-with-passkey` |
| `idlk18-drop-principal-filter` | `IDLK-18/summaries-only-own`・`IDLK-18/unlinked-principal-empty` |
| `idlk18-leak-shared-connection` | `IDLK-18/summaries-only-own` |
| `idlk18-empty-falls-back` | `IDLK-18/unlinked-principal-empty` |
| `idlk18-drops-entry` | `IDLK-18/summaries-only-own`・`IDLK-18/summaries-match-key-list` |
| `idlk18-subject-as-connection` | `IDLK-18/summaries-only-own`・`IDLK-18/summaries-match-key-list` |
| `M6-1` | `ADB-6/injection`・`AUDB-53/injection-retry`・`AUDB-15/redeem-duplicate-rolls-back`・`AUDB-15/redeem-contact-case-variant` |
| `M15-1` | `ADB-15/issue`・`ADB-15/lookup` |
| `audb72-split` | `AUDB-72/concurrent-first` |
| `audb72-drop-unique` | `AUDB-72/concurrent-first` |
| `audb72-own-candidate` | `AUDB-72/concurrent-first`・`AUDB-72/keeps-first-value`・`AUDB-72/saved-before-use` |
| `audb72-overwrite` | `AUDB-72/concurrent-first`・`AUDB-72/keeps-first-value`・`AUDB-72/saved-before-use` |
| `M4-1` | `ADB-4` |
| `M13-1` | `ADB-13/injection` |
| `M14-1` | `ADB-14`・`ADB-14/abandoned-lease` |
| `M14-2` | `ADB-14/abandoned-lease` |
| `A-C1` | `AUDB-78/lineage` |
| `M12-1` | `ADB-12` |
| `rotate-save-after-revoke-commit` | `SESS-10/rotate-duplicate-keeps-old`・`AUDB-2/rotate-injection` |
| `rotate-revoke-after-save-commit` | `AUDB-2/rotate-injection` |
| `rotate-notice-after-commit` | `AUDB-2/rotate-injection` |
| `rotate-read-then-revoke` | `SESS-10/rotate-concurrent` |
| `rotate-inclusive-expiry` | `SESS-10/rotate-without-live-match` |
| `rotate-keeps-lineage` | `SESS-10/rotate-old-rejected-new-accepted`・`SESS-10/rotate-without-live-match`・`AUDB-2/rotate-injection`・`SESS-10/rotate-concurrent`・`HOST-11/rotate-extra-record` |
| `rotate-drops-issuance` | `SESS-10/rotate-old-rejected-new-accepted`・`SESS-10/rotate-without-live-match`・`AUDB-2/rotate-injection`・`SESS-10/rotate-concurrent`・`HOST-11/rotate-extra-record` |
| `rotate-issuance-before-commit` | `SESS-10/rotate-duplicate-keeps-old`・`AUDB-2/rotate-injection`・`SESS-10/rotate-concurrent` |
| `rotate-rejects-extra-record` | `HOST-11/rotate-extra-record` |
| `rotate-fills-absent-auth-time` | `SESS-10/rotate-absent-auth-time-stays-absent` |
| `M17-1` | `ADB-17/retired`・`ADB-17/concurrent-switch` |
| `M17-2` | `ADB-17/concurrent-switch` |
| `M9-1` | `ADB-9/injection` |
| `M10-1` | `ADB-10/reuse` |
| `M21-2` | `ADB-21/millis` |
| `M2-1` | `ADB-2` |
| `M2-2` | `ADB-2` |
| `M7-1` | `ADB-7/state` |
| `M8-1` | `ADB-8/state` |
| `M11-1` | `ADB-11/concurrent-2`・`ADB-11/concurrent-64` |
| `audb55-keeps-registration` | `AUDB-55/reuse-registration`・`AUDB-55/reuse-sibling-lineage`・`AUDB-55/reuse-idempotent`・`AUDB-55/reuse-lineage-only-revoked` |
| `audb55-renotifies` | `AUDB-55/reuse-idempotent` |
| `audb55-separate-autocommit` | `AUDB-55/reuse-injection` |
| `audb55-skips-registration-on-revoked-lineage` | `AUDB-55/reuse-lineage-only-revoked` |
| `audb55-skips-sibling-lineages` | `AUDB-55/reuse-sibling-lineage` |
| `audb55-unowned-revokes-others` | `AUDB-55/reuse-unowned` |
| `m74u-link-record-before-decision` | `AUDB-74/link-injection-no-partial`・`AUDB-74/link-record-same-unit` |
| `m74u-unlink-record-before-decision` | `AUDB-74/unlink-injection-no-partial`・`AUDB-74/unlink-record-same-unit` |

## `T/` の行ごとの試験

一覧の代表の行ごとに、その変異の不合格を assert する試験の関数。上の `db-tests` の実行で全て合格した。
位置の番号で assert する試験があるので、流すときだけ runner に出力を一時的に足し（コミットしない）、一覧の代表のケース id が不合格の集合に入ることを照らした。
照合は試験の関数名ごとで、別のファイルの同名の関数の分は合わせて数える。列挙子ごとの根拠は、各試験の assert である。
id を持たない行（枠の判定・id を固定しない行）と、表を流さず枠の判定で見る行（`type_roundtrip` の `Alter`）は、この照合の対象外。

| 契約 | 変異（代表） | 試験 |
| --- | --- | --- |
| audit | `DropsClient` | `audit_fake.rs` の `mutants_fail_the_case_they_hit` |
| audit | `AllowsUpdate` | `audit_append_only_fake.rs` の `mutants_fail` |
| audit | `IgnoresRollback` | `audit_failure_fake.rs` の `mutants_fail_the_case_they_hit` |
| audit | `NoFindings` | `audit_copy_memory/broken.rs` の `aaud_29_broken_reconcilers_fail_the_expected_cases` |
| auth_code | `ExchangeTwice` | `auth_code_concurrent.rs` の `broken_stores_fail` |
| auth_code | `IgnoreClient` | `auth_code_client_mismatch.rs` の `broken_stores_fail` |
| auth_code | `DropsOneScopeToken` | `auth_code_grant_reflection.rs` の `broken_stores_fail` |
| auth_code | `IgnoresSession` | `auth_code_session_validity.rs` の `broken_stores_fail_where_expected` |
| auth_code | `IssueWithoutRecord` | `auth_code_injection_fake.rs` の `broken_stores_fail_the_expected_case` |
| auth_code | `IgnoresPkce` | `auth_code_rejection_fake.rs` の `every_broken_binding_check_is_detected` |
| credential | `AlwaysOk` | `credential_concurrent.rs` の `store_without_uniqueness_fails` |
| credential | `AddIgnoresRevoked` | `credential_lifecycle_fake.rs` の `an_addition_without_the_condition_is_caught` |
| device_request | `AlwaysOk` | `device_request_concurrent.rs` の `store_that_always_succeeds_fails` |
| device_request | `NoCheck` | `device_request_user_code.rs` の `missing_uniqueness_check_is_detected` |
| external | `SplitReadThenWrite` | `external_fake.rs` の `store_splitting_read_and_write_fails_the_concurrent_case` |
| identity_link | `LeakyStore` | `identity_link_memory/contract.rs` の `boundary_table_detects_leftover_link` |
| invitation | `CheckThenAct` | `invitation_concurrent.rs` の `check_then_act_fails_only_the_concurrent_cases` |
| invitation | `IgnoresOwner` | `invitation_issue_fake.rs` の `ignoring_the_owner_is_detected` |
| invitation | `JudgesExpiry` | `invitation_lookup_fake.rs` の `each_mistake_is_detected` |
| invitation | `IgnoresState` | `invitation_replay_fake.rs` の `ignoring_one_of_the_four_values_is_detected` |
| invitation | `NoConsume` | `reinvitation_fake.rs` の `missing_consumption_is_detected` |
| issuance | `LeaksAll` | `issuance_fake.rs` の `wrong_read_fails_the_read_cases` |
| issuance | `DropsAfterStop` | `issuance_stop_race_fake.rs` の `issued_without_record_after_stop_fails` |
| ledger_application | `MarkNoop` | `ledger_fake.rs` の `broken_reapplications_fail_the_aimed_case` |
| ledger_backed | `RemovalConfirms` | `ledger_fake.rs` の `broken_backed_operations_fail_only_the_aimed_cases` |
| tombstone_ledger | `SplitSeq` | `ledger_fake.rs` の `broken_appends_fail_the_aimed_case` |
| tombstone_ledger | `SplitSeq` | `ledger_race_fake.rs` の `splitting_the_sequence_from_the_append_fails` |
| pairwise_id | `allow_change` | `pairwise_id_fake.rs` の `tamper_case_fails_when_changes_are_applied` |
| pending_authz | `NoCapacity` | `pending_authz_fake.rs` の `store_without_capacity_check_is_detected` |
| principal | `NoUniqueness` | `principal_contact_fake.rs` の `no_uniqueness_is_detected` |
| principal | `CreatesMissing` | `principal_profile_fake.rs` の `every_mutant_fails_the_named_cases` |
| recovery_code | `AlwaysOk` | `recovery_code_concurrent.rs` の `broken_stores_fail` |
| recovery_code | `NoRevoke` | `recovery_code_reissue_fake.rs` の `no_revoke_is_detected` |
| recovery_code | `IgnoresPrincipal` | `recovery_code_rejection_fake.rs` の `every_broken_store_is_detected` |
| recovery_flow | `KeepRecoveryOnReissue` | `recovery_flow_fake.rs` の `wrong_recovery_revocations_on_reissue_are_detected` |
| revocation | `NoRecord` | `principal_scope_fake.rs` の `credential_delete_negative_controls_are_caught` |
| revocation | `complete_marks_done` | `outbox_lease_concurrent.rs` の `complete_that_does_nothing_is_detected` |
| revocation | `atomic` | `revocation_notice_fake.rs` の `fake_that_keeps_partial_writes_fails_only_the_injection_case` |
| session | `Noop` | `session_memory/by_connection.rs` の `noop_revocation_fails_every_case` |
| session | `RecordsNoChange` | `session_memory/repeat_records.rs` の `revocation_record_cases_detect_defects_the_outcome_table_misses` |
| session | `IgnoresIdle` | `session_idle_fake.rs` の `ignoring_the_idle_timeout_is_detected` |
| session | `NoDuplicateCheck` | `session_insert_fake.rs` の `missing_duplicate_check_is_detected` |
| session | `NoCheck` | `session_lifetime_fake.rs` の `missing_checks_are_detected` |
| session | `ListsRevoked` | `session_list_fake.rs` の `listing_revoked_sessions_is_detected` |
| session | `IgnoresOwner` | `session_own_revoke_fake.rs` の `ignoring_the_owner_is_detected` |
| session | `AcceptsRevoked` | `session_reauth_fake.rs` の `accepting_revoked_sessions_is_detected` |
| session | `Noop` | `session_renewal_fake.rs` の `each_broken_store_fails_the_expected_cases` |
| session | `RenewNotifiesSession` | `session_renewal_notice_fake.rs` の `each_broken_store_fails_the_expected_cases` |
| session | `NoRecord` | `session_renewal_record_fake.rs` の `each_broken_store_fails_the_expected_cases` |
| session | `SplitReadThenWrite` | `session_renewal_tabs_fake.rs` の `broken_stores_fail_at_the_named_stage` |
| session | `PausedTouchRevives` | `session_revocation_race.rs` の `revived_by_paused_touch_fails_only_the_paused_case` |
| session | `AuthAlwaysNone` | `session_revoked_authentication.rs` の `always_denying_store_fails_every_case_at_the_control` |
| session | `ReauthNoop` | `session_times_fake.rs` の `reauth_that_changes_nothing_is_detected` |
| session | `NoInsertRecord` | `session_write_record_fake.rs` の `each_broken_store_fails_the_expected_cases` |
| signing_key | `DeletesRetired` | `signing_key_fake.rs` の `store_deleting_retired_rows_fails_the_retired_and_concurrent_cases` |
| token | `NoConsume` | `token_fake.rs` の `store_that_does_not_consume_fails_the_rotation_case` |
| token | `IgnoresRevocation` | `refresh_session_validity.rs` の `broken_stores_fail_where_expected` |
| token | `DropsIssued` | `session_renewal_tokens_fake.rs` の `each_broken_store_is_detected_by_the_code_lineage_cases` |
| token の同時提示（入口の外） | `AllWin` | `refresh_concurrent_frame.rs` の `judge_rejects_wrong_outcomes` |
| type_roundtrip | `Alter` | `type_roundtrip_frame.rs` の `judge_rejects_altered_missing_and_failed` |
| webauthn_state | `Consumable` | `webauthn_state_concurrent.rs` の `store_that_never_consumes_fails` |
| webauthn_state | `Overwrites` | `webauthn_state_rejection_fake.rs` の `every_broken_store_is_detected` |
| expiry_boundary（入口の外） | `inclusive` | `expiry_boundary_fake.rs` の `inclusive_judge_fails_every_target` |

## `A/` の行ごとの試験

| 契約 | 変異 | ファイル | 変異の不合格を assert する試験 | 終了コード / 合格の件数 |
| --- | --- | --- | --- | --- |
| pairwise_id | `Split`・`DropUnique`・`OwnCandidate`・`Overwrite` | `pairwise_id_mutation_pg` | `pairwise_id_mutants_are_rejected_by_the_contract_cases` | 0 / 2 |
| token（保存の形） | `M25-1` | `storage_dump_m25_1_pg` | `m25_1_plain_refresh_is_detected` | 0 / 2 |
| recovery_code（保存の形） | `M4-2` | `storage_dump_m4_2_pg` | `m4_2_plain_recovery_secret_is_detected` | 0 / 2 |
| 再試行 | `M16-1` | `serialization_rollback_pg` | `audb29_rolled_back_read_is_not_success_and_m16_1_is_detected` | 0 / 1 |
| audit | `M22-1`・`M22-2`（相当） | `audit_contract_pg` | `audit_append_only_case_rejects_update_and_delete_from_app_role` | 0 / 3 |
| recovery_code（消費） | `M4-1` | `recovery_code_contract_pg` | `m4_1_is_caught_by_the_delayed_cases` | 0 / 4 |
| invitation | `M6-1` | `invitation_contract_pg` | `m6_1_is_caught_by_the_injection_case` | 0 / 14 |
| invitation（発行者の確認） | `consume_as_m6`（陰性対照） | `invitation_contract_pg` | `issuer_and_revoke_cases_pass_on_reference_impl` | 0 / 14 |
| consume_once | `M7-1` | `consume_once_multiprocess_pg` | `m7_1_state_is_detected_only_across_processes` | 0 / 14 |
| expiry_boundary | `M8-1` | `expiry_boundary_pg` | `m8_1_state_is_detected` | 0 / 3 |
| token の同時提示 | `M11-1` | `refresh_concurrent_m11_1_pg` | `split_read_then_write_is_detected_and_fixed_store_passes` | 0 / 1 |
| issuance | `M15-1` | `issuance_disconnect_pg` | `m15_1_is_detected_by_commit_then_cut` | 0 / 4 |
| type_roundtrip | `M21-2` | `type_roundtrip_pg` | `m21_2_is_detected` | 0 / 5 |
| 進行中の状態の保存先 | `SplitConsume` | `flow_state_contract_pg` | `flow_state_contract_cases_and_split_consume_mutation_on_postgres` | 0 / 1 |
| token の同時提示（再試行） | `CountingPreFixStore` | `refresh_deadlock_surfaced_pg` | `audb82_surfaced_40p01_is_rejected` | 0 / 1 |
| session（指定の失効） | `SplitOwnRevoke` | `session_own_revoke_race_pg` | `a_split_check_and_revocation_fails_the_same_judgements` | 0 / 4 |
| 登録の完了の入口 | `ForgetsConsumption`・`ReturnsFirstPrincipal`（陰性対照） | `registration_finish_pg` | `registration_finish_through_the_entry_on_postgres` | 0 / 1 |
| pairwise_id（2 プロセス） | `Split`・`DropUnique` | `pairwise_id_multiprocess_pg` | `two_os_processes_detect_the_split_and_dropped_unique_mutants` | 0 / 3 |

## `C/` の行ごとの試験

| 契約 | 試験 |
| --- | --- |
| api_key の保存先 | `amth17_plaintext_at_rest_mutants_are_detected` |
| api_key の流れ | `audb6_authz_ignored_is_detected`・`audb6_unrecorded_failure_is_detected` |
| 進行中の状態の保存先 | `plg3_split_consume_is_found_only_by_the_concurrent_check`・`plg3_plg4_other_mutants_are_found_by_the_sequential_check` |
| session の一覧の判定 | `loosened_implementations_are_detected` |

## 一覧の base の後に入った表

[`t718-mutations-fakes.md`](./t718-mutations-fakes.md) の 2026-12-29 の追記の行ごとの、不合格を assert する試験。上の `db-tests` の実行で全て合格した。

| 追記の行（変異） | 試験 |
| --- | --- |
| auth_code の `IgnoresScope` | `T/auth_code_session_scope_fake.rs` の `broken_stores_fail_for_the_expected_reason` |
| invitation の `IgnoresIssuer` | `T/invitation_issuer_fake.rs` の `ignoring_the_issuer_is_detected` |
| invitation の `RevokesConsumed` | `T/invitation_issuer_fake.rs` の `revoking_a_consumed_invitation_is_detected` |
| session の `IgnoresIdle`（`session_touch_cases`） | `T/session_touch_fake.rs` の `ignoring_the_idle_timeout_is_detected` |
| `ledger_application`・`ledger_backed`・`tombstone_ledger` の増分 | `T/ledger_fake.rs` の `broken_appends_fail_the_aimed_case`・`broken_reapplications_fail_the_aimed_case`・`reading_the_disposition_before_writing_fails_only_the_race_cases`・`refusals_that_leave_a_part_behind_fail_the_aimed_cases`・`breaking_below_the_number_or_when_refusing_fails_the_aimed_checks`・`broken_backed_operations_at_a_settled_gap_fail_the_aimed_cases`・`broken_backed_operations_fail_only_the_aimed_cases` |
| `client` の保存の口の `NoExclusion` | `crates/db-tests/src/contract/session_token_store/mocks/table.rs` の `control_the_contract_cases_catch_broken_stores` |

## 検知できなかった形と、確かめていない範囲（#5239 の入力）

一覧の行と足した 8 件に、検知できなかったものは無い。試験が「落ちない」と固定している次の形がある（語の検索で見つけた分で、全数の確かめではない）。

| 形 | 見つかる場所 |
| --- | --- |
| 失効済みの行の延長を拒否と答えて記録を書き換える（`RejectedStillWrites(Side::Revoked)`） | `T/session_touch_fake.rs` の `writing_while_rejecting_is_detected_where_the_list_shows_the_row`。失効済みの行は一覧に出ず、契約の口で時刻を読めない |
| `Err` を返した保存が遅れて確定する（`FailedStoresCommitLate`） | `db-tests` の `session_token_store/mocks/suite_rules.rs` の `failed_stores_may_commit_late`。公開の 26 件を通る |
| 連結・解除の行の変更を確定した後に、記録だけを別に書く | `AUDB-74/link-record-same-unit`・`unlink-record-same-unit` では落ちない（`M/identity_link_unlink_m74.rs` の `record_after_commit_passes_record_same_unit_cases`）。注入の 2 ケースは落ちる。変異の件数には数えない |

確かめていない範囲:

- 一覧の行は代表で、偽の実装の列挙子を 1 つずつ照らしてはいない。
- 表の全部のケースに変異があるという確かめはしていない。
- 一覧の割り当て未定の変異 ID（`M18-1` など）と `rate_limit` は対象外。

## 2026-12-29 の追記: 流し直し（#5239）

上の表と文は `b38a0e6ad` の時点の記録で、書き換えない。`4236392a9`（rustc 1.100.0）で流し直した。〔モック〕の結果で、充足・確定ではない（`ACPT-7`）。

| コマンド | 終了コード | 合格 / 不合格 / ignore |
| --- | --- | --- |
| `cargo test -p fandhe-auth-db-tests --locked --test mutation -- --nocapture` | 0 | 225 / 0 / 0 |
| `cargo test -p fandhe-auth-db-tests --locked` | 0 | 1183 / 0 / 0 |

`M/` の実の変異（見本と `frame_tests.rs` の合成の行を除く）は 130 件で、全て `Detected`。内訳は、上の表の 90 件、下の表の違いが「増えた」の 2 件（残る `m74u-links-inactive-principal` は上の 90 件に含む）、`audb68-` の 38 件（#8176 が入る前。入った後は 67 件）
（対応は [`task-617-mutations.md`](./task-617-mutations.md)）。上の表の 90 行を出力と機械的に照らし、ケース id の違いは 1 行だった。
`M2-1` は、同じ ID を使う合成の行（`case-b`・`NoCases`）を除くと一致する。

| 変異の ID | 不合格になったケース id | 違い |
| --- | --- | --- |
| `m74u-hides-inactive-principal` | `IDLK-11/find-inactive-principal-linked` | 増えた |
| `m74u-drops-link-after-lookup` | `IDLK-11/find-inactive-principal-linked` | 増えた |
| `m74u-links-inactive-principal` | `AUDB-74/link-inactive-principal-rejected`・`IDLK-11/find-inactive-principal-linked` | ケースが 1 つ増えた |

`git diff --stat b38a0e6ad origin/main -- crates/db-tests` で見た、後から入った表の変異の置き場（Claude の読み。`T/` の試験は上の全体の実行で合格）。

- 招待の一覧の続き（`HOST-14/list-open-invitations-pages`・`-changes`）: `T/invitation_issuer_fake.rs` の `breaking_the_page_contract_is_detected`。
- `ledger_raw_records`: `T/ledger_fake.rs` の `audb68_broken_forms_fail_the_aimed_raw_record_cases`。
- 台帳の増分: `M/ledger_audb68.rs` と `T/ledger_fake.rs`。

検知できなかった形の一覧は [`t718-undetected.md`](./t718-undetected.md)。

## 2026-12-29 の追記: 接続の登録のケースが 11 件になった後（#8201 の 3 本目。上の文は書き換えない）

既にある変異で落ちるケースが増えた（どれも `AUDB-83/`。試験が完全一致で固定する）。上の表の件数は記録した時点のもの。

- `m83-drop-map`・`m83-drop-plugin`・`m83-drop-method`（3 件から 8 件）: `reput-idempotent`・`concurrent-put`・
  `roundtrip`・`replace`・`concurrent-replace`・`replace-field`・`similar-ids`・`concurrent-distinct`
- `m83-list-drop-last`・`m83-list-drop-saml`（5 件から 10 件）: 上の 8 件と `list-all`・`no-secret-form`
- `m83-split-put`（1 件のまま）: `concurrent-put`
- 足した変異の狙いのケースは `t718-mutations.md` の追記。`m83-drop-scopes`・`m83-drop-destination` は 7 件
  （8 件のうち `concurrent-put` 以外）、`m83-rejects-replacement`・`m83-stale-redirect` は 5 件（`replace`・
  `concurrent-replace`・`replace-field`・`similar-ids`・`concurrent-distinct`）、`m83-stale-unset` は 3 件（前の 3 つ）、
  `m83-refused-but-written`・`m83-refused-touches-other` は 2 件（`replace-field`・`similar-ids`）、残りは狙いの 1 件だけ。
