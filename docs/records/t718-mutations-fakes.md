# TASK-718 5/10 変異の一覧（ストレージの偽の実装と PostgreSQL 側）

凡例と 3 形の対応は [`t718-mutations.md`](./t718-mutations.md)。base は `1e1a4f63a`。判定は人が行う（`ACPT-7`）。

## 偽の実装の切り替え（`T/`）

1 行は代表の変異。「数」は切り替えの列挙子のうち、名前が対照（`Correct`・`Good`・`Control`・`None`・`Normal`）のものを除いた機械的な数で、合格する形の列挙子も含む。「-」は列挙でなく欄や型で切り替えるもの。
ファイルの全部の列挙子と期待は、置き場のファイルが正。
「不合格になるべきケース id」の欄も代表で、期待の一部だけの行がありうる。

| 契約（表） | 変異の ID（代表） | 壊し方 | 不合格になるべきケース id | 置き場 | 数 | 状態 | 受ける段 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| audit | `DropsClient` | 監査の項目を 1 つ落とす | `AUDB-50/fields`・`AUDB-50/missing` | `T/audit_fake.rs` | 14 | 実装あり | #5236 |
| audit | `AllowsUpdate` | 追記済みの記録の更新を通す | `AUDB-50/append-only` | `T/audit_append_only_fake.rs` | 7 | 実装あり | #5236 |
| audit | `IgnoresRollback` | 業務の巻き戻しを無視する | `ADB-23/rollback`・`ADB-23/success-count` | `T/audit_failure_fake.rs` | 8 | 実装あり | #5236 |
| audit | `NoFindings` | 写しの照合が差を返さない | `AAUD-29/rewrite-columns`・`AAUD-29/rewrite-with-pending` | `T/audit_copy_memory/broken.rs` | 13 | 実装あり | #5236 |
| auth_code | `ExchangeTwice` | 同じコードを 2 回交換できる | `ADB-3` | `T/auth_code_concurrent.rs` | 7 | 実装あり | #5236 |
| auth_code | `IgnoreClient` | クライアントの一致を見ない | `AUDB-48/client_mismatch`・`AUDB-48/client_mismatch_race` | `T/auth_code_client_mismatch.rs` | 6 | 実装あり | #5236 |
| auth_code | `DropsOneScopeToken` | 返す scope を 1 つ落とす | `AUDB-48/grant_reflection` | `T/auth_code_grant_reflection.rs` | 9 | 実装あり | #5236 |
| auth_code | `IgnoresSession` | セッションの有効性を見ない | `ADB-3` | `T/auth_code_session_validity.rs` | 7 | 実装あり | #5236 |
| auth_code | `IssueWithoutRecord` | 記録なしで発行する | `ADB-3/AUDB-52/success-path` | `T/auth_code_injection_fake.rs` | 8 | 実装あり | #5236 |
| auth_code | `IgnoresPkce` | PKCE を照合しない | `OPRV-32/pkce-mismatch` | `T/auth_code_rejection_fake.rs` | 21 | 実装あり | #5236 |
| credential | `AlwaysOk` | 重複の登録を常に成功にする | `ADB-1` | `T/credential_concurrent.rs` | - | 実装あり | #5236 |
| credential | `AddIgnoresRevoked` | 失効したセッションでの追加を通す | `SESS-38/invalid-session-is-refused`・`SESS-38/addition-interleaved-revocation` | `T/credential_lifecycle_fake.rs` | 26 | 実装あり | #5236 |
| device_request | `AlwaysOk` | 状態を見ず常に遷移する | `ADB-5` | `T/device_request_concurrent.rs` | 8 | 実装あり | #5236 |
| device_request | `NoCheck` | user code の重複を見ない | `DGRT-23` | `T/device_request_user_code.rs` | 4 | 実装あり | #5236 |
| external | `SplitReadThenWrite` | put を 2 操作にする | `AUDB-83/concurrent-put` | `T/external_fake.rs` | 15 | 実装あり | #5236 |
| identity_link | `LeakyStore` | 注入した失敗でも行と記録を確定してから誤りを返す | `AUDB-74/link-injection-no-partial` | `T/identity_link_memory/contract.rs` | - | 実装あり | #5236 |
| invitation | `CheckThenAct` | 確認と消費を分ける | `ADB-6/concurrent`・`AUDB-53/concurrent` | `T/invitation_concurrent.rs` | 27 | 実装あり | #5236 |
| invitation | `IgnoresOwner` | 発行で操作する人の一致を見ない | `SESS-38/issue-condition` | `T/invitation_issue_fake.rs` | 48 | 実装あり | #5236 |
| invitation | `JudgesExpiry` | 照会で期限を判定する | `AUDB-16/find-does-not-judge-expiry` | `T/invitation_lookup_fake.rs` | 34 | 実装あり | #5236 |
| invitation | `IgnoresState` | 再送の照合で state を見ない | `THRT-25/replay-partial-match-is-none`・`LIFE-11/attempt-is-recorded-once` | `T/invitation_replay_fake.rs` | 19 | 実装あり | #5236 |
| invitation | `NoConsume` | 再招待の招待を消費しない | `AUDB-49/reinvitation-keeps-principal`・`AUDB-49/reinvitation-rejection-writes-nothing`・`AUDB-49/reinvitation-concurrent` | `T/reinvitation_fake.rs` | 8 | 実装あり | #5236 |
| issuance | `LeaksAll` | 読み出しが他の組の記録も返す | `AUDB-67/read-own-records` | `T/issuance_fake.rs` | 4 | 実装あり | #5236 |
| issuance | `DropsAfterStop` | 停止の後の発行で記録を書かない | `AUDB-67/stop-then-issue` | `T/issuance_stop_race_fake.rs` | 4 | 実装あり | #5236 |
| ledger_application | `MarkNoop` | 済みの印を付けない | `AUDB-70/mark-advances` | `T/ledger_fake.rs` | 61 | 実装あり | #5236 |
| ledger_backed | `RemovalConfirms` | 除去の操作が確認済みの番号を動かす | `AUDB-70/removal-keeps-confirmed` | `T/ledger_fake.rs` | 61 | 実装あり | #5236 |
| tombstone_ledger | `SplitSeq` | 番号の採番と追記を分ける | `AUDB-68/concurrent-append` | `T/ledger_fake.rs` | 61 | 実装あり | #5236 |
| tombstone_ledger | `SplitSeq` | 同上（2 インスタンスの競合の枠） | ケース表でなく枠の判定 | `T/ledger_race_fake.rs` | 4 | 実装あり | #5236 |
| pairwise_id | `allow_change` | 保存値の変更を通す | `AUDB-72/change-refused` | `T/pairwise_id_fake.rs` | - | 実装あり | #5236 |
| pending_authz | `NoCapacity` | 件数の上限を見ない | id を固定せず、表の不合格 1 件以上 | `T/pending_authz_fake.rs` | 4 | 実装あり | #5236 |
| principal | `NoUniqueness` | 連絡先の一意を見ない | id を固定せず、表の不合格 1 件以上 | `T/principal_contact_fake.rs` | 7 | 実装あり | #5236 |
| principal | `CreatesMissing` | 居ない本人を作る | `LIFE-5/contact-missing-principal`・`LIFE-5/role-missing-principal` | `T/principal_profile_fake.rs` | 26 | 実装あり | #5236 |
| recovery_code | `AlwaysOk` | 同じコードの消費を常に成功にする | `ADB-4` | `T/recovery_code_concurrent.rs` | 9 | 実装あり | #5236 |
| recovery_code | `NoRevoke` | 再発行で旧いコードを失効しない | `AUDB-49/reissue-revokes-all-old`・`AUDB-49/reissue-concurrent` | `T/recovery_code_reissue_fake.rs` | 22 | 実装あり | #5236 |
| recovery_code | `IgnoresPrincipal` | 本人の一致を見ない | `LIFE-24/other-principal` | `T/recovery_code_rejection_fake.rs` | 7 | 実装あり | #5236 |
| recovery_flow | `KeepRecoveryOnReissue` | 再発行で復旧のセッションを残す | `LIFE-28/reissue-revokes-recovery-sessions` | `T/recovery_flow_fake.rs` | 66 | 実装あり | #5236 |
| revocation | `NoRecord` | 失効の記録を書かない | `AUDB-47/credential-delete-all-sessions`・`AUDB-47/credential-delete-keep-session` | `T/principal_scope_fake.rs` | 30 | 実装あり | #5236 |
| revocation | `complete_marks_done` | 完了の操作が何もしない | `ADB-14`・`ADB-14/abandoned-lease` | `T/outbox_lease_concurrent.rs` | - | 実装あり | #5236 |
| revocation | `atomic` | 注入した失敗で一部の書き込みが残る | `ADB-13/injection` | `T/revocation_notice_fake.rs` | - | 実装あり | #5236 |
| session | `Noop` | 接続の失効が何もしない | `AUDB-78/connection` | `T/session_memory/by_connection.rs` | 2 | 実装あり | #5236 |
| session | `RecordsNoChange`・`NotifiesRevoked`・`OverwritesTime` | 呼び直しで余分な記録や時刻の上書きをする | `AUDB-78/repeat-records`・`AUDB-78/concurrent-records`（`OverwritesTime` は前者だけ） | `T/session_memory/repeat_records.rs`・`T/session_memory/store.rs` | 4 | 実装あり | #5236 |
| session | `IgnoresIdle` | 無操作の期限を見ない | `SESS-19/idle-boundary-uses-row-value` | `T/session_idle_fake.rs` | 9 | 実装あり | #5236 |
| session | `NoDuplicateCheck` | 値の重複を見ず挿入する | `SESS-2/insert-duplicate-hash-rejected` | `T/session_insert_fake.rs` | 6 | 実装あり | #5236 |
| session | `NoCheck` | 有効期間の検査を省く | `SESS-18/expiry-not-after-creation-rejected`・`SESS-18/lifetime-over-limit-rejected` | `T/session_lifetime_fake.rs` | 8 | 実装あり | #5236 |
| session | `ListsRevoked` | 一覧が失効済みを含む | `SESS-37/only-own-valid-sessions`・`SESS-37/current-mark-only-on-own-valid-session`・`SESS-36/revoking-others-leaves-one`・`SESS-37/listed-handle-is-the-stored-one` | `T/session_list_fake.rs` | 36 | 実装あり | #5236 |
| session | `IgnoresOwner` | 指定の失効が本人を見ない | `SESS-29/refusals-are-uniform` | `T/session_own_revoke_fake.rs` | 20 | 実装あり | #5236 |
| session | `AcceptsRevoked` | 失効済みでの再認証を通す | `AUDB-49/reauth-dead-rejected` | `T/session_reauth_fake.rs` | 12 | 実装あり | #5236 |
| session | `Noop` | 値の更新が何もしない | `SESS-12/renew-changes-only-value-and-auth-time` | `T/session_renewal_fake.rs` | 19 | 実装あり | #5236 |
| session | `RenewNotifiesSession` | 値の更新が失効の通知を足す | `SESS-12/renew-adds-no-notice`・`OPRV-25/reauth-advances-auth-time-with-one-record-and-no-notice` | `T/session_renewal_notice_fake.rs` | 32 | 実装あり | #5236 |
| session | `NoRecord` | 値の更新が記録を残さない | `AAUD-36/renew-leaves-one-record` | `T/session_renewal_record_fake.rs` | 9 | 実装あり | #5236 |
| session | `SplitReadThenWrite` | 2 つのタブの更新を 2 操作にする | ケース表でなく枠の判定（`SESS-16`） | `T/session_renewal_tabs_fake.rs` | 23 | 実装あり | #5236 |
| session | `PausedTouchRevives` | 止めた更新が失効を取り消す | `ADB-12` | `T/session_revocation_race.rs` | 6 | 実装あり | #5236 |
| session | `AuthAlwaysNone` | 認証の照会が常に無しを返す | `AUDB-59/after-commit` | `T/session_revoked_authentication.rs` | 6 | 実装あり | #5236 |
| session | `ReauthNoop` | 再認証が何も書かない | `SESS-13/login-then-reauth-same-session` | `T/session_times_fake.rs` | 9 | 実装あり | #5236 |
| session | `NoInsertRecord` | 挿入の記録を書かない | `HOST-11/insert-leaves-one-record` | `T/session_write_record_fake.rs` | 12 | 実装あり | #5236 |
| signing_key | `DeletesRetired` | 退役した鍵を消す | `ADB-17/retired`・`ADB-17/concurrent-switch` | `T/signing_key_fake.rs` | 3 | 実装あり | #5236 |
| token | `NoConsume` | refresh を消費しない | `ADB-9/rotate` | `T/token_fake.rs` | 13 | 実装あり | #5236 |
| token | `IgnoresRevocation` | 失効したセッションでも回転する | `AUDB-48/rotate-revoked-session` | `T/refresh_session_validity.rs` | 8 | 実装あり | #5236 |
| token | `DropsIssued` | 交換で発行した物を保存しない | `AUDB-18/exchange-lineage/rotate-and-reuse` | `T/session_renewal_tokens_fake.rs` | 37 | 実装あり | #5236 |
| token の同時提示（入口の外） | `AllWin` | 同時の回転が全部成功する | ケース表でなく枠の判定 | `T/refresh_concurrent_frame.rs` | 10 | 実装あり | #5236 |
| type_roundtrip | `Alter` | 値を変えて返す | `ADB-21/uuid`・`ADB-21/bytea`・`ADB-21/millis`・`ADB-21/text` | `T/type_roundtrip_frame.rs` | 3 | 実装あり | #5236 |
| webauthn_state | `Consumable` | 消費済みがまた消費できる | `ADB-2` | `T/webauthn_state_concurrent.rs` | 5 | 実装あり | #5236 |
| webauthn_state | `Overwrites` | 重複の発行で上書きする | `AUDB-9/duplicate-unconsumed`・`AUDB-9/duplicate-consumed`・`AUDB-9/duplicate-concurrent` | `T/webauthn_state_rejection_fake.rs` | 7 | 実装あり | #5236 |
| expiry_boundary（入口の外） | `inclusive` | 期限ちょうどを有効にする | ケース表でなく枠の判定 | `T/expiry_boundary_fake.rs` | - | 実装あり | #5236 |

## 表と置き場の対応

`TABLES` のストレージの表のうち、表の関数名を参照して切り替えを持つ試験のファイルを機械的に並べた。
表の中の全部のケースに変異があるという意味ではない（全数の確かめは #5236）。

| 置き場 | 表 |
| --- | --- |
| `M/` だけ | `enrollment`（`cases`・`grant_cases`・`grant_injection_cases`）、`identity_link`（`cases`・`unlink_cases`・`unlink_revoked_passkey_cases`・`summary_cases`）、`credential::counter_race_cases`、`session::session_rotation_cases` |
| `M/` と `T/` | `audit::failure_cases`、`auth_code`（`cases`・`session_validity_cases`）、`credential::cases`、`device_request::cases`、`external`、`identity_link::unlink_boundary_cases`、`invitation::cases`、`issuance::cases`、`recovery_code::cases`、`revocation`（`outbox_lease_cases`・`notice_cases`）、`session`（`connection_revocation_cases`・`lineage_revocation_cases`・`revocation_race_cases`）、`signing_key`、`token`（`rotation_cases`・`reuse_cases`・`injection_cases`）、`type_roundtrip`、`webauthn_state::cases` |
| `T/audit_*` | `audit`（`append_cases`・`sector_kinds_cases`・`append_only_cases`・`copy_cases`） |
| `T/auth_code_*` | `auth_code`（`binding_mismatch_cases`・`grant_reflection_cases`・`injection_cases`・`rejection_cases`） |
| `T/credential_lifecycle_fake.rs` | `credential`（`additional_cases`・`deleted_login_cases`・`lifecycle_cases`） |
| `T/device_request_user_code.rs` | `device_request::user_code_cases` |
| `T/invitation_*`・`T/reinvitation_fake.rs` | `invitation`（`issue_cases`・`issue_contact_cases`・`issue_role_cases`・`reinvitation_cases`・`replay_cases`・`lookup_cases`） |
| `T/identity_link_memory/contract.rs` | `identity_link::boundary_cases` |
| `T/issuance_stop_race_fake.rs` | `issuance::stop_race_cases` |
| `T/ledger_fake.rs` | `ledger_application`・`ledger_backed`・`ledger_raw_records`・`tombstone_ledger` |
| `T/pairwise_id_fake.rs`・`M/pairwise_id_audb72.rs` | `pairwise_id`（`cases`・`tamper_cases`・`use_order_cases`） |
| `T/pending_authz_fake.rs` | `pending_authz` |
| `T/principal_*` | `principal`（`cases`・`profile_cases`）、`revocation`（`credential_delete_cases`・`principal_injection_cases`・`principal_notice_cases`・`principal_notice_only_cases`・`principal_scope_cases`） |
| `T/recovery_code_*` | `recovery_code`（`reissue_cases`・`reissue_condition_cases`・`rejection_cases`） |
| `T/recovery_flow_fake.rs` | `recovery_flow` の 10 表 |
| `T/session_*` | `session`（`connection_revocation_record_cases`・`revoked_authentication_cases`・`insertion_cases`・`session_lifetime_cases`・`reauthentication_cases`・`session_list_cases`・`own_session_revocation_cases`・`own_session_revocation_effect_cases`・`session_renewal_cases`・`session_renewal_count_cases`・`session_renewal_notice_cases`・`session_renewal_record_cases`・`session_times_cases`・`session_idle_cases`・`session_write_record_cases`） |
| `T/refresh_session_validity.rs`・`T/session_renewal_tokens_fake.rs` | `token`（`session_validity_cases`・`session_renewal_token_cases`・`session_revoked_token_cases`・`session_scope_cases`・`code_lineage_cases`） |
| `T/token_fake.rs` | `token::lineage_revocation_cases` |
| `T/webauthn_state_rejection_fake.rs` | `webauthn_state::rejection_cases` |
| 変異が見当たらない（計画） | `token::agent_reuse_cases`・`token::agent_reuse_injection_cases`（次の表） |

## 計画の行（変異が見当たらないもの）

| 契約（表） | 壊し方の案（Claude の案） | 不合格になるべきケース id | 状態 | 受ける段 |
| --- | --- | --- | --- | --- |
| token（`agent_reuse_cases`） | 再利用の検知で登録を失効させない | `AUDB-55/reuse-registration` | 計画 | #5236 |
| token（`agent_reuse_injection_cases`） | 再利用の処理を別々に commit する | `AUDB-55/reuse-injection` | 計画 | #5236 |
| token（`agent_reuse_cases` の残り） | 同じ登録の別の系列を失効させない、2 回目の再提示で通知を重ねる、登録の無い系列で他の登録まで失効させる、系列だけ失効済みのときに登録を失効させない | `AUDB-55/reuse-sibling-lineage`・`AUDB-55/reuse-idempotent`・`AUDB-55/reuse-unowned`・`AUDB-55/reuse-lineage-only-revoked` | 計画 | #5236 |
| identity_link（`boundary_cases`） | 連結の変更の記録を別の単位で書く | `AUDB-74/link-record-same-unit` | 計画 | #5236 |
| identity_link（`unlink_boundary_cases`） | 解除の変更の記録を別の単位で書く | `AUDB-74/unlink-record-same-unit` | 計画 | #5236 |

`AUDB-55` は再利用の検知で登録と系列を一緒に失効させる安全の条件で、上の行に変異ができるまで、この 2 表の検知力は確かめられていない。

## PostgreSQL 参照実装の側（`A/`）

Docker が要る試験を含む（`--ignored`）。参照実装での結果は組込み先の合格に数えない。

載せる範囲（Claude の読み）: `crates/adapter-pg/tests/` を変異 ID・「変異」「陰性対照」「壊」などの語と型の名前で検索し、実装の形を壊して判定に落とすものを載せる。
数え方や観測が働くことだけを見る対照（記録を伴わない行を足して数えに出るかを見る形など。`issuance_*` の中の数え方の対照〔`M15-1` は下に載せる〕・`outbox_stop_restart_pg`・`session_two_instances_pg`・`session_renewal_record_pg`、直す前の形でデッドロックを数える `refresh_deadlock_free_pg`・`refresh_deadlock_repro_pg`）と、壊れたデータを拒むことの確かめ（`tombstone_ledger_pg`・`pairwise_id_table_scan` など）は載せない。
語と名前による検索で、全数の保証ではない。
「試験の中の判定」はケース id を持たない行で、ID は試験の file が根拠に引くもの。

| 契約 | 変異の ID | 壊し方 | 不合格になるべきもの | 置き場 | 状態 | 受ける段 |
| --- | --- | --- | --- | --- | --- | --- |
| pairwise_id | `Split`・`DropUnique`・`OwnCandidate`・`Overwrite` | `audb72-` の 4 件と同じ 4 形を DB で行う | `AUDB-72/concurrent-first`・`AUDB-72/keeps-first-value`・`AUDB-72/saved-before-use` | `A/pairwise_id_mutation_pg.rs`・`A/common/pairwise_mutant.rs` | 実装あり | #5236 |
| token（保存の形） | `M25-1` | refresh の平文を列に保存する | 全表のダンプの走査 | `A/storage_dump_m25_1_pg.rs` | 実装あり | #5236 |
| recovery_code（保存の形） | `M4-2` | 復旧コードの秘密部を平文で保存する | 全表のダンプの走査 | `A/storage_dump_m4_2_pg.rs` | 実装あり | #5236 |
| 再試行（入口の外） | `M16-1` | 巻き戻った試行で読んだ値を成功として返す | 試験の中の判定 | `A/serialization_rollback_pg.rs` | 実装あり | #5236 |
| audit | `M22-1`・`M22-2`（相当） | 更新・削除の権限が広い、アプリと管理が同じ主体 | 追記だけのケース（`AUDB-50/append-only`） | `A/audit_contract_pg.rs` | 実装あり | #5236 |
| recovery_code（消費） | `M4-1` | 消費の未消費の条件を外す | `ADB-4`（`recovery_code::cases` の番号 1・2。遅延の 2 ケース） | `A/recovery_code_contract_pg.rs` | 実装あり | #5236 |
| invitation | `M6-1` | 消費の全文を別々に自動 commit する | `ADB-6/injection`・`AUDB-53/injection-retry`・`AUDB-15/redeem-duplicate-rolls-back`・`AUDB-15/redeem-contact-case-variant` | `A/invitation_contract_pg.rs` | 実装あり | #5236 |
| consume_once（state） | `M7-1` | プロセスの中のロックだけで守り、読んだ後に無条件で書く | 試験の中の判定（2 プロセスで成功がちょうど 1 件。`AUDB-15`） | `A/consume_once_multiprocess_pg.rs` | 実装あり | #5236 |
| expiry_boundary（state） | `M8-1` | 期限の比較に DB の現在時刻を使う | 試験の中の判定（期限の境界。`AUDB-16`） | `A/expiry_boundary_pg.rs` | 実装あり | #5236 |
| token の同時提示 | `M11-1` | 回転の消費を読んでから無条件に書く 2 操作にする | 試験の中の判定（回転がちょうど 1 件。`AUDB-19`） | `A/refresh_concurrent_m11_1_pg.rs` | 実装あり | #5236 |
| issuance | `M15-1` | 再試行の前の照会と要求 ID の一意の制約を外す | 試験の中の判定（切断の後の件数と再送の一致。`AUDB-28`） | `A/issuance_disconnect_pg.rs` | 実装あり | #5236 |
| type_roundtrip | `M21-2` | ミリ秒の時刻を秒に丸める | `ADB-21/millis` | `A/type_roundtrip_pg.rs` | 実装あり | #5236 |
| 進行中の状態の保存先 | `SplitConsume`（番号なし） | 消費を読んでから無条件に書く 2 操作にする | 試験の中の判定（`AUDB-73/split-consume-detected`） | `A/flow_state_contract_pg.rs` | 実装あり | #5236 |
| token の同時提示（再試行） | `CountingPreFixStore`（番号なし） | 40P01 を再試行せず呼び出し側へ返す | 試験の中の判定（`AUDB-82`） | `A/refresh_deadlock_surfaced_pg.rs`・`A/common/deadlock_absorb.rs` | 実装あり | #5236 |
| session（指定の失効） | `SplitOwnRevoke`（番号なし） | 確認と失効を分け、条件を見直さない | 試験の中の判定（`SESS-29`） | `A/session_own_revoke_race_pg.rs` | 実装あり | #5236 |
| 登録の完了の入口（招待の消費） | `ForgetsConsumption`（番号なし。陰性対照） | 招待を未消費に戻してから確定する（連絡先の一意も外した DB） | 試験の中の判定（競合の成功の数。`LIFE-10`・`LIFE-11`） | `A/registration_finish_pg.rs` | 実装あり | #5236 |
| 登録の完了の入口（再送の照合） | `ReturnsFirstPrincipal`（番号なし。陰性対照） | 鍵を照らさず最初の記録の本人を返す | 試験の中の判定（同じ本人の件数） | `A/registration_finish_pg.rs` | 実装あり | #5236 |
| pairwise_id（2 プロセス） | `Split`・`DropUnique` | 上の行の `A/common/pairwise_mutant.rs` の 2 形を 2 プロセスから当てる | 試験の中の判定（`AUDB-72` の (b)） | `A/pairwise_id_multiprocess_pg.rs` | 実装あり | #5236 |

## 2026-12-29 の追記（#5236。上の文は記録した時点のもの）

「表と置き場の対応」で #5236 とした全数の確かめ（表の全部のケースに変異があるか）は、#5236 では行っていない。[`t718-detect-storage.md`](./t718-detect-storage.md) の「検知できなかった形と、確かめていない範囲」に置き、#5239 の入力にする。

「計画の行」の実装先（ID は仮称で人の確認待ち）:

- `token::agent_reuse_cases`・`agent_reuse_injection_cases`: `M/agent_reuse_audb55.rs`（`audb55-` の 6 件）。`audb55-separate-autocommit` は注入の表だけで落ちる。
- `AUDB-74/link-record-same-unit`・`unlink-record-same-unit`: `M/identity_link_unlink_m74.rs`（`m74u-link-record-before-decision`・`m74u-unlink-record-before-decision`）。

base の後に入った表と口の変異（新しい変異は書いていない。数え方は「偽の実装の切り替え」と同じ）:

| 契約（表） | 変異の ID（代表） | 壊し方 | 不合格になるべきケース id | 置き場 | 数 | 状態 | 受ける段 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| auth_code（`session_scope_cases`） | `IgnoresScope` | 交換がスコープを見ない | `LIFE-29/exchange-recovery-scope`・`LIFE-29/exchange-unsaved-scope` | `T/auth_code_session_scope_fake.rs` | 17 | 実装あり | #5236 |
| invitation（`issuer_cases`） | `IgnoresIssuer` | 発行者を見ない | `LIFE-10/redeem-issuer-disqualified` ほか | `T/invitation_issuer_fake.rs` | 22 | 実装あり | #5236 |
| invitation（`revoke_cases`） | `RevokesConsumed` | 消費済みを取り消す | `HOST-11/revoke-consumed-or-unknown` | `T/invitation_issuer_fake.rs` | 上の行と共通 | 実装あり | #5236 |
| session（`session_touch_cases`） | `IgnoresIdle` | 無操作の期限を見ない | `SESS-19/touch-idle-boundary` ほか | `T/session_touch_fake.rs` | 10 | 実装あり | #5236 |
| `ledger_application`・`ledger_backed`・`tombstone_ledger` の増分 | 上の表の 3 行 | 欠番の記録・印・再適用の壊れ方を追加 | 置き場のファイルが正 | `T/ledger_fake.rs` | 61 から 97 | 実装あり | #5236 |
| `client` の保存の口（`suite::session_token_store`。別の形の入口） | `NoExclusion` | 保持中でも取得が完了する | ケース名 `exclusion`・`shared exclusion` | `crates/db-tests/src/contract/session_token_store/mocks/`（`subject.rs` の `Fault`、対照表は `table.rs`） | 118 | 実装あり | #5236 |

`A/invitation_contract_pg.rs` には、発行者を確かめない消費の陰性対照（`consume_as_m6`）が増えた。

`TASK-617` 8/8（#1554）で、台帳の `Mode` は `T/ledger_store/mod.rs` へ移り（試験の関数は `T/ledger_fake.rs` のまま）、`AUDB-68`・`ORST-13` に当たる 38 件を `M/ledger_audb68.rs`（`audb68-`）へ登録した。一覧は `task-617-mutations.md`。

追記（#8176。上の文は記録した時点のもの）: `ledger_backed::effects::effect_cases`（5 件）の変異 29 件を `M/ledger_audb68.rs` へ足し、`audb68-` は 67 件。一覧は `task-617-mutations.md`。

追記（#8189）: 台帳の状態の表の `Mode`（`Effects*` の 15 件）を `M/ledger_audb68.rs` へ足して、`audb68-` は 82 件。招待の表の壊した形は `T/ledger_store/invitations.rs` の `Broken`（5 件）で、`T/ledger_fake.rs` が見る。

追記（#8189 の監査の指摘の直し。上の文は記録した時点のもの）: 状態の表の `Mode` は 6 件増えて 21 件、`audb68-` は 88 件。招待の表の `Broken` は 6 件。

追記（#8189 の 2 回目の監査の指摘の直し）: 状態の表の `Mode` は 6 件増えて 27 件、`audb68-` は 94 件。

追記（#8189 の 3 回目の監査の指摘の直し）: 状態の表の `Mode` は 3 件増えて 30 件（うち 1 件は合格を確かめる対照）、`audb68-` は 96 件。

追記（#8243）: `ledger_backed::lineages::lineage_cases`（11 件）の変異 56 件を `M/ledger_lineages.rs` に置いた（`audb18-`。`audb68-` の件数は変わらない）。一覧は `t617-lineage-effects.md`。

追記（#8261）: `M/ledger_lineages.rs` に 2 件足して 58 件。`T/ledger_store/mod.rs` の `Mode` に、記録と `keep_session` の両方があるときだけ壊れる形などを 35 件足し、`T/ledger_fake.rs` が落ちるケースを固定する。`audb68-` は 1 件足して 97 件。通知と記録の 3 件と、削除・復旧が passkey を残す 2 件は、落ちるケースが 1 件ずつ増えた。

追記（#8267）: `T/principal_scope_fake.rs` に残す行があるときだけ壊れる形などを 9 件、`T/ledger_store/mod.rs` の `Mode` に 2 件足した。落ちるケースは各ファイルの試験が固定する（`M/` には足していない）。

追記（#8259）: `contract/token/revoked_reuse.rs` の 2 表の変異 16 通りと、失効済みの系列で発行先を照らさない形 1 通りを `T/revoked_reuse_fake.rs` に、認可コードの再提示の 2 通りを `T/session_renewal_tokens_fake.rs` に置いた。`M/agent_reuse_audb55.rs` に、巻き込んで失効させる系列の消費済みの印を失う形を 1 件足した（`AUDB-55` の集計には数えない）。
