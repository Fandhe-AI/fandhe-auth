# TASK-724 イベント・監査の送出のポートの使い方・確認結果の記録

## 位置づけ

- 対象: `TASK-724`（#5273）の 1/10〜10/10（#5274〜#5283）。実装の PR は #6287・#6639・#6649・#6656・#6670・#6676・#6680・#6684・#6688。
- 行は `HOST-10`〜`HOST-13`（関連: `HOST-24`・`HOST-25`・`LIB-13`・`AUDB-26`・`THRT-25`・`SECR-23`）。
- base: `97326b4`。spec の pin: `9d9f12c54e97c822b7a148be48b96ebbd5cec084`。
- 全ての行は検討中のまま。この文書は「確定」への変更でも、規則 1 の確認の記録でもない（`ACPT-7`）。型・module の名前は仮称（〔提案〕）。
- 使い方の短い版と通る例は `crates/core/src/auth_event_sink.rs` の module doc（doctest）にある。

## 成果物と置き場の対応

| 成果物 | 置き場 |
|---|---|
| ポートの契約 | `auth_event_sink.rs`（`AuthEventSink`・`SinkError`）、`auth_event_sink/attempt.rs`（`record_attempt`・`AttemptOutcome`・`RefusedOutcome`）、`db_contract/recorded_change.rs`（`Recorded`・`ChangeKind`・`ChangeRecord`） |
| イベント種別の一覧 | `AuthEvent`（17 種）と、下の表 |
| 失敗の試験 | `auth_event_sink/attempt.rs`・`fake.rs`・`contract_tests.rs`、`crates/core/tests/auth_event_sink.rs`・`recorded_change.rs` |

## 使い方（組込み先向け）

### 今できること

- `AuthEventSink` を実装する。義務は次の 3 つ（`HOST-10`・`HOST-12`・`HOST-25`）。
  - 記録できないときは `Err(SinkError)` を返し、黙って捨てて `Ok` を返さない。
  - `HOST-13` の「含めない項目」に当たる形に変えて残さない。
  - `Send + Sync` を満たす。
- 本体は拒否で終わる試行を `record_attempt` で 1 回送る。戻りの `into_parts` で外向きの結果と記録の成否に分かれる。

| sink の返り値 | 組込み先の扱い | 外向きの結果 |
|---|---|---|
| `Ok(())` | 何もしない | 変わらない |
| `Err(Retryable)`・`Err(Unknown)`・`Err(Timeout)` | 再送・通知を組込み先が決める | 変わらない（`THRT-25`） |
| 応答なし | 本体も `Pending` のまま。期限は組込み先が持つ | 確定しない |

- `Timeout`・`Unknown` を「記録されていない」と断定しない。
- 状態を変える操作は `Recorded` を使い、記録を書けないときは操作ごと失敗させる（`HOST-11`・`HOST-12`。実装側の義務）。

### 集約・保管・照会は組込み先の担当

- 本体は口と送る内容の型だけを持つ（`LIB-1`・`D-2026-10-30-1`）。集約・保管・照会は本体で実施しない。
- 再送・期限・操作別の拒否／継続の表も組込み先が持つ（`Q-2026-10-30-18`）。

### まだできないこと（待ち先）

- `AuthEvent` は crate の外から作れない。Plugin・組込み先からの送出の道は無い。作り口の追跡先は未定で、人に伺う。
- 各種別の欄は `TASK-752`・`TASK-768`・`TASK-210`・`TASK-205`・`TASK-385`・`TASK-560`・`TASK-786`。`ChangeRecord` の欄は `TASK-611`。
- 契約テストと代替アダプター（`fake`）は `cfg(test)` で、crate の外から流せない。提供形は `TASK-718`。
- 並行呼び出しは `TASK-727`。`HostDeps` と `dyn` の取り方は `TASK-714`。
- `AAUD-30` の欄の走査は `TASK-500`。
- ストレージ側の巻き戻しの後の監査（`AUDB-26`）は `TASK-601`。`Recorded` の実ストレージへの結線は未定。

## イベント種別の一覧

`AuthEvent`（sink へ送る。コードの `source_id` と doc の出典に合わせた）。

| 列挙子 | 出典 | 区分 | 欄の追跡先 |
|---|---|---|---|
| `Rejected` | `PKEY-36` | 失敗の試行 | `TASK-210` |
| `CounterRegression` | `PKEY-31` | 失敗の試行 | `TASK-205` |
| `NoticeDestinationUnresolved` | `RVPG-18` | 診断 | `TASK-385` |
| `LedgerRecordWithoutActor` | `ORST-4` | 診断 | `TASK-560` |
| `IssuanceHaltStarted` | `AVLB-39` | 診断 | `TASK-786` |
| `IssuanceHaltEnded` | `AVLB-39` | 診断 | `TASK-786` |
| `ExternalLoginStarted` | `PLG-1` | 参照 | `TASK-752` |
| `ExternalLoginBeginRejected` | `PLG-23` | 失敗の試行 | `TASK-752` |
| `ExternalLoginSucceeded` | `IDLK-7` | 参照 | `TASK-752` |
| `ExternalLoginCompletionRejected` | `PLG-32` | 失敗の試行 | `TASK-752` |
| `ExternalIdentityLinkRejected` | `IDLK-7` | 失敗の試行 | `TASK-752` |
| `ExternalIdentityUnlinkRejected` | `IDLK-7` | 失敗の試行 | `TASK-752` |
| `ApiKeyRejected` | `AMTH-18`・`AMTH-22` | 失敗の試行（欄 `ApiKeyEventDetail` は `TASK-768` 1/6 で足した。本人の内部 ID は置かず、置き方は伺い中） | `TASK-768` |
| `ApiKeyAccepted` | `AMTH-22` | 参照（`TASK-768` 1/6 で足した。置き場は人の確認待ち） | `TASK-768` |
| `TotpRejected` | `AMTH-22`・`AMTH-3` | 失敗の試行 | `TASK-768` |
| `DeliveredCodeSendRequested` | `AMTH-11` | 参照 | `TASK-768` |
| `DeliveredCodeRejected` | `AMTH-22`・`AMTH-9` | 失敗の試行 | `TASK-768` |

契約の中で記録する `ChangeKind`（sink には置かない。`HOST-11`）。

| 列挙子 | 意味 |
|---|---|
| `Issuance` | 発行 |
| `Revocation` | 失効 |
| `Link` | 連結 |
| `Unlink` | 解除 |
| `PrincipalCreation` | 本人の作成 |
| `FirstPasskeyGrantIssuance` | 最初の passkey の登録の許可の発行 |
| `FirstPasskeyGrantConsumption` | 同じ許可の消費 |

## 読み違えの注意

- `AuthEvent` と `ChangeRecord` は別の型で、取り違えられない。
- `AuthEvent` の `Debug` は列挙子名だけを出す。
- `AttemptOutcome` は結果だけ・成否だけを取り出す口を持たない。
- `RefusedOutcome` は封印されていて、許可の印を載せられない（記録の失敗で権限を増やす継続を作れない）。
- 型があることを行を満たしたことと読まない。
- 参照モデル（`MemStore`）は〔モック〕で、実ストレージで同じ単位になることの根拠ではない。

## 行と試験の対応

試験名は `crates/core/src/auth_event_sink.rs` と `auth_event_sink/` の下、`crates/core/tests/` の実名。

| 行 | 本体で確かめたこと | 残り |
|---|---|---|
| `HOST-10` | `auth_event_sink.rs` の `kinds_are_distinct_and_have_sources`・`debug_shows_only_the_variant_name` と秘密値を載せられない `compile_fail` の doctest、`fake.rs` の `host_10_accept_stores_event`、`tests/auth_event_sink.rs` の `external_impl_compiles_and_is_send_sync` | `AAUD-30` の走査（`TASK-500`）。欄（各 TASK）。Plugin にも同じ型で課す道（作り口が無い） |
| `HOST-11` | `contract_tests.rs` の `host_11_failed_attempt_audit_survives_rollback`・`host_11_reference_store_writes_one_unit`・`lib_13_unit_mutants_are_detected`、`auth_event_sink.rs` の `link_and_unlink_successes_are_not_auth_events`・`method_state_changes_are_not_auth_events`、`tests/recorded_change.rs` の `correct_impl_never_leaves_state_or_record_alone`・`one_store_keeps_states_records_and_successes_equal` | 実ストレージでの同じ単位（`AUDB-26`・`TASK-601`）。`ChangeRecord` の欄（`TASK-611`） |
| `HOST-12` | `attempt.rs` の `host_12_every_sink_error_kind_is_returned_as_is`・`host_12_outward_form_is_same_for_success_and_failure`・`host_12_pending_until_send_resolves`、`contract_tests.rs` の `host_12_record_attempt_calls_sink_once_and_keeps_kind`・`lib_13_caller_mutants_are_detected`、`fake.rs` の `host_12_every_sink_error_injected` | 再送・期限・操作別の表は組込み先 |
| `HOST-13` | `tests/recorded_change.rs` の `leak_scan_detects_synthetic_violation`・`contract_sources_do_not_reference_event_sink`、欄を持たない型と秘密値を載せられない `compile_fail` の doctest | 欄の走査（`TASK-500`）。欄を足すときの「含めてよい項目」の確認 |
| `HOST-24`（関連） | `contract_tests.rs` の `host_24_fake_passes_in_every_mode`・`host_24_independent_sink_passes`・`host_24_check_is_not_vacuous_for_fixed_sink`・`lib_13_sink_mutants_are_detected`、`fake.rs` の `host_24_no_response_stays_pending` | 組込み先が流せる形（`TASK-718`） |
| `HOST-25` | `fake.rs` の `host_25_send_sync`、`attempt.rs` の `host_12_record_attempt_future_is_send` | なし |

## 限界

- 試験は〔モック〕〔仮想〕で、行を満たした根拠にも「確定」にもならない（`ACPT-7`・`CG-2`）。
- AI の監査は人のレビュー（`TASK-83`）の代わりにならない。

## 人が決めること

- 名前・置き場・種別の集合・欄の無い形（〔提案〕）。
- 開始と完了の拒否を畳むか、連結の拒否と完了の拒否を畳むか。
- `ExternalLoginSucceeded` と `ChangeKind::Issuance` の重なり。
- `PrincipalCreation` と `LIFE-15` の食い違い。
- `TotpRejected` の範囲（登録時の最初のコードを含むか）。
- `DeliveredCodeSendRequested` と `AMTH-9` の重なり。
- `IDLK-7` と `HOST-13` の項目の差。
- 管理操作の拒否（`HOST-15`）を監査へ渡すこと。`task-725-host-authorizer.md` はこれを `TASK-724` で受けると書くが、`AuthEvent` には種別名が spec に無いとして入れていない。食い違いで、追跡先は未定。人に伺う。
- `AuthEvent` を crate の外から作る道の追跡先。

## 検証の記録

作業ツリーで新しく流した結果。rustc 1.100.0・cargo 1.100.0。

| コマンド | 終了コード | 結果 |
|---|---|---|
| `cargo test -p fandhe-auth-core --locked --lib auth_event_sink` | 0 | 29 passed・0 failed |
| `cargo test -p fandhe-auth-core --locked --doc auth_event_sink` | 0 | 実行する例 5 passed・`compile_fail` 7 passed・0 failed（追加した例を含む） |
| `cargo test -p fandhe-auth-core --locked --test auth_event_sink --test recorded_change` | 0 | 各 5 passed・0 failed |
| `make test`（`cargo test --workspace --locked`） | 0 | 130 件の `test result` の合計で 1706 passed・0 failed |
| `make lint` | 0 | 指摘 0 |
| `make check` | 0 | 指摘 0 |
| `make secret-scan` | 0 | 0 件 |

## 判定

（人が記入する。）

## 追記（2026-12-15。TASK-786 8/10・#5693）

`IssuanceHaltStarted`・`IssuanceHaltEnded` は欄 `detail`（`HaltEventDetail`）を持つ形に変えた（互換を保つ追加）。上の表の行は記録した時点のもので、書き換えない。詳細は `task-786-status-observer.md`。

## 追記（2026-12-25。`TASK-725` の残り・#7174。上の文は記録した時点のもので、書き換えない）

管理者の 5 操作の拒否は、種別 `AdminActionRejected`（欄 `AdminActionEventDetail`。操作の語・理由の語・時刻）を末尾に足して監査へ渡す形にした（互換を保つ追加。`HOST-13`・`HOST-15`）。種別を 1 つにし理由を固定の語で残すことは利用者の決定（`D-2026-12-22-7` の (3)(n)）で、上の「人に伺う」とした食い違いはこの形で受けた。

未決で、次は Claude の案（仮称・人の確認待ち。同 (5)(m)）。

- 種別名 `AdminActionRejected`。
- 操作の語: `invite`・`reinvite`・`suspend`・`resume`・`delete`。操作を欄に持つことも案。
- 理由の語: `host_denied`・`host_unavailable`・`host_timeout`・`host_failed`・`mark_mismatch`・`session_not_human`・`reauth_required`・`not_confirmed`・`method_missing`。
- 操作者と対象の識別子は載せない。どちらも任意の文字列で、`HOST-10`・`HOST-13`・`AAUD-42` との関係が決まっていない。決定の「`HOST-13` の範囲」は上限と読んだ。

`session_not_human` は、末尾が会話の識別子の名前に当たる語を避けた（`make console-iso` の C2。走査は変えていない）。
API Key の操作の拒否は `ApiKeyRejected` のままで、この種別を使わない。

## 追記（2026-12-31。`TASK-263` 3/10・#1862。上の文は記録した時点のもので、書き換えない）

拒否の理由の語に `self_target`（操作者自身を対象にした再招待）を足した（互換を保つ追加。仮称・人の確認待ち）。詳細は `task-263-reinvite-issue.md`。

## 追記（2026-12-31。#7881。上の文は記録した時点のもので、書き換えない）

公開の認可の口（`task-725-host-authorizer.md` の同じ日の追記）は全ての `AdminAction` を受けるので、`AdminActionEventDetail::operation` の語に `api_key_issue`・`api_key_revoke`・`api_key_scope_delegate` を足した（仮称・人の確認待ち）。上の「API Key の操作の拒否は `ApiKeyRejected` のままで、この種別を使わない」は crate の中の経路の話で、公開の口から API Key の操作を問うた拒否は `AdminActionRejected` になる。
