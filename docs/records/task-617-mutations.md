# TASK-617 (8/8): 台帳の契約テストに変異を入れて検知を確かめる（#1554）

`task-617-ledger-contract.md`・`task-617-ledger-raw.md` の続き。根拠は `AUDB-68`・`ORST-3`・`ORST-9`・`ORST-10`・`ORST-13`。
変異の ID・形の名前は仮称で人の確認待ち。検知は〔モック〕で、上の行の充足や確定を示さず、組込み先の合格に数えない（`ACPT-7`・`CG-2`）。

## 置き場

| もの | 置き場 |
|---|---|
| 偽の実装と壊した形（`Mode`） | `crates/db-tests/tests/ledger_store/mod.rs`（`ledger_fake` と `mutation` が共有。`ledger_fake.rs` から中身を変えずに移した） |
| 変異の表と試験 | `crates/db-tests/tests/mutation/ledger_audb68.rs` |
| 追記の側の陰性対照 | `crates/core/src/ledger_append_tests.rs` とその子の module |

## `AUDB-68` との対応（枠に登録した 38 件。#8189 で 53 件）

「番号」は、記録を添えた操作と適用済みの番号（`AUDB-68` の前提の適用済みの番号の記録）。狙い以外に落ちるケースと理由の語は表の試験が持ち、不合格の集合が完全に一致することを見る。

| 部分 | 変異の ID | `Mode` | 表 | 狙いのケース |
|---|---|---|---|---|
| (a) | `audb68-split-seq` | `SplitSeq` | `tombstone_ledger` | `AUDB-68/concurrent-append` |
| (a) | `audb68-late-insert` | `LateInsert` | `tombstone_ledger` | `AUDB-68/no-late-record` |
| (a) | `audb68-rewrites-previous` | `RewritesPrevious` | `tombstone_ledger` | `AUDB-68/append-read-back` |
| (a) | `audb68-lost-append` | `LostAppend` | `tombstone_ledger` | `AUDB-68/append-read-back` |
| (a) | `audb68-page-skips` | `PageSkips` | `tombstone_ledger` | `AUDB-68/append-read-back` |
| (e) | `audb68-drops-actor` | `DropsActor` | `tombstone_ledger` | `AUDB-68/append-read-back` |
| (c) | `audb68-applied-is-last` | `AppliedIsLast` | `ledger_application` | `AUDB-68/ledger-ahead-resolves` |
| (c) | `audb68-omits-kind` | `ReapplySilentlyOmitsKind` | `ledger_application` | `AUDB-68/ledger-ahead-resolves` |
| (c) | `audb68-truncates-id` | `TruncatesId` | `ledger_application` | `AUDB-68/accepted-ids-reapply` |
| (c) | `audb68-drops-effect` | `ReapplyDropsEffect` | `ledger_application` | `AUDB-68/accepted-ids-reapply`・`AUDB-68/ledger-ahead-resolves` |
| (d) | `audb68-reapplies-applied` | `ReappliesAppliedRecords` | `ledger_application` | `AUDB-68/reapply-twice-changes-nothing` |
| (d) | `audb68-number-goes-back` | `RepeatMovesNumberBack` | `ledger_application` | `AUDB-68/reapply-twice-changes-nothing` |
| (d) | `audb68-check-then-write` | `ReapplyChecksBeforeWrite` | `ledger_application` | `AUDB-68/concurrent-reapply-once` |
| (d) | `audb68-stale-number` | `ReapplyWritesStaleNumber` | `ledger_application` | `AUDB-68/concurrent-reapply-once` |
| (e) | `audb68-applies-automatic` | `AppliesAutomatic` | `ledger_application` | `ORST-13/automatic-actor-not-applied` |
| (e) | `audb68-checks-connection-only` | `ChecksConnectionActorOnly` | `ledger_application` | `ORST-13/automatic-actor-not-applied` |
| (e) | `audb68-hides-skipped` | `HidesSkipped` | `ledger_application` | `ORST-13/automatic-actor-not-applied` |
| (e) | `audb68-passes-skipped` | `AdvancesPastSkipped` | `ledger_application` | `ORST-13/automatic-actor-not-applied` |
| (e) | `audb68-continues-after-skipped` | `ContinuesAfterSkipped` | `ledger_application` | `ORST-13/automatic-actor-not-applied` |
| (e) | `audb68-applies-skipped` | `AppliesSkippedDisable` | `ledger_application` | `ORST-13/automatic-actor-not-applied` |
| (e) | `audb68-fills-actor` | `ReadFillsMissingActor` | `ledger_raw_records` | `AUDB-68/raw-record-read-as-stored`・`ORST-13/raw-record-not-applied` |
| (e) | `audb68-drops-refused` | `ReadDropsRefusedRecords` | `ledger_raw_records` | `AUDB-68/raw-record-read-as-stored`・`ORST-13/raw-record-not-applied` |
| (e) | `audb68-hides-automatic-raw` | `HidesSkippedAutomatic` | `ledger_raw_records` | `ORST-13/raw-record-not-applied` |
| (e) | `audb68-applies-automatic-raw` | `AppliesAutomatic` | `ledger_raw_records` | `ORST-13/raw-record-not-applied` |
| (e) | `audb68-hides-skipped-raw` | `HidesSkipped` | `ledger_raw_records` | `ORST-13/raw-record-not-applied` |
| (e) | `audb68-passes-skipped-raw` | `AdvancesPastSkipped` | `ledger_raw_records` | `ORST-13/raw-record-not-applied` |
| (e) | `audb68-continues-after-skipped-raw` | `ContinuesAfterSkipped` | `ledger_raw_records` | `ORST-13/raw-record-not-applied` |
| (e) | `audb68-applies-skipped-raw` | `AppliesSkippedDisable` | `ledger_raw_records` | `ORST-13/raw-record-not-applied` |
| 番号 | `audb68-removal-skips-applied` | `RemovalSkipsApplied` | `ledger_backed` | `AUDB-68/removal-advances-applied` |
| 番号 | `audb68-recovery-skips-applied` | `RecoverySkipsApplied` | `ledger_backed` | `AUDB-68/recovery-advances-applied` |
| 番号 | `audb68-removal-jumps` | `RemovalJumps` | `ledger_backed` | `AUDB-68/removal-stops-before-unapplied` |
| 番号 | `audb68-recovery-jumps` | `RecoveryJumps` | `ledger_backed` | `AUDB-68/recovery-stops-before-unapplied` |
| 番号 | `audb68-refused-removal-moves` | `RefusedRemovalMoves` | `ledger_backed` | `AUDB-68/refused-removal-keeps-numbers` |
| 番号 | `audb68-refused-recovery-moves` | `RefusedRecoveryMoves` | `ledger_backed` | `AUDB-68/refused-recovery-keeps-numbers` |
| 番号 | `audb68-refused-removal-leaves-row` | `RefusedRemovalLeavesRow` | `ledger_backed` | `AUDB-68/refused-removal-keeps-numbers` |
| 番号 | `audb68-refused-recovery-leaves-row` | `RefusedRecoveryLeavesRow` | `ledger_backed` | `AUDB-68/refused-recovery-keeps-numbers` |
| 番号 | `audb68-removal-keeps-passkey` | `RemovalKeepsPasskey` | `ledger_backed` | `AUDB-68/removal-advances-applied` |
| 番号 | `audb68-recovery-keeps-passkey` | `RecoveryKeepsPasskey` | `ledger_backed` | `AUDB-68/recovery-advances-applied` |

- 追記（#8189）: `audb68-lost-append` と同じく、`audb68-page-skips` で `AUDB-68/automatic-actor-refused` が落ちるのも陽性対照の側だけである。
- `AUDB-68/automatic-actor-refused` の拒否は core の型（`NewLedgerEntry::new`）が行い、保存先を壊しても落ちない。`audb68-lost-append` で落ちるのは陽性対照の側だけで、拒否の側は下の「追記の時点の拒否」で見る。このため、このケースはどの変異の狙いにも入れない。
- 4 つの表の `AUDB-68/`・`ORST-13/` のケースは、上の `automatic-actor-refused` を除き、どれも 1 つ以上の変異の狙いに入る（`every_audb68_case_and_part_has_a_ledger_mutant`）。

## 状態を読む表の変異（#8189。`contract::ledger_effects`）

この表を足すまで、本人・資格情報・鍵の効果の検知は接続の一覧で見える分だけだった（`audb68-drops-effect` は接続の一覧で落ちる）。
ケースは略号で、K=`AUDB-68/reapply-applies-each-kind`・L=`ORST-5/reapply-follows-latest-state`・A=`AUDB-68/reapply-again-keeps-state`・R=`AUDB-68/concurrent-reapply-keeps-state`・O=`ORST-5/older-record-arriving-late`・S=`ORST-13/skipped-record-keeps-state`。

| 変異の ID（`audb68-effects-` を省く） | 壊した形 | 不合格の集合 |
|---|---|---|
| `drop-principal`・`no-api-keys` | 番号だけを進めて本人の効果を落とす・停止と削除が API Key の失効を残さない | K L A R O S |
| `drop-credential`・`drop-key` | 番号だけを進めて資格情報・鍵の効果を落とす | K A R S |
| `changes-unrecorded` | 記録の無い対象まで変える | K A R S |
| `api-keys-follow-latest` | 再開が API Key の失効を消す | L A R S |
| `rewrites-state` | 適用済みの停止・再開を書き直す | A R |
| `stale-state-write` | 同時の呼び出しが先に適用した状態を、番号を比べずに書く | R |
| `reactivates-deleted` | 削除の後の再開で戻る | L A |
| `older-stop-wins` | 後から届いた古い停止で戻る | O |
| `rewrites-credential-time`・`rewrites-key-time` | 失効・退役の時刻を書き直す | A R |
| `applies-skipped-principal`・`-credential`・`-key` | 飛ばしたと報告しながら適用する | S |

`ledger_fake.rs` は、同じ 15 の形が `ledger_application` と `ledger_raw_records` には合格することも固定する。
招待の表 `contract::ledger_invitations` の壊した形（停止で残す・最終の状態だけを見て残す・古い停止で残す・削除で残す・渡し直しで新しい招待まで消す）は `ledger_fake.rs` の `life10_broken_forms_fail_the_aimed_invitation_cases` が見る。`Mode` でなく別の包みの型なので、枠には登録しない。

PostgreSQL の参照実装を一時的に壊して流した結果（手元の Docker。コミットしていない）:

| 一時の変更 | 落ちたケース |
|---|---|
| 停止・再開の「削除済みは変えない」条件を外す | L A R |
| 停止・再開の番号の比較を外す | O |
| 「適用済みなら効果を書かない」判定と、退役済みの鍵を書かない条件を外す | A R |

「適用済みなら効果を書かない」判定を残して、退役の時刻を書き直す形（鍵の条件を外し、退役の表の時刻を新しい値にする）だけを入れると、全件に合格した（適用済みの記録は効果を書かないため）。

## 枠に入れない判定

| 部分 | 壊した形 | 常設の陰性対照 |
|---|---|---|
| (a) | 採番と追記の分割・直前の記録の書き換え・番号の減少・書き手ごとの止まり | `ledger_race_fake.rs`（`splitting_the_sequence_from_the_append_fails`・`rewriting_the_previous_record_fails`・`a_decreasing_sequence_fails`・`blocks_per_writer_fail_only_across_processes`。ケース表でなく `judge_ledger_race` で見る） |
| (b) | 追記の失敗を無視して更新・DB を先に更新（追記が失敗しても更新してから失敗を返す形を含む）・特定の拒否や待ちを追記済みと読む | `ledger_first_tests.rs` の `orst9_broken_orders_are_detected`・`orst9_a_rejection_read_as_appended_is_detected`、`ledger_pending_tests.rs` の `orst9_updates_before_the_reply_are_detected` |
| (b) | 判定の中で失効の操作を呼んで結果を捨てる | `orst9_a_revocation_inside_the_judge_is_detected`（この段で追加） |
| (c) | 更新の失敗を追記の失敗（`Ledger`）として返す | `orst10_broken_outcomes_are_detected` の `mislabeling_failure`（この段で追加） |
| (e) | 複数件の変更を 1 件ずつ組み立てて追記する | `audb68_appending_one_by_one_is_detected`（この段で追加。判定は本番の試験と共有） |

## 追記の時点の拒否（常設の変異を置けない。一時的に変えて確かめた。コミットしていない）

拒否は型の規則なので、本番の source を一時的に変えて流し、戻した。`cargo test -p fandhe-auth-core --locked --lib ledger_append` と `cargo test -p fandhe-auth-db-tests --locked --no-fail-fast --test ledger_fake --test mutation`。

| 一時の変更 | 落ちた試験 |
|---|---|
| `NewLedgerEntry::new` の判定を印だけに掛ける（人の actor の判定を外す） | core 4 件（`audb68_automatic_actor_is_refused_before_the_ledger`・`audb68_refused_actor_never_reaches_the_update`・`audb68_one_refused_change_appends_none_of_the_batch`・`audb68_appending_one_by_one_is_detected`）、`ledger_fake` 7 件、`mutation` 2 件（`ledger_control_passes_the_tables_and_is_undetected_as_a_mutant`・`every_ledger_mutant_fails_exactly_the_expected_cases`） |
| `write_ledger_first` で追記の失敗を無視して番号 1 で続ける | core 12 件（`ledger_append` の 11 件と `passkey_delete` の `a_failed_ledger_append_leaves_the_store_untouched`）。db-tests は `write_ledger_first` を通らないので落ちない |

## PostgreSQL の参照実装で壊した形との対応

`task-617-ledger-raw.md` の「参照実装で壊して確かめたこと」の再適用の actor の判定は `audb68-applies-automatic`・`-raw`、NULL の actor の写しは `audb68-fills-actor`、`task-617-ledger-contract.md` の「再適用の 2 回続けて・同時（6/8）」の節の適用済みの判定は `audb68-reapplies-applied` に当たる。実際の DB の変異の全数の検知は `TASK-627`（#3254）。

## 今のケースで検知できない形

| 形 | 追跡先 |
|---|---|
| 記録を添えた操作で、途中の失敗の後に番号だけが済む・残るセッションを失効させない | #8176 |
| 再適用で番号だけを進め、本人・資格情報・鍵の効果を落とす・古い状態へ戻す | #8189（→ 済み。上の「状態を読む表の変異」） |
| 停止・削除を古い状態へ戻す | #8189（→ 済み） |
| 失効・退役の時刻を書き直す | #8189（→ 済み） |
| 飛ばしたと報告しながら本人・資格情報・鍵へ適用する | #8189（→ 済み） |
| 失効・退役の時刻が記録の時刻と違う | 未定（契約の文に無い。人の確認待ち） |

## 枠に登録しない `Mode`

- `ReapplyFailsOnUnusual`: 再適用が誤りを返すだけの形で、誤りだけの不合格は検知に数えない。`ledger_fake.rs` が見る。
- `OmitsApplied`・`BothLists`・`ListsByRecordKind`: `ORST-4/connection-in-one-list` だけを狙う形で、`ledger_fake.rs` が見る。
- 狙いが `AUDB-70` のケースの形（印・確かめた番号・欠番の操作と、それを同時に出す形など）: `TASK-618` の範囲で、`ledger_fake.rs` が見る。一部は `AUDB-68`・`ORST-13` のケースも落とす。
- `Correct`・`Gaps`・`RefusesUnusualAppend`・`RetriesConfirmOnce`: 正しい形。

## 範囲外

対象の ID の型が無い種類（#1583）、`D-2026-12-12-16`・`D-2026-12-12-17` で足された試験の残り（#1546 の「残り」のまま）。

## 結果

2026-12-29、`5ed796c67` にこの変更を加えた作業ツリーで流した（いずれも終了コード 0）。

| コマンド | 件数 |
|---|---|
| `cargo test -p fandhe-auth-db-tests --locked --test ledger_fake --test ledger_race_fake --test mutation` | 21 件・10 件・225 件（失敗 0） |
| `cargo test -p fandhe-auth-core --locked --lib ledger_append` | 43 件（失敗 0） |

変更前は同じ順に 21・10・222 件。足した 3 件の試験（`ledger_audb68`）の実行時間は 0.1 秒未満（`mutation` 全体の時間は手元の負荷で 24〜76 秒の幅があり、差は比べていない）。

追記（#8189）: 2026-12-29、`4236392a9` に #8189 の変更を加えた作業ツリーで `cargo test -p fandhe-auth-db-tests --locked` を流し、失敗 0（終了コード 0）。上の PostgreSQL の表と、`cargo test -p fandhe-auth-adapter-pg --locked --test ledger_contract_pg --test ledger_application_pg --test invitation_contract_pg -- --ignored --test-threads=2`（壊す前の形。1 件・26 件・15 件）も手元の Docker で流した。
