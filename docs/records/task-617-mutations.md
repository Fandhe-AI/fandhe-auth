# TASK-617 (8/8): 台帳の契約テストに変異を入れて検知を確かめる（#1554）

`task-617-ledger-contract.md`・`task-617-ledger-raw.md` の続き。根拠は `AUDB-68`・`ORST-3`・`ORST-9`・`ORST-10`・`ORST-13`。
変異の ID・形の名前は仮称で人の確認待ち。検知は〔モック〕で、上の行の充足や確定を示さず、組込み先の合格に数えない（`ACPT-7`・`CG-2`）。

## 置き場

| もの | 置き場 |
|---|---|
| 偽の実装と壊した形（`Mode`） | `crates/db-tests/tests/ledger_store/mod.rs`（`ledger_fake` と `mutation` が共有。`ledger_fake.rs` から中身を変えずに移した） |
| 変異の表と試験 | `crates/db-tests/tests/mutation/ledger_audb68.rs` |
| 追記の側の陰性対照 | `crates/core/src/ledger_append_tests.rs` とその子の module |

## `AUDB-68` との対応（枠に登録した 38 件。#8176 で 67 件、#8189 で 82 件、1 回目の監査の指摘の直しで 88 件、2 回目で 94 件、3 回目で 96 件）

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
- 変異の表が対象にする表の `AUDB-68/`・`ORST-5/`・`ORST-13/` のケースは、上の `automatic-actor-refused` を除き、どれも 1 つ以上の変異の狙いに入る（`every_audb68_case_and_part_has_a_ledger_mutant`）。

## 状態を読む表の変異（#8189。`contract::ledger_effects`）

この表を足すまで、本人・資格情報・鍵の効果の検知は接続の一覧で見える分だけだった（`audb68-drops-effect` は接続の一覧で落ちる）。
ケースは略号で、K=`AUDB-68/reapply-applies-each-kind`・L=`ORST-5/reapply-follows-latest-state`・A=`AUDB-68/reapply-again-keeps-state`・R=`AUDB-68/concurrent-reapply-keeps-state`・O=`ORST-5/older-record-arriving-late`・S=`ORST-13/skipped-record-keeps-state`。

| 変異の ID（`audb68-effects-` を省く） | 壊した形 | 不合格の集合 |
|---|---|---|
| `drop-principal`・`no-api-keys` | 番号だけを進めて本人の効果を落とす・停止と削除が API Key の失効を残さない | K L A R O S |
| `drop-credential`・`drop-key` | 番号だけを進めて資格情報・鍵の効果を落とす | K A R S |
| `changes-unrecorded` | 記録の無い対象まで変える | K L A R S |
| `api-keys-follow-latest` | 再開が API Key の失効を消す | L A R S |
| `rewrites-state` | 適用済みの停止・再開を書き直す | A R |
| `stale-state-write` | 同時の呼び出しが先に適用した状態を、番号を比べずに書く | R |
| `reactivates-deleted` | 削除の後の再開で戻る | L A S |
| `older-stop-wins` | 後から届いた古い停止で戻る | O |
| `rewrites-credential-time`・`rewrites-key-time` | 失効・退役の時刻を書き直す | A R |
| `applies-skipped-principal`・`-credential`・`-key` | 飛ばしたと報告しながら適用する | S |
| `api-keys-overwrite` | API Key の失効の番号を最大を取らずに上書きする | A R O |
| `state-write-clears-contact` | 停止・再開の書き込みが連絡先の再確認の印を消す | L A S |
| `stops-deleted` | 削除の後の停止で停止中に変える | L A S |
| `first-per-kind` | 1 回の並びで資格情報・鍵を種類ごとに最初の 1 件だけ書く | A R S |
| `last-per-kind` | 同じく最後の 1 件だけ書く | A R S |
| `picks-latest-before-actor` | 番号が最大の停止・再開を選んでから actor を見て飛ばし、手前の停止を落とす | S |
| `contact-write-reactivates` | 連絡先の変更の書き込みが停止・削除を有効に戻す | L S |
| `api-keys-write-reactivates` | API Key のまとめての失効の書き込みが停止・削除を有効に戻す | L S |
| `one-api-keys-revocation` | 1 回の並びで API Key のまとめての失効を 1 件だけ書く | L S |
| `picks-latest-destructive` | passkey・鍵・削除だけ、番号が最大の記録を選んでから actor を見る | S |
| `drops-behind-skipped` | 飛ばした記録より後ろの記録を、効果を書かずに済みにする | S |
| `two-per-kind` | 1 回の並びで資格情報・鍵を種類ごとに 2 つの対象までしか書かない | A R |
| `deleted-api-keys-go-back` | 削除の後の API Key のまとめての失効で、失効の番号を消す | L S |
| `picks-latest-connection` | 接続で、番号が最大の記録を選んでから actor を見る | S |

上の表の末尾 14 行は、前から順に 6 行が 1 回目、6 行が 2 回目、2 行が 3 回目の監査の指摘の直しで足した。期待を足す前の表には、どの形も合格した（`two-per-kind` は渡し直しの並びに 3 つ目の対象を足す前）。最後の 2 行は 3 回目の直しの前の表でも落ちる。`picks-latest-connection` は、接続の一覧の確かめ（`expect_connections`）を外すと状態の表に合格した（適用と素の記録の表では落ちる）。削除を終端として後のまとめての失効を無視する形は対照で、合格する（3 回目の直しの前は落ちた）。変異の理由の語は、件数まで固定した。

### 組み合わせの作り方と、期待に入れていない組（2 回目の直し。`ledger_effects/combos.rs`）

- L: 本人に効く 5 種類（停止・再開・削除・API Key のまとめての失効・連絡先の変更）の順序つきの 2 つ組の全部と、停止・削除で始まる 3 つ組の全部を、本人を分けて 1 回の並びと 3 回に分けた並びで適用する。期待は適用した記録の畳み込み（`model.rs` の `principal_after`）。
- S: 同じ対象に効く人の記録と飛ばす記録の組の全部（本人 25・資格情報 4・鍵 1・接続 4）× actor 3 種 × 前後の 2 向き。飛ばす記録が手前の向きは、人の記録だけを渡し直してから見る（手前を抜いた並びで、呼び出し元の通常の使い方ではない）。

期待に入れていない組:

- 失効・退役の時刻が記録の時刻と等しいか、2 件目の記録でどちらの時刻にするか（#8252）。（→ 2026-12-31: 記録の時刻と決まり〔`D-2026-12-31-3` の (3)(r)〕、`ledger_effects` が見る。番号の順に届かないときは未定）
- 削除済みの本人の連絡先の再確認の印（削除の後の連絡先の変更、連絡先の変更の後の削除）。契約の文から決まらない（#8252）。
- 手前の記録を飛ばしたとき、後ろの人の記録を最初の呼び出しで適用するか、後で適用するか（どちらも通る。#8252）。
- 再開で始まる・API Key の失効で始まる・連絡先の変更で始まる 3 つ組（#8252）。
- 同じ対象の 3 件以上に飛ばす記録が混じる組（#8252）。
- 削除の後の API Key のまとめての失効で、失効の番号を進めるか（契約の文が無い。削除の番号以上なら通す。#8252）。
- セッション・refresh の失効（#7896）と、対象の ID の型が無い 4 種類（#1583）。

削除の後の停止で失効の番号が進む期待は、`reapply_ledger_records` の説明の文から出している。この文を契約に残すかは #8252 の問いのまま。

`ledger_fake.rs` は、同じ 27 の形が `ledger_application` と `ledger_raw_records` には合格することも固定する。
招待の表 `contract::ledger_invitations` の壊した形（停止で残す・最終の状態だけを見て残す・古い停止で残す・削除で残す・渡し直しで新しい招待まで消す・停止では残し再開の適用で使えなくする）は `ledger_fake.rs` の `life10_broken_forms_fail_the_aimed_invitation_cases` が見る。`Mode` でなく別の包みの型なので、枠には登録しない。最後の形は、停止だけを渡すケース（`LIFE-10/reapply-stop-then-resume-later`）を足す前の表には合格した。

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
| 同じ記録の渡し直しで失効・退役の時刻を書き直す | #8189（→ 済み） |
| 飛ばしたと報告しながら本人・資格情報・鍵へ適用する | #8189（→ 済み） |
| 失効・退役の時刻が記録の時刻と違う | #8252（契約の文に無い。人の判断待ち）（→ 2026-12-31: 記録の時刻と決まり〔`D-2026-12-31-3` の (3)(r)〕、`ledger_effects` が見る。番号の順に届かないときは未定） |
| 番号で重複を除いた上で、同じ資格情報・鍵への別の新しい記録が、後の呼び出しで失効・退役の時刻を上書きする（コードの読みで、実行して確かめていない） | #8252（契約の文に無い。人の判断待ち）（→ 2026-12-31: 記録の時刻と決まり〔`D-2026-12-31-3` の (3)(r)〕、`ledger_effects` が見る。番号の順に届かないときは未定） |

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

## 追記（#8176・2026-12-29。上の文は記録した時点のもの）: 削除・復旧の失効と途中の失敗

表 `contract::ledger_backed::effects::effect_cases`（5 件。名前は全て仮称で人の確認待ち）を足し、`suite::ledger_backed` で `ledger_backed::cases`（12 件）の後に流す。上の「今のケースで検知できない形」の #8176 の行はこの追記で扱う。合格は行の確定にも組込み先の合格にも数えない（`ACPT-7`）。

### ケースと変異（枠の登録は 67 件）

全て `AUDB-68/` の下のケース。追加の 29 件の表は `ledger_backed::effects`。

| 狙いのケース | 見ること | 変異の ID（`audb68-`） |
|---|---|---|
| `removal-revokes-sessions` | 削除の後に有効な passkey 1・通常と復旧のセッション 0・番号の到達 | `removal-keeps-sessions`・`-keeps-recovery-sessions` |
| `recovery-revokes-sessions` | 復旧の後に有効な passkey は新しい 1 件・通常と復旧のセッション 0 | `recovery-keeps-sessions` |
| `interrupted-removal-changes-nothing` | `CREDENTIAL_POINTS` の各点で状態と 2 つの番号が不変・記録が未適用・同じ記録でやり直せる | `interrupted-removal-leaves-row`・`-moves-applied`・`-keeps-state` |
| `interrupted-recovery-changes-nothing` | 復旧の完了の各注入点で同じ。別の入れ物で 1 件目だけを再適用すると、適用済みの番号が 1 件目で止まる | `interrupted-recovery-leaves-row`・`-moves-applied`・`-keeps-state`・`-leaves-later-row` |
| `revoked-passkey-removal-revokes-sessions` | 失効済みの passkey の記録つきの削除が `Ok`・残るセッションを失効・通知を重ねない | `revoked-removal-keeps-sessions`・`-refused`・`-repeats-notice` |

失効済みの passkey の削除の期待は、`RevocationStore::revoke_credential_with_notice` の契約の doc（`ledger_entry` があるときの義務）による。

### PostgreSQL の参照実装

`ledger_backed_ops_pg`（16 件）・`principal_scope_pg`（12 件）・`recovery_flow_contract_pg`（1 件）を `-- --ignored` で流して失敗 0。表は 2 つで 17 件。削除の 3 ケースは、削除の前に復旧セッションも開く。

参照実装を一時的に壊して流し、戻した（コミットしていない）。

| 一時の変更 | 落ちたケース |
|---|---|
| 削除が残りのセッションを失効させない | `removal-revokes-sessions`・`interrupted-removal-changes-nothing`・`revoked-passkey-removal-revokes-sessions` |
| 失効済みの削除だけセッションを残す | `revoked-passkey-removal-revokes-sessions` |
| 削除の番号の行を先に確定する | `refused-removal-keeps-numbers`・`interrupted-removal-changes-nothing` |
| 復旧の完了がセッションを失効させない | `recovery-revokes-sessions`・`interrupted-recovery-changes-nothing` |
| 復旧の番号の行を先に確定する | `refused-recovery-keeps-numbers`・`interrupted-recovery-changes-nothing` |
| 失効の文が復旧のスコープのセッションを残す | `removal-revokes-sessions`・`interrupted-removal-changes-nothing`・`revoked-passkey-removal-revokes-sessions` |

最後の行は `ledger_backed_ops_pg` だけを流した。復旧の 2 件目の番号の行だけが残る形は、偽の実装だけで確かめた（参照実装では壊して流していない）。

### 見ない範囲と未決（決める人は利用者）

- 偽の実装の注入は位置を区別しない。位置ごとの違いは参照実装だけで流れる。
- 確定したかもしれない `Unknown`（成否不明）と、削除・復旧の同時実行（#1563 ほか）は見ない。
- 再適用で済んだ番号と同じ記録で操作をやり直したときの結果は、契約の文に明記が無いので期待に入れない。
- 再適用そのものがセッションを失効させるかは期待に入れない（#7896）。
- 通知の件数の厳密値（契約の doc で仮置き）と、`keep_session` を付けた失効済みの passkey の削除は期待に入れない。（→ 2026-12-30: 系列と `keep_session` つきのセッションは `lineages::lineage_cases` で見る）
- 系列の失効は見ない。契約の doc は `ledger_entry` があるとき残るセッションと系列の失効を義務にしているが、読み戻し（`RecoveryObservation`）に系列の件数が無い。記録つきの経路で系列を残す実装は合格し、番号が済みになるので再適用の対象からも外れる（`TASK-617` の残り。#8243）。（→ 2026-12-30: #8243 で表 `lineages::lineage_cases` を足し、系列と `jti` の失効を見る。通知の件数などは見ない〔`t617-lineage-effects.md`・#8256〕）
- 途中の失敗で番号の行だけが残る形は `expect_confirm` とその後の番号の読み直しで落とし、復旧の 2 件の記録のうち 2 件目の行だけが残る形は 1 件目だけの再適用で落とす。番号を飛ばして採る台帳では、後者は落ちない（コードを読んだ判断で、実行では未確認）。

### 監査の指摘の直し（AI による一次監査。この PR の分は高 0・中 0・低 3、以前からの中 3）

直した点（仮称・人の確認待ち。件数 5 のケースは変えていない）。

- 以前からの中: 削除の後に通知と変更の記録の増加、復旧の後に通知の増加と未使用のコードが新しい組だけであること、別の本人（削除・復旧・失効済みの削除の 3 ケース）が変わらないことを見る。件数の厳密値は見ない。
- 失効済みの passkey の削除では通知と記録の増加を見ない（残るセッションの失効で通知を足すかは契約の doc に無い）。（→ 2026-12-30: この読みは改める。契約は失効・通知・記録を 1 つの操作とする。#8261）
- 低 1: 偽の実装が注入の位置を控え、`effect_cases_call_every_injection_point` が削除・復旧の 7 点ずつを見る。
- 低 2: 下の変異を足した。低 3: CHANGELOG の `RecoveryFlowSeed` の文を直した。

変異の結果（`tests/mutation/ledger_audb68.rs`。不合格の理由の語まで照らす）。「前」は期待を足す前に効果の表を流した結果。

| 変異の ID（`audb68-`） | 前 | 後に落ちるケース |
|---|---|---|
| `removal-silent`・`removal-skips-notice`・`removal-skips-record` | 合格 | 削除・途中で失敗した削除のやり直し |
| `recovery-silent`・`recovery-keeps-old-codes`・`recovery-drops-new-codes` | 合格 | 復旧・途中で失敗した復旧のやり直し |
| `removal-revokes-other-passkeys`・`removal-ends-other-sessions` | 合格 | 削除・失効済みの削除 |
| `recovery-revokes-other-passkeys`・`recovery-ends-other-sessions` | 合格 | 復旧 |
| `recovery-keeps-recovery-sessions`・`recovery-keeps-normal-sessions` | 不合格 | 復旧・途中で失敗した復旧のやり直し |
| `interrupted-removal-leaves-notice`・`-leaves-record` | 不合格 | 途中で失敗した削除 |
| `interrupted-recovery-leaves-notice`・`-leaves-record` | 不合格 | 途中で失敗した復旧 |

残る限界: 足した期待は PostgreSQL の参照実装を壊して流していない（偽の実装だけ）。別の本人は途中の失敗の 2 ケースには置かない。
残りの追跡先: refresh の系列の失効は #8243、済んだ番号でのやり直しは #7896、削除・復旧の同時実行は #1563。（→ 2026-12-30: refresh の系列の失効は #8243 で足した。残る形は #8256）

追記（#8189）: 2026-12-29、`4236392a9` に #8189 の変更を加えた作業ツリーで `cargo test -p fandhe-auth-db-tests --locked` を流し、失敗 0（終了コード 0）。上の PostgreSQL の表と、`cargo test -p fandhe-auth-adapter-pg --locked --test ledger_contract_pg --test ledger_application_pg --test invitation_contract_pg -- --ignored --test-threads=2`（壊す前の形。1 件・26 件・15 件）も手元の Docker で流した。

追記（#8189。上の文は記録した時点のもの）: `main`（`380279fd3`。#8176 の表を含む）を取り込んだ後、`make lint`・`make test`・`make check` と、`ledger_contract_pg`・`ledger_application_pg`・`invitation_contract_pg`・`ledger_backed_ops_pg`（`-- --ignored`）を流して失敗 0。変異の登録は 82 件。

追記（#8189 の監査の指摘の直し。上の文は記録した時点のもの）: 状態の表は 6 件のまま、招待の表は 5 件、変異の登録は 88 件。足した期待は、偽の実装と PostgreSQL の参照実装（壊していない形）で流した。参照実装を壊して落ちることは確かめていない。

追記（2 回目の監査の指摘の直し。上の文は記録した時点のもの）: 状態の表は 6 件・招待の表は 5 件のまま、変異の登録は 94 件。足した期待は、偽の実装と PostgreSQL の参照実装（壊していない形）で流した。参照実装を壊して落ちるかは確かめていない（#8252）。

追記（3 回目の監査の指摘の直し。上の文は記録した時点のもので、書き換えない）: 変異の登録は 96 件。`combos.rs` の単体試験が、`LedgerEntryKind` の列挙子が `all_changes` か対象の無い 5 種類の一覧のどちらかにあること（定義の文を読む）と、`all_changes` の全種類が組み合わせに出ることを見る。

追記（2026-12-31・#8252。上の文は記録した時点のもの）: 再適用の時刻の表・壊した形・確かめの記録は 同じ場所の、接頭辞 `task-617-` を付けた `mutations-reapply-times.md` に分けた。
