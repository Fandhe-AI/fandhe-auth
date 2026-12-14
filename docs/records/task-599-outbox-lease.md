# TASK-599 outbox の貸出の期限の設定（仮称）

`TASK-599` の記録。3/8（#786）で貸出の期限を設定の項目にした。#787〜#791 の記録も、後でこのファイルに追記する。
名前（`AuthConfig` の `outbox_lease`）は仮称・〔提案〕で人の確認待ち。型があることは `AUDB-22`・`AUDB-23` を満たしたことを意味しない（`ACPT-7`）。

## 値の決め方

- 貸出の期限は設定の項目 `outbox_lease` で受ける（`AUDB-23`）。値は本体に置かず、組込み先が設定で渡す。コードに直書きしない。
- 値は `AUDB-23` の行のとおり、可用性の目標と失効の伝播の条件から決める。PoC の値は要件の値ではないので既定値にしない。
- 期限つきの貸出と期限切れの取り直しは `AUDB-22`。強制終了からの回復時間の最大値が貸出の期限以下に収まることは
  `AUDB-23` の関係で、測定は #790、契約テストは #787〜#789 で扱う。
- 既定値は置かず未設定（`None`）で表す。出典が本体の ID の数値が無いため（`HOST-17`）。
- 検査（`outbox_lease_ms`、crate 内限定）が拒否するのは構造上の境界だけ: 未設定、ミリ秒で 0 になる値（貸出を外す形。`AUDB-22`）、
  契約の引数の型で表せない値。新しい数値の境界は作らない。

## 未決（決める人は利用者）

- `AUDB-23` の 2026-12-03 の追記の「既定の値」を置くか（出典のある数値が無い）。
- 数値の下限・上限（#5295）、全項目の一覧への追加（#5293）、`validate` からの呼び出しと拒否された設定で起動しないこと（#5294。実行は組込み先）。

## 4/8（#787）多送信者の送出

- ケース `ADB-14`（`outbox_lease_cases`）: 10,000 件を投入し、2 プロセス × 8 送信者が貸出 → 送出 → 完了を繰り返す（`AUDB-22` の強制終了なし）。
  規模は `TASK-599`・PoC-1 の形。値は試験の値で要件の値ではない（`AUDB-23`）。時刻は固定で渡し、時計は読まない（`AUDB-16`）。
- 合格の条件: 重複の送出（`jti` で数える）・取りこぼし・投入していない `jti`・完了の `false`・誤り・上限超過が 0 件、
  全送信者の終了後に期限切れの取り直しで貸せる件が 0 件、送出の回数と `jti` の種類が投入の件数と一致。不合格の理由は件数だけを載せる。
- 投入は試験準備専用の `OutboxNoticeSeed`（契約の操作ではない。記録の操作は `TASK-602`）。`cases()` の境界は変えていない。
- 「2 プロセス」は、PostgreSQL の試験では接続プールを分けた 2 つの store で表す。OS のプロセスの分離は未実施で、SIGKILL の #788 で足す。
  受け入れ条件の「2 プロセス」を満たしたかの判定は人に委ねる（`ACPT-7`）。
- 偽の実装（`crates/db-tests/tests/outbox_lease_concurrent.rs`）と PostgreSQL 参照実装での合格は、`AUDB-22` の確定にも組込み先の合格にも数えない。
- PostgreSQL 参照実装での実行（`outbox_lease_contract_pg`、`--ignored`、Docker）: 投入 10,000・送出 10,000・種類 10,000・重複 0・取りこぼし 0・
  上限超過 0・取り直しで貸せる件 0（1 回の実行の結果）。
  実行: 2026-12-14、`cargo test -p fandhe-auth-adapter-pg --locked --test outbox_lease_contract_pg -- --ignored`（`make it-db` が流す試験の 1 本）、終了コード 0。
  出力は `seeded=10000 sent=10000 distinct=10000 duplicates=0 missing=0 unexpected=0 complete_false=0 errors=0 over_limit=0 leftover=0`、1 passed。
- 公開の契約の追加（互換を保たない追加。`LIB-12`）: `contract::revocation` の `outbox_lease_cases` と trait `OutboxNoticeSeed`。
- 残り: SIGKILL（#788）・変異 M14-1・M14-2（#789。下の 6/8 で済み）・回復時間（#790）・重複の記録と再送の範囲（#791）。

## 5/8（#788）SIGKILL からの回復

- 試験: `crates/adapter-pg/tests/outbox_lease_sigkill_pg.rs`（`outbox_recovers_from_sigkill_without_loss`、`--ignored`、Docker）。
  契約の側の部品は `contract::revocation` の `run_outbox_sender`・`OutboxKillTally`・`tally_outbox_sends_after_kill`（名前は仮称で人が確定する）。
- 子プロセス: この試験のバイナリを `outbox_sender_child --exact --ignored` で起動し直す。接続先は stdin の 1 行で渡し、argv・環境変数に置かない。
  役割を環境変数・feature で切り替えない。子の入口は argv に自分の名前があるときだけ動き、`--ignored` の全件の流しでは何もしない。
  子は送出のたびに 1 行（`jti` を hex で）を stdout へ出して flush してから完了する。親は行を集め、kill で切れた末尾の行は数えず件数だけ記録する。
- 止める前の状態: 止められる側の 8 本は、各 100 件を送って完了した後の次の貸出で、完了せずに止まる（送出の途中の再現）。
  親は、8 本が止まったこと、止められる側が貸出を持つ未完了の行を DB で持つこと（`$n` のパラメータの SQL）、送出の合計が 2,000 件以上であることを待ってから SIGKILL する。
  止めた後は `signal == 9` を確かめ、貸出の期限が切れる前に未完了の行を読み直して件数が一致することを確かめる。貸出を持つ行が 0 件なら不合格にする。
- 合格の条件（`is_clean_after_kill`）: 取りこぼし・投入していない `jti`・完了の `false`・誤り・上限超過・終了後の取り直しで貸せる件が 0 件、
  `jti` の種類が投入の件数と一致、止める時に貸出を持っていた全件が生き残り側の送出に現れる。重複の送出は at-least-once として記録だけで、合否に入れない。
- 試験の値（要件の値ではない。`AUDB-23`）: 10,000 件、2 プロセス × 8 送信者、貸出の期限 20,000 ミリ秒、止まるまで 100 件。時刻は壁時計で、駆動の関数自身は時計を読まない（`AUDB-16`）。
- 強制終了なしの 2 つの OS プロセス版（#787 の引き継ぎ）も同じ仕組みで流し、重複 0・取りこぼし 0 を判定に入れる。
- 偽の実装（`outbox_lease_concurrent.rs`）では、止まった送信者の再現で集計が空振りしないことだけを確かめた（〔モック〕。正式な変異 M14-1・M14-2 は #789）。
- 実行: 2026-12-14、`cargo test -p fandhe-auth-adapter-pg --locked --test outbox_lease_sigkill_pg -- --ignored --nocapture`、終了コード 0、2 passed。出力（件数だけ）:
  - 強制終了なし: `seeded=10000 sent=10000 distinct=10000 duplicates=0 missing=0 unexpected=0 complete_false=0 errors=0 over_limit=0 leftover=0`
  - SIGKILL あり: `seeded=10000 sent=10008 distinct=10000 duplicates=8 missing=0 unexpected=0 complete_false=0 errors=0 over_limit=0 leftover=0 held_at_kill=8 held_recovered=8 truncated_lines=0`
- 未実施・未検証: 回復時間の最大値と期限以下かの記録は #790（`AUDB-23`）、変異の検知は #789、重複の記録と再送の範囲は #791。
- 参照実装・偽の実装での合格は、`AUDB-22` の確定にも組込み先の合格にも数えない（`ACPT-7`）。「2 プロセス」の充足と名前の確定の判定は人に委ねる。
- 公開の契約の追加（互換を保たない追加。`LIB-12`）: `run_outbox_sender`・`OutboxSendStep`・`OutboxSenderOutcome`・`OutboxKillTally`・`tally_outbox_sends_after_kill`。

## 6/8（#789）変異 M14-1・M14-2

- 足したケース: `ADB-14/abandoned-lease`（`outbox_lease_cases` の 2 件目。id・名前は仮称で人が確定する）。
  止める側 8 本が各 100 件を完了した後の次の貸出で完了せずに止まり、期限ちょうど（`now = NOW_MS + 貸出の期限`）で生き残り 8 本が回収する。
  止めた時に貸出を持っていた全件が生き残りの送出に現れ、取り直しで貸せる件が 0 であることを `is_clean_after_kill` で見る。止める前の状態が作れない実行は不合格にする。
  プロセス内で止める〔モック〕の再現で、SIGKILL は #788 の adapter-pg の試験が持つ。試験の値（投入 2,000 件・100 件・8 本）は要件の値ではない（`AUDB-23`）。
- 足した理由: 今の表（`ADB-14` だけ）は強制終了なしで期限切れの未完了の行が生じず、M14-2 が合格する。偽の実装 `Fake::no_reclaim` は `ADB-14` に合格し、
  新ケースだけが不合格になる（`outbox_lease_concurrent` の `store_that_never_reclaims_fails_only_the_abandoned_lease_case`）。契約テストの是正で、変異は緩めていない（`AUDB-4`）。
- 変異（PoC の表どおり。`tests/mutation/outbox_lease_m14.rs`）: M14-1 は取り出しから行ロックと貸出を外し未完了の先頭を読むだけにする、M14-2 は期限が切れた行を再び取り出さない。
- 検知の結果（模擬の保存。対照は 2 件全て合格）: M14-1 は `ADB-14` で不合格、M14-2 は `ADB-14/abandoned-lease` だけで不合格。対照を変異として流すと未検知。
  実行: `cargo test -p fandhe-auth-db-tests --locked --test mutation outbox`、終了コード 0、5 passed。
- 〔モック〕での検知で、`AUDB-22` の確定にも組込み先の合格にも数えない（`ACPT-7`）。PG の表に当てる検知の全数は `TASK-627`。
- PostgreSQL 参照実装（`outbox_lease_contract_pg`、`--ignored`、Docker）: 表 2 件とも合格、続く 2 プロセス版も重複 0・取りこぼし 0。
  実行: 2026-12-14、終了コード 0、1 passed。
- 公開の契約の変更（互換を保たない変更。`LIB-12`）: `outbox_lease_cases` のケースが 1 件から 2 件になった。件数を固定する実装側の試験は `(2, 0)` に直した。
- 残り: 回復時間（#790）、重複の記録と再送の範囲（#791）。

## 7/8（#790）回復時間の最大値

- 試験: `outbox_lease_sigkill_pg.rs` の `outbox_recovers_from_sigkill_without_loss` の (3)（`--ignored`、Docker）。同じバイナリの別の試験にすると並列に走って計時が乱れるので、(1)(2) の後に直列で流す。
- 回復時間の定義: 始点は SIGKILL の時刻（`FaultTimeline` の事象の経過）、終点は止めた側が貸出を持っていた行ごとに、生き残り側が最初に `sent` を出した行を親が受け取った時刻。
  期限切れまでの待ち・生き残り側の取り直しの間隔（子の `pause(20)`）・送出・パイプの遅れを含む、長めに出る測り方。
- 値（試験の値で要件の値ではない。`AUDB-23`）: 貸出の期限 2,000・5,000・10,000 ミリ秒を各 2 回、投入 4,000 件、止まる側は各送信者 1 件（`park_after` = 1）を完了した後の次の貸出で、完了せずに止まる（100 件の `PARK_AFTER` は (1)(2) の値）。
  子の設定の行に貸出の期限の欄を足した（stdin の 8 欄目。env・argv・feature では渡さない）。
- 記録する値: 標本数（`held`）、kill から取り直しまでの最大 `max_after_kill_ms`、期限切れから取り直しまでの最大 `max_after_expiry_ms`、
  kill 時点の貸出からの経過の最小 `min_held_age_ms`、`within_lease`（`max_after_kill_ms` が期限以下か）。
- 期限以下かは記録だけで、試験の合否に入れない（判定は人。`ACPT-7`）。kill の時機は調整せず、期限以下に見せる待ちも入れない。
  不合格にするのは測定が無効なときだけ: 標本 0、kill の前に期限切れ、保持行が生き残り側の送出に現れない、`is_clean_after_kill` が偽、SIGKILL でない終了、待ちの上限超過。
- 実行: 2026-12-14、`cargo test -p fandhe-auth-adapter-pg --locked --test outbox_lease_sigkill_pg -- --ignored --nocapture`、終了コード 0、2 passed。出力（件数と ms だけ）:

  | 期限 (ms) | 回 | 標本数 | max_after_kill_ms | max_after_expiry_ms | min_held_age_ms | 期限以下 |
  | --- | --- | --- | --- | --- | --- | --- |
  | 2000 | 0 | 8 | 1599 | 16 | 401 | 真 |
  | 2000 | 1 | 8 | 1620 | 15 | 394 | 真 |
  | 5000 | 0 | 8 | 4601 | 17 | 411 | 真 |
  | 5000 | 1 | 8 | 4590 | 9 | 412 | 真 |
  | 10000 | 0 | 8 | 9600 | 14 | 403 | 真 |
  | 10000 | 1 | 8 | 9594 | 18 | 416 | 真 |

  期限の値ごとの最大: 2000 → 1620、5000 → 4601、10000 → 9600。最大値は標本の最大で、上限の証明ではない。
- 参照実装での測定は、`AUDB-23` の確定にも組込み先の合格にも数えない（`ACPT-7`）。実運用の値の決定と測定は組込み先の予定だが、規則 1 の記録までは `AUDB-23` の行が有効。
- 未決（決める人は利用者）: 期限以下を試験の合否に入れるか、許容幅を持つか。測定の部品を `db-tests` の公開の契約として出すか（`LIB-12`。今回は出していない）。
- 残り: 重複の記録と再送の範囲（#791）。

## 8/8（#791）重複の送出と再送の範囲

- 重複の記録: `OutboxSendTally::duplicate_sends`・`OutboxKillTally::duplicate_sends` が、同じ `jti` の 2 回目以降の送出を件数で数える。`Debug` の `duplicates=` に件数だけを出す。
  強制終了ありの `is_clean_after_kill` は重複を入れない。強制終了なしの `is_clean`・`is_clean_without_kill` は重複 0 を求める（緩めない。`AUDB-4`・`AUDB-6`）。根拠は `TASK-599`・`AUDB-22`・`AUDB-23`。
- 実測の値: 5/8 の節の SIGKILL ありの実行（`duplicates=8`、`held_at_kill=8`）を参照する。この節では再実行していない。
- 重複の出どころ: 止めた送信者が送出してから完了せずに止まった件を、期限切れの取り直しで生き残り側が再び送る（at-least-once）。受け側は `jti` で冪等にする（`AUDB-23`）。本体は重複の件数に上限を置かない。
- 試験: `kill_tally_duplicates_do_not_hide_a_missing_notice` が、重複があっても取りこぼし・強制終了なしの判定が緩まないことと、`Debug` に `jti` が出ないことを固定する。
  既存の `kill_tally_of_a_correct_store_recovers_held_notices` は、重複があっても強制終了ありで合格することを固定する。
- 再送の書き分け: (a) 貸出の期限切れによる取り直しで生じる重複の送出は `AUDB-22` の範囲で、記録だけにする。
  (b) 送出に失敗した通知の再送の可否・間隔・打ち切り・dead letter は、outbox の貸出の契約の範囲外で、`RVPG-28`〜`RVPG-37` が持つ
  （`RVPG-32`〜`RVPG-35`・`RVPG-37` は移管済みで実行は組込み先、`RVPG-28`〜`RVPG-31`・`RVPG-36` は本体の部分と組込み先の実行に分かれる）。
  `TASK-599` では、失敗の報告・試行の回数・打ち切りの操作を契約に足していない。
- 未決（決める人は利用者。規則 1 の確認の記録ではなく、`AUDB-22`・`AUDB-23` の行の要求は今のまま有効）: 05 の `TASK-599` は再送・打ち切りを Provider の側の通知のビヘイビアと書き、
  `AUDB-22` の 2026-10-30 の追記と対応表は再送の実行を組込み先とする。どちらに揃えるかは spec repo の作業。
- 完了の範囲: この変更が閉じるのは #791 だけ。#783（`TASK-599`）の完了、`AUDB-22`・`AUDB-23` の充足、仮称の名前の確定は人の判定（`ACPT-7`）。〔モック〕・参照実装での合格は確定にも組込み先の合格にも数えない。
- 残る未決: 期限切れ後の完了を受け付けるか（core の `complete_outbox_notice` の doc）、期限以下を合否に入れるか（7/8 の節）。
