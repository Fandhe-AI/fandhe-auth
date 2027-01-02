# TASK-617: 台帳の契約テストの枠と保存先の差し替え

`AUDB-68` の契約テストの記録。名前と形はすべて仮称で、Claude の案（人の確認待ち）。
この記録は `AUDB-68`・`ORST-2`・`ORST-3` の充足や確定を示さない（`ACPT-7`・`CG-2`）。後の段はここへ追記する。

## 枠の形（1/8）

- 「候補」は台帳の保存先（`TombstoneLedger` の実装）を指す。
- `contract::ledger_pair::LedgerPair<L, A>`: 台帳の保存先 `L` と業務の DB `A` の組。委譲だけを行う。
- `suite::ledger_candidate`・`suite::ledger_candidate_report`: 候補 1 つに `tombstone_ledger`（4 件）、`ledger_application`（3 件）の順に流す。
  - 追記（`TASK-618` 2/8）: `ledger_application` は 8 件になった。
  - 追記（`TASK-618` 3/8）: `tombstone_ledger` は 5 件、`ledger_application` は 9 件。
  - 追記（`TASK-617` 5/8）: `ledger_application` は 10 件になった。
  - 追記（`TASK-618` 4/8）: `ledger_application` は 13 件になった（確かめた番号の 3 件を足した）。
  - 追記（`TASK-618` #8145）: `ledger_application` は 19 件。
  - 追記（`TASK-617` 6/8）: `ledger_application` は 21 件になった（`TASK-618` #8145 の 6 件と合わせた数）。
- 候補は型が違うので、候補ごとに 1 回呼ぶ。業務の DB は候補の間で共有しない。

## 流した候補

| 候補 | 確かめの種類 |
|---|---|
| 偽の実装 2 型（`crates/db-tests/tests/ledger_fake.rs`） | モック。CI で流れる |
| PostgreSQL 参照実装で、台帳と業務が同じインスタンスの別のデータベース | 手元の Docker。`#[ignore]` で CI では流れない |
| PostgreSQL 参照実装で、台帳を別のインスタンスに置く（別のインスタンスに置く点だけ `ORST-2` の第一の候補に合わせた形） | 同上。同じホストのコンテナ |

2026-12-27 に `cargo test -p fandhe-auth-adapter-pg --test ledger_contract_pg --locked -- --ignored` を手元で流し、
2 候補とも通った（不合格 0、4 件と 3 件）。

## 同時の追記（2/8）

根拠は `AUDB-68` の (a)・`ORST-3`・`D-2026-12-24-1` の (3)(f)。数と形はすべて試験の値で、Claude の案（人の確認待ち）。

- 駆動・集計・判定は `contract::tombstone_ledger::race`。子プロセスの起動・停止と止める DDL は `crates/adapter-pg/tests/`（`common/ledger_proc.rs`・`ledger_multiprocess_pg.rs`）。
- 合格は、番号の重複・途中の写しからの書き換えと消失・応答のあった追記の欠け・余りの記録・停止させていない側の応答なしと失敗が 0 件で、2 プロセスの番号の範囲が重なり、空でない写しがあること。
- 応答の無い追記（停止させた側）の記録の有無は数えるだけで、合否に入れない（`AUDB-28`）。欠番は期待に置かない。
- 判定の陽性・陰性は `crates/db-tests/tests/ledger_race_fake.rs`（モック。CI で流れる）。
- 流す候補は PostgreSQL の台帳の 1 つ。1/8 の 2 候補の違いは業務の DB との置き方で、追記の試験は業務の DB を使わない。駆動と判定は `TombstoneLedger` に汎用。

途中の停止は、片方のプロセスの SIGKILL を次の形で行う。

| 形 | 内容 |
|---|---|
| 止める点なし | 負荷の途中でそのまま止める |
| `before_write`・`after_write`・`at_commit` と `release` | 試験の trigger で止めてから SIGKILL し、lock を解いて残った接続に続けさせる |
| 同じ 3 点と `terminate` | SIGKILL の後に止めた側の接続を切る（採番が巻き戻る場合） |

2026-12-27 に `cargo test -p fandhe-auth-adapter-pg --test ledger_multiprocess_pg --locked -- --ignored --nocapture` を手元の Docker で 4 回流し、4 回とも通った。

- 停止なしは各プロセス 500 件で記録 1,000 件。停止ありは 7 形 × 2 試行。重複と書き換えは全試行で 0 件。
- 停止させた側の応答の無い追記（各試行 32 件）のうち記録が残った件数は、`release` が 32、`terminate` が 0、止める点なしは試行ごとに 8〜30。
- CI では流れない。本番の保存先・別ホストの確かめではなく、`AUDB-68`・`ORST-3` の充足を示さない。
- 単調増加の判定と、停止した記録が他の追記を妨げないことの判定は #1549 が `judge_ledger_race` の側に足す。止まっている間は採番の行のロックがあるので、生き残る側の追記も待つ。
- 合計 10,000 件の規模と `ORST-3` の SIGKILL の試験は #1570・#1571。
- `HOST-26` の走査（`attempt_gate_scan`）の固定の表に `judge_ledger_race` を契約テストの部品として足した（191 行から 192 行）。件数の集計を受けて合否を返すだけで、提示された値を照合しない（Claude の読みで、人の確認待ち）。表の理由はこの記録が持つ（`attempt-gate-scan-task-815.md` は文書の予算を超えているので足していない）。

## 単調増加と途中停止（3/8）

根拠は `AUDB-68` の (a)・`ORST-3`・`D-2026-10-30-3`（欠番は許す）・`D-2026-12-24-1` の (3)(f)。定義と名前は Claude の案（人の確認待ち）。2/8 の節の「#1549 が足す」はこの節が当たる。

`judge_ledger_race` に次を足した。

| 件数・条件 | 定義 | 不合格 |
|---|---|---|
| `not_increasing` | 同じプロセスで、応答を受けた後に始めた追記の番号が、その応答の番号以下 | 1 件以上 |
| `late_records` | 途中の写しの最大の番号以下なのに写しに無く、最後の読みにある記録 | 1 件以上 |
| `order_checked` | `not_increasing` を比べた追記の件数（空振りの防止。`AUDB-6`） | 0 件 |
| `early_snapshots` | 最後の記録より前に取った、空でない写しの数（同上） | 0 件 |
| `resumed` | 停止の後始末の後の印より大きい番号の応答を受けた後に始め、応答を得た、停止させていない側の追記（停止させた側ごとの最小） | 停止ありで 0 件 |

- プロセスをまたぐ順は写しだけで見る。親が受け取る事象の時刻は、パイプの遅れがあるので比べない。
- 期待に置かないもの: 応答の並びが昇順であること（32 接続の応答は入れ替わる）、番号の連続（欠番は許す）、所要時間（spec に値が無い）。
- 止まっている間の進みは合否に入れない。待ちの原因は試験の advisory lock と採番の行のロックである。
- `release` と `terminate` の後始末は親が代わりに行う模擬で、親が何もしない確かめは「止める点なし」の試行だけである。
- 陽性・陰性は `ledger_race_fake.rs`（モック。CI で流れる）。番号が減る実装と、書き手ごとに番号の区画を取る実装（`late_records` だけで落ちる）を含む。

停止なしの写しは 4 時点で取る。先の 3 時点（応答 1・50・150 件の後）は子を走らせたままで、4 時点目は両側が 250 件で次の追記を待つ間に取り、その後に残りを流す。走らせたままの写しだけでは、3 回とも追記の完了の後になって `early_snapshots` が 0 で落ちる実行があった（Review の指摘）。待ちは試験の子の側の包みで、追記の文を出す前に置くので行のロックを持たない。判定の条件は変えていない（`AUDB-6`）。

2026-12-28 に手元の Docker で次を流し、全て通った。

- 停止なしの試験だけを `--ignored --exact` で 30 回。`early_snapshots` は 30 回とも 4。
- `ledger_multiprocess_pg` の ignored の一式を 5 回。停止なしは記録 1,000 件で `early_snapshots` は 4。停止ありは 7 形 × 2 試行で、`early_snapshots` は 2〜3、`resumed` は 59〜130。
- 一式の 5 回の `not_increasing` と `late_records` は全試行で 0 件。
- 限界: 番号の範囲の重なりと走らせたままの写しの時点は実行ごとに違う。同じホストのコンテナ、候補は PostgreSQL の台帳 1 つ。合格は `AUDB-68`・`ORST-3` の充足や確定を示さない。

## 台帳先行（4/8）

根拠は `AUDB-68` の (b)・`ORST-9`・`AUDB-28`・`AUDB-30`。置き場と名前は Claude の案（人の確認待ち）。

受け入れの試験は `crates/core` の crate 内の試験 module に置き、本番の `write_ledger_first` をそのまま通す。

- 順序を決めるのは `write_ledger_first` だけで、入口は全て `pub(crate)`。`db-tests`・`adapter-pg` からは呼べない。（→ #8163: `adapter-pg` の試験は source を取り込んで呼ぶ。「実際の PostgreSQL での確かめ（#8163）」の節）
- `LedgerPair` に失敗を返す包みを挟むと順序を試験側で書き直すことになるので、この段では使わない。
- 公開も結線もしない（`D-2026-12-26-1` の (3)(d)。公開・結線しないことを条件とするのは記録者の読み・Claude の案）。

試験は `ledger_append/tests.rs` と、その子の `ledger_first_tests` にある。判定は、注入した失敗が返る・DB の更新が 0・台帳の呼び出しが失敗した件までの回数、の 3 つ。

| 見ること | 試験 |
|---|---|
| 削除と復旧の入口、印の追記の失敗（`Unknown` の 1 種類だけ）、復旧の 2 件目の失敗 | 既存（`orst9_ledger_failure_leaves_the_db_untouched` ほか） |
| 印を除く今作れる 10 種類（本人の停止・再開・削除を含む）× 失敗 3 種類（失敗しない台帳では更新 1 回） | `audb68_every_change_kind_is_ledger_first` |
| 3 件の追記の最初・途中・最後の失敗 | `orst9_append_failure_at_any_position_leaves_the_db_untouched` |
| 書けたが応答を失う形（遷移 3 種類と削除・復旧の入口。記録は 1 件残る） | `audb28_a_lost_append_reply_never_reaches_the_db` |
| 壊した順序（DB を先に更新・追記の失敗を無視・追記を繰り返す）の結果を合成した写しを、同じ判定関数が落とす（本番の順序は通さない） | `orst9_broken_orders_are_detected` |

2026-12-28 に `cargo test -p fandhe-auth-core --locked --lib ledger_append` を流し、26 件が通った（失敗 0）。
`write_ledger_first` を「追記の失敗を無視して `update` を呼ぶ」形に一時的に変えると 8 件が落ちた（新しい試験は陰性対照を除く 3 件、既存は 5 件）。変えた内容は戻し、コミットしていない。変異の枠への登録は #1554。

限界:

- 〔モック〕だけで、実際の DB と台帳の候補では入口を通していない。
- 本人の状態の遷移は保存の操作が無く、`write_ledger_first` に渡した `update` の回数で見ている。結線は #1870・#2349・#2692。
- 対象の ID の型が無い 4 種類は流していない（#1583）。
- HTTP の応答の形と 100 回の要求は #2123・#2124。
- 合格は `AUDB-68`・`ORST-9` の充足や確定を示さない（`ACPT-7`・`CG-2`）。

## 追記の後の失敗と再適用（5/8）

根拠は `AUDB-68` の (c)・`ORST-10`。置き場と名前は Claude の案（人の確認待ち）。`ledger_ahead` は台帳の最後の番号が適用済みの番号より大きいことを試験の側で比べて見る。本番の比較と発行の停止は無い（#1560）。

| 試験 | 見ること |
|---|---|
| 契約ケース `AUDB-68/ledger-ahead-resolves`（`contract::ledger_application::ahead`） | 対象の ID の型がある 10 種類と印を 1 件ずつ、次にまとめて、追記だけして DB の操作を呼ばない。台帳が先行し、台帳から読んだ記録の再適用で最後の番号に届く |
| `crates/core` の `ledger_append/tests/ledger_ahead_tests.rs`（モック） | 本番の `write_ledger_first` で、10 種類 × 更新の失敗 3 種類と復旧の 2 件。失敗が返り、更新は 1 回で、再適用が受ける形の記録が残る。壊した結果の写しは同じ判定が落とす |
| `crates/adapter-pg/tests/ledger_backed_ops_pg.rs` の `*_leaves_the_ledger_ahead_until_reapplied`（`#[ignore]`） | 実際の台帳（同じインスタンスの別のデータベース）へ追記し、passkey の削除 1 件と復旧の完了（記録 2 件）を、書き込めない接続と commit の直前で失敗させる。DB は変わらず、読んだ記録の再適用で解消し、対象の passkey だけに失効の印が付く |

- 壊した形（`ledger_fake.rs`）: 適用済みの番号として台帳の最後を返す形と、再適用が 1 種類を黙って残す形を、新しいケースが落とす。
- 2026-12-28 に、`cargo test -p fandhe-auth-db-tests --locked`、`cargo test -p fandhe-auth-core --locked --lib ledger_append`（29 件）、`cargo test -p fandhe-auth-adapter-pg --locked --test ledger_contract_pg --test ledger_backed_ops_pg -- --ignored`（手元の Docker。1 件と 12 件）を流し、通った。
- `write_ledger_first` の更新の失敗を `Ledger` として返す形に一時的に変えると 5 件が落ちた（戻してコミットしていない）。成功で返す形は、戻り値の型 `T` の値を作れないので書けず、壊した結果の写しで見る。変異の枠への登録は #1554。

限界:

- 契約ケースは DB の操作を呼ばないことで直前の失敗を表す。`write_ledger_first` と実際の DB を 1 つの試験で通す確かめは、公開の範囲の制約でできない。（→ #8163: 追記の失敗の側は、source を取り込む形で 1 つの試験にした。下の節）
- 契約ケースが観測するのは、適用済みの番号・台帳の最後の番号・再適用が返す接続の 2 つの一覧だけ。接続以外の種類で、番号だけを進めて効果を反映しない実装は、このケースでは落ちない。
- PostgreSQL の試験は、再適用の前の復元かどうかの判定の固定（`ORST-13`）を省く。
- 再適用でのセッション・refresh の系列の失効（#7896）と、復旧の新しい passkey の登録（#1582）は期待に置かない。
- 合格は `AUDB-68`・`ORST-10` の充足や確定を示さず、組込み先の合格に数えない（`ACPT-7`・`CG-2`）。

## 台帳先行の補強（#8162）

根拠は `AUDB-68` の (b)・`ORST-9`・`AUDB-28`。試験だけを足し、本番の `write_ledger_first` は変えていない。置き場と名前は Claude の案（人の確認待ち）。

| 見ること | 試験（`crates/core/src/ledger_append/` の試験 module） |
|---|---|
| 追記の応答を待つ間と、そこで打ち切った後の DB の更新が 0 回（10 種類、3 件の追記の 1・2・3 件目、削除・復旧・印の入口） | `tests/ledger_pending_tests.rs` |
| 応答が返れば更新が 1 回（`write_ledger_first` と削除・復旧の入口）、待った後の失敗では 0 回 | 同上 |
| 応答の前に更新する写しと、`Pending` を追記済みと読む写しを、同じ判定が落とす | 同上 |
| `Retryable`・`Unknown`・`Rejection` の 9 種の追記の失敗で更新が 0 回 | `ledger_first_tests` と `orst9_ledger_failure_leaves_the_db_untouched` |
| 特定の拒否を追記済みと読む写し（結果を合成する）を、同じ判定が落とす | `orst9_a_rejection_read_as_appended_is_detected` |
| 試験の保存先 `World` が 22 の書き込みを 1 回ずつ数え、読み取り 5 操作は数えない。追記の前の別の書き込みも数える | `tests/world_writes_tests.rs` |

- `World` が数えるのは、`CredentialStore` の 4、`SessionStore` の 8、`RevocationStore` の 8、`RecoveryFlowStore` の 2 の書き込みで、既定の実装があるものも上書きする。成否は問わない。
- 2026-12-28 に `cargo test -p fandhe-auth-core --locked --lib ledger_append` を流し、39 件が通った（失敗 0）。
- 打ち切りの後に台帳の記録が残ることは許す（台帳が先行する側）。

`ledger_append.rs` を次の形に 1 つずつ一時的に変えて、同じコマンドを流した。変えた内容は戻し、コミットしていない。変異の枠への登録は #1554。

| 変異 | 落ちた件数 |
|---|---|
| 追記を 1 回 poll し、`Pending` なら仮の番号で `update` へ進む | 5 件（全て `ledger_pending_tests`） |
| `Rejected(AlreadyRegistered)` の追記を追記済みとして進む | 4 件 |
| 削除の判定の中で `revoke_principal_sessions_with_notice` を呼んで結果を捨てる | 6 件（削除の入口の試験を含む） |
| 復旧の判定の中で `revoke_session` を呼んで結果を捨てる | 7 件（復旧の入口の試験を含む） |

限界:

- 〔モック〕だけで、実際の DB と台帳の候補では通していない（#8163）。
- 契約に既定の実装つきの書き込みが後から増えても、`World` の数え上げには自動で入らない。
- 保留は試験の台帳が返さない形の模擬で、時間切れの扱いは見ていない。
- 合格は `AUDB-68`・`ORST-9`・`AUDB-28` の充足や確定を示さない（`ACPT-7`・`CG-2`）。

## 再適用の 2 回続けて・同時（6/8）

根拠は `AUDB-68` の (d)・`ORST-5`・`ORST-10`。ケースの ID・名前と数は Claude の案（人の確認待ち）。

| 試験 | 見ること |
|---|---|
| 契約ケース `AUDB-68/reapply-twice-changes-nothing`（`contract::ledger_application::repeat`） | 対象の ID の型がある 10 種類・途中で状態が変わる接続と本人・印を、2 回続けて再適用し、古い前半だけも渡し直す。適用済みの番号が減らず、接続の一覧が最新の状態のまま |
| 契約ケース `AUDB-68/concurrent-reapply-once`（同上） | 全体と前半を交互に 4 本同時に出す。番号が減らず、後の再適用で接続の状態が最新の記録と一致する |
| `ledger_application_pg.rs` の `audb68_repeated_and_concurrent_reapply_writes_each_effect_once`（`#[ignore]`） | trigger で効果の行への書き込みを数える。適用済みへの再適用は 0 行で、状態の行の差も 0 件。未適用の DB への同時の 2 本は、1 回の適用と同じ回数だけ書き、番号の減少が 0 件 |

- 壊した形（`ledger_fake.rs`）: 古い読みで番号を書き戻す形と、読んでから書いて二重に適用する形は、同時のケースだけが落とす。適用済みを書き直す形と、渡し直しで番号を戻す形は、2 回続けてのケースが落とす。
- 2026-12-28 に、`cargo test -p fandhe-auth-db-tests --locked` と、`cargo test -p fandhe-auth-adapter-pg --locked --test ledger_application_pg --test ledger_contract_pg -- --ignored --test-threads=2`（手元の Docker。18 件と 1 件）を流し、通った（base の取り込みの前）。続けて、`ledger_contract_pg` と、上の PostgreSQL の試験・`concurrent_reapply_records_each_number_once` を 10 回流し、10 回とも通った。
- base（`TASK-618` 4/8 を含む）の取り込みの後に、`make lint`・`make test`・`make check` と、`cargo test -p fandhe-auth-adapter-pg --locked --test ledger_application_pg --test ledger_contract_pg --test ledger_backed_ops_pg -- --ignored --test-threads=2`（手元の Docker。順に 21 件・1 件・14 件）を流し、通った（2026-12-28）。10 回の繰り返しは流し直していない。
- 監査の低 4 件を直し、`main` の `92bb3f42` を取り込んだ後に、`cargo test -p fandhe-auth-core -p fandhe-auth-db-tests --locked`・`make lint`・`make check` の中身と、上の PostgreSQL の 3 本（21 件・14 件・1 件）を流し、通った（2026-12-28）。
- 参照実装の「適用済みなら効果を書かない」判定を一時的に外すと、PostgreSQL の試験が 2 回目の書き込みの回数で落ちた（戻してコミットしていない）。

限界:

- 契約ケースは本人・資格情報・鍵の状態を見ない。番号だけを進めて効果を落とす実装や、停止・削除を古い状態へ戻す実装は、接続以外では落ちない（#8189 で追う）。（→ #8189 済み。状態は表 `ledger_effects`、未消費の招待は `ledger_invitations` が見る。失効の時刻が記録の時刻と等しいこと、セッション・refresh の失効〔#7896〕、ID の型が無い 4 種類〔#1583〕は見ない）（→ 2026-12-31: 記録の時刻と決まり〔`D-2026-12-31-3` の (3)(r)〕、`ledger_effects` が見る。番号の順に届かないときは未定）
- 同時の契約ケースは 1 プロセスの 1 タスクから出し、実際の DB では重なりが確率的で、合格は重なりの確かめにならない。
- 同時の契約ケースの番号の読み取りは、途中の減少を捉える保証が無い。偽の実装では再適用が終わった後にだけ読む。壊した形は終了後の確かめで落ちる。
- PostgreSQL の試験は `#[ignore]` で CI では流れない。複数プロセス・別ホスト・本番の保存先は見ない。
- PostgreSQL の試験は、通知とセッションの表への書き込みを数えない（今の再適用は書かない。#7896 の答えで書くようになれば足す）。
- 対象の ID の型が無い 4 種類は流していない（#1583）。
- 記録を添えた通常の操作と再適用の並行（#8174）は見ない。
- 合格は `AUDB-68`・`ORST-5`・`ORST-10` の充足や確定を示さず、組込み先の合格に数えない（`ACPT-7`・`CG-2`）。

## 実際の PostgreSQL での確かめ（#8163）

根拠は `AUDB-68` の (b)・`ORST-9`・`AUDB-28`。置き場と形は Claude の案（人の確認待ち）。

`crates/adapter-pg/tests/ledger_first_pg.rs`（`#[ignore]`。Docker が要り、CI では流れない）が `#[path]` で `crates/core/src/ledger_append.rs` を取り込み、削除と復旧の完了の入口を `PgTombstoneLedger`（同じインスタンスの別のデータベース）と PostgreSQL の各 store で通す。公開の項目・feature・依存は増えない（公開・結線しない扱いを守るというのは Claude の読み）。

取り込みのための本番の source の変更（Claude の案で、人の確認待ち）:

- `refused` を `match` なしで `Rejected(ActorNotAccepted)` を返す形にした。今の 2 種類の結果は同じで、増えた種類も拒否になる。列挙子が増えたときに本番の build が止まる網羅の `match` は、型の定義の側（`db_contract/ledger_entry.rs`）に置いた。試験 `audb30_every_entry_error_is_refused_as_actor` は全種類の結果を見る。
- `refused`・`in_scope`・`passkeys_of` を `pub(crate)` にした（module は非公開のまま）。
- 試験の module を `ledger_append/tests.rs`・`tests/` から `ledger_append_tests.rs`・`ledger_append_tests/` へ移した（上の節のパスは記録した時点のもの）。

| 流す内容 | 期待 |
|---|---|
| 書けない台帳（`default_transaction_read_only=on`） | `Ledger(Unknown)`、台帳の記録は増えない |
| 書けた後で応答を失う台帳（削除は 1 件目、復旧は 1 件目と 2 件目） | `Ledger(Unknown)`、台帳に記録だけが 1 件・1 件・2 件残る |
| 陽性対照（同じ準備で正常な台帳） | `Ok`。業務の DB の写しが変わり、失効の印・セッション・変更の記録・通知（復旧は新しい passkey とコードも）が変わる |

失敗の 2 段は、業務の DB の `public` の全表の行全体の要約値と適用済みの番号が変わらないことを見る。表の集合が試験の一覧と違えば失敗する。

2026-12-28 に流した結果:

- `cargo test -p fandhe-auth-adapter-pg --locked --test ledger_first_pg --test ledger_backed_ops_pg -- --ignored`（手元の Docker）: 2 件と 14 件が通った。
- `cargo test -p fandhe-auth-core --locked --lib ledger_append`: 40 件が通った。
- `write_ledger_first` を、追記が失敗しても `update` を呼んでから同じ失敗を返す形に一時的に変えると、新しい 2 件がどちらも `auth_sessions` の変化で落ちた。戻してコミットしていない。変異の枠への登録は #1554。

限界:

- 取り込んだ source を試験の crate で別にコンパイルしたもので、core のコンパイル済みの関数そのものではない。
- 取り込みの箇所は `ledger_write_paths_scan` から見えない（対象は `crates/core/src` だけ）。
- 削除は `remove_credential_ledger_first` から入り、外側の `delete_passkey_with_session`（再認証の関門）は通らない。
- 台帳は別ホスト・本番の構成ではない。
- HTTP の応答と 100 回の要求（`ORST-9`）は #2123・#2124、本人の状態の遷移は #1870・#2349・#2692。
- 合格は `AUDB-68`・`ORST-9` の充足や確定を示さず、組込み先の合格に数えない（`ACPT-7`・`CG-2`）。

## 見ない範囲

- 本番の保存先の構成、別ホスト、`ORST-2` の保存先の分離、追記だけの主体（更新・削除の権限を外した主体）、同期のレプリカ、別のバックアップ・復元の単位。製品を選ぶのは組込み先（`D-2026-12-25-2` の (3)(l)）。

## 後の段の足し場所（案）

| 段 | 足し方 |
|---|---|
| 2/8・3/8（#1548・#1549） | 件数の集計と判定を db-tests に置き、子プロセスの起動と停止は `crates/adapter-pg/tests/` に置く |
| 4/8（#1550） | `crates/core` の crate 内の試験で本番の入口を通す（「台帳先行（4/8）」の節） |
| 5/8（#1551） | 包みは使わず、追記だけする契約ケースと、本番の順序・参照実装の試験を足す（「追記の後の失敗と再適用（5/8）」の節） |
| 6/8（#1552） | 済み。同じ組で再適用を続けて・同時に出す（「再適用の 2 回続けて・同時（6/8）」の節） |
| 7/8（#1553） | 済み。試験専用の口と表を足した（`task-617-ledger-raw.md`） |
| 8/8（#1554） | 壊した実装を `L`・`A` に渡し、`crates/db-tests/tests/mutation/` の枠へ登録する |

## 残り

| 残り | 追跡先 |
|---|---|
| 本番の `ledger_ahead` の比較と発行の停止 | #1560 |
| 再適用の後の本人・資格情報・鍵の状態を、契約テストで見る | #8189（→ 済み。`task-617-mutations.md` の「状態を読む表の変異」） |
| 変異の一式（契約を経ない記録は `task-617-ledger-raw.md`） | #1554 |
| 実際の DB と台帳の候補で台帳先行の入口を通す確かめ | 未定（起票は利用者の承認待ち）（→ #8163: PostgreSQL の参照実装は「実際の PostgreSQL での確かめ（#8163）」の節で通した。製品を選んだ後の確かめは組込み先） |
| 記録が付いた通常の操作の義務の契約テスト（`TASK-616` の書く経路の記録の「残り」） | #1546。受ける段は未定 |
| `D-2026-12-12-16`・`D-2026-12-12-17` で足された種類と走査（対象の ID の型が無い 4 種類は #1583 が先）、拒否した操作の台帳の記録が 0 件の試験（`D-2026-12-12-16`。削除と復旧の入口には既存の試験がある）、並行の操作の後に番号が台帳の最後と一致する試験（`D-2026-12-12-17`） | #1546・#1583。受ける段は未定 |
| 本番の保存先の構成と別ホストでの確かめ | 組込み先が製品を選んだ後 |

## 追記（8/8・#1554）

上の「変異の枠への登録は #1554」と「残り」の変異の一式は済み。対応と結果は `task-617-mutations.md`。

#8176 で足した失効と途中の失敗の表（`ledger_backed::effects`）の記録は `task-617-mutations.md` の追記。

2027-01-01（#8364）: 系列の通知の数と、残すセッションの時刻の契約テストは `task-617-lineage-notices.md` の追記。
