# TASK-795 接続 ID でのセッションの失効と変異 A-C1 の検知（AUDB-78）

`TASK-795` の記録。6/6（#5353）で、強化の前後の検知の結果をまとめた。
設計と試験の記録で、判定・確定への変更は人が行う（`ACPT-7`）。〔モック〕の検知で、`AUDB-78` の充足・確定・`CG2-3` の (b) の達成の根拠にしない。
`AUDB-78` は 2026-12-03 の置き場の予定の追記があるが、受け先の記録までは今の行の要求が有効で、それに従って試験を置く（`D-2026-12-03-20` の (4)(c)(i)）。

## 確定の範囲

- db-tests の試験専用の模擬の store（`tests/mutation/session_a_c1.rs` の `Sessions`）と、メモリ実装（`MemorySessionStore`）の契約テストに限る。
- PostgreSQL と組込み先の実装は含まない。

## 1/6〜5/6 で入れたもの

| 段 | PR | 内容 |
| --- | --- | --- |
| 1/6 | #6775 | 契約 |
| 2/6 | #6779 | メモリ実装 |
| 3/6 | #6783 | 失効の操作の契約 |
| 4/6 | #6786 | 契約テスト |
| 5/6 | #6791 | A-C1 の強化（`SessionLineageSeed`・`lineage_revocation_cases`・ケース `AUDB-78/lineage`・`tests/mutation/session_a_c1.rs`） |

## 強化の前の結果

- PoC の 4 回目の本実行では、回帰の手順 16 の試験（`reg16`）が A-C1 を検知しなかった（spec の `02-poc-plan.md` と `AUDB-78` の 2026-11-04 追記）。
- この repo での再現: 強化の前の表（`connection_revocation_cases` の 4 件）は、A-C1 を未検知にする（`a_c1_is_undetected_by_the_table_before_strengthening`）。

## 強化の中身

- 系譜の資格情報の印を、セッションの失効から導かずに直接読む `AUDB-78/lineage` を足した。
- 失効の前に「未失効」と読めることも確かめ、常に失効と答える実装を合格にしない。
- 変異は変えず、試験の側を強めた。

## 検知の結果

| 試験 | 表 | 実装 | 結果 |
| --- | --- | --- | --- |
| `control_passes_strengthened_table` | 強化の後（5 件） | 対照 | 全ケース合格 |
| `a_c1_is_detected_only_by_the_lineage_case` | 強化の後（5 件） | A-C1 | 検知。落ちるのは `AUDB-78/lineage` だけ |
| `control_as_mutant_is_undetected` | 強化の後（5 件） | 対照を変異として当てる | 未検知（枠の健全性） |
| `a_c1_is_undetected_by_the_table_before_strengthening` | 強化の前（4 件） | A-C1 | 未検知 |
| `summary_records_a_c1` | - | - | 結果の記録 |
| `contract_lineage_revocation_cases_pass_on_memory`（`session_memory`） | 強化の後 | メモリ実装 | 合格 |
| `noop_revocation_fails_the_lineage_case`（`session_memory`） | 強化の後 | 何もしない失効 | `AUDB-78/lineage` で不合格 |

## ほかの変異の検知が下がっていないこと

- 5/6（9962ade4）が `tests/mutation` と `adapter-pg` に足した差は 3 ファイル・237 行の追加だけ（`frame.rs` に `Shape` の列挙子 1 つ、`main.rs` に `mod` の 1 行とコメント、`session_a_c1.rs` の新設）。既存の変異のモジュールと `adapter-pg` は無変更。
- 変異の試験（`#[test]`）の数は、5/6 の前の 10 ファイル 66 件から後の 11 ファイル 71 件へ、`session_a_c1.rs` の 5 件だけ増え、既存の各モジュールの件数は同じ。
- 既存の各試験は検知したケースを assert で固定しているので、全て passed であることが検知の維持を表す。

## 実行の結果（事実。合否の判定ではない）

- 実行: 2026-12-14、`cargo test -p fandhe-auth-db-tests --locked --test mutation`、71 passed・0 failed。
- 実行: 2026-12-14、同 `--test session_memory`、16 passed・0 failed。
- 実行: 2026-12-14、同 `--test contract_domains`、12 passed・0 failed。
- `--ignored` の PostgreSQL の試験は流していない（未検証）。

## 残り

- PostgreSQL では A-C1 を当てていない。`adapter-pg` の表に系譜の欄が無く、`AUDB-78` が求める「PostgreSQL でも」は満たしていない。追跡先は spec に明示が無く、人に伺う。
- spec repo の PoC の `reg16` そのものは直していない。db-tests の契約テストを「手順 16 に当たる試験」と読むのは Claude の読みで、人の確認を待つ。`AUDB-78` は `reg16` の単独の検知を求めている。
- A-C1 を当てた先は試験専用の模擬の store で、メモリ実装には当てていない。メモリにも当てるかは人に伺う。
- `SessionLineageSeed` を core でなく db-tests の試験専用の型に置いた選択は人の確認を待つ。`TODO(TASK-594)`: 契約の操作が入ったら置き換える。
- ケース id（`AUDB-78/...`）・表の名前・`SessionSeed` などは仮称。`AUDB-78` に `ADB-N` は未割り当て。
- 操作 (3) の失敗の注入は `TASK-602`。失効の範囲は `Q-2026-10-30-11` で未決。
- security-auditor の監査は、この段では未実施（文書だけの変更）。

## 注

- 変異は `tests/` の中だけにあり、feature・環境変数では有効にならない（`DPOL-31`）。
- 変異の全数の常設は `TASK-627`、公開の提供形は `TASK-718` の範囲。
