# TASK-707: 導いた `sub`・`sid` を保存する契約の操作（記録）

親は `TASK-707`（#1080・MS-2）、対象は `AUDB-72`（検討中）。関連は `AUDB-44`・`AUDB-6`・`CLM-41`。
AI の作業の記録で、人のレビュー（`TASK-83`）の代わりにならない（CG-2）。後の段は、このファイルに節を足す。

## 4/8 fandhe-db 向けの扱い（#1084）

基準の commit: `028f6926`。実行日: 2026-12-23。spec は pin（`e28b49f`）の `AUDB-72` の行、`TASK-707`、下に引く決定を読んだ。

### 扱い

- `fandhe-db` 向けの実装も枠も、この repo では作らない。根拠は `D-2026-12-19-2` の (3)(b)(iv)（枠を作らない。#879 は not planned）と
  `LIB-14`・`DPOL-38`（組込み先の担当）。`TASK-684` の同種の分も `D-2026-12-22-5` の (3)(c) で組込み先の担当になった。
- `TASK-707` は `fandhe-db` 向けの実行を外部待ちとする。`fandhe-db` 向けは **未充足** のまま残し、満たしたと書かない。
- これは扱いの記録で、実測の判定ではない（未実測）。`docs/records/task-628-relax-check.md` の 5/8 は、版を記した実測の記録が無い行に
  3 値を書かないと定める。同ファイルの判定表には何も書かない。
- PostgreSQL の参照実装の合格を、`fandhe-db` が契約を満たす根拠にしない（`AUDB-6`）。
- 相手側が提供しても自動では充足にしない。対象の版を記した実測の記録を基に人が判定する（CG-7・ACPT-7）。

### 受け入れ条件との対応

- 条件 1（`fandhe-db` 向けに同じ操作がある）: **未充足**。契約 trait が DB に依らない形であることは、この条件を満たす根拠にしない。
- 条件 2（未提供の部分を未充足として記録している）: 次の表に記録した。

### 未提供の部分

| 項目 | この repo にあるもの | `fandhe-db` 側 |
| --- | --- | --- |
| `obtain_pairwise_sub`・`obtain_pairwise_sid`（引いて、無ければ入れて返す） | 契約 trait `PairwiseIdStore` と PostgreSQL の参照実装 | 実装が無い。未充足・未実測 |
| `find_pairwise_sub`・`find_pairwise_sid`（引く） | 同上 | 同上 |
| 組ごとに一意の表。鍵は `sub` が `(principal_id, sector_kind, sector)`、`sid` が `(lineage_kind, lineage_id, client_id)` | PostgreSQL の試験用の DDL と、表の制約の試験 | 同上 |
| 契約テスト (a)〜(f) の 6 通り | 5/8（#1085）の範囲。`crates/db-tests` には未作成。`crates/adapter-pg/tests/` の 2 ファイルは表と参照実装の確認で、この 6 通りではない | 流していない。未充足 |
| 変異の検知（DB ごと） | 7/8（#1087）の範囲で未作成 | 用意が無い。未充足 |

### PostgreSQL の参照実装に固有の書き方（参考。合否に使わない）

対象は `crates/adapter-pg/src/pairwise_id.rs`。

- 衝突対象を列でなく制約名で指す（`ON CONFLICT ON CONSTRAINT … DO NOTHING RETURNING`）。対象の `pairwise_subs_principal_sector_key`・
  `pairwise_sids_lineage_client_key` は `UNIQUE` 制約である。UPSERT の規約との関係は `task-632-sql-embed.md` の 6/6 と同じ読み方をする。
- 本人 ID・系譜 ID の列は `bytea`。
- 2 つの表は `PRIMARY KEY` も採番の列も置かず、一意は表ごとの `UNIQUE` 制約 1 つで守る。
- 保存済みのときは別の文で読み返す。競合の勝者の行が見えることは、既定の分離レベル（READ COMMITTED）に依る。
- 書き分けは DB ごとの実装が持つ（`D-2026-10-17-45` の (1)・`AUDB-44`）。`fandhe-db` 向けの規約は `A-2026-10-16-10` を ID で引くだけにし、
  形・誤りコード・振る舞いは書かない（他所有者の値。未確認）。
- `AUDB-72` の根拠欄は新しい能力を求めない見込みとするが、書き手の読みで未確認である。提供済み・充足の根拠にしない。

### 確かめ

| コマンド | 終了コードと結果 |
| --- | --- |
| `make check` | 0 |
| `make db-contract` | 0（G1・G2・G3 が 0 件。検査不能 0 件） |
| `git grep -il pairwise -- crates/db-tests` | 1（該当 0 件） |

`make lint`・`make test`・DB を使う試験は流していない（Rust のコードは変えていない）。

### 限界と未決

- `TASK-628` を前提に持つタスク（`TASK-707` を含む）の扱いは未決（`D-2026-12-19-2` の (5)(c)。決める人は利用者）。この記録は (5)(c) への答えではない。
- `AUDB-72` には ADB の番号が無い（`D-2026-10-16-19` の (5)）。ADB-1〜26 の表に行を足さない。`fandhe-db` の実測を持つ `TASK-91`（#4914）・
  `TASK-94`（#4939）・`TASK-96`（#4951）の対象ビヘイビアに `AUDB-72` は無く、`fandhe-db` 側の実行の追跡先は決まっていない可能性がある。
- `AUDB-72`・`AUDB-44`・`AUDB-6` を満たした・確定したとはしない（ACPT-7）。
- この節の形と「扱い」の語の使い方は Claude の案で、採否は人が決める。

判定: （人が記入）
