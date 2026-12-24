# TASK-707: 導いた `sub`・`sid` を保存する契約の操作（記録）

親は `TASK-707`（#1080・MS-2）、対象は `AUDB-72`（検討中）。関連は `AUDB-44`・`AUDB-6`・`CLM-41`。
AI の作業の記録で、人のレビュー（`TASK-83`）の代わりにならない（CG-2）。後の段は、このファイルに節を足す。

## 4/8 fandhe-db 向けの扱い（#1084）

基準の commit: `028f6926`。実行日: 2026-12-23。spec は pin（`e28b49f`）の `AUDB-72` の行、`TASK-707`、
`D-2026-12-19-2`・`D-2026-12-22-5`・`D-2026-10-17-45`・`D-2026-10-16-19` の該当の項を読んだ。

### 扱い

- `fandhe-db` 向けの実装も枠も、この repo では作らない。根拠は `D-2026-12-19-2` の (3)(b)(iv)（枠を作らない。#879 は not planned）と
  `LIB-14`・`DPOL-38`（組込み先の担当）。(3)(b)(iv) を `TASK-707` のこの段に当てるのは Claude の読み。`TASK-684` の同種の分も `D-2026-12-22-5` の (3)(c) で組込み先の担当になった。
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
  `pairwise_sids_lineage_client_key` は `UNIQUE` 制約で、`task-632-sql-embed.md` の 6/6 の表の `issuance.rs` の行と同じ形である。
  2026-12-22 の対象外の扱い（4 文に限る）は、この 2 文に当てない。衝突対象の規約は、書き分けでなく両方の DB でそろえる側にある
  （`D-2026-10-17-45` の (1)）。
- 本人 ID・系譜 ID の列は `bytea`。
- 2 つの表は `PRIMARY KEY` も採番の列も置かず、一意は表ごとの `UNIQUE` 制約 1 つで守る。
- 保存済みのときは別の文で読み返す。競合の勝者の行が見えることは、既定の分離レベル（READ COMMITTED）に依る。
- 列の型などの書き分けは DB ごとの実装が持つ（`D-2026-10-17-45` の (1)・`AUDB-44`）。`fandhe-db` 向けの規約は `A-2026-10-16-10` を ID で引くだけにし、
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
- `AUDB-72` の行は、新しい ADB の番号を付けないとする（行が引くのは `D-2026-10-16-19` の (5)）。ADB-1〜26 の表に行を足さない。`fandhe-db` の実測を持つ `TASK-91`（#4914）・
  `TASK-94`（#4939）・`TASK-96`（#4951）の対象ビヘイビアに `AUDB-72` は無く、`fandhe-db` 側の実行の追跡先は決まっていない可能性がある。
- `AUDB-72`・`AUDB-44`・`AUDB-6` を満たした・確定したとはしない（ACPT-7）。
- この節の形と「扱い」の語の使い方は Claude の案で、採否は人が決める。

判定: （人が記入）

## 5/8 6 通りの契約テスト（#1085）

基準の commit: `fb143878`。実行日: 2026-12-23。spec は pin の `AUDB-72` の行と `TASK-707` を引いた。
上の 4/8 の表の「5/8（#1085）の範囲。`crates/db-tests` には未作成」は 4/8 の時点の記録で、書き換えない。
`fandhe-db` 向けは流しておらず、**未充足** のまま。

### ケースと対応

対象の種類は 4 つ（`sub` の登録の sector・`client_id` のみなし、`sid` の認証セッションの系譜・エージェントの登録の系譜）。

| 通り | ケース id・枠 | 参照実装に流す試験 |
| --- | --- | --- |
| (a) 同時の初回 | `AUDB-72/concurrent-first` | `pairwise_id_contract_pg.rs`（1 インスタンス × 64 並列と、別プールの 2 インスタンス × 32） |
| (b) 2 プロセス × 32 接続 | `pairwise_id::race`（ケース表でなく枠と判定） | `pairwise_id_multiprocess_pg.rs`（種類ごとに 10 試行） |
| (c) 保存と使用の間・後の失敗 | `AUDB-72/saved-before-use` | `pairwise_id_contract_pg.rs` |
| (d) 保存済みに別の候補 | `AUDB-72/keeps-first-value` | 同上 |
| (e) 別の組は別の行 | `AUDB-72/distinct-keys` | 同上 |
| (f) 更新・削除の拒否 | `AUDB-72/change-refused` | 同上（`SET ROLE` したアプリ用ロール。広い権限のロールと管理の主体は不合格になる対照。`TRUNCATE` の拒否も見る） |

受け入れ条件との対応は次のとおり。

- 両方の系譜: (a)・(b)・(c)・(d)・(e)・(f) の全てで 2 種の系譜を通す。
- 同時の保存で全員に先の値: (a)・(b) は、返った値が保存値と違う件数 0 と、保存した呼び出し元の候補が保存値であることを見る。

### 確かめ

| コマンド | 終了コードと結果 |
| --- | --- |
| `cargo test -p fandhe-auth-db-tests --locked` | 0（偽の実装の `pairwise_id_fake` 5 件を含む） |
| `cargo test -p fandhe-auth-adapter-pg --locked --test pairwise_id_contract_pg -- --ignored` | 0（3 件） |
| 同じ形の `pairwise_id_multiprocess_pg` | 0（2 件。子の入口の 1 件を含む） |
| 同じ形の既存の `pairwise_id_pg`・`pairwise_id_store_pg` | 0（1 件・7 件） |
| `make check`・`make lint`・`make build`・`make test`・`make crate-deps` | 0 |
| `make non-exhaustive` | script は 1（違反 59 件。make の終了コードは 2）。`pairwise` を含む行は 0 件 |
| `make lib-api` | 未検証（`cargo-public-api` が無く、実行できない） |

main（`2678f547`）を取り込んだ後の HEAD（`88a852ec`）で、2026-12-23 に `make lib-api` を除く上の行を流し直し、終了コードと件数は同じ（`cargo test -p fandhe-auth-db-tests` は `make test` にも含まれる）。

### 限界と未決

- DB の試験は CI では流れない（`#[ignore]`）。合格は参照実装の結果で、組込み先の合格に数えず、`AUDB-72` を満たした・確定したとはしない（AUDB-6・ACPT-7）。
- (c) の「値を使う処理」は試験の中の台帳で代えた。実際の発行・通知との結線は `TASK-708`。
- 壊した実装（変異）の検知は 7/8（#1087）。照会の口・更新と削除の操作の走査は 6/8（#1086）。結果のまとめは 8/8（#1088）。
- 行数だけを返す `PairwiseIdReadBack`（`db-tests` の公開の trait）、ケース id・型・関数の名前、(b) の試行数と (f) の試行回数は Claude の案で、採否は人が決める。
- 鍵に区分を含める読み、「保存済み」の返し方（この段は `Ok(AlreadyStored)`）、`D-2026-12-19-2` の (5)(c) は未決のまま。

判定: （人が記入）

## 6/8 保存した値を外へ返す口が無いことの走査（#1086）

基準の commit: `d981af2d`（取り込んだ main。#7646 の `minimal-host` のメモリ実装を含む）。実行日: 2026-12-23。spec は pin（`e28b49f`）の `AUDB-72` の行と `TASK-707` を引いた。
走査は `make test`（CI の `build-test`）で流れる Rust の試験 2 本で、Docker は要らない。`crates/*/src/` は変えていない。

### 規則と件数

規則 ID・語の一覧・固定の表の形・ファイル名は Claude の案で、採否は人が決める。

| 規則 | 見るもの | 件数 |
| --- | --- | --- |
| E1 | 値・鍵の型と `PairwiseIdStore` を名指すファイル | 8 ファイル |
| E2 | 値か鍵の型を戻り値に含む関数（`impl` の中の `Self` は型に読み替える） | core 23・adapter-pg 8・db-tests 8・minimal-host 4 |
| E3 | 値を引数に含む関数（値の型の `impl` の中で `self` を受ける関数を含む） | core 14・adapter-pg 2・minimal-host 2 |
| E4 | 集まり・タプルで返す、`Debug` 以外の trait 実装、許可外の derive、値・鍵の型か `PairwiseIdStore` の別名、それらを型に名指す `static`・`const` | 0 |
| E5 | 外から呼べる関数の名前の列 | core 37・adapter-pg 7 |
| E6 | 鍵の型か `PairwiseIdStore` を受ける関数（引数・型引数の境界・`where`・囲む `impl`／`trait` の頭） | core 24・adapter-pg 6・db-tests 27・minimal-host 4 |
| T1 | 保存の表の名前が現れる `src/` のファイル | 1 |
| T2 | 表ごとの出現（作成 1・挿入 1・`FROM … WHERE` 1・一意制約の名前 2） | 2 表 |
| T3 | 読み取りの文（値の 1 列、鍵の 3 列の等値） | 2 |
| T4 | 書き込みの文（`DO NOTHING RETURNING`） | 2 |

`minimal-host` の分は試験専用のメモリ実装（`memory_store/identity.rs`）で、4 操作とも `Err(StoreError::Unknown)` を返すだけで値を保持しないことを読んで確かめた。
E5（外から呼べる名前の固定）には含めない（試験専用で、同じファイルにほかの領域の操作があるため。Claude の案で、採否は人が決める）。

`db-tests` の試験の確認専用の口（`PairwiseIdReadBack`・`PairwiseTamperProbe`）は 2 trait・4 操作で、戻り値が行数と試行の結果だけであることを
`pairwise_id_exit_scan.rs` の別の試験で、戻り値の字句列の完全一致で固定した（引数は見ない）。合否に入れるかは人が決める。

### 受け入れ条件との対応

- 照会できる口が 0 件: E2〜E6・T1・T3。E6 は、値を型で返さない形（文字列にして返す・引数へ書き出す等）の関数が鍵や store を受けて増えることを、固定の表との差で検出する。
- 更新・削除の操作を持たない: T2・T4 と、既存の `db_contract_pairwise_id.rs` の P1・P2。

### 確かめ

| コマンド | 終了コードと結果 |
| --- | --- |
| `cargo test -p fandhe-auth-core --locked --test pairwise_id_exit_scan` | 0（5 件） |
| `cargo test -p fandhe-auth-adapter-pg --locked --test pairwise_id_table_scan` | 0（4 件。ignored 0） |
| `cargo test -p fandhe-auth-core --locked --test db_contract_pairwise_id --test db_contract_write_ops` | 0 |
| `make lint`・`make build`・`make test`・`make check` | 0 |

main（`2858fa28`）を取り込んだ後の HEAD（`7b542cd5`）で、2026-12-24 に上の 4 行を流し直し、終了コードと走査の試験の件数は同じ
（`make test` は失敗 0・ignored 258）。次の一時的な違反の確認は流し直していない。

実物の `adapter-pg/src/pairwise_id.rs` に一時的に違反を入れて戻した（基準の commit を取り込んだ状態）。値を受ける関数は E3 で、`DELETE FROM` の文は T2 で、どちらも終了コード 101。

2026-12-24 に E4 へ `static`・`const` の宣言を足し、`pairwise_id_exit_scan` の試験（終了コード 0、5 件）と `make lint`・`make build`・`make test`・`make check`（いずれも終了コード 0）を流した。

その後、E4 が `PairwiseIdStore` の別名（`type`・`use … as`）も数えるようにし（解析は 1 回にした）、main（`87918f0a`）を取り込んだ `ef1ce136` で
2026-12-24 に上の表の 4 行を流し直した。いずれも終了コード 0（走査の試験は core 5 件・adapter-pg 4 件、`make test` は失敗 0・ignored 269）。一時的な違反の確認は流し直していない。

push 前の Review の指摘を受け、E2 が鍵の型を返す関数も数えるようにし（文字列から鍵を返す逆引きの形）、E4 が 1 つの `cfg_attr` の 2 つ目以降の `derive` も見るようにした。
直した後に 2026-12-24 に上の表の 4 行を流し直し、いずれも終了コード 0（走査の試験は core 5 件・adapter-pg 4 件）。一時的な違反の確認は流し直していない。

PR の指摘を受け、T1〜T4 が文字列のエスケープを復号して照合し（保存の実装の扱わないエスケープは失敗にする）、入れ子のブロックコメントを数え、
確認専用の口の戻り値を完全一致にした。直した後の 2026-12-24 に、走査の試験 2 本（core 5 件・adapter-pg 5 件）と `make lint`・`make build`・`make test`・`make check` を流し、いずれも終了コード 0。

DB を使う `#[ignore]` の試験は流していない（`src/` を変えていない）。監査は実装した担当の OWASP Top 10 の自己確認だけで、
`security-auditor` と人のレビュー（`TASK-83`）は行っていない。

### 限界と残り

- マクロが作るコード・`include!`・`include_str!`（読み込む SQL）・`#[path]`・実行時に組み立てる SQL・依存先の crate・組込み先の実装は見えない。`crates/*/tests/` は範囲外。
- 値・鍵を持つ公開の欄・列挙子と、それを包む型を返す関数（`Vec<Dump>` など）は E2・E4 で検出しない。`trait` の頭の型引数の境界と `where`、および `self` を受けない関数での `impl` の頭のものは E3 に数えない。
- `minimal-host` は E5 の対象外。値を型で返さず・受けず、鍵の型も `PairwiseIdStore` も名指さない固有の関数（具体の実装の型だけを受ける形）は検出しない。
- E6 は名前の照合で、鍵や store を包む型、`PairwiseIdStore` を継ぐ別の trait だけを名指して受ける関数は検出しない。E6 の表は関数の名前を固定するだけで、戻り値の形と本体は見ない。
- `static`・`const` は宣言の型の名前だけを見る。初期化式と、値・鍵・store を包む別の型で宣言する形は検出しない。
- 監査の記録の `AuditSid` は `TASK-785` の走査の範囲で、ここでは数えない。
- 発行・通知へ結線した後の口の確認は `TASK-708`。変異の検知は 7/8（#1087）、結果のまとめは 8/8（#1088）。`fandhe-db` 向けは **未充足** のまま。
- `AUDB-72`・`CLM-41`・`AAUD-42` を満たした・確定したとはしない（ACPT-7）。

判定: （人が記入）

## 7/8 保存の変異の検知（#1087）

基準の commit: `3e0beb1c`。実行日: 2026-12-24。spec の pin は `09d2bfa`。この段では spec を取得しておらず、行の原文は読み直していない。
`AUDB-72`・`AUDB-2`・`AUDB-4`・`AUDB-6` は、実装の計画と上の節を経て ID で引く。変えたのは `tests/` とこの記録だけで、`crates/*/src/` と依存は変えていない。

### 変異

変異 ID は spec に無く、下の ID・`Shape` の名前・置き場は Claude の案で、採否は人が決める。

| ID | 壊し方 | 不合格になったケース（PG） | 理由の語 |
| --- | --- | --- | --- |
| `audb72-split` | 読む文と、条件なしに上書きする文に分ける。一意の制約は残す | `concurrent-first` | `inserted=64` |
| `audb72-drop-unique` | 一意の制約を外し、有無の確認と追加を 1 文で行う | `concurrent-first` | `inserted=64`（重複した組 1） |
| `audb72-own-candidate` | 重複なら何もしないが、自分の候補を返す | `concurrent-first`・`keeps-first-value`・`saved-before-use` | `mismatched=32`・`value matches=false`・`not the first stored value` |
| `audb72-overwrite` | 重複のとき自分の候補で上書きする | 同上 | 同上 |

- 置き場: PG は `crates/adapter-pg/tests/` の `common/pairwise_mutant.rs`・`pairwise_id_mutation_pg.rs`（(a)(c)(d)(e)）・`pairwise_id_multiprocess_pg.rs`（(b)）。
  模擬〔モック〕は `crates/db-tests/tests/mutation/pairwise_id_audb72.rs`。模擬の結果は検知の根拠にしない。
- `distinct-keys` は 4 変異とも合格。ケースは最初の不合格で止まるため、対象の 4 種は同時の初回（64 並列）を別々に流して確かめた。
- (f) の更新・削除の拒否は、5/8 の対照（広い権限のロールで不合格になる）が持つので、変異を足していない。
- 切り替えは試験の中の型だけで、feature・環境変数・設定は足していない（DPOL-30〜32）。

### 検知の出力

`cargo test -p fandhe-auth-adapter-pg --locked --test pairwise_id_mutation_pg -- --include-ignored --nocapture`（終了コード 0、2 件）。
次は出力の抜粋。`target=` の行は対象の 4 種（`sub-registered`・`sub-deemed`・`sid-session`・`sid-agent`）で数字が同じなので、1 種だけを写す。

```text
pairwise-mutation id=control cases=4 failed_cases=0
pairwise-mutation id=control target=sub-registered calls=64 inserted=1 mismatched=0 failed=0
pairwise-mutation id=audb72-split cases=4 failed_cases=1
pairwise-mutation id=audb72-split case=AUDB-72/concurrent-first reason=sub-registered trial 0: inserted=64 (want 1)
pairwise-mutation id=audb72-split target=sub-registered calls=64 inserted=64 mismatched=63 failed=0
pairwise-mutation id=audb72-own-candidate cases=4 failed_cases=3
pairwise-mutation id=audb72-own-candidate case=AUDB-72/concurrent-first reason=sub-registered trial 0: mismatched=32 (want 0)
pairwise-mutation id=audb72-own-candidate case=AUDB-72/keeps-first-value reason=sub-registered repeat 1: outcome=AlreadyStored (want AlreadyStored), value matches=false
pairwise-mutation id=audb72-own-candidate case=AUDB-72/saved-before-use reason=issue sub-registered BeforeUse retry: pair 0: not the first stored value
pairwise-mutation id=audb72-own-candidate target=sub-registered calls=64 inserted=1 mismatched=63 failed=0
pairwise-mutation id=audb72-overwrite cases=4 failed_cases=3
pairwise-mutation id=audb72-overwrite case=AUDB-72/concurrent-first reason=sub-registered trial 0: mismatched=32 (want 0)
pairwise-mutation id=audb72-overwrite case=AUDB-72/keeps-first-value reason=sub-registered repeat 1: outcome=AlreadyStored (want AlreadyStored), value matches=false
pairwise-mutation id=audb72-overwrite case=AUDB-72/saved-before-use reason=issue sub-registered BeforeUse retry: pair 0: not the first stored value
pairwise-mutation id=audb72-overwrite target=sub-registered calls=64 inserted=1 mismatched=63 failed=0
pairwise-mutation id=audb72-drop-unique cases=4 failed_cases=1
pairwise-mutation id=audb72-drop-unique case=AUDB-72/concurrent-first reason=sub-registered trial 0: inserted=64 (want 1)
pairwise-mutation id=audb72-drop-unique duplicated_pairs=1
pairwise-mutation id=audb72-drop-unique target=sub-registered calls=64 inserted=64 mismatched=63 failed=0
pairwise-mutation executed=4 detected=4
pairwise-mutation id=control cases=4 failed_cases=0
```

`pairwise_id_multiprocess_pg` を同じ形で流した（終了コード 0、3 件）。2 つの OS プロセス × 32 接続、対象の種類ごとに 3 試行。
4 種とも数字が同じなので、1 種だけを写す。

```text
pairwise-mutation-2proc id=fixed target=sub-registered trials=3 passed=3 detected=0 not_measured=0 inserted=[1, 1, 1]
pairwise-mutation-2proc id=audb72-split target=sub-registered trials=3 passed=0 detected=3 not_measured=0 inserted=[64, 64, 64]
pairwise-mutation-2proc id=audb72-drop-unique target=sub-registered trials=3 passed=0 detected=3 not_measured=0 inserted=[64, 64, 64]
```

時間に依る変異があるので、上の 2 本はそれぞれ 3 回以上流し、どの回も終了コード 0 で 4 変異（(b) は 2 変異）を検知した。
値だけを壊す 2 変異は並行によらず (a)(d) で不合格になるため、(b) には当てていない。

### 確かめ

| コマンド | 終了コードと結果 |
| --- | --- |
| `cargo test -p fandhe-auth-db-tests --locked --test mutation`・`--test pairwise_id_fake` | 0（206 件・5 件） |
| `pairwise_id_contract_pg`・`pairwise_id_pg`・`pairwise_id_store_pg`（`--include-ignored`） | 0（3 件・1 件・7 件） |
| `cargo test -p fandhe-auth-core --locked --test pairwise_id_exit_scan` | 0（5 件） |
| `cargo test -p fandhe-auth-adapter-pg --locked --test pairwise_id_table_scan` | 0（5 件） |
| `make check`・`make db-contract`・`make lint`・`make build`・`make test` | 0 |

### 受け入れ条件との対応と限界

- 一意の制約を外した形と、先に書かれた値を返さない形の検知: 上の出力（PostgreSQL の参照実装を壊した形）。(b) も実際に 2 つの OS プロセスで流した。
- 検知の出力を記録に残す: 上の節。
- DB の試験は CI で流れない（`#[ignore]`）。検知は試験の実行の記録で、`AUDB-72` を満たした・確定したとはしない（ACPT-7）。
- 待ち 300ms・試行数は試験の値で要件の値ではない（AUDB-23）。全数の常設は `TASK-627`、結果のまとめは 8/8（#1088）。
- `fandhe-db` 向けの変異は **未充足** のまま。
- 監査は実装した担当の OWASP Top 10 の自己確認だけで、`security-auditor` と人のレビュー（`TASK-83`）は行っていない。

判定: （人が記入）

## 8/8 結果のまとめ（#1088）

基準の commit: `1a6d46b7`。実行日: 2026-12-24。spec の pin は `09d2bfa`（この段では取得せず、行は実装の計画と前の節を経て ID で引く）。
下の結果はこの段で新しく流したもの。判定ではない（ACPT-7・CG-2）。

段: 1/8 契約 trait（#7461）、2/8 表（#7510）、3/8 書き込み（#7517）、4/8 `fandhe-db` 向けは **未充足**（#7608）、
5/8 6 通り（#7640）、6/8 走査（#7785）、7/8 変異（#7795）。

### 実行結果

adapter-pg は `cargo test -p fandhe-auth-adapter-pg --locked --test <名前>`、ほかは表の crate に同じ形。`*` は `-- --include-ignored`（Docker）。

| 流したもの | 終了コード | passed / failed / ignored |
| --- | --- | --- |
| `pairwise_id_contract_pg` * | 0 | 3 / 0 / 0 |
| `pairwise_id_multiprocess_pg` *（`--nocapture`、3 回） | 3 回とも 0 | 各回 3 / 0 / 0 |
| `pairwise_id_mutation_pg` *（`--nocapture`、3 回） | 3 回とも 0 | 各回 2 / 0 / 0 |
| `pairwise_id_pg`・`pairwise_id_store_pg` * | 0 | 1・7 / 0 / 0 |
| `pairwise_id_table_scan` | 0 | 5 / 0 / 0 |
| core の `db_contract_pairwise_id`・`pairwise_id_exit_scan` | 0 | 7・5 / 0 / 0 |
| db-tests の `mutation`・`pairwise_id_fake`〔モック〕 | 0 | 206・5 / 0 / 0 |
| `make db-contract` | 0 | W1・W2・G1・G2・G3 が 0 件、検査不能 0 件 |
| `make check`・`make secret-scan` | 0 | 秘密情報の検出 0 件 |

`make lint`・`make build`・`make test` は流していない（コードは変えていない）。出力の代表の行は次のとおり（1 回目から抜粋）。

```text
pairwise-mutation executed=4 detected=4
pairwise-mutation-2proc id=fixed target=sub-registered trials=3 passed=3 detected=0 not_measured=0 inserted=[1, 1, 1]
pairwise-mutation-2proc id=audb72-split target=sub-registered trials=3 passed=0 detected=3 not_measured=0 inserted=[64, 64, 64]
pairwise-mutation-2proc id=audb72-drop-unique target=sub-registered trials=3 passed=0 detected=3 not_measured=0 inserted=[64, 64, 64]
```

### 保存した `sub`・`sid` を複数のインスタンスで共有する前提

契約が求める前提（`AUDB-72`・`D-2026-10-23-5`）:

- 全てのインスタンスが同じ保存の表を使い、組ごとの一意は DB の制約が守る。プロセス内のロック・キャッシュ・インスタンスごとの保存では代えられない。
- 候補がインスタンスごとに違っても、全員が先に書かれた値を使う。自分の候補は使わない。
- 保存の commit は、値を使う処理より先（呼び出し元の義務。結線は `TASK-708`）。
- 時刻は呼び出し元が引数で渡す（`AUDB-16`）。先着は時刻でなく一意の制約で決まる。

確かめた形（PostgreSQL の参照実装だけ。共有先は 1 つの PostgreSQL）:

- 同じプロセスの別プールの 2 インスタンス × 32 並列、対象 4 種 × 100 組（`two_instances_share_the_first_value`）。
- 2 つの OS プロセス × 32 接続、対象 4 種 × 10 試行（`two_os_processes_share_the_first_pairwise_id`。別プロセスであることも検査する）。
- どちらも候補は呼び出し元ごとに違い、保存 1 件・失敗 0・不一致 0 を判定する。
- 参照実装の状態は接続プールだけ。保存済みの読み返しは別の文で、既定の分離レベル（READ COMMITTED）を前提にする。

確かめていない形・注意:

- ケース表 `cases` はケースごとに 1 つの store だけを流す。インスタンスごとに別々に保存する実装は `cases` だけでは見つからないと読める
  （Claude の読み。その変異は流していない）。実装する側は `pairwise_id::race` の枠を、別々のインスタンス・プロセスから流す必要がある。
- 遅れのある複製からの読み返し、別の分離レベル、外側のトランザクションの中での呼び出し、インスタンスの再起動は流していない。
- 並列数・試行数は試験の値で、要件の値ではない（`AUDB-23`）。

### 受け入れ条件との対応

- 実行結果を出力の引用つきで残す: 「実行結果」の節。
- 複数のインスタンスで共有される前提を残す: 直前の節。

### 残りと未決

- `fandhe-db` 向けの実装・契約テスト・変異: **未充足**（4/8 の節。追跡先は決まっていない可能性がある）。
- 発行・通知への結線と commit の順の確認: `TASK-708`。鍵の回転・喪失の前後で値が変わらないこと（`CLM-41`）: `TASK-709`。
- バックアップ・復元の後の欠け（`ORST-39`）: `TASK-710`〜`TASK-712`。変異の全数の常設: `TASK-627`。交換の経路: `TASK-809`。
- 人の判断待ち: 鍵に区分を含める読み、「保存済み」の返し方、sector・`client_id` の長さの上限（鍵の型は空を拒むだけ。この項は実装の計画による）、型・関数・変異 ID の仮称、置き場（`LIB-15`）、`D-2026-12-19-2` の (5)(c)。
- DB の試験は `#[ignore]` で CI では流れない。参照実装の合格を、組込み先・`fandhe-db` が契約を満たす根拠にしない（`AUDB-6`）。
- `AUDB-72`・`CLM-15`・`CLM-41` を満たした・確定したとはしない。`security-auditor` と人のレビュー（`TASK-83`）は未実施で、担当の OWASP Top 10 の自己確認だけ。

判定: （人が記入）
