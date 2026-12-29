# TASK-617 (7/8): 追記の操作を通さない台帳の記録の拒否（#1553）

`task-617-ledger-contract.md` の続き。根拠は `AUDB-68`・`AUDB-70`・`ORST-4`・`ORST-13`。名前とケースの ID は仮称で人の確認待ち。
結果は `AUDB-68`・`AUDB-70`・`ORST-4`・`ORST-13` の充足や確定を示さず、組込み先の合格に数えない（`ACPT-7`・`CG-2`）。

## 守りと試験

| 守り | 試験 |
|---|---|
| 追記の時点で拒否する | `crates/core/src/ledger_append_tests.rs`（actor なし・自動の印・自動の記録。複数件の変更の後ろだけが拒否でも 0 件） |
| 保存先へ直接足された記録を適用しない | `contract::ledger_raw_records::cases`（3 件。`suite::ledger_raw_records`） |
| 参照実装の業務の状態が変わらない | `ledger_application_pg.rs` の `orst13_raw_records_change_no_state`（10 種類 × actor 3 通り。人の actor で適用する陽性対照つき） |

- 足す口 `LedgerRawAppend` は db-tests の試験専用の trait。契約 trait・本番の source には置かず、既定の実装も無い。
- 期待する番号は足したときの戻り値から作る。
- 足した記録で番号が止まったままになるので、この表は候補に最後に流す。`ledger_candidate` は流さない。

## 壊した形（`crates/db-tests/tests/ledger_fake.rs`）

| 形 | 落ちるケース |
|---|---|
| 読むときに actor の欠けを人に写す・受けない actor の記録を読み落とす | 3 件とも。`tombstone_ledger`・`ledger_application` は合格する |
| 自動の actor の番号を返さない・飛ばした接続の無効化を適用する | `ORST-13/raw-record-not-applied` |
| 後続で番号を進める | 同上（3 件目は足した記録が末尾なので落ちない） |
| 自動の actor も適用する・飛ばした番号を返さない・飛ばした番号を越える | `ORST-13/raw-record-not-applied`・`AUDB-70/raw-record-keeps-difference` |
| 一致を見ずに番号を確かめる | `AUDB-70/raw-record-keeps-difference` |

変異の枠（`tests/mutation/`）への登録は #1554。

## 変更を加えていない参照実装で流した結果

2026-12-29 に HEAD `c42e23059` で `cargo test -p fandhe-auth-adapter-pg --locked --test ledger_application_pg --test ledger_contract_pg -- --ignored --test-threads=2` を手元の Docker で流し、25 件（`orst13_raw_records_change_no_state` を含む）と 1 件が通った（失敗 0）。

## 参照実装で壊して確かめたこと（コミットしていない。手元の Docker）

| 一時の変更 | 落ちた試験 |
|---|---|
| 再適用の actor の判定を外す | `ledger_application_pg` 5 件（上の状態の試験を含む）と `ledger_contract_pg` |
| 読み取りで NULL の actor を人の actor に写す | `ledger_application_pg` 3 件と `ledger_contract_pg`（新しい表の 3 件） |
| core の追記を 1 件ずつ組み立てて追記する形にする | `audb68_one_refused_change_appends_none_of_the_batch` ほか |

## 限界

- 契約テストが見る業務の状態は、番号と接続の 2 つの一覧まで。本人・資格情報・鍵の状態は読まない（#8189）。（→ #8189 済み。この表は今も番号と接続だけを見る。状態は、読んだ記録を差し替える `ledger_effects` の `ORST-13/skipped-record-keeps-state` が見る）
- 警報の送出は見ない（#2132・#2135）。見るのは再適用の結果に番号が返ること。
- 対象の ID の型が無い 4 種類は流さない（#1583）。まだ無い記録の種類（#1590）と、漏えいの報告による自動の失効の種別も対象外。
- 知らない種別の actor の行は読み取りが `Err` になる。この表では足せないので、参照実装の単体の試験だけが見る。
- 保存先の制約で行を足せない実装は、この表で不合格になる。合格にするかは人の確認待ち。
- PostgreSQL の試験は `#[ignore]` で、CI では流れない。

## 追記（8/8・#1554）

変異の枠への登録は済み（`task-617-mutations.md`。壊した形は `crates/db-tests/tests/ledger_store/mod.rs` に移した）。
