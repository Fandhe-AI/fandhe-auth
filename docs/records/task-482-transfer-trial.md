# TASK-482 8/8（#1613）2 方式の試行の測定記録と TASK-29 への受け渡し

名前・キー名・形式・置き場はすべて仮称で、人が確認する。以下は Claude の案・記録で、判定ではない。この記録は規則 1 の確認の記録に当たらない。`AAUD-11` は検討中のままで、試験専用の参照実装での合格は確定に数えない（`ACPT-7`・`CG-2`）。方式・遅れの上限・既定の方式は選ばず、2 方式を比べた判定も書かない（`TASK-29`）。spec の本文は写さず ID で引く。

## 置き場と要旨

- `crates/it-harness/src/transfer/trial.rs`: 試行の条件 `TrialPlan`、入口 `run_transfer_trial`、記録 `TransferTrialReport`（形式 `fandhe-auth-it-transfer-trial/1`）。std だけで依存を足さない。
- 流れ: 各発行で commit → `note_commit` → `respond`（成功を返したときだけ `AckLog` へ）。(ii) は `transfer_every` 件ごとに転送を流す。全発行の後に切断点（`RestoreCut`）と遅れの集計を取り、復元後の転送元で失う件数を数え、最後に追いつくまで転送して遅れの集計をもう一度取る。
- 出力は 6/8 の `LagReport::entries()`（切断点は `at_cut_` 接頭辞、追いついた後は `after_catch_up_` 接頭辞）と 7/8 の `RestoreLossReport::entries()` をそのまま使い、方式・件数・時間の条件・応答の件数の行を足す。1 行 1 項目の `key: value`、末尾に固定の注を 1 行。外へ出すのは件数・時間（ns）・固定の識別子だけ。
- 計画からの変更: `cut_after`（切断点）は持たず、切断は全発行の後に固定した。切断の後に発行を続けると、7/8 の `AckLog` に切断の後の応答が混ざり「登録していない位置への応答」に数えられるため。

## 流し方

- メモリと偽の時計（CI の `make test` に入る）: `cargo test -p fandhe-auth-it-harness --locked --test transfer_trial`
- PostgreSQL と実の時計（Docker 必須。CI の外）: `cargo test -p fandhe-auth-adapter-pg --locked --test issuance_transfer_modes_pg -- --ignored`（または `make it-db`）。報告は `CARGO_TARGET_TMPDIR` の下へ新規のファイルで書く。標準出力へ本文を出さない。
- 合否は不変量（committed = transferred + pending、pending = restored + lost、lost = lost_acknowledged + lost_unacknowledged）、追いついた後の pending 0、(i) の lost_acknowledged 0 だけ。遅れの値の大小では決めない。

## 測定記録

共通の条件: 発行 10 回、(ii) の転送の間隔 4 件、復元点 8 件、転送のバッチ 16 件（メモリの試行は 4 件）、保存先はメモリの参照実装。流した commit は `10503cdd` に本変更の作業ツリーの差分を載せたもの（コミット前）、spec の pin は `287e549`。件数は試験の条件で要件の値ではない。

### メモリ・偽の時計（台本どおりの値で、実測ではない）

発行ごとに偽の時計を 1000 ns 進める。(i) の待ちの上限 30 ms・試行の間隔 10 ms、(ii) の遅れの上限 3000 ns。

| 項目 | (i) await_before_response | (ii) bounded_lag |
| --- | --- | --- |
| 成功を返した件数 / 返さなかった件数 | 10 / 0 | 10 / 0 |
| 切断点: committed / transferred / pending | 10 / 10 / 0 | 10 / 8 / 2 |
| 切断点: 遅れの p50 / p95 / max（ns） | 0 / 0 / 0 | 1000 / 3000 / 3000 |
| 切断点: over_limit / pending_over_limit | none / none | 0 / 0 |
| 追いついた後: transferred / pending | 10 / 0 | 10 / 0 |
| 復元の前に失う: lost / lost_acknowledged | 0 / 0 | 2 / 2 |
| sink_only | 2 | 0 |

### PostgreSQL・実の時計（Docker を使えたので流した）

(i) の待ちの上限 10 s・試行の間隔 5 ms、(ii) の遅れの上限 50 ms。時間は環境に依る 1 回の値で、分布の代表ではない。

| 項目 | (i) await_before_response | (ii) bounded_lag |
| --- | --- | --- |
| 成功を返した件数 / 返さなかった件数 | 10 / 0 | 10 / 0 |
| 切断点: committed / transferred / pending | 10 / 10 / 0 | 10 / 8 / 2 |
| 切断点: 遅れの min / p50 / p95 / max（ns） | 222023 / 481532 / 1156813 / 1156813 | 328396 / 1674342 / 4389138 / 4389138 |
| 切断点: over_limit / pending_over_limit | none / none | 0 / 0 |
| 追いついた後: transferred / pending | 10 / 0 | 10 / 0 |
| 追いついた後: 遅れの p50 / max（ns） | 481532 / 1156813 | 1595878 / 4389138 |
| 復元の前に失う: lost / lost_acknowledged | 0 / 0 | 2 / 2 |
| sink_only | 2 | 0 |

## 読み方の注意

- 参照実装での値で、要件の値ではない。件数・時間は試験の条件で、方式の優劣・上限の妥当性の根拠として読まない。
- 保存先はメモリで、実物の追記専用の保存先ではない（`AAUD-10`・`TASK-481` は移管済み）。
- 復元は「復元後の転送元を別の転送元で表す」モデルで、実際の復元ではない。実際の復元での欠け 0 件の確かめは `TASK-483`。実際の復元の後に位置が使い回されると、転送が黙って飛ばすか `Conflict` になりうる（7/8 の注意。未検証）。
- (i) の sink_only は、全て保存先に届いているが復元後の転送元には無い件数で、欠けではない（7/8 の定義）。
- 遅れの値は環境・負荷・時計に依る。PostgreSQL の転送元は地平（`pg_snapshot_xmin`）より古い行だけを返すので、逐次の発行でだけ commit 直後の位置を取れる前提（`common/transfer_source.rs` の `latest_issuance_record_seq`）。
- 遅れの起点は commit 後の位置取得が済んだ時点（`note_commit` の入口）で、commit から位置取得までの時間を含まない。遅れは「commit から到達まで」より過小に出うる（`AAUD-11`）。出力の注にも同じ旨を書いてある。

## TASK-29 への受け渡し

- `TASK-29` の成果物の 1 つ「転送の遅れと復元の窓の測定記録」の入力は、このファイルと形式 `fandhe-auth-it-transfer-trial/1` の出力である。
- 1/8 の RPO の例外の様式の「上限の根拠の測定」の欄に当てる出力の名前: 形式の識別子 `fandhe-auth-it-transfer-trial/1`、キーは `at_cut_transfer_lag_*`・`after_catch_up_transfer_lag_*`・`transfer_restore_loss_*`・`transfer_trial_*`。様式の欄には値を入れない。承認した人・日付・決定 ID の欄は空のまま残す。
- 利用者が決めること（この段では決めない）: 方式、遅れの上限の値、例外の記録の置き場、超過の扱い、`TASK-480` の未決 (c)、この repo で転送をどこまで作るか。判定・推奨は書かない。

## 未決

- 1/8〜7/8 の未決を引き継ぐ。`TrialPlan`・`TransferTrialReport` などの名前・形式・キーも仮。
- `fault` の `external_store`（TCP の遮断器）との結線と、実際の復元での確かめは `TASK-483`。
