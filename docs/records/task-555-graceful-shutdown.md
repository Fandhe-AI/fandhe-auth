# TASK-555 グレースフルな停止の記録

`TASK-555`（親 Issue #666）の記録の置き場。対象のビヘイビアは `AVLB-32`（移管）と `AVLB-33`（SPLIT。本体の契約＋組込み先の実行）。
1/10（Issue #667）の節を埋め、2/10〜10/10 は見出しだけ置く。
2026-12-18 の追記: 2/10 の節を埋めた（#668）。
2026-12-18 の追記: 3/10 の節を埋めた（#669）。
2026-12-18 の追記: 4/10 の節を埋めた（#670）。
2026-12-18 の追記: 5/10 の節を埋めた（#671）。
2026-12-18 の追記: 6/10 の節を埋めた（#672）。
2026-12-18 の追記: 7/10 の節を埋めた（#673）。
2026-12-18 の追記: 8/10 の節を埋めた（#674）。
2026-12-18 の追記: 9/10 の節を埋めた（#675）。
2026-12-18 の追記: 10/10 の節を埋めた（#676）。

この文書は前提と所在の記述であり、判定・値の決定・「確定」への変更は人が行う（`ACPT-7`）。
spec の本文・組込み先の本文は転記せず、ID で引く。

- 基準: `docs/spec` の pin は `5f97f38cddf6e3d4e813ec2a416243968e53294c`。

## 1/10 停止の合図で受付を止める（#667）

### 1. 対象 ID の分類

- `AVLB-32`（グレースフルな停止）は `availability.md` の移管の表にあり、移管先は組込み先である。`migration/library-boundary-map.md` の分類も組込み先である。
- `AVLB-33` は SPLIT（本体の契約＋組込み先の実行）。本節では扱わず、3/10 以降の sub-issue と `TASK-480`（`AAUD-9`）の担当に任せる。
- 前提の `TASK-556`（#659）は組込み先への移管で not planned として閉じている。この repo に accept ループは無い。

### 2. 本体が持たない理由

- HTTP の受付・実行は組込み先の担当で、本体は受けない（`LIB-1`・`D-2026-10-30-1`）。
- 段階 1 の crate は非同期ランタイム・サーバー側の HTTP の枠組みに依存しない（`LIB-2`）。
- `host-ports.md`・`library-boundary.md` に、停止・受付の打ち切りに当たる本体の契約は無い。

### 3. この repo の状態

- 走査: `git grep -n -i -E "sigterm|sigint|ctrlc|accept\(|TcpListener|tokio" -- crates/core crates/secret crates/client crates/plugin-oidc crates/db-tests crates/backend` の結果は 0 件。
- 既存の道具は障害注入の `InstanceFaultHandle::sigterm`（`docs/harness/fault-injection.md`、`TASK-13` の 3/8）で、子プロセスへ合図を送るところまで。受付の停止は確かめない。
- 本体の crate にコードは足していない。`crates/backend` にも足していない（`D-2026-11-20-3`）。

### 4. 受け入れ条件の状態

- 「`SIGTERM` で新規の受付が止まる」「`AVLB-32`」は、この repo では未実施（実行は組込み先）。本記録は満たしたことを意味しない。

### 5. 人が決めること

- #667 を完了として閉じるか、not planned として閉じるか。
- `TASK-555` の成果物「グレースフルな停止の実装」をこの repo で数えるか。
- `ACPT-40`（`TASK-119`）の `AVLB-32` の実測の担当が組込み先であることの確認。
- spec の `TASK-555` に `TASK-556` のような「扱い: 移管」の行が無い点を、spec の側で直すか（spec の編集はこの repo ではしない）。

## 2/10 進行中の要求の完了を待つ処理と時間の上限（#668）

- 基準: この節を書いた時点の `docs/spec` の pin は `fbc28b71fff94cf78244afc2923ce7a82c915c00`（冒頭の pin は書き換えない）。

### 1. 対象 ID の分類

- `AVLB-32`（グレースフルな停止。完了待ちの上限）は `availability.md` の移管の表にあり、移管先は組込み先である。`migration/library-boundary-map.md` の対応表でも組込み先で、本体の API 契約は「なし」。
- `AVLB-33` は本節で扱わない（3/10 以降と `TASK-480`〔`AAUD-9`〕の担当）。
- 完了待ちの上限の値は spec の `TASK-555`・`AVLB-32` の ID で引き、ここへ数値は写さない。

### 2. 本体が持たない理由

- 本体は HTTP を受けない（`LIB-1`・`D-2026-10-30-1`）。
- 段階 1 の crate は実行環境に依存しない（`LIB-2`）。
- `crates/backend` には中身を足さない（`D-2026-11-20-3`）。
- 前提の `TASK-556`（自前の accept ループ）は移管済みで、この repo に accept ループは無い。

### 3. この repo の状態

- 走査: `git grep -n -i -E "sigterm|sigint|ctrlc|graceful|shutdown" -- crates/core crates/secret crates/client crates/plugin-oidc crates/db-tests crates/backend crates/minimal-host` の結果は 0 件。
- 障害注入の `InstanceFaultHandle::sigterm`（`docs/harness/fault-injection.md`、`TASK-13` の 3/8）は合図を送るところまでで、完了待ち・上限・強制終了は確かめない。
- 本体の crate にも `crates/backend` にもコードは足していない。

### 4. 受け入れ条件の状態

- 「進行中の要求の完了を待ってから終了する」「待ち時間の上限を設定で受け、超えたら強制終了する」の 2 つとも、この repo では未実施（実行は組込み先）。本記録は条件を満たしたことを意味しない。

### 5. 人が決めること

- #668 を完了として閉じるか、not planned として閉じるか。
- `ACPT-40`（`TASK-119`）の `AVLB-32` の実測の担当が組込み先であることの確認。
- 1/10 の 5 章の未決（spec の `TASK-555` に「扱い: 移管」の行が無い点）は今も同じ。
- #668 に `hold:boundary` が付いていない点の扱い（#667 には付いていた）。

## 3/10 発行の記録を発行と同じトランザクションにする（#669）

この節は Claude の読みと実測の記録で、判定ではない。

- 基準: この節を書いた時点の `docs/spec` の pin は `fbc28b71fff94cf78244afc2923ce7a82c915c00`（冒頭の pin は書き換えない）。

### 1. 対象 ID の分類

- `AAUD-9`（検討中）は本体（core）に残る契約で、`migration/library-boundary-map.md` の分類は `core`。担当は `TASK-480`、前提は `TASK-619`（`AUDB-52`）。
- `AVLB-33` の 2026-12-12 の追記（`D-2026-12-12-13` の (3)(c)・`D-2026-12-12-14` の (4)(i)）により、「行はあるのに記録が無い発行が 0 件」は `AVLB-33` の確定の範囲の外で、`AAUD-9` が持つ。
- `AVLB-32` は本節で扱わない（2/10 の記録）。spec の本文は写さず、ID で引く。

### 2. 既存の実装と試験への対応づけ

- `TASK-480`（#1598）と `TASK-619`（#1593）は閉じており、`AAUD-9` の実装と試験は済んでいる。記録は `docs/records/` の `TASK-480` の発行の記録（`issuance-same-tx`）と `TASK-619` の発行の監査の記録（`issuance-audit`）。
- 実装（試験専用の参照実装 `crates/adapter-pg`）: `exchange_auth_code`（消費・発行物・記録を 1 トランザクション）と `rotate_refresh`（回転と記録を 1 トランザクション）。
- 試験（`#[ignore]`。Docker が要る。`crates/adapter-pg/tests/`）: `issuance_same_tx_pg.rs`・`issuance_record_fault_pg.rs`・`issuance_sigterm_pg.rs`・`issuance_sigkill_pg.rs`。
- この段で足したコード・試験は 0 件。

### 3. この repo の状態（実測）

- 棚卸し: `TASK-480` の棚卸しの基準 `8bcc7bec` から本節の基準の main までに、`crates/adapter-pg/src`・`crates/core/src/db_contract`・`crates/core/src/audit_writer` を変えたコミットは 7 件（#7010・#6962・#6955・#6950・#6904・#6787・#6933）。題名からは、発行の経路の追加は読み取れない。#6904 は題名が `test(db-tests)` で試験側の変更。
- 再実行: `cargo test -p fandhe-auth-adapter-pg --locked --test issuance_same_tx_pg --test issuance_record_fault_pg --test issuance_sigterm_pg --test issuance_sigkill_pg -- --ignored` を新規に実行。終了コード 0。4 本の `test result` は 2・2・3・3 件で、合計 10 件が ok、failed 0、ignored 0。`TASK-480` の記録の値は流用していない。

### 4. 受け入れ条件の状態

- 「発行と記録が同じトランザクションで確定する」: 参照実装の範囲では上の試験がその形を確かめる。参照実装での結果で、組込み先の合格にも `AAUD-9` の確定にも数えない（`ACPT-7`・`CG-2`）。
- `AAUD-9` は検討中のまま。本記録は条件を満たしたことを意味しない。

### 5. 限界

- 回転にはアクセストークンの行が無い。
- 記録を `Recorded` と `AuditEvent::token_issued` のどちらで満たすかは未決。
- `TASK-480` の記録の未決 (a)〜(e) は変えない。
- 子に signal handler が無く、組込み先の graceful な停止は範囲外。
- 別の保存先との両立（`AAUD-11`）は `TASK-482` の担当。

### 6. 人が決めること

- #669 を、`TASK-480` と重なる記録の段として完了で閉じるか、not planned で閉じるか。
- `TASK-555` の成果物で、`AAUD-9` の分を `TASK-480` の成果で数えてよいか。
- `TASK-480` の未決 (a)〜(e)（決める人は利用者）。

4/10（#670）〜8/10（#674）の節は、予算のため `task-555-steps-4-8.md` へ原文のまま移した。

## 9/10 成功を受け取っていない発行の再送を確かめる試験（#675）

この節は Claude の読みと実測の記録で、判定ではない。基準の pin は 6/10 の節と同じ `fbc28b71…`。

### 1. 対象 ID の分類

- `AVLB-33` は SPLIT。「二重の発行 0」は本体に残る契約で、再起動の試験の置き場の予定は組込み先（`D-2026-12-03-20`）。受け先の行の確認が記録されるまで、行の要求値は今のまま有効（同 (4)(c)(i)）。

### 2. 再送の読み

- PoC-10 手順 5 の再送と `lost_response` の数え方（`03-poc/ops-resilience/results/fixed-before-run.md`・`fixed-before-run3.md`。写さず引く）を読んだ Claude の読み。
- 同じ事象・同じ要求が 2 回届きうるので、受け手が `jti` で冪等に扱う前提で書く。再送は seed から導いた同じ入力（同じ `jti`）で送る。

### 3. 足した試験と陰性対照

- `crates/adapter-pg/tests/issuance_resend_pg.rs`・`common/issuance_resend_run.rs`（新設）: 交換・回転 × SIGTERM・SIGKILL の 4 試験。各時点 50 回、止めて数えた後、起動し直した新しい子から同じ入力を再送し、子の `returned` の印で成功を受け取る。
- `common/issuance_stop_run.rs`: 止めて数えるまでを `stop_phase` に切り出した（既存の試験の挙動・出力は変えない）。
- commit されなかった要求の再送は全件成功し、そのセッション・系列の数えは 1 のまま。commit 済みで成功を受け取っていない要求（`lost_response`）の再送は拒否され、発行は増えず、再提示による失効（`AUDB-10`・`AUDB-18`）が確定している。
- 陰性対照: 親で commit 済みの入力を子が再送すると成功にならない。準備していない入力の再送も成功にならない。再送の集合が空でないことも assert する。

### 4. この repo の状態（実測）

- `cargo test -p fandhe-auth-adapter-pg --locked --test issuance_resend_pg -- --ignored --nocapture` を実行し、4 試験とも passed（子の入口を含め `5 passed; 0 failed`）。
- 件数（交換・回転、SIGTERM・SIGKILL とも同じ）: 再送 200・成功 150・`lost_response` 50（`at_commit` の 50 回すべて）・成功を受け取り済み 50（`after_return`）。二重の発行は 0 件。
- 既存の `issuance_sigterm_pg`・`issuance_sigkill_pg`・`outbox_stop_restart_pg` を実行し、件数の行は 7/10・8/10 と同じ形。

### 5. 受け入れ条件の状態

- 参照実装での結果で、`AVLB-33` の確定・条件の充足・組込み先の合格に数えない（`ACPT-7`・`CG-2`）。

### 6. 限界

- `at_commit` で止める作りでは、commit は済み応答だけが返らない試行ができる。その再送は拒否され、発行物・系列は失効する。
- 子に handler は無い。起動し直す単位は試行ごとの新しい子で、同じサービスの再起動ではない（`TODO(TASK-716)`）。
- 回転にアクセストークンの行は無い。交換の失効済みの行は、同じトランザクションの数えから外した（再提示が行を更新するため）。

### 7. 人が決めること

- #675 の閉じ方。
- `lost_response` の試行を `AVLB-33` の「成功を受け取っていない発行 0 件」とどう突き合わせるか（止める位置で作った場合を範囲外とするか、不合格とみるか）。
- 再提示による失効（`AUDB-10`・`AUDB-18`）を再送の結果として受け入れるか。
- 受け先の行の確認。`hold:boundary` が付いていない点の扱い。

## 10/10 試験結果のまとめと利用者の判定の材料（#676）

この節は Claude の集計と実測の記録で、判定ではない。判定・値の決定・「確定」への変更は人が行う（`ACPT-7`・`CG-2`）。

### 1. 基準

- spec の pin は `fbc28b71fff94cf78244afc2923ce7a82c915c00`。main の base commit は `38bbe826`。実行日は 2026-12-18。

### 2. TASK-555 の要求と記録の対応

| 要求（ID） | 本体の担当／移管と、この repo の状態 | 記録の節 |
|---|---|---|
| 受付を止める・完了を待つ・上限で強制終了する（`AVLB-32`） | 移管。この repo では未実施 | 1/10・2/10 |
| 要求を流しながら停止の合図を送り、最初の送信の失敗を数える（`AVLB-32`） | 移管。この repo では未実施（枠の整理のみ） | 4/10・5/10 |
| 発行の記録を発行と同じトランザクションにする（`AAUD-9`） | 本体に残る契約。`TASK-480` の成果。参照実装で再実行 | 3/10 |
| 停止と再起動の枠 | 参照実装で、試行ごとに新しい子を起動する形だけ | 6/10 |
| 二重の発行 0（`AVLB-33`） | 参照実装で実測 | 7/10 |
| outbox の取りこぼしと、停止の後の未完了（`AVLB-33`） | 参照実装で実測 | 8/10 |
| 成功を受け取っていない発行と再送（`AVLB-33`） | 参照実装で実測。`lost_response` の扱いは未決 | 9/10 |

### 3. 今回の再実行（実測）

- 走査: `git grep -n -i -E "sigterm|sigint|ctrlc|graceful|shutdown|first.?send" -- crates/core crates/secret crates/client crates/plugin-oidc crates/db-tests crates/backend crates/minimal-host` を新規に実行。一致 0 件。本体の crate と `crates/backend` に停止の実装は無い。
- 試験: `cargo test -p fandhe-auth-adapter-pg --locked --test issuance_same_tx_pg --test issuance_record_fault_pg --test issuance_sigterm_pg --test issuance_sigkill_pg --test issuance_resend_pg --test outbox_lease_sigkill_pg --test outbox_stop_restart_pg -- --ignored --nocapture` を新規に実行。終了コード 0。前の段の値は流用していない。
- バイナリごとの `test result`（全て failed 0・ignored 0）: `issuance_record_fault_pg` 2 件・`issuance_resend_pg` 5 件（子の入口を含む）・`issuance_same_tx_pg` 2 件・`issuance_sigkill_pg` 3 件・`issuance_sigterm_pg` 3 件・`outbox_lease_sigkill_pg` 2 件・`outbox_stop_restart_pg` 2 件。合計 19 件が ok。
- 交換・回転 × SIGTERM・SIGKILL の各時点（`before_issue`・`after_issue`・`after_record`・`at_commit`・`after_return`）は 50 回ずつ、`verified=50`。`committed` は `at_commit`・`after_return` が 50、他の 3 時点が 0。`double_sessions`・`double_lineages` は events・refresh・access とも 0。
- 再送（9/10）: 交換・回転 × SIGTERM・SIGKILL の 4 組とも、再送 200・成功 150・`lost_response` 50（`at_commit` の 50 回）・成功を受け取り済み 50（`after_return`）。9/10 の記録と同じ件数。
- outbox（8/10）: 停止なしは投入 10000・送出 10000・distinct 10000・重複 0・missing 0・unexpected 0・leftover 0。SIGKILL は投入 10000・送出 10008・distinct 10000・重複の送出 8（止めた時点の貸出 8 が全て回収）・missing 0・unexpected 0・leftover 0。貸出の回収は 3 種の貸出時間とも `within_lease=true`。
- 停止と再起動（8/10）: 投入 1000・送出 1800・distinct 1000・重複の送出 800・missing 0・unexpected 0・SIGTERM 50 回・SIGKILL 50 回・止めた時点の貸出 800 が全て回収・未完了 0（`open_at_end=0`）。
- 重複の送出は at-least-once の読みで、受け手が冪等に扱う前提（8/10 の記録）。

### 4. 受け入れ条件の状態

- 「実行結果の記録がある」: 本節で記録した。
- 「判定は利用者が行う段」: 本節は材料で、次は利用者（または利用者が指名する人）が行う。
  - 合否の判定。
  - #676・#666 の閉じ方。
  - `AVLB-33` の確定の範囲・根拠欄への記録。
  - `TASK-119`（`ACPT-40`）の `AVLB-32` の実測の判定と記録。
- 参照実装（`crates/adapter-pg`）での結果は、`AVLB-33` の確定にも組込み先の合格にも数えない（`ACPT-7`・`CG-2`）。

### 5. 限界

- 子に signal handler が無い。
- 起動し直す単位は試行ごとの新しい子で、同じサービスの再起動ではない（`TODO(TASK-716)`）。
- 回転にはアクセストークンの行が無い。
- `AVLB-32` の分は、この repo では未実施。
- 本体の crate にも `crates/backend` にも停止のコードは無い（`D-2026-11-20-3`）。

### 6. 人が決めること（一覧）

1/10〜9/10 の未決をまとめた。新しい論点は足していない。

- 各 sub-issue（#667〜#675）と #676・#666 の閉じ方（1/10〜9/10）。
- 成果物「グレースフルな停止の実装」をこの repo で数えるか（1/10・2/10）。
- spec の `TASK-555` に「扱い: 移管」の行が無い点（1/10）。
- `AAUD-9` の分を `TASK-480` の成果で数えてよいか（3/10）。
- 試行ごとに新しい子を起動する形を、再起動の枠として数えるか（6/10）。
- 二重・outbox の数え方の読み（7/10・8/10）。
- `lost_response` の試行と再提示による失効（`AUDB-10`・`AUDB-18`）の突き合わせ（9/10）。
- 受け先の行の確認（`D-2026-12-03-20` の (4)(c)(i)。1/10〜9/10）。
- #668 以降に `hold:boundary` が無い点の扱い（9/10 ほか）。
- `ACPT-40`（`TASK-119`）の `AVLB-32` の実測の担当の確認（1/10）。
