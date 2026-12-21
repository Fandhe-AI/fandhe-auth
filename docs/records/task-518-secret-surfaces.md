# TASK-518 ログ・誤りの応答・監査の応答・stub の記録の秘密値の走査の記録

`TASK-518`（親 Issue #1403）の記録の置き場。対象のビヘイビアは `SECR-23`・`SECR-26`。関連は `AAUD-30`・`AAUD-31`（走査の道具の側。`TASK-500`）・`SECR-6`・`SECR-24`（DB とバックアップ。`TASK-510`）・`SECR-27`（実物の console。`TASK-520`）。
1/6（Issue #1404）の節を埋めた。2/6（#1405 ログと誤りの応答の収集）・3/6（#1406 監査の応答と stub の記録の収集）・4/6（#1407 走査）・5/6（#1408 console の stub の保存先を含む走査）・6/6（#1409 結果の記録）は、各段が節を追記する。
2/6〜5/6 の節は文書の大きさの予算のため原文のまま `t518-secret-surfaces-stages.md` へ移し、ここには節ごとの索引を残した。6/6（面ごとの対象と結果）は下の節に追記した。

この文書は設計の整理であり、判定・値の決定・「確定」への変更は人が行う（`ACPT-7`・`CG-2`）。下の「〔提案〕」は Claude の案で、決定ではない。判定欄は（人）のままにしてある。
走査の合格は `SECR-23`・`SECR-26` を満たしたことにも、確定にも当たらない。spec の本文・組込み先の名前・ID・値は写さず、ID で引く。

- 基準: `origin/main` は `6a6424c6`、`docs/spec` の pin は `2598f1fd`（この worktree では submodule を取得しておらず、spec の原文は Plan 時点の読みに拠る）。
- 前提の `TASK-8`（#71）・`TASK-10`（#89）・`TASK-500`（#1387）は閉じている。走査の道具・登録簿・検出力の対照は `TASK-500` の成果（`docs/records/task-500-secret-scan.md`）で、この TASK は面ごとの対象の網羅と結果の記録を持つ。

## 1/6 走査する面の一覧（#1404）

### 1. 面の一覧

面の名前は道具の `SurfaceKind`（`crates/it-harness/src/secret_scan.rs`）の 6 種に揃える。取得方法は道具の入力の `Bytes`（捕獲・収集したバイト列）・`File`・`Dir`（再帰）から選ぶ。

| 面 | 対象 | 取得方法 | 根拠 | 今あるもの | 後で作るもの | 判定 |
| --- | --- | --- | --- | --- | --- | --- |
| ログ（`Log`）(a) 標準出力・標準エラー | 試験の実行の出力 | `Bytes`（捕獲）または `File` | `SECR-23` | 捕獲は無い | 捕獲と陽性対照（2/6） | （人） |
| ログ (b) `tracing` の記録 | 本体が出す口は `tracing`（`coding-rust.md` の「ログ」）。本番の crate の src で記録を出している所は今は無く、出しているのは試し実装の `crates/trial-deps/src/logging.rs` だけ | `Bytes`（購読側で捕獲） | `SECR-23` | 試し実装の捕獲 `crates/trial-deps/tests/secr23_tracing.rs`（この経路だけ） | 本番の経路の捕獲（2/6） | （人） |
| ログ (c) `log` crate 経由の記録 | `D-2026-11-20-14` の (4)(f) により捕まえる対象に含める | `Bytes` | `SECR-23` | 捕獲は無い | 捕獲と陽性対照（2/6） | （人） |
| 誤りの応答の見本（`ErrorSample`） | 本体は HTTP を出さないので、組込み先へ返す誤り・失敗の型の外への形（`Display`・`Debug`・外に返す種別）を見本にする〔提案〕 | `Bytes`（見本の連結）または `Dir` | `SECR-23` | 部品ごとの局所の走査: `crates/core/src/external_login/secrecy_scan.rs`・`crates/core/src/dpop/failure_scan.rs`・`crates/core/src/api_key/plaintext_scan.rs`。失敗の一様化は `crates/core/src/uniform_failure.rs` | 運用の試験の後に見本を集めて道具へ渡す処理（2/6） | （人） |
| 監査の応答（`Audit`） | 書き手 `crates/core/src/audit_writer.rs`（契約 `AuditStore::append_audit_entry`）、送出の口 `crates/core/src/auth_event_sink.rs`（`AuthEventSink`。実装は組込み先）、読み戻し `crates/db-tests/src/contract/audit.rs` の `AuditReadBack::read_back_audit_entries`、試験専用の PostgreSQL の実装 `crates/adapter-pg/src/audit.rs` | 読み戻した記録を行の形にした `Bytes`、または `audit` の表の平文の出力 | `SECR-23`（`AAUD-30` も参照） | 書き手・読み戻しの契約 | 読み戻して面にする処理（3/6） | （人） |
| 受け口の stub の記録（`StubStore`）(a) RP の stub | `crates/rp-stub` の `logout.rs`（`LogoutReceipt`）・`presentation.rs`（`ReceivedIdentity`）・`assertion.rs`・`feed.rs`・`heartbeat.rs`・`fault.rs` の記録。ハーネスからの経由は `crates/it-harness/src/rp_stub.rs`（`provisional_record` を含む）・`crates/it-harness/src/fault/rp_stub.rs` | `Bytes` または `Dir` | `SECR-23` | 記録の型。`LogoutReceipt`・`ReceivedIdentity` はトークンの文字列を持たず識別子のクレームを持つ | 記録を集める処理（3/6） | （人） |
| 受け口の stub の記録 (b) console の stub | `crates/console-stub` の `record.rs`（`CallLog`・`CallRecord`・`RecordingDeliveryPorts`。種別と結果だけで値を持たない設計）・`delivery.rs`・`credential.rs`・`introspection.rs`。ハーネスからの起動は `crates/it-harness/src/console_stub.rs` | `Bytes` または `Dir` | `SECR-26`（本体が console など他システムへ渡すデータ） | 記録の型 | 記録を集める処理（3/6）。保存先を含む走査（5/6） | （人） |
| 結果のファイル（`ResultFile`） | `crates/it-harness/src/record.rs`（`RunRecord`）・`crates/it-harness/src/fault/record.rs`（障害注入の記録）・`crates/e2e-harness/src/record.rs`（`E2eRunRecord`）・`crates/load-harness/src/record.rs`（負荷の記録。`crates/load-harness/tests/trial_run.rs` が一部を走査済み）・`make scan-report` の要約 | `File`・`Dir`（出力先を再帰） | `SECR-23` | 各記録の型と出力 | 出力先をまとめて道具へ渡す処理（4/6） | （人） |
| DB のダンプ（`DbDump`） | 平文のダンプ（`pg_dump -Fp`）。`crates/`・`scripts/`・`Makefile` に `pg_dump` の呼び出しは無い | `File`。圧縮の形は道具が検査不能にする | `SECR-23`（`SECR-6`・`SECR-24` の取り出しは `TASK-510`。#1394。1/8 #1395 は open） | 無い | `TASK-510` の出力を受ける形（4/6 の確認点） | （人） |

- 経路ごとに捕獲を用意し、経路ごとに陽性対照（既知の針を出させて検出を確かめる）を持つ（`coding-rust.md`・`AAUD-31`）。捕獲の作り（`tracing-subscriber` の feature の追加の要否を含む）は 2/6 で決める〔提案〕。ここでは決めない。
- stub の記録は値を持たない設計なので、記録だけを走査しても「渡したデータ」の網羅にならない。stub が受け取った中身（配送・応答の本文）そのものを面として取る形が要るかを、3/6・5/6 の確認点にする〔提案〕。
- stub の記録に JWT の形が残る場合は、道具の JWT の形の規則（例外の一覧なし）に当たる。4/6 へ引き継ぐ。

### 2. 前提の状態（「全ての運用の試験」）

- 結合試験のハーネス（`crates/it-harness`）・E2E・負荷・障害注入の枠はある。最小の組込み先（`crates/minimal-host`）は骨組みで、発行者を起動した運用の試験はまだ流れていない。
- 中身が空の面は、道具の `SurfaceEmpty`・`MissingSurfaceKind` により検査不能にする。「一致 0 件」の合格として扱わない。

### 3. 分担（置き場の予定）の扱い

- `SECR-23` は 2026-12-03 の線引き（`D-2026-12-03-20`）で、実環境のログ・ダンプを走査する実行が外へ移る予定の行。受け先の行が同じ強さで持つことを人が確かめて記録するまでは今の行が有効で、面を狭めない（規則 1。`library-boundary.md`）。
- `SECR-26` の console 側は別の担当で、本体の範囲は「渡すデータに入れない」こと。実物の console の経路は `TASK-520`（`SECR-27`）で、この一覧の対象外。

### 4. 既知の欠けと限界

- `SECR-23`・`SECR-26` の確定の範囲の注にある欠け（PoC の登録簿に、他の段の鍵と、console・自社 RP の役の introspection 用の client assertion が入っていない）は、本実装の登録簿に入れるかの確認を 4/6 へ引き継ぐ。この一覧は網羅できたことを意味しない。
- 低エントロピーの短い値は道具が針にしない（`TASK-500` 1/6 の未決）。限界として残る。
- `docs/harness/load.md` の古い記述は `TASK-500` 5/6 の残りで、ここでは触らない。

### 5. 後段への引き継ぎ

- 2/6: ログの 3 経路の捕獲と陽性対照、誤りの応答の見本の収集。
- 3/6: 監査の読み戻しの面、2 つの stub の記録（と受けた中身の要否）。
- 4/6: 6 種の面を 1 つの `ScanPlan`（期待する種類を 6 つとも指定）で `checked_scan` に通す。DB ダンプの受け方、JWT の形の扱い、登録簿の欠け。
- 5/6: console の stub の保存先を含む走査。
- 6/6: 結果の記録。実物の console は `TASK-520` と明記する。

### 6. 人の確認が要る点

置き場と名前（ファイル名・節の作り）・ログの経路を 3 つに分けること・誤りの応答の見本を本体の誤りの型の外への形とすること・stub が受けた中身を面に足すか・DB ダンプを `TASK-510` の出力から受けること。判定は（人）。

### 7. 受け入れ条件との対応

| 受け入れ条件 | 当たる節 | 判定 |
| --- | --- | --- |
| 面ごとの対象と取得方法の一覧がある | 1 節 | （人） |
| `SECR-23`・`SECR-26` に対応づけてある | 1 節の根拠の列・3 節 | （人） |

## 2/6 ログと誤りの応答の見本の収集（#1405）

`t518-secret-surfaces-stages.md` の同名の節（原文のまま移した）。

## 3/6 監査の応答と stub の記録の収集（#1406）

`t518-secret-surfaces-stages.md` の同名の節（原文のまま移した）。

## 4/6 各面に登録簿の値を掛ける走査（#1407）

`t518-secret-surfaces-stages.md` の同名の節（原文のまま移した）。

## 5/6 console の stub の保存先を含む走査（#1408）

`t518-secret-surfaces-stages.md` の同名の節（原文のまま移した）。

## 6/6 面ごとの走査の対象と結果（#1409）

〔提案〕の節。判定欄は（人）のまま。値・針・本文・パス・ホスト名は書かない。spec の本文は写さず ID で引く。

### 1. 基準と実行

- 基準: `origin/main` は `c54d383b`、`docs/spec` の pin は `503b0ee`（この worktree では submodule を取得しておらず、spec の原文は Plan 時点の読みに拠る）。
- 前回の記述は流用せず、この節の作成時に新しく流した。試験は要約を標準出力に出さないので、書けるのは試験名・`test result` の行・assert が固定している値だけ。件数は作らない。
- 走査 A（Docker 不要）: `cargo test -p fandhe-auth-it-harness --locked --test secret_scan_surfaces`。`3 passed; 0 failed; 0 ignored`（`secr23_task518_surfaces_scan_with_run_registry`・`secr23_task518_planted_value_is_found_per_kind`・`secr26_task518_console_store_planted_value_is_found`）。
- 陽性対照の根拠の収集の試験（同 crate）: `--test secret_scan_collect` は `12 passed; 0 failed`、`--test secret_scan_collect_log` は `1 passed; 0 failed`、`--test secret_scan_collect_store` は `20 passed; 0 failed`。
- 走査 B（Docker 必須・`#[ignore]`）: `cargo test -p fandhe-auth-adapter-pg --locked --test secret_scan_surfaces_pg -- --ignored` は終了コード 0・`1 passed; 0 failed`（`secr26_task518_db_surfaces_scan_with_run_registry`）。`--test audit_scan_pg -- --ignored` は終了コード 0・`1 passed; 0 failed`（`audit_rows_are_collected_and_scanned`）。DB はハーネスが試験ごとに起動する。
- `make scan-report` は `post_scan` の要約で、この TASK の走査の結果ではないので使わない。

### 2. 面ごとの対象と結果

結果は assert が固定するものだけ。一致 0 件と書くのは中身があった面だけで、空の面と無い面は検査不能・未網羅（終了コード 2。合格とは書かない）。

| 対象（1/6 の行） | 掛けた走査 | 結果（assert が固定するもの） | 陽性の相手（試験名） | 未網羅・差 | 判定 |
| --- | --- | --- | --- | --- | --- |
| ログ (a) 標準出力・(a) 標準エラー・(b) `tracing`・(c) `log` | 走査 A（4 面とも）。走査 B には無い | 4 面とも `SurfaceEmpty`（本番の crate が出さない）。一致 0 件とは書けない | `secr23_stdout_route_control_detects_one_and_three`・`secr23_stderr_…`・`secr23_tracing_route_control_detects_one_and_three`・`secr23_log_crate_route_control_detects_one_three_two`（収集側の対照。生 1・変種 3・出さない 2）。植える試験 `secr23_task518_planted_value_is_found_per_kind`（`Log`） | 運用の面として空。本番の crate が `tracing`・`log` を出した後に見直す。走査 B には `Log` が無い | （人） |
| 誤りの応答の見本 | 走査 A・走査 B | 走査 A: 一致 0 件（JWT の形を含む・種類ごと）。走査 B: 閉じた pool への追記の `StoreError` に限って集めて一致 0 件 | `secr26_error_sample_display_leak_is_detected`・`secr26_error_sample_clean_chain_is_zero`・`secr23_task518_planted_value_is_found_per_kind` | core の誤りの型の見本は `StoreError` に限る。`it-harness` から core への辺は無い | （人） |
| 監査の応答 | 走査 B だけ | 一致 0 件（`audit_entries` を平文で読み戻した行） | `secr26_audit_route_control`・`secr23_audit_with_registered_value_is_found_and_other_registry_is_clean`・`audit_rows_are_collected_and_scanned` | 走査 A では `MissingSurfaceKind`（型の辺が `it-harness` に無い） | （人） |
| stub の記録 (a) RP の stub | 走査 A だけ | 一致 0 件（JWT の形を含む・種類ごと） | `secr23_logout_receipt_route_control`・`secr23_identity_route_control`・`secr23_assertion_call_jti_route_control`・`secr23_feed_claim_value_and_cursor_route_control`・`secr23_task518_planted_value_is_found_per_kind` | 〔仮想〕の stub と参照実装の実行。`jwks`・`auth_jwks` は秘密値を持つ欄が無く面に入れない | （人） |
| stub の記録 (b) console の stub の保存先 | 走査 A だけ | 一致 0 件（5/6 の部品で受けた答え・配送と障害注入の記録・設定の文字列を足した面） | `secr26_console_introspection_body_route_control`・`secr26_console_issued_credential_route_control`・`secr26_console_config_route_control`・`secr26_task518_console_store_planted_value_is_found` | `Scripted` の〔仮想〕。console 役の introspection 用 client assertion はこの stub では試せない。N と登録の規模は PoC の数と違う | （人） |
| 結果のファイル | 走査 A・走査 B | 一致 0 件（JWT の形を含む・種類ごと）。走査 B は試験が書いた実行記録の出力先（`result_dir`）を `ResultFile` として集める | `secr23_task518_planted_value_is_found_per_kind`（`ResultFile`）・`secr26_task518_db_surfaces_scan_with_run_registry` | 出力先の網羅は 4/6 の読みのとおり | （人） |
| DB のダンプ | どちらの走査にも無い | 検査不能（`MissingSurfaceKind`）。合格に数えない | `secr23_task518_planted_value_is_found_per_kind`（受け口だけを確かめる） | 取り出しは `TASK-510`（#1394）。圧縮の形は道具が検査不能にする | （人） |

- 走査 A の assert（対照の合格・JWT の形を含む一致 0 件・種類ごとの 0 件・検査不能の写像が既知の欠け〔`MissingSurfaceKind` 2・`SurfaceEmpty` 4〕と完全一致・終了コード 2）は `secr23_task518_surfaces_scan_with_run_registry`。走査 B の既知の欠け（`Log`・`DbDump`・`StubStore` の `MissingSurfaceKind` 3）は `secr26_task518_db_surfaces_scan_with_run_registry`。欠けが増減すると失敗するので、状況が変われば人が見直す。`allow_empty`・詰め物・期待する種類の削除は使わない。

### 3. 実物の console

実物の console の経路は `TASK-520`（`SECR-27`）の対象で、この記録の対象外。stub の範囲の結果で実物の console の結果を代えない。

### 4. spec との差と残り（既存の追跡先に結ぶ。新しく起票しない）

- 運用の試験は発行者を起動しない〔仮想〕の stub と参照実装の実行で、「全ての運用の試験の後」ではない。
- 登録簿の件数と console の保存先の規模は PoC の数と違う。PoC の値は要件の値ではないので合わせていない。
- 走査 B は CI に載っていない（#7314）。DB ダンプは `TASK-510`。
- console 役の introspection 用 client assertion はこの stub では試せない。低エントロピーの値は針にしない（`TASK-500` の限界）。
- 6 種の面を 1 つの走査にそろえられず、2 つに分けた（4/6）。

### 5. 位置づけと人の確認が要る点

- 判定は人が行う（`ACPT-7`・`CG-2`）。走査の合格は `SECR-23`・`SECR-26` を満たしたことにも確定にも当たらない。証拠は〔仮想〕〔モック〕で、〔実機〕の項目を確定にしない。発見的な走査で、`TASK-83` の代わりにならない。
- 人の確認: 2/6〜5/6 を `t518-secret-surfaces-stages.md`（名前は〔提案〕）へ移した形、面ごとの表の作り、走査 B の扱い。

### 6. 受け入れ条件との対応

| 受け入れ条件 | 当たる節 | 判定 |
| --- | --- | --- |
| 面ごとの対象一覧と結果の記録がある | 1・2 節 | （人） |
| 実物の console は `TASK-520` の対象だと明記する | 3 節 | （人） |
| 判定は人が行う | 5 節・判定欄 | （人） |
