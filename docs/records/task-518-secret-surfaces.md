# TASK-518 ログ・誤りの応答・監査の応答・stub の記録の秘密値の走査の記録

`TASK-518`（親 Issue #1403）の記録の置き場。対象のビヘイビアは `SECR-23`・`SECR-26`。関連は `AAUD-30`・`AAUD-31`（走査の道具の側。`TASK-500`）・`SECR-6`・`SECR-24`（DB とバックアップ。`TASK-510`）・`SECR-27`（実物の console。`TASK-520`）。
1/6（Issue #1404）の節を埋めた。2/6（#1405 ログと誤りの応答の収集）・3/6（#1406 監査の応答と stub の記録の収集）・4/6（#1407 走査）・5/6（#1408 console の stub の保存先を含む走査）・6/6（#1409 結果の記録）は、各段が節を追記する。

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

〔提案〕（名前は仮称で、人が確認する）。収集の部品は `crates/it-harness/src/secret_scan/collect.rs`。走査の入力は `TASK-500` の `Surface`（`SurfaceKind::Log`・`SurfaceKind::ErrorSample`）。

### 1. 型と契約
- `CaptureBuffer`: `io::Write`。書かれた片を 16 進の `SecretString` で貯める。`Debug` は固定の文字列。`Fn() -> CaptureBuffer` は `tracing-subscriber` の書き込み先にできる。
- `LogCapture`・`LogPath`: 経路は `Stdout`・`Stderr`・`Tracing`・`LogCrate` の 4 つ（stdout と stderr を分けるのは〔提案〕）。`into_surfaces` は 4 面を固定の順で返す。空の経路を許す口は持たない。`empty_paths` は出力 0 の経路の語だけを返す。
- `ErrorSamples`: `push_error`（`source()` の連鎖を深さ 16 まで。`Display`・`{:?}`・`{:#?}`）・`push_display`・`push_debug`。`Debug` は件数だけ。
- `route_control`・`Emission`: 経路ごとの陽性対照（生・base64・base64url・16 進の各 1 回と、出さない 2 構成）を `TASK-500` の `PowerControl` として作る。値は実行時の乱数。

### 2. 経路ごとの捕獲と陽性対照（試験名）
- stdout・stderr: 子プロセス（`sh -c cat`）へ値を stdin で渡し、`Output` を `push_output` で取り込む（`secr23_stdout_…`・`secr23_stderr_…`）。プロセス内の標準出力は `unsafe` 禁止のため捕まえない。
- `tracing`: 局所の subscriber（`secr23_tracing_…`）。`log`: `set_logger` が 1 回だけなので別の試験バイナリ（`secret_scan_collect_log.rs`）。いずれも生 1/1・変種 3/3・出さない 2/2。
- 誤りの見本: `source()` の 2 段目に値が出る形は検出、`SecretString` の `Debug` や伏せた連鎖は 0 件（`secr26_…`）。

### 3. 依存の追加
`it-harness` の `[dev-dependencies]` に `tracing`・`tracing-subscriber`・`log` を足した。版と feature は `trial-deps` と今の木にそろえ、新しい package・feature は増えない（`Cargo.lock` の差は `it-harness` の依存の並びだけ）。本番の木には入らない。根拠は `D-2026-11-20-14` の (4)(f)・`D-2026-12-14-1` の (3)(c)。

### 4. 空の扱いと限界
- 空の経路・空の見本は面として渡り、走査側で検査不能（2）になる。`allow_empty` は付けない。
- 運用の試し実行は stub だけの〔仮想〕で、発行者を起動した運用の試験ではない。本番の crate は今 `tracing`・`log` を出さないため、その 2 経路は運用の面として空（未網羅）。
- core の誤りの型の見本は未収集。`it-harness` → core の辺は許可表の確認が要るので足していない（`adapter-pg` 経由の案を 4/6 の確認点にする）。
- 低エントロピーの値は針にしない（`TASK-500` の限界）。

### 5. 引き継ぎと人の確認が要る点
- 3/6・4/6: 6 種の面を 1 つの `ScanPlan` に通す。ログの 4 面は 1 つでも空なら検査不能になるので、4/6 で経路の扱い（空を未網羅として記録するか）を決める。
- 人の確認: 名前と置き場・4 経路の分け方・誤りの見本の形・dev 依存 3 件・core の見本の集め方・stub だけの〔仮想〕の扱い。

### 6. 受け入れ条件との対応
| 受け入れ条件 | 当たる節 | 判定 |
| --- | --- | --- |
| 運用の試験の後にログと誤りの応答の見本が集まる | 1・2 節（本番の経路は 4 節の限界） | （人） |
| 集めたものを走査の入力として渡せる | 1 節 | （人） |

## 3/6 監査の応答と stub の記録の収集（#1406）

〔提案〕（名前は仮称で、人が確認する）。収集の部品は `crates/it-harness/src/secret_scan/collect_store.rs`。走査の入力は `TASK-500` の `Surface`（`SurfaceKind::Audit`・`SurfaceKind::StubStore`）。

### 1. 型と契約
- `RecordSamples`: `audit()`・`stub_store()` の 2 種類だけ作れる。`push_field`・`push_bytes`・`push_debug` と、記録の型ごとの書き出し（Logout・本人トークン・assertion の呼び出し・生存確認・フィード・障害注入・console の呼び出し）を持つ。本文は 16 進の `SecretString`。`Debug` は件数と取りこぼしの有無だけ。
- `Debug` が値を伏せる型（`FeedEntry` 等）は `{:?}` で集めると何も出ない面になるので、欄を明示して書き出す。構造体は全ての欄を分解して書くので、欄が増えるとコンパイルが止まる。
- `collect_rp_session`・`collect_console_session`: 起動中のハンドルから集める。起動前・停止後・lock の毒化は取りこぼしとして覚え、面は検査不能（2）になる。起動していてもフィード（`jti`・`sid`・claims・取得の記録・カーソル。値を持ちうる欄）から 1 行も集まらなければ、生存確認の行や収集先の別の記録があっても取りこぼしとして覚える。値を持つ欄が 1 行も無い面は合格に数えない（生存確認は値を持たないので合否の数に入れない）。
- 空の `RecordSamples` も面にして、空を許す口は持たない（走査側で検査不能）。

### 2. 陽性対照（試験名）
- `route_control` を記録の型ごとに通す（`secr23_logout_…`・`secr23_identity_…`・`secr23_assertion_…`・`secr23_feed_…`・`secr26_audit_…`）。生 1/1・変種 3/3・出さない 2/2。対照の判定は種類 `Log` の面だけを見るため、対照では `into_control_surface` で種類を置き換える。
- 記録用: `Debug` だけで集めるとフィードの値が 0 件になる（`secr23_debug_only_…`）。
- 起動中の stub から集めて走査する試験は〔仮想〕で、発行者を起動した運用の試験ではない（`task518_running_stubs_…`）。

### 3. 監査の経路
- 型の辺（`core`・`db-tests`）は `it-harness` に無いので、監査の行は `adapter-pg` の試験で取る（`crates/adapter-pg/tests/audit_scan_pg.rs`。`#[ignore]`・Docker 必須・`make it-db`。CI には載らない）。
- 表 `audit_entries` を `row_to_json` で全ての列ごと平文に読み戻し、`RecordSamples::audit` に渡す（`ReadBackAuditEntry` の `Debug` は伏せるので使わない）。空の表は検査不能、入れた値は当たり、別の登録簿は 0 件。

### 4. 限界・引き継ぎ・人の確認が要る点
- 依存は、フィードのクレームの値（JSON）を欄ごとに書き出すため `serde_json` を `crates/it-harness` の `[dependencies]` に足した（試験専用の crate で本番の木に入らない。版は `rp-stub` と同じ。人の確認待ち）。許可表は変えていない。console の stub の保存先の走査は 5/6、6 種の面を 1 つの `ScanPlan` で流すのは 4/6（同時に組めるのは `adapter-pg` の試験だけ）。
- 人の確認: 名前と置き場・stub が受けた中身（`push_bytes`）を面に足すか・監査を生の行で取ること・`Debug` に頼らない書き出し・対照用の面の置き換え。
- `collect_rp_session` が集めない欄: `jwks`（RP が公開する JWKS。公開鍵と提供の時刻・版・キャッシュの印だけ）・`auth_jwks`（取得した公開鍵と取得の時刻・契機・結果だけ）。どちらも秘密値を持つ欄が無いので面に入れない。`RpStubSession` を `fields` で全ての欄に分解して読むので、欄が増えるとコンパイルが止まり、集めるかを人が決め直す。
- claims の JSON は、文字列の値とオブジェクトのキーを元の値で書き出し、エスケープで形が変わるときだけエスケープした形も足す。限界: 数値は `serde_json` の表記で書き出すため、f64 に書き直された数値は元の表記と変わりうる（元の表記は集めない）。
- フィードの `jti` は claims にも入るので 1 行の対照にならず、claims の値とカーソルで対照にした。

### 5. 受け入れ条件との対応
| 受け入れ条件 | 当たる節 | 判定 |
| --- | --- | --- |
| 監査の応答と stub の記録が集まる | 1〜3 節 | （人） |
| 集めたものを走査の入力として渡せる | 1 節（`into_surface`） | （人） |

## 4/6 各面に登録簿の値を掛ける走査（#1407）

〔提案〕。名前・置き場・形は仮称で、人が確認する。判定欄は（人）。値・針・本文・パスは書かない。

### 1. 走査の置き場と登録簿の中身
- 走査 A: `crates/it-harness/tests/secret_scan_surfaces.rs`（Docker 不要。`make test` で流れる）。段は `task518-stub-run`。登録簿は実行の中で作った 4 件（署名鍵の PKCS#8 全文・秘密のスカラー・その鍵で署名した client assertion・実行時の乱数 1 つ）。鍵は RP の stub のフィードの取得で実際に使う。
- 走査 B: `crates/adapter-pg/tests/secret_scan_surfaces_pg.rs`（Docker 必須・`#[ignore]`・`make it-db`。CI には載らない。未結線の追跡は #7314）。段は `task518-db-run`。登録簿は DB のパスワード（`DbPassword`）と実行時の乱数 1 つ。
- どちらも `post_scan` と同じ形（登録簿を `write_new` で workspace の外に書き、`read_from` で読み戻し、`registry_path` を指定して `checked_scan` に通し、`close`）。期待する種類は 6 つとも指定する。専用の照合は書かない。

### 2. 一致 0 件の assert と既知の欠け
- 対照の合格・JWT の形を含む一致 0 件・種類ごとの一致 0 件・検査不能の写像が既知の欠けと完全一致、の 4 つを assert する。終了コードは 2 で、合格とは書かない。欠けが増減すると失敗するので、状況が変われば人が見直す。
- 走査 A の既知の欠け: `Audit`・`DbDump` の `MissingSurfaceKind` 2 件、本番の経路が何も出さない 4 つのログの経路（stdout・stderr・tracing・log）の `SurfaceEmpty` 4 件。
- 走査 B の既知の欠け: `Log`・`DbDump`・`StubStore` の `MissingSurfaceKind` 3 件。

### 3. 種類ごとの陽性の相手（試験名）
- 走査 A: `secr23_task518_planted_value_is_found_per_kind`（`Log`・`ErrorSample`・`StubStore`・`ResultFile`・`DbDump` の受け口。植えた種類だけで当たり、終了コードは 1）。
- 走査 B: `secr26_task518_db_surfaces_scan_with_run_registry`（`Audit`・`ErrorSample`）。
- 一致 0 件の試験は `secr23_task518_surfaces_scan_with_run_registry`。

### 4. 引き継ぎ点への答え
- 6 種を 1 つの走査に揃えられない: `Audit` の型の辺は `adapter-pg` の試験だけ、`DbDump` の取り出しは `TASK-510`、`StubStore` の辺は `adapter-pg` に無い（許可表は変えない）。2 つに分けた。`allow_empty`・詰め物・期待する種類の削除は使わない。
- DB ダンプの受け方: 植える試験の中で `Surface::file(DbDump, ..)` を足せる形にした。本番の取り出しは `TASK-510`。
- JWT の形: 例外の一覧は作らない。出れば検出として失敗する。登録簿に client assertion を足した。
- core の誤りの見本: 走査 B で `StoreError`（閉じた pool への追記）に限って集めた。

### 5. 未網羅と限界
- `DbDump` は `TASK-510`。`tracing`・`log` の経路は本番の crate に出す所が無く空。stdout・stderr は捕まえる子プロセスが無い。
- 走査 B は CI に載らない（未結線の追跡は #7314。担当は人の判断）。〔仮想〕の stub と参照実装の実行で、発行者を起動した運用の試験ではない。
- console の stub は、トークン値を返す応答を流していないので、トークンの登録は無い。
- 面ごとの結果の最終の記録は 6/6（#1409）、console の stub の保存先は 5/6（#1408）。

### 6. 人の確認が要る点
- 名前と置き場・2 つに分けた形・既知の欠けを assert に固定した形・走査 B に `Log` を足すか・core の見本を `StoreError` に限ったこと。

### 7. 受け入れ条件との対応
| 受け入れ条件 | 当たる節 | 判定 |
| --- | --- | --- |
| 各面に実行時の登録簿の値を掛ける | 1・2 節 | （人） |
| 専用の照合を書かず `TASK-500` の道具だけを使う | 1 節 | （人） |
| 各面で一致 0 件を assert で確かめる | 2・3 節 | （人） |

## 5/6 console の stub の保存先を含む走査（#1408）

〔提案〕の節。判定欄は（人）のまま。値・針・本文・パスは書かない。

### 1. 保存先の読み
- この repo の console の stub は sans-IO の in-process の模擬で、DB・ファイルの保存先を持たない（`docs/stubs/console-stub.md`）。PoC-11 の「保存先を含む走査」に当たるものとして、運用の 1 回の間に stub が保持・受信したものを全て面に入れた。
  - 発行・失効の呼び出しの記録（`collect_console_session`。4/6 から）。
  - 配送の確認（①②③）の呼び出しの記録、障害注入の記録（配送の口・資格情報の口。基準線の構成でも 1 呼び出しにつき 1 件）。
  - 受けた答え: introspection の状態と本文のバイト列、開始・交換・失効の答え（発行の答えの `scope`・`cnf_jkt` の文字列は分解して書き出す）、②③ の答え。
  - stub が保持する設定の文字列（`ConsoleStubConfig`・`AgentCredentialConfig` の全ての欄。欄が増えるとコンパイルが止まる）。
- stub が引数で借りるだけの値（agent token・`device_code`・DPoP の proof・失効させる token）は面に入れず、登録簿に入れて、保存先に残らないことを走査で確かめる。

### 2. 部品と試験名
- 部品: `ReceivedRecorder`・`Received`・`collect_console_store`（`crates/it-harness/src/secret_scan/collect_console.rs`）、`RecordSamples` の `push_console_injections`・`push_console_config`・`append`。口を `RecordingDeliveryPorts<ReceivedRecorder<FaultInjecting…<Scripted…>>>` の順に重ね、注入の後に stub が実際に受けた答えを記録する。
- 陽性対照（生 1/1・変種 3/3・出さない 2/2）: `secr26_console_introspection_body_route_control`・`secr26_console_issued_credential_route_control`（`scope`・`cnf_jkt`）・`secr26_console_config_route_control`。
- `secr23_debug_only_collection_of_console_body_misses_the_value`（`Debug` だけで集めると本文が 0 件になる記録用の対照）、`secr11_debug_of_received_recorder_shows_no_content`、`secr26_console_store_without_content_is_unscannable`（未起動・配送の未実行・値を持ちうる受信の行が無い場合は検査不能で、揃えば集まる）。
- 走査 A: `secr26_task518_console_store_planted_value_is_found`（introspection の本文に登録した値を 1 つ植えると、`StubStore` だけで当たり、終了コード 1）。

### 3. 登録簿に足した種類と規模
- 配送ごとの agent token と失効させる token は `AccessToken`、`device_code` は `DeviceCode`、DPoP の proof は合う種類が無いので `SessionValue`（種類は増やしていない）。
- 配送の回数 N は 32（定数）。登録した console の値は 35 件。PoC の 47,333 件は PoC のパラメータで要件の値ではないので assert に固定せず、詰め物で数を合わせていない。走査 A（3 試験）の実行は 1 秒未満（0.78 秒）。1 配送あたりの面の行数は、コードからの見積りで約 19 行（実測ではない）。

### 4. 一致 0 件の assert と既知の欠け
- 走査 A の assert（対照の合格・JWT の形を含む一致 0 件・種類ごとの 0 件・終了コード 2）は変えていない。既知の欠け（`MissingSurfaceKind` 2・`SurfaceEmpty` 4）は完全一致のまま。`allow_empty`・詰め物・期待する種類の削除は使わない。

### 5. 限界
- 応答は `Scripted` の〔仮想〕で、発行者を起動した運用の試験ではない。実物の console は `TASK-520`。〔仮想〕の合格で `SECR-26` の確定の範囲を広げない（`ACPT-7`）。
- console の stub の introspection の要求は client assertion を持たない（`client_id` だけ）ので、PoC の既知の欠け（console 役の introspection 用 client assertion）はこの stub では生じず、試せない。未網羅。
- 低エントロピーの値は針にしない。面ごとの最終の結果の記録は 6/6（#1409）。

### 6. 人の確認が要る点
- 受けた中身を面に足したこと（stub の記録は値を持たない設計のため、足さないと 0 件が空の検査になる）、保存先の読み（1 節）、proof を `SessionValue` で登録したこと、N と PoC の規模の差、`SECR-26` の 2026-10-30 の絞り込み（本体が渡すデータの範囲）との読み。
- `type-list.md` が 30 KB を超えていたため、試験専用の入れ物の行を原文のまま `type-list-test-only.md` へ移した。

### 7. 受け入れ条件との対応
| 受け入れ条件 | 当たる節 | 判定 |
| --- | --- | --- |
| stub の保存先も同じ道具（`checked_scan`）で走査される | 1・2・3 節 | （人） |
| その走査で一致が 0 件になる | 4 節 | （人） |
