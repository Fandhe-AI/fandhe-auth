# TASK-480 1/6（#1599）発行の実装と TASK-619 の操作

対象は `TASK-480` の 1/6（親 #1598）、ビヘイビアは `AAUD-9`。spec の基準は pin `287e549`。
この文書は Claude の読みで、判定ではない。`AAUD-9` は検討中のままで、行のステータスは変えない（ACPT-7・CG-2）。

## 経路の棚卸し（base `8bcc7bec` 時点）

本体（core）にトークンを発行する流れ（呼び出し元）は無い。発行の実装は試験専用の参照実装 `crates/adapter-pg` の契約の操作だけ。

| 経路 | refresh の行 | アクセストークンの行 | 記録 | 単位 |
| --- | --- | --- | --- | --- |
| `exchange_auth_code` | `auth_code_issued_tokens.refresh_sha256` | 同じ行の `access_jti` | `auth_code_change_records`（`issuance`） | 消費・発行物・記録を 1 トランザクション。TASK-619 の 2/4（#6915）・3/4（#6920）・4/4（#6936）で切り替えと注入が済み |
| `rotate_refresh` | `refresh_tokens` | 無い（契約の `RefreshRotation` が jti を持たない） | `refresh_change_records`（`issuance`。系列単位で `jti` は NULL） | 1 トランザクション |
| `seed_refresh` | `refresh_tokens` | - | 書かない | 試験の準備専用 |
| `issue_with_request_id` | 作らない | - | `principal_client_issuances`（`AUDB-67`） | 1 文。監査の記録とは別物 |
| `audit_writer` の `token_issued`・`token_refreshed` | - | - | 別の単位の口（区分 X）で結線なし | 書く経路の選び方は人が決める |

refresh の行とアクセストークンの行の両方を作る経路は交換だけで、既に `TASK-619` の操作になっている。1/6 で本番のコードに切り替える差分は無い。

## この段で足した試験

- `crates/adapter-pg/tests/issuance_same_tx_pg.rs`（`#[ignore]`、Docker が要る）。試行 100 回は試験の条件で要件の値ではない。
  - 交換: 消費の行・発行物の行・発行の記録が同じ `xmin`（同じトランザクション）の件数が 100。「行はあるのに記録が無い」「記録だけ」が 0。
  - 回転: 各回の後に未消費の先頭の行と同じ `xmin` の記録がちょうど 1 件。準備の行を除く行と記録が同数。
  - 陰性対照: 記録を伴わない別のトランザクションの INSERT を数えが検出する（交換は 1 件、回転は先頭が 2 行・同じトランザクションの記録が 1 件）。
- 読み返しの補助 `crates/adapter-pg/tests/common/issuance_same_tx.rs`。件数だけを返し、値・jti・ハッシュを出さない（SECR-23・AAUD-30）。
- `xmin` は UPDATE で変わるので、消費・失効の後の行には使えない。回転の試験は各回の直後の先頭の行だけを見る。
- 回転にはアクセストークンの行が無い。回転の試験は「アクセストークンの行も同じ単位」の証拠にならない。

実測: `cargo test -p fandhe-auth-adapter-pg --locked --test issuance_same_tx_pg -- --ignored` は 2 件成功・失敗 0（終了コード 0）。
参照実装での結果で、組込み先の合格・`AAUD-9` の確定に数えない。

## 申し送り（2/6〜5/6）

- 読み返しの補助（上）と、注入の継ぎ目（`fault-injection` feature の `AuthCodeFault`・`RefreshFault`、`auth_code_injection_pg.rs` の trigger、`it-harness` の `fault`）を使う。
- 2/6 は記録の失敗の注入、3/6・4/6 は SIGTERM・SIGKILL、5/6 は一式と `AAUD-9` への対応づけ、6/6 は `TASK-482` との境界。

## 未決（決める人は利用者。Claude の案で、この段では決めない）

- (a) 回転でアクセストークンの行を同じ単位に書くか。`RefreshRotation` に jti を足す core の破壊的変更になる。
- (b) 交換で出した refresh を回転の系列に同じトランザクションで結び付けるか（今は `seed_refresh` で系列を作る。TASK-589 の記録が利用者に残している）。
- (c) `AAUD-9` の「記録（事象）」を契約の変更の記録（`Recorded`）と監査の書き手（`AuditEvent::token_issued`）のどちらで満たすか。後者は `HOST-11` の同じ単位を求める。結線の段で `audit_writer` の `expect(dead_code)` の理由も直す。
- (d) 回転の記録に新しい refresh の `jti` を持たせ、トークンごとに数えるか（今は `xmin` と系列で対応づける）。
- (e) 記録を受けない操作（`issue_with_request_id`・`issue_auth_code`・デバイス要求・`register_credential`・署名鍵）を `HOST-11` の対象にするか（TASK-619 から持ち越し）。

## 2/6（#1600）記録の書き込みの失敗の注入

- `crates/adapter-pg/tests/issuance_record_fault_pg.rs`（`#[ignore]`、Docker が要る）。失敗の注入は試験ファイルの中の DDL（trigger）だけで行い、`src/`・feature は変えない（DPOL-30〜32）。
- 2027-01-01 の追記（TASK-483 4/6）: 記録の `INSERT` の失敗を注入する DDL は、`crates/adapter-pg/tests/common/issuance_record_fault.rs` へ移した。
- 注入点は発行の記録（`kind = 'issuance'`）の INSERT の前と後の 2 点、交換（`auth_code_change_records`）と回転（`refresh_change_records`）の 2 表で、合わせて 4 本の trigger。誤りは SQLSTATE `P0001`（`StoreError::Unknown`）。
- 注入点ごとに 50 回（試験の条件で、要件の値ではない）、失敗と成功を交互に流した。
  - 失敗の回: 誤りを返し（成功を返さない）、行の総数・記録の総数が変わらず、新しい行が無く、提示した値（回転）・コード（交換）が未消費のまま。
  - 成功の回: 注入を外した再試行が成功し、回転は先頭の行と記録が同じトランザクション。
  - 最後に表全体で、交換は記録の無い発行物 0・発行物の無い記録 0・同じトランザクションの 3 つ組が成功の回数、回転は準備の行を除く行と記録が成功の回数と同数。
  - 陰性対照: 記録を伴わない別のトランザクションの発行物を、数えが検出する。
- `TASK-619` 3/4（`auth_code_injection_pg.rs`）は交換の同じ注入点をコード 1 件ごとに確かめる。この段は表全体の件数を足し、回転の記録の INSERT 自体が失敗する場合（これまで無かった）を埋めた。
- 回転にはアクセストークンの行が無く、回転の試験はその行の取り消しの証拠にならない。交換の試験は、アクセストークンの行（発行物の行の別の列）が取り消されることを含む。
- 実測: `cargo test -p fandhe-auth-adapter-pg --locked --test issuance_record_fault_pg -- --ignored` は 2 件成功・失敗 0（終了コード 0）。参照実装での結果で、組込み先の合格・`AAUD-9` の確定に数えない（ACPT-7）。
- 未決 (a)〜(e) はこの段で変えない。3/6〜6/6 の申し送りは上のとおり。

## 3/6（#1601）発行の途中の SIGTERM

- `crates/adapter-pg/tests/issuance_sigterm_pg.rs`（`#[ignore]`、Docker が要る）と共有の補助 `tests/common/issuance_stop.rs`。`src/`・`Cargo.toml`・feature は変えない（DPOL-30〜32）。
- 子はこの試験のバイナリを引数付きで起動し直したもの（`issuance_stop_child`）。接続設定と試行の seed は stdin の 1 行で渡し、argv・環境変数に置かない（SECR-6・SECR-10）。子の出力は印（`ready`・`returned`・`error`）だけ。
- 止める仕組みは試験の DDL だけ。trigger が advisory lock で待つのは、application_name が子の専用名で、かつ点が有効なときに限る。親の準備・再試行は別の接続名なので止まらない。
- 時点は交換・回転とも 5 つ。

  | 時点 | 位置 | 期待 |
  | --- | --- | --- |
  | `before_issue` | 消費の後・発行物の行の前 | 何も commit されない |
  | `after_issue` | 行の作成の後・記録の前 | 何も commit されない |
  | `after_record` | 記録の後・commit の前 | 何も commit されない |
  | `at_commit` | commit の処理の中（deferred な constraint trigger） | 全部あるか全部無い |
  | `after_return` | 操作が `Ok` を返した後 | 行と記録が両方あり同じ `xmin` |

- 順序: 親が lock を取る → 子を起動 → 止まったことを確認（`pg_locks` の待ちが 1 件、`after_return` は `returned` の行）→ SIGTERM → 終了（signal 15）を確認 → lock を解く → 子の接続の消滅を待つ → 数える。確認できない・時間切れの試行は失敗で、50 回に数えない（AUDB-6）。
- 何も commit されなかった入力は、親が同じ入力でもう一度成功させ、行と記録が同じトランザクションになることを確かめる（誰も書けない状態での見かけの合格を除く）。
- 対照: 点を有効にして lock を取らないと、子は止まらず `returned` を出して正常に終わり、行と記録が同じトランザクションで残る。陰性対照は 1/6・2/6 と同じ（記録を伴わない別のトランザクションの発行物を数えが検出する）。
- 時点ごとに 50 回（試験の条件で、要件の値ではない）で、表全体の「行はあるが記録が無い発行」は 0 件。
- 実測: `cargo test -p fandhe-auth-adapter-pg --locked --test issuance_sigterm_pg -- --ignored` は 3 件成功（親 2 件と子の入口）・失敗 0（終了コード 0。約 16 秒）。時点ごとの確かめた試行は交換・回転とも 50 回で、commit された件数は `at_commit` が 50、`after_return` が 50、ほかは 0（観測で、合否は「行だけ」0 で決める）。
- 限界: 子に handler が無く、既定の終了だけを試した。組込み先の graceful な停止は範囲外（`it-harness` の `TODO(TASK-716)`）。回転にはアクセストークンの行が無い。参照実装での結果で、組込み先の合格・`AAUD-9` の確定に数えない（ACPT-7）。
- 4/6（SIGKILL）への申し送り: 同じ `common/issuance_stop.rs` を使い、signal だけを替える。未決 (a)〜(e) はこの段で変えない。

## 4/6（#1602）発行の途中の SIGKILL

- `crates/adapter-pg/tests/issuance_sigkill_pg.rs`（`#[ignore]`、Docker が要る）。3/6 の駆動部を共有の補助 `tests/common/issuance_stop_run.rs` へ移し、送る signal（`StopSignal::Term`・`Kill`）と子の試験名を引数にした。`issuance_sigterm_pg.rs` は子の入口と親の試験 2 件だけに薄くした（試験名・assert の文・期待は 3/6 と同じ。AUDB-6）。`src/`・`Cargo.toml`・feature は変えない（DPOL-30〜32）。
- 変わるのは送る signal と、終了の確かめ（SIGKILL は signal 9）だけ。順序・時点（5 つ）・各 50 回・対照・陰性対照は 3/6 と同じ。
- 受け入れ条件（記録の無い発行済みトークン 0 件）の確かめ: 各試行後の `assert_no_unrecorded`、`after_return`・commit された `at_commit` の完了状態、commit されなかった入力の再試行の成功、全試行後の表全体の数え。足した確かめとして、回転では試行の新しい refresh の行があれば同じ系列・同じ `xmin` の `issuance` の記録がちょうど 1 件あることをトークン単位で確かめる（`refresh_row_has_one_same_tx_record`。真偽だけを返し、値・jti・ハッシュは出さない。SECR-23・AAUD-30）。
- 実測: `cargo test -p fandhe-auth-adapter-pg --locked --test issuance_sigkill_pg -- --ignored` は 3 件成功（親 2 件と子の入口）・失敗 0（終了コード 0）。時点ごとに確かめた試行は交換・回転とも 50 回で、commit された件数は `at_commit` が 50、`after_return` が 50、ほかは 0。回帰として `issuance_sigterm_pg`（3 件）・`issuance_same_tx_pg`（2 件）・`issuance_record_fault_pg`（2 件）も成功・失敗 0。
- 限界: 子に handler が無く、DB から見た形は SIGTERM と同じ。組込み先の graceful な停止は範囲外（`TODO(TASK-716)`）。回転にはアクセストークンの行が無い。参照実装での結果で、組込み先の合格・`AAUD-9` の確定に数えない（ACPT-7）。
- 未決 (a)〜(e) はこの段で変えない。5/6（一式と `AAUD-9` への対応づけ）・6/6（`TASK-482` との境界）はこの段の対象外。

## 5/6（#1603）一式の実行と AAUD-9 への対応づけ

Claude の読みで、判定ではない。`AAUD-9` は検討中のまま（ACPT-7・CG-2）。コードは変えず、4 本の親の試験の doc コメントに `AAUD-9` の項を足しただけ（試験名・assert・期待・試行回数は同じ。AUDB-6。`src/`・`Cargo.toml`・feature も同じ）。

### 一式

| ファイル | 試験 | 件数 |
| --- | --- | --- |
| `issuance_same_tx_pg.rs` | 交換・回転の同一トランザクション | 2 |
| `issuance_record_fault_pg.rs` | 交換・回転の記録の失敗注入 | 2 |
| `issuance_sigterm_pg.rs` | 交換・回転の SIGTERM 各時点 50 回＋子の入口 | 3 |
| `issuance_sigkill_pg.rs` | 交換・回転の SIGKILL 各時点 50 回＋子の入口 | 3 |

合計 10 件（`--ignored --list` で数えた。子の入口 2 件を含み、親の試験は 8 件）。

### 自動で流れる入口

- `make it-db`（`scripts/it-db.sh` の `cargo test -p fandhe-auth-adapter-pg --locked -- --ignored`）に 4 本とも入っている。DB の起動・停止と子の起動は試験プロセスが自分で行い、人の手順は挟まない。
- 4 本だけ流すとき: `cargo test -p fandhe-auth-adapter-pg --locked --test issuance_same_tx_pg --test issuance_record_fault_pg --test issuance_sigterm_pg --test issuance_sigkill_pg -- --ignored`
- 新しい make ターゲット・スクリプトは足さない。

### AAUD-9 への対応づけ

| AAUD-9 の項 | 試験 |
| --- | --- |
| 前提（同じトランザクション）・期待 1（行だけの発行 0 件） | `issuance_same_tx_pg.rs` の 2 件 |
| 操作（記録の失敗注入）・期待 2（失敗した発行の取り消し） | `issuance_record_fault_pg.rs` の 2 件 |
| 操作（SIGTERM・各時点 50 回）・期待 3（記録の無い発行済みトークン 0 件） | `issuance_sigterm_pg.rs` の親 2 件 |
| 操作（SIGKILL・各時点 50 回）・期待 3 | `issuance_sigkill_pg.rs` の親 2 件 |

### 実測

- 一覧を数えて 10 件（上の表のとおり）。
- 上の 4 本のコマンドは 10 件成功・失敗 0（終了コード 0）。所要は record_fault 約 6 秒・same_tx 約 7 秒・sigkill 約 19 秒・sigterm 約 16 秒。合否の判定ではなく、この実行の観測。

### 限界・未決

- 回転にはアクセストークンの行が無い（未決 (a)）。記録を `Recorded` と `AuditEvent::token_issued` のどちらで満たすかは未決 (c)。未決 (a)〜(e) はこの段で変えない。
- 子に handler が無く、組込み先の graceful な停止は範囲外（`it-harness` の `TODO(TASK-716)`）。
- 参照実装だけでの結果で、組込み先の合格・`AAUD-9` の確定に数えない。
- `make it-db` 全体には TASK-480 の外の既存の失敗の記録がある（task-622 の記録）。この段の合否は上の 4 本で見た。
- CI に載せるか（`it-db-ci.sh`・`ci.yml`）は未決（`TASK-6`）。決める人は利用者で、この段では変えない。

### 6/6（#1604）への申し送り

`TASK-482` との境界の記録は 6/6 で行う。この段では扱わない。

## 6/6（#1604）別の保存先との両立と TASK-482 の境界

Claude の読みで、判定ではない。`AAUD-9`・`AAUD-11` は検討中のままで、行のステータスは変えない（ACPT-7・CG-2）。この段はコード・試験を変えず、`make it-db` は流していない。1/6〜5/6 の実測を新しく取り直したものではない。

### TASK-480 が確かめた範囲

- 発行の行と発行の記録は、どちらも参照実装（`crates/adapter-pg`。試験専用で、本番の DB 実装ではない）の同じ PostgreSQL の中にある。交換は `auth_code_change_records`、回転は `refresh_change_records` で、`kind = 'issuance'` の記録として同じトランザクションに書く。
- 上の試験 4 本は、この 1 つの DB の中での同一トランザクションの証拠である。

### この試験が証拠にならないもの

- 業務の DB と別の追記専用の保存先への記録、転送、転送の遅れ、転送の前に業務の DB を復元したときに失われる記録の件数、復元の前後の比較。
- `TASK-480` の試験が通っても、`AAUD-11`（保存先を別にしても commit 済みの発行の記録が欠けない）を満たした根拠には数えない。

### 両立の扱い先

- `AAUD-11` は `TASK-482`（#1605。sub-issue #1606〜#1613）が扱う。転送の仕組みを作り、2 方式（応答の前に転送の完了を待つ・遅れの上限を RPO の例外として記録する）を切り替えられる形にして、遅れと復元で失う件数の計測点を置く。前提は `TASK-12`・`TASK-480`・`TASK-481`。
- 方式を決めるのは `TASK-29`（#1686、`owner:joint`）で、決める人は利用者（`D-2026-10-17-24` の (4)・`D-2026-10-17-84`）。
- 決まった方式の本実装と欠け 0 件の確認は `TASK-483`。`TASK-480` の停止と失敗の注入を、`TASK-481` の復元と組み合わせて使う。
- 決まるまで `AAUD-11` は検討中のまま。

### 置き場の予定

- `AAUD-11` は SPLIT。本体に残る予定は「保存先を別にしても commit 済みの発行の記録が欠けない」要求で、転送の方式・応答の前に待つかの選択・RPO の例外の扱いは組込み先へ出る予定（`D-2026-10-30-1`・`D-2026-12-03-20`）。
- 置き場は予定にすぎない。受け先の行が同じ強さで持つことを人が確かめて 04 に記録するまでは、今の行の要求が有効である（`.claude/rules/library-boundary.md` の規則 1、`D-2026-12-03-20` の (4)(c)(i)）。この記録は規則 1 の確認の記録に当たらない。
- `AAUD-10`（別の追記専用の保存先）と `TASK-481` は組込み先へ移管済み。

### TASK-482 へ渡せるもの

事実の列挙で、使うかどうかは `TASK-482` の計画で決める。

- 転送の元になりうる同一トランザクションの記録の表（上の 2 表の `issuance`）。
- 停止の駆動部 `crates/adapter-pg/tests/common/issuance_stop_run.rs`（`issuance_stop.rs` を含む）。時点は 5 つで、`StopSignal::Term`・`Kill` がある。
- 数えの補助 `crates/adapter-pg/tests/common/issuance_same_tx.rs`。件数・真偽だけを返し、値・jti・ハッシュは出さない（SECR-23・AAUD-30）。
- 記録の INSERT の前後に入れる失敗注入の trigger（`issuance_record_fault_pg.rs` の中の DDL）。
- 2027-01-01 の追記（TASK-483 4/6）: 記録の `INSERT` の失敗を注入する DDL は、`crates/adapter-pg/tests/common/issuance_record_fault.rs` へ移した。

### 未決（決める人は利用者。この段では決めない）

- `AAUD-10`・`TASK-481` が移管済みのなかで、`TASK-482` の転送の仕組みをこの repo（参照実装・試験）でどこまで作るか。置き場の予定とも関わる。Claude の観察で、問いとして記録するだけにとどめる。
- 1/6 の未決 (a)〜(e) は変えない。(c)（記録を `Recorded` と `AuditEvent::token_issued` のどちらで満たすか）は転送の元の表に効くため、`TASK-482` の着手の前に決まっていると読みやすい。これも Claude の読み。

### 親（#1598）への申し送り

6 件の sub-issue の記録がそろった。ただし `TASK-480` の成果物が spec の記載とそろっているかの判定は人が行う（ACPT-7）。完了・確定とは書かない。
