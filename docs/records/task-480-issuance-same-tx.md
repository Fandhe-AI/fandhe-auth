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
