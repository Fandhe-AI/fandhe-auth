# TASK-619 1/4: 発行と記録が別の文で書かれる箇所の一覧

対象は `TASK-619`（#1593）の 1/4（#1594）で、対象のビヘイビアは `AUDB-52`。
基準の spec は `docs/spec` の pin `287e549`。調べた実装は base の `bc03b93` 時点の `crates/core/src/db_contract/`・`crates/core/src/audit_writer*`・`crates/adapter-pg/`。

## 位置づけ

- この文書は設計の段の整理である。判定・確定への変更は人が行う（`ACPT-7`）。`AUDB-52` の充足・確定は主張しない。
- 一覧は洗い出しで、改める作業（2/4）・途中失敗の注入の試験（3/4）・一式の実行（4/4）は兄弟の issue の範囲である。この変更はコード・契約の trait・試験を変えない。
- 一覧に「別の文」が 0 件の区分があっても、それを充足の根拠にしない（`AUDB-6`）。〔モック〕・参照実装の結果を組込み先の合格に数えない。
- 元の指摘は QP-1 の `R-13`（PoC-10 の発見事項 7: `token_issued` が発行と別の文）。`R-13` の招待の完了・復旧の完了・refresh の再利用・デバイスコードの項目は `AUDB-53`〜`AUDB-57` の範囲で、ここでは扱わない。
- 失敗の監査（`AUDB-26`。業務の巻き戻しの後に別の単位で書く設計）と `AUDB-67` の「発行の記録」（`principal_client_issuances`。`TASK-615` の記録文書）は、監査の記録とは別物で対象外とする。
- 根拠は ID と原文の場所で引き、spec の本文は写さない。他所有者・組込み先の値・名前は書かない。

## 区分

- S: 変更と記録（`Recorded` の種別）を同じトランザクション（または 1 文）で書く。
- R: `Recorded` を受けるが、記録を書かずに捨てる（疑い）。
- X: 発行と記録が別の文・別の経路で書かれる。
- N: 契約の操作が `Recorded` を受けず、発行に結び付いた記録の経路が契約に無い。
- O: 対象外（失敗の監査・`AUDB-67`・読み取りだけ・`AUDB-53`〜`AUDB-57`）。

## 1. 契約の操作と adapter-pg の実装

「注入」は、発行の文と記録の文の間などで失敗を起こして部分的な状態が残らないことを確かめる試験の有無。

| 操作（trait::メソッド） | 発行の種類 | `Recorded` | adapter-pg の書き方（原文の場所） | 注入 | 区分 |
| --- | --- | --- | --- | --- | --- |
| `TokenStore::rotate_refresh` | refresh の回転（発行）・再利用の失効 | 受ける | `rotate_with` が 1 トランザクションで業務の文と `refresh_change_records` を書く（`token.rs` 324〜360） | あり（`RotateInjection`・`token_pg.rs`・`token_contract_pg.rs`） | S |
| `AuthCodeStore::issue_auth_code` | 認可コードの発行 | 受けない | 1 文の INSERT（`auth_code.rs` 28）。記録の文は無い | 対象の注入なし | N |
| `AuthCodeStore::exchange_auth_code` | 交換でトークン一式を保存（発行） | 受けない | 消費と発行物の保存（`INSERT_ISSUED`）は同じトランザクション（`auth_code.rs` 218〜236）。変更の記録は書かない。doc に「HOST-11 の同じ単位の記録の対象にするかは未決」の注 | 対象の注入なし | N |
| `IssuanceStore::issue_with_request_id` | 要求 ID 付きの発行 | 受けない | `issuances` と `principal_client_issuances` を同じ操作で書く（`issuance.rs` 28〜31）。後者は `AUDB-67` の記録で、変更の記録とは別 | あり（`issuance_record_tx_pg.rs`。`AUDB-67` の範囲） | N（`AUDB-67` は別物） |
| `DeviceRequestStore::start/approve/exchange_device_request` | デバイス要求の遷移 | 受けない | 状態の書き込みだけ（`device_request.rs` 23）。記録の経路なし。doc に未決の注 | 対象の注入なし | N（`AUDB-56` 系は別） |
| `CredentialStore::register_credential` | credential の登録 | 受けない | 1 文の INSERT（`credential.rs` 51）。doc に「HOST-11 の対象にするか未決」の注 | 対象の注入なし | N |
| `SigningKeyStore::register_signing_key`・`switch_active_signing_key` | 署名鍵の登録・切替 | 受けない | INSERT（`signing_key.rs` 30・33）。記録の経路なし | 対象の注入なし | N |
| `InvitationStore::redeem_invitation` | 招待の消費・本人の作成・最初の credential | 受ける | 1 トランザクションで全記録の種別を書く（`invitation.rs` 190〜）。未知の種別は DB に触れず失敗 | あり（`RedeemInjection`・`invitation_contract_pg.rs`） | S |
| `InvitationStore::redeem_reinvitation`・`record_registration_attempt` | 再招待の消費・登録の試行の記録 | 受ける | `into_parts` で取り出し種別を写す（`invitation.rs` 325・388） | 一部（`invitation_contract_pg.rs`。範囲は 3/4 で確かめる） | S（同じ単位かの確認は 2/4 以降で再確認） |
| `PrincipalStore::register_principal_contact`・`assign_principal_role` | 連絡先の登録・役割の付与 | 受ける | 1 文に種別の配列を渡して書く（`principal.rs` 143〜165・177〜） | 注入の列挙なし（`principal_scope_pg.rs` は失効側） | S |
| `RecoveryCodeStore::reissue_recovery_codes` | 復旧コードの再発行（発行） | 受ける | 1 トランザクションで旧コードの失効・新コードの挿入・記録（`recovery_code.rs` 341〜358） | 注入の列挙なし | S |
| `SessionStore::assign_session_scope`・`record_session_reauthentication` | セッションのスコープ付与・再認証 | 受ける | 1 文の CTE で更新と `session_change_records` を書く（`session.rs` 60〜90） | 注入の列挙なし | S |
| `SessionStore::revoke_sessions_by_connection` | 接続単位の失効 | 受ける | 引数を使わず常に `Err(Unknown)`（`session.rs` 341〜347。TASK-598 の TODO）。DB に触れず状態を残さない | 対象外 | R（安全側。「発行だけ」を作らない） |
| `SessionStore::authenticate_session` | セッションの認証 | 受けない | 読み取り 1 文（試験 `authenticate_is_one_read_only_statement`）。セッションを確立する発行の口は契約に無い（`seed_session` は試験の準備用） | 対象外 | O |
| 失効の操作（`revoke_session`・`RevocationStore` の 5 操作・`revoke_unused_recovery_codes`） | 失効（発行ではない） | 受ける | `into_parts` から種別を書く（`revocation.rs` 380〜470、`session.rs` 315） | あり（`RevokeInjection`・`PrincipalRevokeInjection`） | S（参考。発行ではない） |

調べた範囲で、`Recorded` を受けるのに記録を捨てる実装（R）は `revoke_sessions_by_connection` の 1 件だけで、これは書かずに失敗する側である。
`rotate_refresh` は記録を書いており、`Recorded` を取り出していないという疑いは当たらなかった。

## 2. 本体の側の経路（成功の監査の書き手）

`R-13` の元の指摘（発行と別の文で成功の監査を書く）に当たるのはこの経路である。

| 箇所 | 内容 | 区分 |
| --- | --- | --- |
| `audit_writer/token.rs` の `token_issued`・`token_refreshed`・`session_revoked`、`audit_writer/login.rs` の `register_ok`・`login_ok` | `AuditEvent` を作る口だけを置く。モジュール doc は「書く経路（HOST-11・AAUD-9）は未決」と明記 | N（結線なし） |
| `audit_writer.rs` の書き手 | 契約の `AuditStore::append_audit_entry` を 1 回呼ぶ。この口は発行の操作と別の呼び出しである（`db_contract/audit.rs` 443 付近は成功の記録を操作と同じ単位で書くよう求める） | X（発行と別の文になる経路） |
| 呼び出し元 | `audit_writer` の試験だけ。base 上の発行の経路（`crates/minimal-host` を含む）からの呼び出しは見つからなかった | 結線なし |

つまり今は、成功の監査を発行の操作と別に書く経路が型として用意されている（X）が、実際に発行の流れへつながっておらず、発行と同じ単位で書く経路（S）は `Recorded` を受ける操作の範囲に限られる。
失敗の監査（`audit_writer/failed_attempt.rs`・`append_failure_audit_after`）は別の単位で書く設計で、対象外（O）。

## 3. 集計

分母は上の表 1 の 15 行と表 2 の最初の 2 行の計 17 行（表 2 の「呼び出し元」の行は事実の記載で数えない）。

| 区分 | 件数 | 行 |
| --- | --- | --- |
| S | 7 | `rotate_refresh`・`redeem_invitation`・再招待と試行の記録・`PrincipalStore`・再発行・スコープと再認証・失効の操作（参考） |
| R | 1 | `revoke_sessions_by_connection` |
| X | 1 | 表 2 の `append_audit_entry` 経路 |
| N | 7 | 認可コードの発行・交換・`issue_with_request_id`・デバイス要求・`register_credential`・署名鍵・表 2 の `AuditEvent` を作る口 |
| O | 1 | `authenticate_session` |

合計 17。失敗の監査・`AUDB-67`・`AUDB-53`〜`AUDB-57` は分母に入れていない。

## 4. 2/4 への申し送り

以下は Claude の読み・案で、決定ではない。決める人は利用者である。

- 発行の操作のうち `Recorded` を受けないもの（認可コードの発行と交換・`issue_with_request_id`・デバイス要求・`register_credential`・署名鍵）を `HOST-11` の同じ単位の記録の対象にするかは、各 trait の doc が未決としている。足すなら署名の変更で破壊的変更になる（`./.claude/rules/conventional-commits.md` の破壊的変更の扱い）。
- `ChangeKind` に無い種別（認可コードの発行・署名鍵の登録など）を足すかも未決。
- 成功の監査の `AuditEvent`（`token_issued` ほか）を発行の操作の記録にそろえるか、別の書き手のまま残すかは `HOST-11`・`AAUD-9` の決定が要る。
- `TASK-615` の文書が「`TASK-619` と合わせて決める」とした未決との関係は、2/4 の計画で利用者に伺う。
- `Recorded` を受ける操作のうち、注入の試験の列挙が無いもの（`PrincipalStore`・再発行・スコープ付与）は 3/4 で確かめる。この文書は試験の網羅を判定しない。

## 5. 2/4（#1595）の追記（2026-12-15）

以下は Claude の読み・案で、決定ではない。判定・確定への変更は人が行う（`ACPT-7`）。

### 変えた操作

`AuthCodeStore::exchange_auth_code` の `issued` を `&IssuedTokenSet` から `Recorded<&IssuedTokenSet>` に変えた（破壊的変更）。
参照実装（`crates/adapter-pg`）は、成功では発行の記録、再提示の失効では失効の記録を、状態の変更と同じトランザクションで書く（`AUDB-52`・`HOST-11`・`HOST-12`）。
`Issuance` と `Revocation` の両方を含まない・知らない種別は、DB に触れず `Unknown`（再提示の失効を記録なしで確定させない。`AUDB-52`）。提示の不一致では消費だけを確定し、発行物と記録は書かない。期限切れ・セッション無効・未知の値の拒否では記録を書かない。
トークンの行を作る契約の操作は、`rotate_refresh`（区分 S）と本操作の 2 つで、どちらも記録を受けて書く形になった。

### 3 章の区分 N の扱い（7 つの束。実際の操作は 10 超で、デバイス要求は 3 操作、署名鍵は 2 操作をそれぞれ 1 行に束ねた）

| 行 | 扱い | 理由 |
| --- | --- | --- |
| `exchange_auth_code` | 変えた | 上のとおり |
| `issue_auth_code` | 残す | 認可コードはトークンの行ではない。記録の対象にするかは doc で未決 |
| `issue_with_request_id` | 残す | `TASK-615` の文書が `TASK-619` と合わせて決める未決とした |
| デバイス要求の 3 操作 | 残す | 別の TASK の範囲で、doc で未決 |
| `register_credential` | 残す | doc で未決 |
| 署名鍵の 2 操作 | 残す | 記録の経路と種別が無い |
| `AuditEvent` を作る口と `append_audit_entry` | 残す | 書く経路が `HOST-11`・`AAUD-9` の決定待ち |

### 人の確認待ちの仮置き

- 両方の種別（`Issuance`・`Revocation`）を呼び出し側が渡す形と、`Recorded` が参照を包む形。
- 記録の観測用の表 `auth_code_change_records` の名前・列・一意制約（`(code_sha256, kind)`）。
- 再提示の失効の記録は、最初の 1 行を保つ（2 回目以降は足さない）。

### 残り

途中失敗の注入の試験は 3/4（#1596。下の 6 章）、一式の実行は 4/4（#1597。7 章）。この段の結合試験は書き方の確認だけで、`AUDB-52` を満たした・確定したとは読まない。

## 6. 3/4（#1596）の追記（2026-12-15）

`exchange_auth_code` の途中失敗の注入を足した。「発行だけ」「記録だけ」の状態が 0 件であることを確かめる。

### 注入点と確かめること

注入の口は `fault-injection` feature（既定で無効）限定で、既定の build の公開面に出ない。注入に当たった誤りは rollback して `Unknown` で返し、拒否・成功に見せない（`AUDB-28`）。

| 経路 | 注入点（仮称） | 確かめること |
| --- | --- | --- |
| 成功 | `AfterConsume`・`AfterIssue`・`AfterIssueRecord` | 発行物 0・発行の記録 0・失効の記録 0。通常の交換が成功し、発行物 1・発行の記録 1・失効の記録 0 |
| 再提示 | `AfterRevoke`・`AfterRevocationRecord` | 発行物は生きたまま（失効だけが残らない）・失効の記録 0・発行の記録 1。通常の再提示で生きている発行物 0・失効の記録 1 |

- 「発行だけ」は発行物があって発行の記録が無い状態、「記録だけ」は記録があって発行物が無い状態（再提示では、失効の記録だけ・失効だけ）。読み返しは件数だけで、値・jti を持たない。読み返しが失敗したときは合格に数えない。
- 試行は点ごとに 100 回（回数は試験の条件で要件の値ではない）。注入が効かない（`Ok`・`Rejected`）場合は不合格にする。

### 試験

- 契約（`crates/db-tests/src/contract/auth_code/injection.rs` の `injection_cases`）と、偽の実装（`tests/auth_code_injection_fake.rs`。正しい偽は合格、8 つの壊し方は期待のケースで不合格）。
- PostgreSQL 参照実装（`auth_code_contract_pg.rs`。実行後に行を数え、孤児が 0 件であることも確かめる）。
- DB の実際の書き込みの失敗（`auth_code_injection_pg.rs`。trigger で発行物・記録・失効の前後を失敗させ、全てが戻ることを確かめる）。

### 人の確認待ちの仮置き

注入点の名前（`ExchangeInjection`・`AuthCodeFault`）、読み返しの口（`AuthCodeRecordReadBack`）、注入つきの交換の口（`AuthCodeInterruptedExchange`）。決定として扱わない。

### 範囲外・残り

- 提示の不一致（消費だけを確定する経路）への注入は範囲外で、必要なら 4/4 で判断する。
- 一式の実行は 4/4（#1597）、変異の対応づけは `TASK-624`、失敗した認証の監査は `TASK-601`。
- 参照実装・偽の実装の合格は組込み先の合格に数えず、`AUDB-52` を満たした・確定したとは読まない（ACPT-7）。

## 7. 4/4（#1597）の追記（2026-12-16）

Claude の読み・案で、決定ではない。`exchange_auth_code` の契約テストを一式で流す入口を足した。本番コード・公開 API・`contract.rs` は変えない。

### 一式の範囲

| 表 | 件数 | ケース ID |
| --- | --- | --- |
| `cases()` | 3 | `ADB-3` ×3（同時交換・再提示による失効・記録の種別の欠落／未知） |
| `session_validity_cases()` | 2 | `ADB-3` ×2 |
| `binding_mismatch_cases()` | 2 | `AUDB-48/client_mismatch`・`AUDB-48/client_mismatch_race` |
| `grant_reflection_cases()` | 1 | `AUDB-48/grant_reflection` |
| `injection::injection_cases()` | 2 | `ADB-3/AUDB-52/success-path`・`ADB-3/AUDB-52/replay-path` |

- PostgreSQL 参照実装: `auth_code_issuance_suite_passes_on_postgres`（`auth_code_contract_pg.rs`。`#[ignore]`・Docker）が 5 表・10 ケースを表ごとに新しい DB へ流し、ID ごとの件数（`ADB-3` は 5）・実行 10 件・不合格 0 を照らす。
- 偽の実装: `auth_code_injection_fake.rs` の一式の入口は、注入の 2 ケース（`injection_cases`）だけを流す。この偽は交換に渡す記録の種別を見ないなど、他の 4 表を流す作りではない。他の 4 表は専用の偽の試験（`auth_code_concurrent.rs`・`auth_code_session_validity.rs`・`auth_code_client_mismatch.rs`・`auth_code_grant_reflection.rs`）が持つ。壊した偽で不合格の ID が出ることも確かめる。

### 実行（この変更の作業時点の実測。合否の判定ではない）

- `make lint`: 終了コード 0。
- `cargo test -p fandhe-auth-db-tests --locked --test auth_code_injection_fake`: 5 件成功・失敗 0。
- `cargo test -p fandhe-auth-adapter-pg --locked --test auth_code_contract_pg -- --ignored`: 6 件成功・失敗 0（一式の入口と既存 5 本）。

### `AUDB-52` の期待との対応

- 「発行の文の後・記録の文の後の失敗注入」は `injection_cases`（成功の経路・再提示の経路）。
- 「記録の種別の欠落・未知で、発行だけが残らない」は `cases()` の 3 つ目。

### 失敗した認証の監査

失敗した認証の監査は `AUDB-26` のとおり業務の巻き戻しの後に別の単位で書く形で、`TASK-601` の対象である。本段の一式は成功の記録と失敗の注入の範囲で、失敗した認証の監査を含めない。

### 範囲外・残り

- 提示の不一致（消費だけを確定する経路）への注入。
- `rotate_refresh` の注入（`TASK-622`）、変異の対応づけ（`TASK-624`・`AUDB-58`）、発行の実装の切り替え（`TASK-480`）。
- 記録を受けない操作（`issue_with_request_id`・`issue_auth_code`・デバイス要求・`register_credential`・署名鍵）を `HOST-11` の対象にするか。未決で、決める人は利用者。
- 参照実装・偽の実装の合格は組込み先の合格に数えず、`AUDB-52`・`AUDB-58` を満たした・確定したとは読まない（`ACPT-7`・`CG-2`）。行のステータスは変えない。名前・ケース ID は仮称で人の確認待ち。
