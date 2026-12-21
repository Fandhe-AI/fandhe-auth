# TASK-626 契約の実装の ID・乱数・時刻の生成箇所（1/2）

時点の記録で、規則の正本ではない。親 #1682（`TASK-626`）・この段 #1683・次段 #1684。根拠 ID は `AUDB-61`・`DPOL-1`・`DPOL-3`・`A-2026-10-15-1`・`TASK-659`。

- base: `973ddaee`（`origin/main`）。spec の pin: `503b0ee7826cea8a3341ec5391b6b693cd381ced`（`docs/spec` は worktree で未取得のため本文は読んでいない。要旨は計画の記述による）。
- ツール: cargo 1.100.0・rustc 1.100.0。
- この段の範囲: 生成箇所の一覧と、契約の操作が受け取る時刻の確かめ。範囲外（#1684・人が決める）: 行の識別子の生成を契約の外から渡すか実装に残すかの決定、契約テストが生成の値に依存しないことの確かめ。この記録は置き場を決めず、動かさない。
- 判定: （人が記入）

## 1. 「契約の実装」の範囲

- 主対象（件数の材料）: `crates/adapter-pg/src/` の本番にコンパイルされる項目。`#[cfg(test)]` の項目は除く。試験専用・`publish = false` の PostgreSQL 参照実装で、本番の DB 実装は組込み先の担当。ここの結果を組込み先の実装の合否に数えない。
- `fault-injection` の feature 付きの項目は本番側に数えて走査した。当たりは乱数・時刻に関わらない（`Default`・`RETURNING` の語だけ）。
- adapter-pg が実装する契約 trait は 16。`ExternalStore`・`IdentityLinkStore`・`RateLimitStore`（メソッド 0 件）は実装が無く、走査の範囲に実装の側が無い。
- `seed_*`・`install_*_schema` は「試験の準備専用」と doc に書かれた `pub` の関数で、`cfg` で隔てられておらず本番にコンパイルされる。契約の操作ではない。表では「準備用」と分ける。
- 本体（core）の本番の経路: `scripts/check-core-calls.sh` を新たに実行。終了コード 0、K1〜K7 が各 0 件（時刻・乱数の直接の呼び出し 0）。ここでは引用するだけで重ねて判定しない。

## 2. 走査（実行した内容と件数）

`crates/adapter-pg/src/*.rs` に `grep -nE`（SQL の語は `-i`）。各ファイルの最初の `#[cfg(test)]` の行より前を本番、以降を試験として行番号で分けた（`retry.rs` は 594 行目）。

| 語の群 | 本番 | 試験 | 読み |
| --- | --- | --- | --- |
| Rust の時計（`SystemTime`・`Instant`・`UNIX_EPOCH`・`tokio::time`） | 0 | 0 | 時計の読み出しは無い |
| Rust の乱数（`SystemRandom`・`SecureRandom`・`getrandom`・`OsRng`・`thread_rng`・`rand::`） | 2 行（`revocation.rs` の import と `new_id` 内） | 0 | 唯一の乱数源は `new_id` |
| `RandomState`・`Uuid`・`Atomic`・`fetch_add` | 0 | 5 行（3 ファイル: `lib.rs` の `test_util`・`recovery_code.rs`・`invitation.rs`） | 試験の疑似値のみ |
| `Duration`・`sleep`（`retry.rs`） | 注入された `sleep` と間隔の設定のみ | - | 経過時間で、壁時計ではない |
| sqlx の接続プールの時間の設定（`acquire_timeout`・`idle_timeout`・`max_lifetime`） | 0 | 0 | `PgPoolOptions` は `enrollment.rs` の試験にだけ |
| SQL の時刻関数（`now(`・`current_timestamp`・`current_date`・`current_time`・`localtimestamp`・`clock_timestamp`・`statement_timestamp`・`transaction_timestamp`・`timeofday`・`extract(epoch`・`to_timestamp`） | 0 | 文字列の assert が 13 行 | 試験は「含まない」を確かめる側（`audit.rs`・`auth_code.rs`・`recovery_flow.rs`・`revocation.rs`・`session.rs`・`token.rs`） |
| SQL の乱数・UUID（`random(`・`gen_random_uuid`・`uuid_generate`） | 0 | 0 | |
| 連番（`nextval`・`currval`・`lastval`・`setval`・`serial`） | 0 | 0 | |
| `GENERATED ALWAYS AS IDENTITY` | 3 | 0 | 下の表 |
| `DEFAULT VALUES` | 1 | 0 | 下の表 |

`DEFAULT`・`RETURNING` のその他の当たりは、`boolean ... DEFAULT FALSE`・`sign_count ... DEFAULT 0`・`Default` の derive・再試行の既定値・`RETURNING` で行の値を取る文で、時刻・乱数・ID の生成ではない（全件を読んで分けた）。

## 3. 生成箇所の一覧（本番）

| # | 種別 | 仕組み | 箇所 | 契約の操作 | 値が契約の出力から見えるか | 根拠 |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | ID（乱数） | `ring::rand::SystemRandom`・16 バイト | `revocation.rs` の `new_id`（`pub(crate)`）。呼び出し: `revocation.rs` の `record_and_notify`（1 呼びで entries と jtis を各 1 つ。回数は件数分）、`token.rs` の `record_notice`（refresh の再利用の検知で通知 1 行） | `revoke_*_with_notice`・`rotate_refresh` が書く outbox の `entry_id`・`jti` | 見える。`lease_outbox_notice` の戻り値 `LeasedOutboxNotice` が `entry_id`・`jti` を持つ（型の欄から読んだ）。外部へ出る通知の ID なので推測されない性質が要る | コードの注記 `RVPG-8`（仮置き） |
| 2 | ID（連番） | DDL `GENERATED ALWAYS AS IDENTITY` | `audit.rs` の `id` | `append_audit_entry` | 見えない。戻り値は `Result<(), StoreError>` | `AUDB-61` |
| 3 | ID（連番） | 同上 | `session.rs` の `row_id`。`recovery_flow.rs` の `INSERT ... RETURNING row_id`（回復の開始で行を作る） | `start_recovery` ほか | 読んだ範囲では内部の外部キーにとどまる。`RETURNING` の値を同じ文脈で別の挿入に使うだけ。確かめきれない箇所は #1684 で読む | `SESS-2`（コードの注記） |
| 4 | ID（連番） | 同上 | `token.rs` の `lineage_id` | `rotate_refresh`・`revoke_refresh_lineage` | 読んだ範囲では表の中にとどまる | - |
| 5 | ID（連番） | SQL `INSERT ... DEFAULT VALUES RETURNING lineage_id` | `token.rs` の `INSERT_LINEAGE`。呼び出しは `seed_lineage_tx`（準備用） | なし（準備用） | 戻り値は準備用の関数の `i64` | - |

準備用（契約の操作ではない）の生成: `token.rs` の `seed_statements` が `new_id` を 2 回呼んで合成のセッション ID のハッシュ（32 バイト）を作る。合成の行の時刻は `0`・`i64::MAX` の固定リテラルで、時計ではない。ほかの `seed_*` は引数を受けて挿入するだけで、生成は無い。

本番の経路の ID で、連番（`IDENTITY`）は暗号論的な乱数ではない。値が契約の外へ出るのは #1 だけで、それは `SystemRandom`。連番が外へ出る箇所は読んだ範囲に見つからなかった（外へ出る列挙・推測の危険の判定は人）。

## 4. 契約の操作が受け取る時刻（受け入れ条件 2）

(a) trait 側。`crates/core/src/db_contract/` の trait の各メソッドの引数を読み、時刻の入り方で分けた（19 trait・メソッドの型の欄から読んだ。入力の型の中は accessor の名前で確かめた）。

| 分類 | メソッド |
| --- | --- |
| 引数 `now_ms: i64` | `exchange_auth_code`・`insert_unique_user_code`・`approve_device_request`・`deny_device_request`・`exchange_device_request`・`device_request_state`・`consume_first_passkey_grant`・`find_pending_first_passkey_grant`・`redeem_invitation`・`redeem_reinvitation`・`find_pending_authz`・`resume_pending_authz`・`purge_expired_pending_authz`・`lease_outbox_notice`・`complete_outbox_notice`・`authenticate_session`・`touch_session`・`session_authentication`・`list_principal_sessions`・`switch_active_signing_key`・`consume_webauthn_state` |
| 入力の型の欄（`at_ms`・`now_ms`） | `append_audit_entry`（`NewAuditEntry.at_ms`）・発行の記録（`PrincipalClientIssuance.at_ms`）・`register_principal_contact`・`assign_principal_role`・`revoke_unused_recovery_codes`・`reissue_recovery_codes`・`start_recovery`・`complete_recovery`・`revoke_*_with_notice` の 5 つ・`revoke_session`・`revoke_sessions_by_connection`・`record_session_reauthentication`・`assign_session_scope`・`record_registration_attempt`・`rotate_refresh`（`RefreshRotation.now_ms`）・`revoke_refresh_lineage` |
| 期限の値だけを入力で受ける（作成の時刻の欄は見当たらない） | `issue_auth_code`・`start_device_request`・`issue_first_passkey_grant`・`issue_webauthn_state` |
| 作成と期限の両方を入力で受ける | `hold_pending_authz` |
| 時刻を受け取る口が無い | `register_credential`・`list_credentials`・`update_sign_count`・`find_principal_by_handle`・`rename_credential`・`credential_enrollment`・`issue_with_request_id`・`issuance_exists`・`issued_clients_of_principal`・`match_registration_attempt`・`consume_recovery_code`（実装は確認済み・時刻不使用。下記）・`find_recovery_code_owner`・`register_signing_key`・`active_signing_keys`・`put_connection_registration`・`list_connection_registrations`・`IdentityLinkStore` の 5 つ・`RateLimitStore`（メソッド 0 件） |

「口が無い」の中で、時刻の記録を伴いうるのは `link_external_identity`・`unlink_external_identity`（出力の `StoredIdentityLink` が `linked_at_ms`・`last_login_at_ms` を持つが、入力 `ExternalIdentityLink` に時刻の欄は見当たらない）の 2 件。この 2 件は、時刻の出所が契約から見えない。`adapter-pg` に実装が無く、本番の実装がどこから時刻を得るかは確かめられない。事実として残し、扱いは人が決める。

`consume_recovery_code` は `adapter-pg` の `PgRecoveryCodeStore`（`crates/adapter-pg/src/recovery_code.rs`）に実装があり、時刻を使わず `consumed = TRUE` に更新する（SQL 定数 `CONSUME`）。実装確認済み・時刻不使用として、上の 2 件から分ける。

(b) 実装側（adapter-pg）。2 章のとおり本番の経路で時計の読み出しは Rust・SQL・DDL とも 0 件。時刻の列は、引数か入力の欄から `$n` で bind されている（試験の準備用の固定リテラル `0`・`i64::MAX` を除く）。モジュールごとに全文を読んだのではなく、2 章の走査と、SQL 定数の `at_ms`・`expires_at_ms`・`$n` の使い方で確かめた。

(c) 既存の自己検査（SQL に時刻関数が無いことを確かめる試験）: `audit.rs`・`auth_code.rs`・`recovery_flow.rs`・`revocation.rs`・`session.rs`・`token.rs` にある。ほか（`credential.rs`・`device_request.rs`・`enrollment.rs`〔`default` を含まないことのみ〕・`flow_state.rs`・`invitation.rs`・`issuance.rs`・`pending_authz.rs`・`principal.rs`・`recovery_code.rs`・`signing_key.rs`・`webauthn_state.rs`）には無い。検査の追加はこの段で行わない。

(d) core 側: 1 章の `scripts/check-core-calls.sh`（終了コード 0）。

## 5. #1684 への材料（案で、決定ではない。決めるのは人）

- 外へ出る ID（#1）を契約の外から渡す形にすると、`record_and_notify` と `rotate_refresh` の入力に ID の列が要る（Claude の案）。実装に残す場合は、契約テストが値の中身に依存せず、重複しないことと形だけを確かめているかを `crates/db-tests/src/contract/` で読む。
- 連番の ID（#2〜#4）は戻り値に出ないので、実装に残しても契約テストへの影響は読んだ範囲で小さい。
- 参考（合否に入れない・走査は件数の確認まで）: `crates/db-tests/src/contract/` の `RandomState` の疑似値・`Instant::now` の計時。試験の代替実装（fake・memory・`crates/it-harness/src/`）は未走査。

## 6. 限界と未決

- 字句の走査で、マクロ・文字列の連結・依存先の中・組込み先の実装は見えない。人のレビュー（`TASK-83`）の代わりにならず、`AUDB-61` を確定にしない。
- 未決: SQL の時刻関数の検査を未整備のモジュールに広げるか／この走査を script にするか／4 章(a)の 2 件（`link_external_identity`・`unlink_external_identity`）の時刻の出所。

判定: （人が記入）
