# TASK-801 (2/4) 下限の項目と契約テストの対応表（#5382）

## 1. 位置づけ

- 下限の項目ごとに、公開の入口の契約テストがどこまで見るかを並べる。足りない点の一覧は [t801-contract-gaps.md](./t801-contract-gaps.md) が持つ。
- base は `a51beb660`、spec の pin は `30fab29514f7754cd8c7e097e6038b5ae59ca224`（2027-01-01 に確かめた）。取り込みの後の pin は `6c34124a337f6855d8890c90961631347bd0de35`。引いた行のステータスは変わらず、`AUDB-47`・`AUDB-68` に注が足された（2027-01-02 に確かめた）。対象の行は `AUDP-33`（検討中）。
- 項目の番号・文・根拠の行は [t801-floor-items.md](./t801-floor-items.md) の 3 章が正で、ここに写さない。
- AI が書いた整理で、判定でも確定でもない（`ACPT-7`・`CG-2`）。判定の欄は人が記入する。下限の範囲は #5384 で利用者が決める。

## 2. 読み方

- **入口と表**: 入口は `suite::<契約>`。表とケース ID は項目に関わる分だけを挙げる。`+` は 1/4 の 3 章に無かった表かケース ID（`main` で後から足されたものと、今回当てたもの）。
- **対応**: 公開の入口で、その項目の性質を見る範囲の説明である。行の状態の判定ではない。
  - `あり`: 挙げたケースが性質を見る。残りは全体に掛かる足りない点だけ（見つけた範囲）。
  - `一部`: 項目に固有の見えない分がある。迷うものもここに入れた。
  - `なし`: 見るケースが無い（この表には無い。ケースの無い行は gaps の一覧にある）。
- **裏付け**: 壊した実装でケースが不合格になった記録。どれも〔モック〕（偽の実装・模擬の変異）で、組込み先の合格に数えない。名前は [t718-detect-storage.md](./t718-detect-storage.md) の変異の ID か、`crates/db-tests/tests/` のファイル名。「見つけていない」は、探した範囲に無いという意味である。
- **番号 N**: 足りない点の番号（gaps の一覧）。`全体` の N1 は全ての行、N3 は A の全ての行、N4 は S1〜S6・S10 に掛かる。
- ケースの中身の欄は、表の関数の説明（doc）と一部の本体を読んだ要約で、全ての行を読み直してはいない。

## 3. 対応表

### 3.1 一度だけの消費

| 番号 | 入口と表: ケース ID | ケースが確かめること | 裏付け | 対応 | N | 判定 |
|---|---|---|---|---|---|---|
| S1 | `suite::webauthn_state`<br>`webauthn_state::cases`: `ADB-2`<br>+`webauthn_state::rejection_cases`: `AUDB-9/duplicate-consumed` | 64 本の同時消費で成功 1 件と再提示の拒否、期限の境界。消費済みの ID の再保存の拒否 | `M2-1`・`M2-2` | あり | | |
| S2 | `suite::auth_code`<br>`auth_code::cases`: `ADB-3` | 64 本の同時交換で成功 1 件、再提示で発行物が失効する | `M3-1`〜`M3-3` | 一部 | N20 | |
| S3 | `suite::recovery_code`<br>`recovery_code::cases`: `ADB-4` | 64 本の同時消費（照合と消費の間の遅延を含む）で成功 1 件 | `M4-1` | あり | | |
| S4 | `suite::device_request`<br>`device_request::cases`: `ADB-5` | 同時の承認と拒否は片方だけ、交換は 1 回だけ、逆向きの遷移は無い | `M5-1` | あり | | |
| S5 | `suite::invitation`<br>`invitation::cases`: `ADB-6/concurrent`・`AUDB-53/concurrent` | 64 本の同時消費で本人が 1 人だけ残り、負けた招待は未消費（連絡先つきを含む） | `invitation_concurrent.rs` | あり | | |
| S6 | `suite::token`<br>`token::rotation_cases`: `ADB-9/rotate`・`ADB-9/reject-uniform`<br>`token::reuse_cases`: `ADB-10/reuse`<br>+`token::client_binding::client_binding_cases`: `OPRV-53/client-binding/race` | 順に呼んで回転 1 回と再提示の再利用判定。別のクライアントとの同時の提示。同じクライアントの同時の提示は流さない | `M10-1`、`token_fake.rs` | 一部 | N2・N5 | |
| S7 | `suite::enrollment`<br>`enrollment::grant::grant_cases`: `AUDB-79/concurrent-consume-exactly-one`・`AUDB-79/consume-once` | 同時消費の成功がちょうど 1 件、消費済みは使えない | `audb79-split-consume-read-then-write` | あり | | |
| S8 | `suite::pending_authz`<br>`pending_authz::cases`: `AUDB-48/pending_find_then_resume_once` | 照会は状態を変えず、同時の再開の成功がちょうど 1 件 | `pending_authz_fake.rs` | あり | | |
| S9 | `suite::invitation`<br>`invitation::reinvitation_cases`: `AUDB-49/reinvitation-concurrent` | 再招待の同時消費で二重に成らない | `reinvitation_fake.rs` | あり | | |
| S10 | `suite::recovery_flow`<br>`recovery_flow::race_cases`: `AUDB-54/race-start-same-code`・`AUDB-54/race-complete-same-session` | 同じコードの開始と同じ復旧セッションの完了が、それぞれ 1 件だけ成功する | `recovery_flow_fake.rs` | あり | | |

### 3.2 原子性

| 番号 | 入口と表: ケース ID | ケースが確かめること | 裏付け | 対応 | N | 判定 |
|---|---|---|---|---|---|---|
| A1 | `suite::invitation`<br>`invitation::cases`: `ADB-6/injection`・`AUDB-53/injection-retry`<br>+`invitation::issue::issue_cases`: `AUDB-2/redeem-injection` | 消費の各段の失敗で、本人・資格情報・連絡先・role・記録が残らず、再試行が成る | `M6-1` | 一部 | N19 | |
| A2 | `suite::invitation`<br>`invitation::issue::issue_cases`: `AUDB-2/issue-injection`<br>+`invitation::reinvite::reinvite_cases`: `AUDB-2/reinvite-issue-injection`<br>+`invitation::revoke::revoke_cases`: `HOST-11/revoke-record-failure` | 発行・再招待の発行・取り消しが、記録の失敗で半端に残らない | `invitation_issue_fake.rs`・`reinvite_issue_fake.rs`・`invitation_issuer_fake.rs` | 一部 | N27 | |
| A3 | `suite::token`<br>`token::injection_cases`: `ADB-9/injection`・`ADB-9/chain` | 回転の各段の失敗で新しい値が残らず、旧い値が消費されない | `M9-1` | あり | | |
| A4 | `suite::token`<br>`token::reuse_cases`: `ADB-10/reuse`<br>`token::agent_reuse::agent_reuse_cases`: `AUDB-55/reuse-unowned`<br>`token::agent_reuse::injection::agent_reuse_injection_cases`: `AUDB-55/reuse-injection`<br>+`token::exchange_lineage::code_lineage_notice_cases`: `AUDB-18/exchange-lineage/reuse-notices` | 再利用で系列が失効し記録が付く。失敗の注入はエージェントの系列だけ。交換で始まる系列は通知の数を見る | `M10-1`、`audb55-separate-autocommit` | 一部 | N6 | |
| A5 | `suite::session`<br>`session::session_rotation_cases`: `AUDB-2/rotate-injection` | 値の入れ替えの途中の失敗で、旧い行の失効だけ・新しい行だけが残らない | `rotate-save-after-revoke-commit` ほか `rotate-*` | あり | | |
| A6 | `suite::auth_code`<br>`auth_code::injection::injection_cases`: `ADB-3/AUDB-52/success-path`・`ADB-3/AUDB-52/replay-path`<br>+`suite::token`<br>+`token::exchange_lineage::code_lineage_cases`: `AUDB-52/exchange-lineage/interrupted` | 交換と再提示の各段の失敗で、発行だけ・記録だけが残らない。再提示の途中の失敗で残る失効の通知は数えない（N3） | `auth_code_injection_fake.rs`・`session_renewal_tokens_fake.rs` | あり | | |
| A7 | `suite::recovery_flow`<br>`recovery_flow::cases`: `AUDB-54/complete-injection`<br>`recovery_flow::start_cases`: `AUDB-54/start-injection` | 開始と完了の各段の失敗で、観測が事前と同じ | `recovery_flow_fake.rs` | あり | | |
| A8 | `suite::revocation`<br>`revocation::notice::notice_cases`: `ADB-13/injection`<br>+`suite::token`<br>+`token::revoked_reuse::revoked_lineage_interrupted_cases`: `AUDB-18/interrupted-session-revocation-keeps-lineages`・`AUDB-18/interrupted-agent-registration-revocation-keeps-lineages` | 失効 4 種の途中の失敗で失効だけ・通知だけが 0 件。系列はセッション 1 件と登録 1 件の失効で見る | `M13-1`、`revoked_reuse_fake.rs` | 一部 | N7 | |
| A9 | `suite::revocation`<br>`revocation::principal_injection::principal_injection_cases`: `AUDB-47/principal-injection`・`AUDB-47/principal-sessions-injection`・`AUDB-47/credential-delete-injection`<br>+`suite::ledger_backed`<br>+`ledger_backed::effects::effect_cases`: `AUDB-68/interrupted-removal-changes-nothing` | 本人単位・認証手段の失効を各段で止めても、失効の印・通知・失効の記録の件数が変わらず、呼び直しでそろう。本人単位の分は、残った `jti` の記録を読まない（N3） | `principal_scope_fake.rs` | あり | | |
| A10 | `suite::identity_link`<br>`identity_link::boundary::boundary_cases`: `AUDB-74/link-injection-no-partial`<br>`identity_link::boundary::unlink_boundary_cases`: `AUDB-74/unlink-injection-no-partial` | 連結・解除の途中の失敗で、本体だけ・記録だけが残らない | `m74u-link-record-before-decision`・`m74u-unlink-record-before-decision` | あり | | |
| A11 | `suite::enrollment`<br>`enrollment::grant::injection::grant_injection_cases`: `AUDB-79/consume-injection`・`AUDB-79/reissue-injection` | 許可の消費・再発行の途中の失敗で中間の状態が 0 件 | `audb79-consume-separate-autocommit`・`audb79-reissue-separate-autocommit` | あり | | |
| A12 | `suite::issuance`<br>`issuance::cases`: `ADB-15/issue`・`ADB-15/lookup` | 要求 ID の二重の発行が無く、照会は状態を変えない。成否不明は起こさない | `M15-1` | 一部 | N22 | |
| A13 | `suite::audit`<br>`audit::failure_cases`: `ADB-23/rollback`・`ADB-23/expired`・`ADB-23/success-count` | 失敗の監査が巻き戻し・期限切れの後も残り、成功の数が一致する。業務は試験用の口 | `M23-1` | 一部 | N23 | |

### 3.3 失効の即時の可視性

| 番号 | 入口と表: ケース ID | ケースが確かめること | 裏付け | 対応 | N | 判定 |
|---|---|---|---|---|---|---|
| V1 | `suite::session`<br>`session::revoked_authentication_cases`: `AUDB-59/after-commit`・`AUDB-59/concurrent`<br>+`session::session_list_cases`: `SESS-37/listed-handle-is-the-stored-one` | 1 件の失効（`revoke_session`）の後の認証の成功が 0 件、延長と食い違わない。自分のセッションの失効の後も認証を見る | `session_revoked_authentication.rs` | 一部 | N8 | |
| V2 | `suite::session`<br>`session::revocation_race_cases`: `ADB-12` | 失効と延長の競合・停止した延長の後でも有効なセッションが残らない | `M12-1`、`session_revocation_race.rs` | 一部 | N18 | |
| V3 | `suite::auth_code`<br>`auth_code::session_validity_cases`: `ADB-3`<br>`suite::token`<br>`token::exchange_lineage::notice::exchange_notice_cases`: `AUDB-11/exchange-notice/racing-revocation` | 失効の後と、条件を読んだ後の失効で交換できない。同時のケースは成立の下限を置かない | `auth_code_session_validity.rs` | 一部 | N20 | |
| V4 | `suite::token`<br>`token::session_validity::session_validity_cases`: `AUDB-48/rotate-revoked-session`<br>`token::lineage_revocation_cases`: `AUDB-48/lineage-revoke`<br>+`token::revoked_reuse::revoked_reuse_cases`: `AUDB-18/reuse-after-principal`<br>+`token::session_revoked_tokens::session_revoked_token_cases`: `SESS-30/refresh-rejected-each`<br>+`token::session_idle::session_idle_rotation_cases`: `SESS-19/rotate-concurrent-activity` | 1 件の失効・系列の失効・本人単位の失効の後に順に出した回転が拒否される。回転との同時はセッション 1 件の失効だけを見る | `refresh_session_validity.rs`、`token_fake.rs`、`revoked_reuse_fake.rs` | 一部 | N28 | |
| V5 | `suite::token`<br>`token::exchange_lineage::code_lineage_cases`: `AUDB-10/exchange-lineage/code-replay`<br>+`token::exchange_lineage::code_lineage_notice_cases`: `AUDB-18/exchange-lineage/code-replay-notices` | 再提示の後の refresh が使えず `jti` が失効する。系列の通知の数 | `session_renewal_tokens_fake.rs` | あり | | |
| V6 | `suite::revocation`<br>`revocation::principal_scope::principal_scope_cases`: `AUDB-47/principal-lineages`・`AUDB-47/principal-sessions-lineages`<br>`revocation::credential_delete::credential_delete_cases`: `AUDB-47/credential-delete-all-sessions`<br>+`suite::token`<br>+`token::revoked_reuse::revoked_reuse_cases`: `AUDB-18/reuse-after-principal`・`AUDB-18/reuse-after-credential`<br>+`token::revoked_reuse::revoked_lineage_notice_cases`: `AUDB-47/session-revocation-lineage-notices`<br>+`suite::ledger_backed`<br>+`ledger_backed::lineages::lineage_cases`: `AUDB-18/recorded-removal-revokes-lineages`<br>+`suite::credential`<br>+`credential::delete_condition::delete_condition_cases`: `SESS-38/delete-invalid-session-is-refused`・`SESS-38/delete-after-revoked-by-a-delete`・`SESS-38/delete-concurrent-sessions`・`SESS-38/delete-interleaved-revocation`・`SESS-38/delete-interleaved-renewal` | 失効の印・通知・系列を読み返しで見る。再利用の表は失効の後の回転の拒否も見る。削除の条件（操作中のセッション。確認の後に失効・値の入れ替えを挟む形を含む）も見る | `principal_scope_fake.rs`、`revoked_reuse_fake.rs` | 一部 | N8・N28 | |
| V7 | `suite::session`<br>`session::connection_revocation_cases`: `AUDB-78/connection`<br>`session::lineage_revocation_cases`: `AUDB-78/lineage`<br>+`suite::token`<br>+`token::revoked_reuse::revoked_reuse_connection_cases`: `AUDB-18/reuse-after-connection` | 対象のセッション・系列だけが失効する。セッションは失効の呼び直しの拒否で、系譜は資格情報そのものの失効の印の読み返しで見る。失効の後の今の値の回転の拒否 | `A-C1`、`session_memory/by_connection.rs` | 一部 | N9 | |
| V8 | `suite::issuance`<br>`issuance::stop_race_cases`: `AUDB-67/stop-race` | 停止の確定と発行の競合で、発行できたものの記録が漏れない | `issuance_stop_race_fake.rs` | 一部 | N21 | |

## 4. `AUDP-33` の 4 点（C1〜C4）

契約テストでは確かめない点検で、対応するケースは無い。中身は [t801-floor-items.md](./t801-floor-items.md) の 4 章。4 点を満たさない実装は、契約テストに合格しても採用しない。
