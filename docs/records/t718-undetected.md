# TASK-718 9/10 検知できなかった変異の扱いの一覧（#5239）

AI が書いた作業の記録で、判定ではない。根拠は `LIB-13`・`AUDB-4`・`AUDB-6`・`ACPT-7`・`CG-2`。
人の判定の欄は 6 章にあり、AI は埋めない。

## 1. 前提と読み方

- 2026-12-29 に、`4236392a9` の作業ツリーで流した（rustc 1.100.0）。件数は 7 章。
- 結果は全て〔モック〕〔仮想〕。`LIB-13`・`AUDB-4` の充足・確定でも、組込み先の合格でもない。
- **全数ではない**。流した出力の `Detected` 以外の行と、記録・コードの語の検索で見つけた分である。
- 区分: **A** 流して落ちなかった変異。**B** 試験が「落ちない」と固定している形。**C** 今は当てられない変異（ケースか公開の入口が無い）。
  検知にも未検知にも数えない。**D** 契約の口では見えない形、または確かめていない範囲。
- 次の表は未検知に数えない（別のケース・別の表で落ちる）: `M3-3`（止める表で落ちる）・`M9-1`・`M10-1`・`A-C1`（足した表で落ちる）・`M6-1`・`M7-1`（注入・別インスタンスで落ちる）。
  各試験の「落ちない」は、足した表が要ることを示す対照である。
- 次の手は Claude の案で、決定ではない。`LIB-13`・`AUDB-4` に従い、変異を変えて通すこと・期待を緩めることは案にしない。
  契約テストを直すときは、直す前の結果としてこの記録を残す。是正の手順と様式は `TASK-627`（#3258）が別に作る。
- 番号（`A1` など）はこの記録だけの仮の番号で、spec の ID ではない。
- 追跡先は 2026-12-29 に open であることを確かめた issue。「追跡先なし」は、起票に利用者の承認が要る。
  元の記録が引く #5439・#7168・#7788 は閉じているので、追跡先に使わない。
- 置き場の略は、`M/` が `crates/db-tests/tests/mutation/`、`T/` が `crates/db-tests/tests/`、`C/` が `crates/core/src/`。
- 「#5240」の欄は、使い方の文書で組込み先に知らせる案の有無。

## 2. A: 流して落ちなかった変異（2 件）

| 番号 | 行 | 形 | 確かめ方と場所 | 理由 | 次の手（Claude の案） | 追跡先 | #5240 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| A1 | `PLG-24` | SAML 型の模擬の `UnsupportedVersion`（`PLG-24/descriptor`） | 出力の `Survived`。`T/plugin_contract/spec_mutants.rs` の `an_unsupported_version_is_not_detected_on_the_saml_mock` | SAML の登録は版より先に方式で拒否し、ケースは拒否を合格の条件にする | SAML 型でも版を直接照らすケースに直す（契約テストの変更。`LIB-12`） | #5757（受けるかは人の確認待ち） | 書く（直るまで版の誤りは見ない） |
| A2 | `HOST-25` | 時計の `ResetsAfter(10000)`（`HOST-25/non-decreasing-concurrent`） | 出力の `Survived`。`T/port_contract/` | 並行のケースの読み取りは 6,401 回で、それより後の巻き戻りは見ない | 回数を増やしても限界は残る。組込み先が別に確かめる前提を保つか、契約を厳しくするかを人が選ぶ | #5230 | 書く（前者を選ぶ場合） |

## 3. B: 「落ちない」と固定している形

| 番号 | 行 | 形 | 確かめ方と場所 | 理由 | 次の手（Claude の案） | 追跡先 | #5240 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| B1 | `TASK-224` の延長の表 | 失効済みの行の延長を拒否と答えて記録を書き換える（`RejectedStillWrites(Side::Revoked)`） | `T/session_touch_fake.rs` の `writing_while_rejecting_is_detected_where_the_list_shows_the_row` | 失効済みの行は本人の一覧に出ず、契約の口で時刻を読めない | 読み返しの口を足すか、限界として残すかを人が選ぶ | #5230 | 書く（残す場合） |
| B2 | `TASK-325` の保存の口 | `Err` の保存が遅れて確定する（`FailedStoresCommitLate`） | `crates/db-tests/src/contract/session_token_store/mocks/suite_rules.rs` の `failed_stores_may_commit_late`。公開の 26 件を通る | 契約の内の別の形として扱う形（`crates/client/src/refresh_coalesce/session_refresh.rs` の保存の doc と模擬の列挙子の doc。Claude の読み） | 欠陥として数えない。割り込みの総当たりで流さないことは D に残す | #8240（保存の口の `Err` の後の遅れた書き込みを見る方法。形は人の判断待ち） | 書く |
| B3 | `AUDB-74` | 連結・解除の行の変更を確定した後に、記録だけを別に書く（記録だけが欠けうる） | `M/identity_link_unlink_m74.rs` の `record_after_commit_passes_record_same_unit_cases` | `link-record-same-unit`・`unlink-record-same-unit` は直列の件数だけを見る | 注入の 2 ケース（`link-injection-no-partial`・`unlink-injection-no-partial`）は落ちるので、表の組としては検知される。直すかは人が選ぶ | 追跡先なし | 書かない |

検索（`落ちない`・`検知しない`・`検知できない` などの語）で見つけた、次の形は B に数えない（Claude の読み）。

- 契約どおりの別の形を合格にする対照。`T/invitation_issue_fake.rs` の `DeletesConsumedRow`・`RefusesUnconsumedContact` ほか、`T/credential_lifecycle_fake.rs` の `StableIdAcrossRenewal` ほか、
  保存の口の `harmless_splits_meet_the_contract`・`correct_forms_meet_the_contract`。
- 別の表では落ちる形。`T/session_renewal_notice_fake.rs` の件数の表、`T/ledger_fake.rs` の `audb68_broken_reads_pass_the_tables_that_only_append`。
- 多層のためこの層では見えない形は D9。

## 4. C: 今は当てられない変異

| 番号 | 行 | 形 | 理由 | 次の手（Claude の案） | 追跡先 | #5240 |
| --- | --- | --- | --- | --- | --- | --- |
| C1 | `PLG-36` | SAML の `Destination` を検査しない | SAML の方式の組のケースが 0 件 | ケースを作り、変異を当てる | #5757・#5758 | 書く（それまで SAML は合格にならない） |
| C2 | `PLG-36` | SAML の署名した要素と別の要素を読む | 同上 | 同上 | #5757・#5758 | 同上 |
| C3 | `PLG-36` | `state` を消費しない（公開の契約テストから） | 開始と完了の入口が crate の外に無い。core の `NoConsumedMark`（`C/external_login/flow_store_contract_tests.rs`）では見ている | 入口の公開の後に当てる | #8216・#8217 | 書く（公開まで） |
| C4 | `AUDB-27` | `rate_limit` の加算の分割（`M24-1`） | ケースが 0 件。有効な安全の条件だが検知力は確かめられていない | 保留のまま。受け先の確認の記録までは今の行が有効 | #809・#810（どちらも `hold:boundary`） | 書く |
| C5 | `SECR-1`・`SECR-5` | `M25-2`（署名鍵の KEK で包まない） | 包みが未実装 | 実装の後に走査と変異を足す | #2547・#2548 | 書かない |
| C6 | `ORST-18` | `M18-1`・`M19-1`（復元の後の手順） | 番号で引ける試験が無い（手順が未実装） | 受ける段を人が決める | #3226（割り当ては人の確認待ち） | 書かない |
| C7 | `AUDB-36`・`AUDP-23` | `M20-1`〜`M20-3`・`M21-1`・`M21-3`（migration・プール・TLS） | `task-585-atomic-ops.md` が行を移管済みか組込み先の側と記録している | 本体で持つかを人が確かめる | 追跡先なし | 人の確認の後 |
| C8 | `SESS-41` | `M26-1` | 番号で引ける試験が無い（`TASK-239` の走査の issue は閉じている） | 走査と対応づくかを人が確かめる | 追跡先なし | 書かない |
| C9 | `HOST-24` | 外向き通信の CA・証明書の名前の不一致・打ち切り時間 | 通信を伴わない口では作れない。`crates/minimal-host/tests/outbound_contract.rs`・`outbound_stalled_contract.rs` では見ている | 組込み先が別に確かめる項目にする。公開の形は人が選ぶ | #5240 | 書く |
| C10 | `HOST-24` | 接続ごとの許可リスト（host だけ・前方一致・`http`） | 実装の口の外にある。`C/outbound_http/scope_contract_tests.rs` では見ている | 本体の試験で保つ | 追跡先なし | 人の確認の後 |
| C11 | `HOST-24` | `AuthEventSink` が記録を捨てる・失敗を飲み込む | 公開の入口が無い。`C/auth_event_sink/contract_tests.rs` では見ている | 事象を作る口を公開するかを人が決める | #5230 | 書く（公開まで） |
| C12 | `AUDB-77` | `api_key` の保存の契約の変異（失効・期限・ほかの本人の鍵の失効と一覧・平文の保存など） | 表が crate の中の試験（`C/api_key/store_contract_tests.rs`）だけで、公開の入口が無い。組込み先は自分の保存先に流せない | 公開の契約テストにするかを、置き場の判定（`LIB-15`）とあわせて人が決める | #8244 | 書く（公開まで） |

## 5. D: 契約の口で見えない形・確かめていない範囲

主題ごとにまとめる。全文は写さないので、元の節を読む。

| 番号 | 範囲 | 理由・元の節 | 次の手（Claude の案） | 追跡先 | #5240 |
| --- | --- | --- | --- | --- | --- |
| D1 | `AUDB-55` の `audb55-separate-autocommit` の後の点 | 下の 5.1。有効な安全の条件で、後の点の検出力は確かめられていない | 点ごとに、そこまでを確定して漏らす変異を足し、理由の点の名前まで固定する | #5230 | 書かない |
| D2 | 記録・通知を本体の確定と別に書く形、口を正しい位置に挟まない実装、接続が 1 本の保存先の同時発行、渡した時刻以外で余分に書く記録 | `crates/db-tests/src/contract/` の `session/rotate.rs`（発行の記録だけが欠けうる）・`session/own_revoke.rs`・`session/renew_counts.rs`・`invitation/issue.rs`・`issuer.rs`・`revoke.rs`・`credential/additional.rs`・`recovery_code/acting_session.rs` の冒頭 | 組込み先が自分の構成で確かめる項目にする | 追跡先なし | 書く |
| D3 | 複数プロセスにまたがる原子性（`AUDB-15`）、表でない枠、0 件の表 | `crates/db-tests/src/suite.rs` の冒頭 | 組込み先が自分の保存先で確かめる | #5230 | 書く |
| D4 | 入口が合格しても確かめていない項目（`principal`・`auth_code`・`token`・`session`・台帳の 2 契約など） | 同上。doc に追跡先があるのは一部の項目だけ（項目ごとは 5.2） | 追跡先がある項目はそこで契約テストを足す。無い項目は起票するかを人が選ぶ | 5.2 のとおり（追跡先なしの項目を含む） | 書く |
| D5 | `Revocation` の無い失効の記録の契約ケースが無い。`revoke_sessions_by_connection` の参照実装が未実装 | `t718-items.md` の「2/10」 | ケースを足す | #5230・#5592 | 書かない |
| D6 | 偽の実装の列挙子を 1 つずつ照らしていない。全ケースに変異があるかを見ていない | `t718-detect-storage.md` の「確かめていない範囲」 | 対応表を作る | #3255（`TASK-627`） | 書かない |
| D7 | 台帳の再適用のケースで検知できない形: **適用しない記録（actor なし・自動の actor）を「飛ばした」と報告しながら、本人や passkey の変更を適用する（人の承認の無い変更が通る）**、番号だけを進めて停止・削除・失効を落とす、停止・削除を古い状態へ戻す、失効の時刻を書き直す。記録を添えた削除・復旧で、refresh の系列を失効させない形 | `task-617-mutations.md` の「今のケースで検知できない形」、#8189・#8243 の本文 | ケースを足す。途中の失敗・セッションの失効は #8176 で 5 件のケースを足した（偽の実装では、注入の位置ごとの違いを出さない。位置ごとは CI に載らない PostgreSQL の試験だけ） | #8189・#8243。（→ #8189 は済み。飛ばしたと報告しながらの適用・効果を落とす・古い状態へ戻す・渡し直しで時刻を書き直す形は `ledger_effects` と `ledger_invitations` のケースで落ちる〔`task-617-mutations.md`〕。残りは refresh の系列〔#8243〕、記録の時刻と等しいことと 2 件目の記録の時刻〔#8252〕、4 つ目以降の同じ種類の対象を落とす形〔記録だけ〕）（→ 2026-12-30 追記: 記録を添えた削除・復旧の系列は #8243 の `lineages::lineage_cases` で見る。残る形は `t617-lineage-effects.md` の「見ないもの」と #8256）（→ ほかの失効の後の、消費済みの値の再利用の判定は #8259） | 書く（直るまで） |
| D8 | 保存の口（`client`）の割り込みの総当たりなどの限界。`Err` の保存が遅れて確定する形は総当たりで流さない | `t325-store-contract.md`・`t325-store-obligations.md` | 組込み先が自分の保存先で確かめる | 遅れて確定する形は #8240。違う操作の重なりは #8224。ほかは追跡先なし | 書く |
| D9 | `api_key` の `Flaw::RevokeIgnored`（照合が多層で、流れの層では見えない）。**失効の状態を偽る保存先（本体の照合では防げず、失効した鍵で認証が通る）**。提示のハッシュをそのまま返す保存先（ハッシュの照合が必ず通る。引き当ても緩ければ、他人の行で認証が通る） | `C/api_key/flow_contract_tests.rs` の `audb6_store_flaws_are_detected` の注、`C/api_key/verify.rs` の照合の注、`task-766-api-key.md` の「限界・残り」 | 保存の契約の表で見る。ただし組込み先は今は流せない（C12）。ハッシュをそのまま返す形は実装側の責務として文書にする | #8244 | 書く |
| D10 | Plugin の漏れと取り違えの形（base64・16 進の送出、自分のアクセストークンの別の宛先への送信、同じ接続の値の控え、issuer を替えた後も旧い issuer の応答を受ける形、直前 2 回の後だけ省く形と口を使わない直接の通信、OAuth の前の流れの識別子） → 2026-12-30: #8229 で契約テストと公開の説明を直した（残る限界は `t718-plugin-suite-axes.md` の追記。使い方の文書は #5240） | #8229 の本文、`t718-plugin-suite.md` の「残りと限界」 | #8229 の作業どおり。直接の通信などは使い方の文書に書く。OAuth の形は本体で防げないことを公開の説明に書く | #8229・#5240 | 書く |
| D11 | Plugin のほかの「見ないもの」と、変えない軸（鍵の取り直し・期限・claim の欄・`client_id` の変更など） | `t718-plugin-suite.md` の「見ないもの」「残りと限界」、`t718-plugin-suite-axes.md` の「変えない軸と限界」。#5439 に当てた項目は、#8229 に無い分が追跡先なし | 組込み先へ知らせ、行の要求に当たるものは受ける TASK を人が決める | #8229 と重なる分は #8229。ほかは追跡先なし → 2026-12-31: `client_id`・`redirect_uri` の変更は #8229 で見るようにした。宛先の変更は #8300。 | 書く |
| D12 | 理由を固定していない Plugin の不合格、`spec_mutants.rs` の `a_saml_mock_that_verifies_nothing_fails_the_common_negative_cases`・`method_mutants_pass_the_common_cases_and_fail_their_own`（ケースの ID だけを照らす）、足した 5 変異が常に壊れる形だけ | `t718-detect-plugin.md` の末尾の表。検知できないことは確かめていない | 理由まで固定し、場面を限った形を足す | #8229（備考で扱ってよいとしている） → 2026-12-31: #8229 では実施していない。追跡先は #8300。 | 書かない |
| D13 | 時計の単位と進み、暗号論的な強さ、時刻を種にした乱数、見分ける軸の申告漏れ、同期で戻らない実装、試験側の自己申告、`outbound_http` の Host・SNI・接続プール・代理・NAT64 | `t718-port-suite.md` の「限界」、`t718-detect-port.md` の 6 章 | 組込み先が別に確かめる項目にする | #5240 | 書く |
| D14 | その行だけを理由で固定した変異が無い行（`a`・`a-again`・`allow`・`unavailable`・`one`・`two`） | `t718-detect-port.md` の 6 章。ケースは最初の不合格で止まる | その行だけで落ちる変異を足す | #5230 | 書かない |
| D15 | 登録状態を、失効済みの行も含めた件数から導く変異（`IDLK-21`・`IDLK-25`） | `M/enrollment_idlk21.rs` の冒頭の限界。失効を印で表して行を残す保存先では、答えが正しい実装と同じになる。行を消す保存先でだけ違いが出る | 行を消す形の偽の実装で変異を当てるか、組込み先が自分の保存先で確かめる項目にするかを人が選ぶ | 追跡先なし | 書く |

### 5.1 `audb55-separate-autocommit` の点（コードの読み。Claude の読み）

`M/agent_reuse_audb55.rs` の `end_lineage`・`end_registration` と、`crates/db-tests/src/contract/token/agent_reuse/injection.rs` を読んだ。

- 注入の 9 点のうち、`AfterJtiRecords`・`AfterSiblingRecords`・`AfterChangeRecord`・`BeforeCommit` は、直前の点との間に書き込みが無い。
  分割の変異が作る異なる状態は 5 つ（系列の失効／系列の通知／登録の失効／他の系列の失効／登録と系列の通知）。
- ケースは最初の点の最初の回で落ちるので、流して確かめたのは 1 つ目の状態だけである。
- 読み返しの `AgentReuseEffects` に `jti` の記録と変更の記録の欄が無い。それらだけが欠ける、または先に確定する形は、公開の注入の表では見えない。
- PostgreSQL 参照実装の試験（`crates/adapter-pg/tests/token_pg.rs` の `reuse_with_registration_is_all_or_nothing_on_postgres`）は、
  注入の後の行の写しを前と比べる。これは参照実装の試験で、公開の契約テストではない。今回は流していない（Docker が要る）。

### 5.2 D4 の項目ごとの追跡先（Claude の読み）

`crates/db-tests/src/suite.rs` の冒頭の「入口が合格しても、次は確かめていない」を項目ごとに分けた。元の一覧も全部ではない。

| 項目 | 追跡先 |
| --- | --- |
| `principal` の保存した時刻（`AUDB-16`） | #5230（`suite.rs` でなく `t718-principal.md` が挙げる） |
| `principal` の連絡先の変種 | #1734 |
| `invitation` の照会の失敗を `Err` で返すこと（`LIFE-11`）、記録の同時の呼び出しと途中の失敗での原子性 | #5230（`suite.rs` でなく `t718-replay.md` が挙げる） |
| `invitation` の応答時間の差 | `TASK-473`（#1345。`hold:boundary`） |
| `session` のほかの操作が無操作の期限の切れた行を拒むか | #8096（`suite.rs` でなく `task-224-idle-timeout.md` が挙げる）。交換・`ActingSessionCondition` の操作・端末の失効の 2 操作は足した（`t224-idle-other-ops.md`）。他の端末の失効が残す行の絶対期限とスコープも足した（2026-12-30。同じ記録の「他の端末の失効の絶対期限とスコープ」）。再認証・値の入れ替え・スコープの保存・認証時刻の読み取り・本人の一覧も足した（同日。同じ記録の 3 つ目の PR の節）。残りは復旧の開始と完了、passkey の削除（#7992） |
| `auth_code` の 3 項目（期限の後・セッション無効の後の再提示の失効、セッション無効のコードへの不一致の提示、不一致で消費した後の再度の不一致） | 追跡先なし（元の `suite.rs` は、契約の doc で未決と書く） |
| `token` の交換で始まる系列の、再提示の失効の通知の件数と、セッションの失効での `jti` の記録。再提示と回転の同時 | 追跡先なし（→ 2026-12-31 追記: セッションの失効と本人単位の 2 つの失効での `jti` の記録は、#8307 で交換で始めた系列の期限内の分を `exchange_notice_cases` が見る。ほかの失効の操作などの残りは #8311。ほかは変えていない） |
| `token` の交換で始まる系列の、セッションの失効での通知 | #8239（交換したクライアントに通知が出ることを見る）→ クライアント宛は `exchange_notice_cases` が見る。系列の通知は見ない（#8256） |
| `token` の回転の発行先のクライアントの確認 | #8117 |
| `token` の拒否・再利用のときの発行の記録と通知の件数 | 追跡先なし（参照実装の試験は件数で見る） |
| `token` の持ち主の無操作の期限 | 回転の分は #1135 で表 `session_idle_rotation_cases`・`session_idle_exchange_cases` を足した。#2954 との重なりは人が確かめる |
| `token` の、系列 1 本の失効の口以外で失効した系列の、消費済みの値の再利用の判定（→ 2026-12-30 追記: #8259 で足した。接続 ID の失効の PostgreSQL の実行は #5592 の後。台帳の記録を付けない復旧の完了の後は見ない。#8256） | #8259 |
| `ledger_backed` の、記録と `keep_session` の両方を渡す削除の番号・拒否、失効済みの passkey の削除の通知と記録、復旧の完了の変更の記録（→ 2026-12-30 追記: 足した。残りは `t617-lineage-effects.md` の #8261 の追記） | #8261 |
| `auth_code`・`webauthn_state` の同じ値・同じ ID の同時の保存 | `TASK-718`（#5230。`task-718-rejection-cases.md`） |
| `plugin` の見ないもの | この記録の C1〜C3・D10〜D12 |
| 台帳の 2 プロセスの追記と途中停止、台帳先行の順、同時の再適用、再適用の後の状態 | #8189（題は再適用の後の状態。ほかの 3 つに掛かるかは `suite.rs` の書き方からは読み切れない）（→ 再適用の後の状態は #8189 で済み。ほかの 3 つは #8252 の本文に移した） |
| 台帳の、記録が付いた通常の操作の義務 | `TASK-617`（#1546） |
| `ledger_raw_records` の警報の送出 | #2132・#2135 |
| `ledger_backed` の途中の失敗・セッションの失効・失効済みの passkey の削除 | #8176 で足した。系列の失効は #8243（→ `lineages::lineage_cases` を足した） |
| 再適用で本人の停止や passkey の削除を反映しても、既存のセッションと refresh が残る形、済んだ番号で同じ操作をやり直した結果 | #7896（契約が未決。人の判断待ち） |
| `ledger_backed` のほかの並行・成否不明・番号を 2 つ以上飛ばす台帳 | 削除・復旧の同時実行は #1563。ほかは追跡先なし |

## 6. 人の判定の段

**判定の欄は人が記入し、AI は埋めない（`ACPT-7`）。**

選べる扱いの例（Claude の案）: 契約テストを直す／使い方の文書に書いて組込み先が確かめる／別の TASK で受ける／限界として残す。

| 番号 | 判定 | 理由・根拠 | 日付 |
| --- | --- | --- | --- |
| A1 | | | |
| A2 | | | |
| B1 | | | |
| B2 | | | |
| B3 | | | |
| C1 | | | |
| C2 | | | |
| C3 | | | |
| C4 | | | |
| C5 | | | |
| C6 | | | |
| C7 | | | |
| C8 | | | |
| C9 | | | |
| C10 | | | |
| C11 | | | |
| C12 | | | |
| D1 | | | |
| D2 | | | |
| D3 | | | |
| D4 | | | |
| D5 | | | |
| D6 | | | |
| D7 | | | |
| D8 | | | |
| D9 | | | |
| D10 | | | |
| D11 | | | |
| D12 | | | |
| D13 | | | |
| D14 | | | |
| D15 | | | |

人に確かめる点（答えは書かない）:

- `#5230` を追跡先にした項目（A2・B1・C11・D1・D3・D5・D14 と 5.2 の一部）は、親の issue で追っている。残る #5240 の後に `#5230` を閉じると、
  開いた追跡先が無くなる。閉じる前に、付け替えか起票を人が決める。同じことが次にも当たる: C9・D13（#5240 だけ。C9 は公開の形を人が選ぶ点も残る）、
  D12（#8229 の備考だけで、受け入れ条件に無い）、5.2 の `TASK-617`（親の #1546）。
- A2 の時計の巻き戻りは、組込み先が別に確かめる前提を保つか、契約を厳しくするか。
- 割り当ての無い変異 ID（C6〜C8）をどこで受けるか。
- 保存の口（`client`。`session_token_store`）の変異を、`TASK-718` のどの段の一覧が受けるか。
- `LIB-13` の各契約の変異の要件を、0 件の表・SAML の組がある状態で満たすと読むか。
- この記録と番号の名前（仮称）。
- 「追跡先なし」の行（B3・C7・C8・C10・D2・D4 の 5.2 の該当の項目・D8・D11・D15）を起票するか。

## 7. 検証の記録

2026-12-29、`4236392a9`（rustc 1.100.0）。この PR は文書だけを変え、コードは変えない。
`main` はその後に #8176（PR #8242。`audb68-` は 38 件から 67 件）まで進んだ。下の件数は、それより前のコードで流した結果で、流し直していない。

| コマンド | 終了コード | 結果 |
| --- | --- | --- |
| `cargo test -p fandhe-auth-db-tests --locked --test mutation -- --nocapture` | 0 | 225 件合格。`mutant=` 134 行: `Detected` 133、`NoCases` 1（`frame_tests.rs` の合成の行） |
| `cargo test -p fandhe-auth-db-tests --locked --test plugin_contract -- --nocapture` | 0 | 48 件合格。2483 行: `Detected` 2482、`Survived` 1（A1） |
| `cargo test -p fandhe-auth-db-tests --locked --test port_contract -- --nocapture` | 0 | 16 件合格。176 行: `Detected` 175、`Survived` 1（A2） |
| `cargo test -p fandhe-auth-db-tests --locked` | 0 | 1183 件合格・不合格 0・ignore 0 |
| `cargo test -p fandhe-auth-core --locked --lib` | 0 | 3166 件合格・不合格 0・ignore 1 |
| `cargo test -p fandhe-auth-minimal-host --locked --test outbound_contract --test outbound_stalled_contract` | 0 | 22 件・15 件合格 |

未検証: PostgreSQL の試験（`crates/adapter-pg/tests/`。Docker が要る）。前の結果は `t718-detect-storage.md` の `b38a0e6ad` の時点。

## 追記（2026-12-30。D8 の遅れて確定する形）

D8 の「遅れて確定する形は #8240」は、次のように読む。保存（`store_renewed`）の遅れた確定は #8240 で任意の入口を足した（`t325-late-commit.md`）。ログアウト・開始・解放の遅れた確定は #8262 で追う。任意の入口なので、流さない組込み先の欠けは見つからない。

追記（2026-12-31・#8256。上の文は記録した時点のもの）: `ledger_backed` の表は系列の通知の数を見るようになった。交換で始まる系列の通知は見ないまま。記録は 同じ場所の、接頭辞 `task-617-` を付けた `lineage-notices.md`。

## 2027-01-01 追記（`TASK-727`・#5305。上の表は記録した時点のもので、書き換えない）

C11 は一部が埋まった。公開の入口 `suite::auth_event_sink` が入ったが、見る事象は `AdminActionRejected` の 1 種だけである。ほかの種別の記録を捨てる・失敗を飲み込む形は、引き続きこの入口では見つけない。
