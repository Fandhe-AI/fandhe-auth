# TASK-801 (1/4) 組込み先のストレージ実装への下限の項目の一覧（#5381）

## 1. 位置づけ

- `TASK-801` の成果物のうち、下限の一覧である。契約テストとの詳しい対応と足りない点は #5382、組込み先が通すための手順は #5383、下限の範囲の確認と記録は #5384 で扱う。
- base は `bcabcf8f3`、spec の pin は `4f27db38456c7beba9852514baa7d4aff95d7bed`（2027-01-01 に確かめた）。
- AI が書いた整理で、判定でも確定でもない（`ACPT-7`・`CG-2`）。判定の欄は人が記入する。下限の範囲は #5384 で利用者が決める。
- #5381 の受け入れ条件の「各項目の対応する契約テストがある」は、3 章の項目には対応するケースを挙げ、無いものと一部だけのものは 5 章に追跡先つきで残す、という形で扱った（Claude の読み。全項目に契約テストがあるという意味ではない）。残りは #5382 と 5 章の issue で追う。
- 組込み先の実装は組込み先の側で追う。この記録は spec の行の要求値を変えず、短い要約を置く。食い違えば spec の行が正しい。

## 2. 選び方

- **第 1 群**: `AUDP-33`（Must・検討中）が直接名指す範囲。一度だけの消費・原子性・失効の即時の可視性の 3 性質と、`AUDB-2`・`AUDB-15`（6 つの対象と、同じ形の別の対象とする追記の `AUDB-79`）。
- **第 2 群**: 同じ性質を持つほかの `AUDB` の行。**Claude の読みによる候補**で、下限に含めると決まったものではない。選び残しがありうる。手がかりの 1 つは `db-contract.md` の適用範囲の族の一覧（一度だけの消費・状態遷移は `AUDB-9`〜`AUDB-15`・`AUDB-49`・`AUDB-53`・`AUDB-56`）である。
- 「失効の即時の可視性」について `AUDP-33` は個別の行の ID を挙げていない。`AUDB-21` などを当てるのは Claude の読みである。

## 3. 下限の項目の一覧

- 入口は `crates/db-tests/src/suite.rs` の `suite::<契約>`、表は `suite::TABLES` にある名前である。ケース ID は項目に関わる分だけを挙げる。1 つの ID を複数のケースが持つことがある。
- **全ての行に共通する見えない分**: 公開の入口は、別のプロセス・別のインスタンスからの同時の呼び出しを見ない（`AUDB-15`）。同時のケースは 1 つのタスクから出すので、実際に重なるかは実装の接続の持ち方による。
- 番号はこの記録だけの仮の番号である。`（確定）`・`（検討中）` は spec の行の状態で、この記録の判定ではない。

### 3.1 一度だけの消費

| 番号 | 群 | 項目 | 根拠（状態） | 入口 | 表: ケース ID | 公開の入口で見えない分 | 判定 |
|---|---|---|---|---|---|---|---|
| S1 | 1 | WebAuthn の state の消費は 1 回だけ成功する | `AUDB-9`・`AUDB-15`（確定） | `suite::webauthn_state` | `webauthn_state::cases`: `ADB-2` | 共通の分だけ | |
| S2 | 1 | 認可コードの交換は 1 回だけ成功する | `AUDB-10`・`AUDB-15`（確定） | `suite::auth_code` | `auth_code::cases`: `ADB-3` | 期限の後・セッション無効の後の再提示の扱い（未決） | |
| S3 | 1 | 復旧コードの消費は 1 回だけ成功する | `AUDB-12`・`AUDB-15`（確定） | `suite::recovery_code` | `recovery_code::cases`: `ADB-4` | 共通の分だけ | |
| S4 | 1 | デバイスコードの交換は 1 回だけ成功し、承認と拒否は片方だけが通る | `AUDB-13`・`AUDB-15`（確定） | `suite::device_request` | `device_request::cases`: `ADB-5` | 共通の分だけ | |
| S5 | 1 | 招待の消費は 1 回だけ成功し、本人が 1 人だけできる | `AUDB-14`・`AUDB-15`（確定）、`AUDB-53`（検討中） | `suite::invitation` | `invitation::cases`: `ADB-6/concurrent`・`AUDB-53/concurrent` | 共通の分だけ | |
| S6 | 1 | 発行先のクライアントが同じ refresh を提示したとき、回転は 1 回だけ成功し、ほかは再利用になる | `AUDB-19`・`AUDB-15`・`AUDB-18`（確定）、`D-2026-12-29-3` の (3)(a) | `suite::token` | `token::rotation_cases`: `ADB-9/rotate`・`ADB-9/reject-uniform`<br>`token::reuse_cases`: `ADB-10/reuse` | **同じクライアントが同じ refresh を同時に提示し、成功が 1 件で残りが再利用になることは流さない。** 挙げたケースは順に呼ぶ（別のクライアントとの同時の提示やコードの再提示との同時などは、ほかの表にある）。別のクライアントの提示は、拒否するだけで再利用とみなさない（緩める向きの決定。[t594-refresh-client-exception.md](./t594-refresh-client-exception.md)）。同時の提示の枠 `contract::token::concurrent` と `contract::consume_once` は入口が流さない。`ADB-10/reuse` は通知の記録を読まない（A4） | |
| S7 | 1 | 最初の passkey の登録の許可の消費は 1 回だけ成功する | `AUDB-79`（検討中） | `suite::enrollment` | `enrollment::grant::grant_cases`: `AUDB-79/concurrent-consume-exactly-one`・`AUDB-79/consume-once` | 共通の分だけ | |
| S8 | 2 | 保留した認可要求の再開は 1 回だけ成功する | `AUDB-48`（検討中） | `suite::pending_authz` | `pending_authz::cases`: `AUDB-48/pending_find_then_resume_once` | 共通の分だけ | |
| S9 | 2 | 再招待の消費を同時に出しても二重に成らない | `AUDB-49`（検討中） | `suite::invitation` | `invitation::reinvitation_cases`: `AUDB-49/reinvitation-concurrent` | 共通の分だけ | |
| S10 | 1 | 復旧の開始でのコードの消費と、復旧の完了での復旧セッションの使用は、同時に出してもそれぞれ 1 回だけ成功する | `AUDB-12`・`AUDB-15`（確定）、`AUDB-54`（検討中） | `suite::recovery_flow` | `recovery_flow::race_cases`: `AUDB-54/race-start-same-code`・`AUDB-54/race-complete-same-session` | 共通の分だけ | |

### 3.2 原子性

途中で失敗しても一部だけが残らないこと（`AUDB-2`）。

- **全ての行に掛かる限界**（[t718-usage-limits.md](./t718-usage-limits.md) の D2）: 次の形は、契約テストに合格しても見つからない。(1) 記録・通知を本体の確定と別に書く形、(2) 注入の口を正しい位置に挟まない実装、(3) 接続が 1 本の保存先の同時発行、(4) 渡した時刻以外で余分に書く記録。
- **合格を原子性の確認と読まない。** 組込み先は、本体の変更と記録・通知が同じトランザクションになること、環境の口を本番の書き込みの途中に挟んだこと、本番の接続の数で同時に発行すること、書く記録の時刻が渡した値だけであることを、別に確かめる。この節の表の「共通の分だけ」は、3 章の冒頭の分とこの D2 の分のほかに、行に固有の分を書いていないという意味である。
- 群は、根拠に 2 章が名指す ID（`AUDB-2`・`AUDB-15`・`AUDB-79`）がある行を第 1 群とする。A4・A8 はこれらを引かないので第 2 群である（Claude の読み。一覧からは外さず、下限の範囲は #5384 で決める）。

| 番号 | 群 | 項目 | 根拠（状態） | 入口 | 表: ケース ID | 公開の入口で見えない分 | 判定 |
|---|---|---|---|---|---|---|---|
| A1 | 1 | 招待の消費と、本人と最初の資格情報の登録が一緒に成るか戻る | `AUDB-2`・`AUDB-14`（確定）、`AUDB-53`（検討中） | `suite::invitation` | `invitation::cases`: `ADB-6/injection`・`AUDB-53/injection-retry` | 再送の照合の表は、記録の途中の失敗での原子性を見ない（`suite.rs` の冒頭） | |
| A2 | 1 | 招待の発行が途中の失敗で半端に残らない | `AUDB-2`（確定） | `suite::invitation` | `invitation::issue::issue_cases`: `AUDB-2/issue-injection` | 口を正しい位置に挟まない実装と、確認と書き込みを分けた実装の一部は検知しない。合格で原子性を確かめたと読まない（`contract/invitation/issue.rs` の冒頭） | |
| A3 | 1 | refresh の回転で、旧い値の消費と新しい値の発行が一緒に成る | `AUDB-2`・`AUDB-17`（確定） | `suite::token` | `token::injection_cases`: `ADB-9/injection`・`ADB-9/chain` | 共通の分だけ | |
| A4 | 2 | 再利用の検知で、系列・登録の失効と通知の記録が一緒に成る | `AUDB-18`（確定）、`AUDB-55`（検討中） | `suite::token` | `token::reuse_cases`: `ADB-10/reuse`<br>`token::agent_reuse::agent_reuse_cases`: `AUDB-55/reuse-unowned`<br>`token::agent_reuse::injection::agent_reuse_injection_cases`: `AUDB-55/reuse-injection` | 途中の失敗を注入するのは `AUDB-55` の表（エージェントの登録が持つ系列）だけで、`ADB-10/reuse` は注入せず、通知の記録も読まない（`AUDB-55`（検討中）の `reuse-unowned` は、`seed_refresh` で置いた登録の無い系列を 1 回再提示して通知の件数を見る。持ち主は準備の実装による）。持ち主がセッションの系列（`seed_session_refresh`）で、再利用の後の通知の件数を読むケースは見つけていない。認可コードの交換で始まる系列の、再提示の通知は見ない（#8364） | |
| A5 | 1 | セッションの値の入れ替えが途中の失敗で半端に残らない | `AUDB-2`（確定） | `suite::session` | `session::session_rotation_cases`: `AUDB-2/rotate-injection` | 共通の分だけ | |
| A6 | 2 | トークンの発行と発行の記録が一緒に成る | `AUDB-52`（検討中） | `suite::auth_code` | `auth_code::injection::injection_cases`: `ADB-3/AUDB-52/success-path`・`ADB-3/AUDB-52/replay-path` | 共通の分だけ | |
| A7 | 2 | 復旧の開始と完了が、それぞれ 1 つの操作として成るか戻る | `AUDB-54`（検討中） | `suite::recovery_flow` | `recovery_flow::cases`: `AUDB-54/complete-injection`<br>`recovery_flow::start_cases`: `AUDB-54/start-injection` | 共通の分だけ | |
| A8 | 2 | 失効の確定と失効の通知の記録が一緒に成る | `AUDB-62`（確定） | `suite::revocation` | `revocation::notice::notice_cases`: `ADB-13/injection` | 系列の失効はこの表で扱わない。1 件の失効で系列ごとに通知が増えることは #8364 | |
| A9 | 2 | 本人単位・認証手段の失効が、一部の資格情報だけで止まらない | `AUDB-47`（検討中） | `suite::revocation` | `revocation::principal_injection::principal_injection_cases`: `AUDB-47/principal-injection`・`AUDB-47/principal-sessions-injection`・`AUDB-47/credential-delete-injection` | 共通の分だけ | |
| A10 | 2 | 外部 Identity の連結と解除が、記録と一緒に成る | `AUDB-74`（検討中） | `suite::identity_link` | `identity_link::boundary::boundary_cases`: `AUDB-74/link-injection-no-partial`<br>`identity_link::boundary::unlink_boundary_cases`: `AUDB-74/unlink-injection-no-partial` | 共通の分だけ | |
| A11 | 1 | 最初の passkey の許可の消費と再発行が、一緒に成るか戻る | `AUDB-79`（検討中） | `suite::enrollment` | `enrollment::grant::injection::grant_injection_cases`: `AUDB-79/consume-injection`・`AUDB-79/reissue-injection` | 共通の分だけ | |
| A12 | 2 | commit の成否が分からないときに成功を返さず、要求 ID で二重の発行を防ぐ | `AUDB-28`（確定） | `suite::issuance` | `issuance::cases`: `ADB-15/issue`・`ADB-15/lookup` | **接続の切断と成否不明を起こさない。** 契約の結果だけを見る | |
| A13 | 2 | 失敗した試行の監査が業務の巻き戻し・期限切れの後も残り、成功した業務の数と成功の監査の数が一致する | `AUDB-26`（確定） | `suite::audit` | `audit::failure_cases`: `ADB-23/rollback`・`ADB-23/expired`・`ADB-23/success-count` | 業務は試験用の口（`AuditBusinessUnit`）の書き込みで代える。ログイン・交換などの実際の操作が失敗したときの監査は、このケースでは見ない | |

### 3.3 失効の即時の可視性

失効の commit の後は、その資格情報を使う操作が成功しないこと。群は、2 章のとおり `AUDP-33` が行を名指さないので、`AUDB-21` を含めて全て Claude の読みで分ける（認証セッションの値そのものの認証と延長〔V1・V2〕を第 1 群、失効したセッション・系列から先の交換・回転・発行とほかの失効〔V3〜V8〕を第 2 群）。

| 番号 | 群 | 項目 | 根拠（状態） | 入口 | 表: ケース ID | 公開の入口で見えない分 | 判定 |
|---|---|---|---|---|---|---|---|
| V1 | 1 | 失効の commit の後の、セッションの値の認証が 0 件 | `AUDB-21`（確定）、`AUDB-59`（検討中） | `suite::session` | `session::revoked_authentication_cases`: `AUDB-59/after-commit`・`AUDB-59/concurrent` | 共通の分だけ | |
| V2 | 1 | 失効と延長が競合しても、有効なセッションが残らない | `AUDB-21`（確定） | `suite::session` | `session::revocation_race_cases`: `ADB-12` | 失効済みの行の延長を拒否と答えつつ記録を書き換える形（[t718-usage-limits.md](./t718-usage-limits.md) の B1） | |
| V3 | 2 | 失効したセッションでは認可コードを交換できない（交換の途中の失効を含む） | `AUDB-11`（確定） | `suite::auth_code`・`suite::token` | `auth_code::session_validity_cases`: `ADB-3`<br>`token::exchange_lineage::notice::exchange_notice_cases`: `AUDB-11/exchange-notice/racing-revocation` | 同時のケースは交換が成立した回数の下限を置かない | |
| V4 | 2 | 失効したセッション・失効した系列の refresh は回転できない | `AUDB-48`（検討中） | `suite::token` | `token::session_validity::session_validity_cases`: `AUDB-48/rotate-revoked-session`<br>`token::lineage_revocation_cases`: `AUDB-48/lineage-revoke` | 共通の分だけ | |
| V5 | 2 | 認可コードの再提示の後、そのコードから発行した refresh は使えない | `AUDB-10`（確定） | `suite::token` | `token::exchange_lineage::code_lineage_cases`: `AUDB-10/exchange-lineage/code-replay` | 共通の分だけ | |
| V6 | 2 | 本人単位の失効と認証手段の削除が、その本人の資格情報に及ぶ | `AUDB-47`（検討中） | `suite::revocation` | `revocation::principal_scope::principal_scope_cases`: `AUDB-47/principal-lineages`・`AUDB-47/principal-sessions-lineages`<br>`revocation::credential_delete::credential_delete_cases`: `AUDB-47/credential-delete-all-sessions` | 共通の分だけ | |
| V7 | 2 | 接続の単位の失効が、その接続で確立したセッションと系列に及ぶ | `AUDB-78`（検討中） | `suite::session` | `session::connection_revocation_cases`: `AUDB-78/connection`<br>`session::lineage_revocation_cases`: `AUDB-78/lineage` | 失効させる範囲は spec で未決 | |
| V8 | 2 | 本人の停止の確定と発行が競合しても、発行の記録が漏れない | `AUDB-67`（検討中） | `suite::issuance` | `issuance::stop_race_cases`: `AUDB-67/stop-race` | 宛先を決めた後に書かれた発行の漏れ | |

V5 のケースは、そのコードから発行したアクセストークンの `jti` が失効していることも見る（`AUDB-10` の期待の両方）。

## 4. `AUDP-33` の 4 点の点検（契約テストでは確かめない項目）

4 点は実装の宣言と設定の点検である。値と期待の正は `db-deployment.md` の `AUDP-33` の行で、ここは項目名だけを置く。

| 番号 | 点検する内容 | 判定 |
|---|---|---|
| C1 | commit の応答の後に失われうる設定と、開発専用のデータ置き場の有無 | |
| C2 | 非ループバックの DB 接続の暗号化の設定と、証明書の検証の設定 | |
| C3 | 検証を無効にする設定と、平文への降格の有無 | |
| C4 | 認証 DB のインスタンスを他の利用者・テナントと共有していないかと、認証 DB 以外の表が見えないか | |

- **この 4 点を満たさない実装は、契約テストに合格しても採用しない。**
- 共有のインスタンスで運用する構成は、下限を満たさない構成として記録に残す。組込み先が共有を選ぶには利用者の決定が要る。

## 5. 対応する契約テストが無い、または一部だけの項目

一覧から外さない。追跡先は 2027-01-01 に open を確かめた issue である。詳しい差の分析は #5382 で扱う。

追記（2027-01-01・#5382。上の文は記録した時点のもの）: 下の表の `AUDB-73` の行が挙げる #5508・#5503 は閉じた issue で、経緯として挙げたものである。
最新の対応と足りない点は [t801-contract-coverage.md](./t801-contract-coverage.md) と [t801-contract-gaps.md](./t801-contract-gaps.md) が持ち、食い違えばそちらを読む。

| 項目 | 根拠（状態） | 今の状態 | 追跡先 |
|---|---|---|---|
| 複数プロセス・複数インスタンスからの同時の呼び出し（S1〜S10 を含む全体） | `AUDB-15`（確定） | 枠 `contract::consume_once` はあるが入口が流さない | #8318（本文が挙げる D3。中身は [t718-usage-limits.md](./t718-usage-limits.md) の D3） |
| 同じ refresh の同時の提示（S6） | `AUDB-19`（確定） | 枠 `contract::token::concurrent` はあるが入口が流さない | #8318（表でない枠） |
| セッションが持つ系列の、再利用の検知の通知（A4） | `AUDB-18`（確定） | 一部だけ。`reuse-unowned` は `seed_refresh` の系列を見るが、`seed_session_refresh` の系列で通知の件数を読むケースは見つけていない。認可コードの交換で始まる系列は、件数と系列の通知を見ない（`suite.rs` の冒頭） | 交換で始まる系列は #8364。ほかを追う open の issue は確かめていない |
| 直列化の失敗・デッドロックを上限つきで最初からやり直しても、二重の消費が起きないこと（S1〜S6・S10 に掛かる） | `AUDB-29`（確定） | 一部だけ。`crates/db-tests/src` に、直列化の失敗・デッドロックを起こして流すケースと、分離レベルを指定するケースは見つけていない（一部の同時のケースは `Retryable` をやり直す）。参照実装の試験は `crates/adapter-pg` にあるが、組込み先の実装は流せない。DB ごとの再試行と SQLSTATE の対応は組込み先へ移る予定で、本体に残るのは契約の部分である | この点を追う open の issue は確かめられなかった（ID の検索で当たった題を見た範囲） |
| 試行の制限の計数の加算が落ちないこと | `AUDB-27`（確定） | `rate_limit::cases` は 0 件（`suite::EMPTY_TABLES`） | #809・#810（保留中） |
| 自社 API Key／PAT の失効の直後の可視性 | `AUDB-77`（検討中） | `crates/db-tests/src` に無い。crate の中の契約テスト（`crates/core/src/api_key/store_contract_tests.rs`）はあるが、組込み先からは流せない | #8244 |
| client assertion の `jti` の一度だけの使用 | `AUDB-65`（検討中） | この ID を引くファイルが `crates/` の Rust のソースに無い | #3533 |
| DPoP の `jti` の一度だけの使用 | `AUDB-71`（検討中） | `crates/db-tests/src` に無い。crate の中の口の契約テスト（`crates/core/src/dpop/port_contract_tests.rs`）はあるが、組込み先からは流せない | #3539 |
| 外部ログインの進行中の状態の一度だけの消費 | `AUDB-73`（検討中） | `crates/db-tests/src` に無い。crate の中の契約テスト（`crates/core/src/external_login/flow_store_contract_tests.rs` と `crates/adapter-pg/tests/flow_state_contract_pg.rs`。後者は Docker が要り `#[ignore]`）はあるが、組込み先からは流せない | 契約テストの子 #5508 と親 #5503 は閉じている。組込み先が流す入口を追う open の issue は確かめられなかった（ID の検索で当たったのは #3219・#8216） |
| TOTP の使用済みのステップ | `AUDB-75`（検討中） | この ID を引くファイルが `crates/` の Rust のソースに無い | #5625 |
| メール・SMS の認証コードの一度だけの消費 | `AUDB-76`（検討中） | `crates/db-tests/src` に無い。`crates/core/src/delivered_code/store_tests.rs` は保存の形の試験で、一度だけの消費は確かめない | #5635 |
| デバイスコードの交換と発行の原子性 | `AUDB-56`（検討中） | この ID を引くファイルが `crates/` の Rust のソースに無い | #3233 |
| エージェントの登録の作成の原子性 | `AUDB-57`（検討中） | この ID を引くファイルが `crates/` の Rust のソースに無い | #3233・#3239 |
| 最後の 1 つの passkey の削除の拒否（原子的な判定と削除） | `AUDB-66`（検討中） | `identity_link/unlink.rs` の説明が ID に触れるだけで、この行を確かめるケースではない。`crates/core/src/passkey_delete.rs` の説明は、この拒否がまだ無いと書く | #2238 |
| デバイスの要求と登録の状態遷移（`AUDB-13` と同じ基準） | `AUDB-51`（検討中） | `crates/db-tests/src` にケースが無い。`crates/core/src/db_contract/device_request.rs` の説明が ID に触れるだけである | #2780 |
| 署名鍵の昇格で、署名に使う鍵が方式ごとに 1 つに保たれること | `AUDB-46`（検討中） | `crates/db-tests/src` にケースが無い。`crates/core/src/db_contract/signing_key.rs` の説明が ID に触れるだけである | #2773 |

`AUDB-58`（検討中）は `AUDB-52`〜`AUDB-57` の途中の失敗の注入をまとめる行で、この一覧では個別の行（A1・A4・A6・A7 と、上の表の `AUDB-56`・`AUDB-57`）で扱う。

このほかに、同時や途中の失敗を扱うが 3 性質のどれに当てるかが読みになる行がある。第 2 群に含めるかは #5384 で決める。
このうち `AUDB-8`・`AUDB-22`・`AUDB-24` は確定で、ほかは検討中である。
`AUDB-8`（`credential::cases`）・`AUDB-22`（`revocation::outbox_lease_cases`）・`AUDB-24`（`signing_key::cases`）・`AUDB-45`（`credential::counter_race::counter_race_cases`）・
`AUDB-49` の S9 以外の同時のケース（`recovery_code::reissue_cases`・`session::reauthentication_cases`・`principal::cases`）・
`AUDB-33`（系列の失効の冪等とデッドロック 0 件。時間の比の判定〔`ratio.rs`〕は入口が流さない。#1447）・
`AUDB-82`（同じ refresh の並列の提示で、内部のデッドロックの検出が呼び出し側に見えないこと。`crates/db-tests` にこの ID を引くケースが無く、試験は参照実装の `crates/adapter-pg` にある。#5366）・
`AUDB-68`・`AUDB-70`（台帳の表）・`AUDB-72`（`pairwise_id` の表。同時の枠は入口が流さない）・`AUDB-83`（`external::cases`）。

ケースの側から見て足りない候補: 招待の取り消しと消費の同時（`invitation::revoke::revoke_cases`）、役割つきの招待の消費の途中の失敗（`invitation::issue::issue_cases` の `AUDB-2/redeem-injection`）、
本人の連絡先と役割の同時の保存と途中の失敗（`principal::profile::profile_cases`）、セッションの値の入れ替えの同時（`session::session_rotation_cases` の `SESS-10/rotate-concurrent`）、
復旧の開始と再発行の競合（`recovery_flow::start_race_cases`）、失効の後のアクセストークンと refresh（`suite.rs` の `session_revoked_token_cases`）。

確定の行のうち、`AUDB-1`・`AUDB-3`・`AUDB-4`・`AUDB-36` は契約と試験の形や型の行なので選んでいない。`AUDB-16`（期限の判定）と `AUDB-30`（契約の結果の拒否を再試行しないこと）は
一度だけの消費の対象に掛かるが、3 性質そのものではないと読んで選んでいない。枠 `contract::expiry_boundary` は入口が流さない（どれも Claude の読みで、含めるかは #5384 で決める）。

`client` の保存の口の入口（`session_token_store`・`session_logout_store`・`pending_start_store` など）は、`db-contract.md` の行ではないので選んでいない（Claude の読み）。

## 6. #5383 への申し送り（下限の項目ではない）

組込み先の手順には「この試験では見ない範囲」を書く。その範囲の試験は組込み先が用意する（`D-2026-12-25-1` の (3)(c)、`D-2026-12-25-2` の (3)(b)）。
`docs/records/` の「TASK-718 契約テストの提供形と変異の記録」の 7 章の「契約テストで見ない範囲」の一覧の全部（5 項目）と、接続の登録の途中の失敗を書く。項目名は次のとおりで、本文は記録の側を読む。

1. 注入の口が無い箇所の故障の注入と、部分的な書き込み
2. 契約の口から読めない保存の行の件数と重複
3. 保存の全体の秘密値の走査
4. 2 プロセス・別インスタンスにまたがる原子性と可視性（`AUDB-15`）と、〔実機〕の確認
5. 組込み先の実装に変異を当てること
6. 接続の登録が途中で失敗した場合（`AUDB-83` の期待 (4)。満たしたとは書かない）

## 7. 限界と検証の記録

- #8343 で入口の形が変わると、この一覧も直すことになる。
- spec の `migration/library-boundary-map.md` の `AUDP-33` の行は点検を 3 点と書くが、`db-deployment.md` の行の本文は 4 点である。本文に従った。spec は直していない。
- ケースの中身を全て読み直したわけではない。ID と表の名前は照合したが、項目の性質を見ているかは説明とコードの一部からの読みである。
- 下の表の照合の後（Review の指摘の対応）に、A4 へ表と項目の組 1・ID 1（`token::agent_reuse::agent_reuse_cases` の `AUDB-55/reuse-unowned`）を足した。`suite.rs` の `suite::token` の宣言と表の関数にあることは手で確かめた。登録が持たない系列の通知を書かない形に `tests/mutation/agent_reuse_audb55.rs` の模擬を一時的に壊すと、この ID が不合格になった（壊した変更は戻した。〔モック〕）。
- 同じ照合の後に、A13（`AUDB-26`。表と項目の組 1・ID 3）と、5 章の末尾の `AUDB-33`・`AUDB-82` を足した。`suite.rs` の `suite::audit` の宣言（`audit::failure_cases`）と、表の関数の中の 3 つの ID は手で確かめた。下の表の件数（組 37・ID 49）には入っていない。
- その後、独立の監査（AI）の指摘で、S10（表と項目の組 1・ID 2）と 5 章の末尾の候補を足した。監査は S10 を足す前の 3 章の全行を機械で照合し、組 39・ID 53 が `suite.rs` とコードに実在し、不一致 0 と報告した。
- 次の照合の結果は〔モック〕で、組込み先の合格にも、行の充足・確定の根拠にも数えない（`ACPT-7`）。

流した確かめ（2027-01-01。base は 1 章のとおり）:

| 確かめ | 結果 |
|---|---|
| 3 章の表の名前が `suite.rs` の各入口の宣言にあり `EMPTY_TABLES` に無いこと、ケース ID がその表の関数の中にあること、行の状態の書き方（一度きりの手元の script） | 表と項目の組 37、ID 49、不一致 0 |
| `cargo test --locked -p fandhe-auth-db-tests` | 終了コード 0。成功 1311・失敗 0・無視 0、警告の行 0。表ごと・ID ごとに流れた件数は確かめていない |
| `make check` | 終了コード 0。この行の追加と、その後の追記・言い換えの前の状態で流した。後の編集は pre-commit の editorconfig と秘密情報の検査だけを通した |

追記（2027-01-01・#8364。上の文は記録した時点のもの）: A4 のセッションの系列と A8 に関わる分として、交換で始まる系列の通知の数と、1 件の失効の系列の通知の数と途中の失敗を `suite::token` が見る。準備の口（`seed_session_refresh`）で置いた系列の再利用の通知は見ないまま（持ち主がセッションの系列のうち、交換で始まるものは見る）。記録は接頭辞 `task-617-` を付けた `lineage-notices.md`。
