# TASK-620 招待の消費と別トランザクションの書き込みの一覧

`TASK-620`（#1614）の 1/4（#1615）の記録。対象は `AUDB-53`（検討中）。判定と「確定」への変更は人が行う（ACPT-7）。
この一覧を `AUDB-53` の充足の根拠にしない。参照実装を組込み先の実装の合格に数えない。

- 基準の spec: `docs/spec` の pin `287e549`
- 基準の実装: `067960d7`（origin/main）
- 変えないもの: `crates/` の trait・実装・`TODO(TASK-620)`・試験。契約の拡張は 2/4（#1616）、失敗注入と再試行は 3/4（#1617）、同時消費は 4/4（#1618）

## 確定の範囲

- core の契約の doc と、PostgreSQL 参照実装（`crates/adapter-pg`）の読み取りに限る。
- `LIFE-12`・`AUDB-53` の置き場の予定（`split`）は予定で、規則 1 の記録までは今の行の要求が有効。

## 問題の形

招待の消費が commit した後に、連絡先・role・冪等の記録の書き込みが別の操作で失敗すると、本人だけが残る（orphan）。
招待は消費済みで、冪等の記録も無いので、同じ招待での再試行も再送の照合も通らない（`AUDB-53`）。

## orphan が残る箇所の一覧

呼ぶ順序（state の消費、招待の消費、連絡先・role、冪等の記録）は `AUDB-53`・`LIFE-12` の前提から置いた仮定である。この repo の `src/` には、これらを順に呼ぶ本番の経路が無い。

| # | 先に commit する操作 | 後の別の操作 | 後が失敗したときに残るもの | 再試行を止めるもの | 根拠（path とシンボル） | 塞ぐ段 |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `InvitationStore::redeem_invitation` | `InvitationStore::record_registration_attempt` | 本人・credential・消費済みの招待。冪等の記録は無い | 招待は消費済み。`match_registration_attempt` は記録が無く `None` | `crates/core/src/db_contract/invitation.rs` の `record_registration_attempt` の doc と `TODO(TASK-620)`、`crates/adapter-pg/src/invitation.rs` の `RECORD_ATTEMPT` を pool で直接実行する箇所 | 2/4・3/4 |
| 2 | 同上 | `PrincipalStore::register_principal_contact` | 連絡先の無い本人 | 同上 | `crates/core/src/db_contract/principal.rs` の `register_principal_contact` と trait の doc、`crates/adapter-pg/src/principal.rs` の `REGISTER_CONTACT` | 2/4・3/4 |
| 3 | 同上 | `PrincipalStore::assign_principal_role` | role の無い本人 | 同上 | `crates/core/src/db_contract/principal.rs` の `assign_principal_role`、`crates/adapter-pg/src/principal.rs` の `ASSIGN_ROLE` | 2/4・3/4 |
| 4 | `WebauthnStateStore::consume_webauthn_state`（登録の儀式の state） | 上の 1〜3 と `redeem_invitation` | state だけが消費済みで本人が無い。または本人だけが残る | state は消費済み（再利用できない） | `crates/core/src/db_contract/webauthn_state.rs`、`crates/adapter-pg/src/webauthn_state.rs` の `CONSUME`（1 文の自動 commit） | 2/4 で単位に入れるかを決める（未決） |
| 5 | ハンドル（`LIFE-13`）を書く契約の操作が無い | ― | 契約の上では未定。試験は準備（seed）で代える | ― | `crates/adapter-pg/src/credential.rs` の `seed_handle`（`TODO(TASK-620)`）、`crates/db-tests/src/contract/credential/lifecycle.rs`、`invitation.rs` の `redeem_invitation` の doc の未決 | 2/4 |

### 陰性の対照

`redeem_invitation` の中の 4 文（消費・本人・credential・記録）は既に 1 つの明示トランザクションで、隙間ではない（`AUDB-14`・`TASK-592`。`docs/records/` の `TASK-592` の記録）。

## 参照実装での単位

| 操作 | 単位 |
| --- | --- |
| `PgInvitationStore::redeem_invitation` | `pool.begin()` から commit までの 1 トランザクション |
| `PgInvitationStore::record_registration_attempt` | CTE の 1 文を pool で直接実行（自動 commit）。本人が居ないと 0 行 |
| `PgPrincipalStore::register_principal_contact`・`assign_principal_role` | それぞれ CTE の 1 文を pool で直接実行（自動 commit） |
| `PgWebauthnStateStore::consume_webauthn_state` | 1 文の自動 commit |

`PgInvitationStore` と `PgPrincipalStore` は別の構造体で、トランザクションを共有する口が無い。

## 範囲外（ID だけで引く）

- 外部ログインでの受諾（`IDLK-12`・`AUDB-79`）
- 再招待の完了（`redeem_reinvitation`。`TASK-264`）
- 復旧の完了（`TASK-621`・`AUDB-54`）

## 未決（決める人は利用者。ここでは決めない）

- ハンドル（`LIFE-13`）を入力に入れるか（`TASK-247` と合わせる）
- 連絡先を必須にするか（`IDLK-26` は値が未決の行。2/4 で触れる前に伺う）
- 入力（`InvitationRedemption`）を広げるか、新しい操作にするか
- 記録の種別
- 一様の拒否に `AlreadyConsumed` を使うこと
- state の消費を同じ単位に入れるか

## 付録 実装者の一覧（2/4 の破壊的変更の影響範囲）

破壊的変更の内容: `InvitationRedemption::new` に必須引数 `state`・`binding` を足した。既存の実装者・呼び出し側は、この 2 引数を渡すように直す（コミット件名に `!`、本文に `BREAKING CHANGE:` を付けてある）。

`InvitationStore`・`PrincipalStore` を実装している箇所（印 `!` が要る変更の影響先）。

- `crates/adapter-pg/src/invitation.rs`・`crates/adapter-pg/src/principal.rs`
- `crates/adapter-pg/tests/`: `invitation_contract_pg.rs`・`expiry_boundary_pg.rs`・`principal_contract_pg.rs`
- `crates/core/tests/`: `db_contract_domains.rs`・`db_contract_invitation.rs`・`db_contract_principal_profile.rs`・`db_contract_registration_attempt.rs`・`db_contract_reinvitation.rs`
- `crates/core/src/db_contract.rs`・`crates/core/src/db_contract/invitation.rs` の doctest
- `crates/db-tests/tests/`: `contract_domains.rs`・`expiry_boundary_fake.rs`・`invitation_concurrent.rs`・`principal_contact_fake.rs`・`reinvitation_fake.rs`・`mutation/invitation_m6_1.rs`

## 段ごとの結果

| 段 | 内容 | 結果 |
| --- | --- | --- |
| 1/4（#1615） | 一覧を作る | この文書の一覧 |
| 2/4（#1616） | 契約の拡張 | 一覧の 1〜3 を塞いだ。`redeem_invitation` が連絡先（招待の行から引く）・role（`Member` に固定）・冪等の記録（`state` で一意）を同じトランザクションで書く（参照実装。`InvitationRedemption::new` に `state`・`binding` を足した）。連絡先か `state` が重なれば `AlreadyRegistered` で全体を巻き戻す。残したもの: 4（state の消費）・5（ハンドル）。単独の 3 つの口は既存の本人への保存用に残し、残すかは 3/4・4/4 の後に利用者に伺う。次の 3 点は Claude の案で決定ではない: 新しい操作を作らず入力を広げる、role は入力にせず `Member` に固定、連絡先は入力にせず招待の行から引く。`IDLK-26`（連絡先を必須にするか）は伺えておらず、今は連絡先の無い招待でも連絡先の無い本人を作る（`TODO(TASK-253)`）。判定は人が行う（ACPT-7）。参照実装の合格を AUDB-53 の確定にも組込み先の合格にも数えない。各文の後の注入と再試行は 3/4 |
| 3/4（#1617） | 失敗注入と再試行の試験 | 注入点を 7 つに広げた（`AfterCredential`・`AfterContact`・`AfterRole`・`AfterAttempt` を足した。`BeforeCommit` は全文の後）。読み返しに連絡先・role・冪等の記録の行数を足し、新ケース `AUDB-53/injection-retry`（連絡先つきの招待で 7 点 × 100 回。部分的に残る行 0 件・同じ ID と `state` での再試行の成功・再提示は消費済み）を足した。既存の `ADB-6/injection` は連絡先なしの 3 点のまま。変異 M6-1 を全文の別々の自動 commit に広げ、狙いは `ADB-6/injection` と `AUDB-53/injection-retry`（模擬と PostgreSQL の両方）。破壊的変更の影響先は付録の一覧と同じ（`RedeemInjection`・`RedemptionEffects`・`cases()` の bound・`InvitationFault`）。参照実装・模擬の合格を AUDB-53 の確定にも組込み先の合格にも数えない（ACPT-7）。`IDLK-26` は未決のまま |
| 4/4（#1618） | 同時消費の試験 | 契約テストの招待の表に `AUDB-53/concurrent` を足した（4 つ目）。連絡先つきの招待を 64 本で同時に消費する試行を 100 回行い、成功がちょうど 1 件、残りは全て `AlreadyConsumed`（`Retryable`・`Unknown`・ほかの拒否は不合格。AUDB-6・AUDB-28）で、本人・credential・変更記録・連絡先・role・冪等の記録が 1 件ずつであること、再提示は何も残さないことを見る。既存の `ADB-6/concurrent`（`AUDB-14`）は連絡先の無い招待のまま変えず、本体を共通にした。偽の実装では、検査して後で消費する欠陥と、敗者が連絡先だけを残す欠陥を不合格にする。M6-1 は消費が条件付きの 1 文のままなので、このケースの単独では検知されない。入れなかったもの: 全 worker が同じ `state` を持つ二重送信の競合、`IDLK-26`（未決のまま触れない）、複数プロセスの同時消費（TASK-593）。参照実装・偽の実装の合格を AUDB-53 の確定にも組込み先の合格にも数えない（ACPT-7）。判定は人が行う |

## 追記（2026-12-19。`TASK-253`・`IDLK-26`。上の文は記録した時点のもので、書き換えない）

- 「連絡先を必須にするか」の項は、`redeem_invitation` が連絡先の無い招待を消費せず `AlreadyConsumed` で拒否する形で実装した（#6451）。拒否の種類を `AlreadyConsumed` に寄せることは Claude の案で、決める人は利用者。
- 契約テストは `IDLK-26/registration-without-contact`（100 回）を足した。招待の発行の側の拒否・復旧コードだけの復旧 0 件・外部ログインの入口・登録の開始の段階での拒否は含めない。
- 参照実装・偽の実装の合格は `IDLK-26` を確定にせず、組込み先の合格にも数えない（ACPT-7）。
