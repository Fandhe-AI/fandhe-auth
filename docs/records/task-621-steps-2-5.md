# TASK-621 2/6〜5/6 の結果（原文のまま。TASK-621 の主のレコード から移した）

## 2/6 の結果: 復旧の開始と完了の契約の操作と参照実装（2026-12-15）

対象は `TASK-621`（#1628）の 2/6（#1630）。`AUDB-54`・`LIFE-30`〜`LIFE-33` は検討中のままで、充足・確定は主張しない。
参照実装（`crates/adapter-pg`）の合格は組込み先の合格に数えない。以下の仮置きはどれも決定ではなく、決める人は利用者である。
読みの二重書き（上の表）は変えない。実装は読み替え側（消費は開始、完了は復旧セッションの条件付き使用済み化）で書いた。

### 実装したもの

- 契約: 新しい trait `RecoveryFlowStore`（`crates/core/src/db_contract/recovery_flow.rs`）に `start_recovery`・`complete_recovery` の 2 操作と、入力型 `RecoveryStart`・`RecoveryCompletion`。
  既存の trait は変えない（互換を保つ追加）。既定の実装は置かない（`HOST-23`）。
  1/6 の下書きの操作名 `begin_recovery` は `start_recovery` にした。`tests/db_contract_write_ops.rs` の R2 が `begin` を含む名前を拒否するため。
- 参照実装: `PgRecoveryFlowStore`（`crates/adapter-pg/src/recovery_flow.rs`）。新しい表・DDL は足していない。
- 完了の文の順序（1 つの明示トランザクション）: 本人単位の advisory lock → H 復旧セッションの条件付き使用済み化と記録 → D 旧い passkey の全削除（失効の印）→ E 新しい passkey の登録 → C 残りの旧いコードの失効 → F 新しいコードの保存と記録（既存の再発行の文を再利用）→ G 本人のセッション・登録・系列の失効と通知の記録（既存の文を再利用）。
- 開始の文の順序: advisory lock → A コードの条件付き消費（既存の `consume_recovery_code_in`）→ B 復旧セッションの INSERT・本人の結び付け・記録。
- 拒否はコード・復旧セッションの不一致、期限切れ、スコープ違い、使用済み、別の本人を区別せず `Rejected(AlreadyConsumed)`。新しい passkey の衝突は `AlreadyRegistered` のまま返す。

### 仮置きの点（未決。決める人は利用者）

| 点 | この PR の仮置き | 1/6 の未決 |
| --- | --- | --- |
| 置き場 | 新しい trait | 1 |
| 全削除の表し方 | 失効の印。物理削除しない | 2 |
| 使用済みの印 | 復旧セッションの失効と同じ印 | 4 |
| 復旧セッションの `auth_time` | 開始の時刻 | 3 |
| 記録の種別 | 既存の `ChangeKind` だけ。新しい種別・`operation` の値は足していない | 6 |
| 通知の数え方 | 既存の失効の文を再利用 | 5 |

1/6 の未決 7（再招待の道による `LIFE-30` の読み）と 8（組込み先側の確認）は触れていない。再招待の道に依拠した実装・試験は書いていない。

### 3/6 以降への申し送り

- `list_credentials` は失効の印のある認証手段を返さない（実装済み。AUDB-54）。完了後の一覧が新しい 1 件だけであることは、公開の一覧操作で `adapter-pg` の試験が確かめた。`update_sign_count`・`rename_credential` も印のある認証手段には当たらない（実装済み）。`find_principal_by_handle` は認証手段ではなくハンドルの表から本人を引くので、印の影響を受けない。残る欠けは、ほかの読み取りが増えたときに同じ除外を入れること（6/6 で確かめる）。
- 復旧セッション自身は完了の先頭で使用済みになるため、その分の通知は出ない（5/6 で通知の数え方を確かめる）。
- 各段の後・commit 直前の失敗の注入は未実装（3/6）。文は段ごとの関数に分けてあり、注入点を差し込める。
- 同じ復旧セッションでの再試行は、この PR の試験で成功を確かめただけで、正式な試験は 4/6。
- 失効の他の操作と行の取り方の順が違う場合、`40P01` が出うる。その場合は `Retryable` で返る。

### 実行したコマンド

- `cargo test -p fandhe-auth-core --locked`（doctest を含む）: 全て成功。
- `cargo test -p fandhe-auth-adapter-pg --locked --test recovery_flow_pg -- --ignored`: 5 件成功（完了の成功・拒否の一様性と無変化・失敗時の全戻しと再試行・同時の完了がちょうど 1 件・開始の消費と発行と同時の開始）。

## 3/6 の結果: 完了の各段の後・commit 直前の失敗注入の契約テスト

対象は `TASK-621`（#1628）の 3/6（#1631）。`AUDB-54`・`LIFE-30`〜`LIFE-33` は検討中のままで、充足・確定は主張しない。
参照実装・偽の実装の合格は組込み先の合格に数えない。名前（`RecoveryFault`・`CompleteInjection`・ケースの id）はどれも仮称で、決める人は利用者である。

### 受け入れ条件の字句と読み替え（`D-2026-12-13-1` の (3)(a)・(4)(a)）

- 字句: 「コードは消費済みで新しい passkey が無い状態が 0 件」。
- 読み替え（`D-2026-12-12-13` の (3)(b)）: 「旧い passkey を消したのに新しい passkey が無い状態が 0 件」と「途中の失敗で旧い passkey と残りの復旧コードが失われた件数 0 件」。
  試験は読み替えの側を、項目名つきで独立に確かめる（有効な passkey が 1 件以上かつ事前と同数・未使用のコードが事前と同数・復旧セッションが未使用のまま・新しい passkey の行が増えない）。
  コードの消費は開始へ移ったため、完了の失敗で「消費済みで新しい passkey が無い」状態は構造上起きない。これは字句を満たしたという主張ではない。

### 注入点

完了の注入点は 7 つ: H の後・D の後・E の後・C の後（旧コード失効の直後、新コード保存の前）・F の後・G の後・commit の直前。
1/6 の設計記録の 7 点のとおり C と F を別の点にした。参照実装の再発行は失効と保存が別の文で、失効後・保存前の失敗の原子性も確かめる（AUDB-54）。

### 実装したもの

- 参照実装: `fault-injection` feature 限定の `RecoveryFault` と `PgRecoveryFlowStore::complete_recovery_interrupted`。契約の `complete_recovery` と同じ `complete_statements` を通る（文の写しは無い）。既定の build の公開面には出ない。
- 契約テスト: `crates/db-tests/src/contract/recovery_flow.rs`。`AUDB-54/complete-control`（注入なしの完了が成功し状態が変わること。注入のケースの「事前と等しい」判定が空振りしない確認で、再試行の試験ではない）と
  `AUDB-54/complete-injection`（点ごとに 20 回。試験の値で要件の値ではない）。事後の観測が事前と完全に等しいことを判定する。
- 偽の実装（`crates/db-tests/tests/recovery_flow_fake.rs`）の陰性対照: 各段を別々に確定する・使用済みの印だけ戻さない・旧い passkey の失効を戻さない・注入が効かず成功する。いずれも不合格になり、理由に項目名が出る。
- PostgreSQL（`crates/adapter-pg/tests/recovery_flow_contract_pg.rs`）: 2 ケース合格と、全ケースの後に有効な passkey が無い本人が 0 件であることの総点検。

### 対象外（兄弟の issue）

開始の注入は 6/6、同じ復旧セッションでの再試行の正式な試験は 4/6、全削除と通知の同一トランザクション・通知の数え方は 5/6、一式と同時の試験・`list_credentials` の網羅は 6/6。
変異「操作を別々のトランザクションに戻す」の対応づけは `TASK-624`。1/6 の未決 8 点は触れていない。

### 実行したコマンド

- `cargo test -p fandhe-auth-db-tests --locked --test recovery_flow_fake`: 5 件成功。
- `cargo test -p fandhe-auth-adapter-pg --locked --test recovery_flow_contract_pg -- --ignored`: 1 件成功（`executed == 2`・`failed == 0`）。

## 4/6 の結果: 復旧セッションでの再試行と、切れた後の始め直し

対象は `TASK-621`（#1628）の 4/6（#1632）。`AUDB-54`・`LIFE-30`〜`LIFE-33` は検討中のままで、充足・確定は主張しない。
参照実装・偽の実装の合格は組込み先の合格に数えない。名前（ケースの id・定数）は仮称で、決める人は利用者である。

### 受け入れ条件の字句と読み替え（`D-2026-12-13-1` の (3)(a)・(4)(a)）

| 字句 | 読み替え（`D-2026-12-12-13` の (3)(b)） | 試験 |
| --- | --- | --- |
| 失敗の後、同じ復旧コードで再試行できる | 同じ復旧セッションで完了を出し直すと成功する | `AUDB-54/complete-retry-same-session` |
| 復旧セッションが切れた後は復旧コードで始め直せる | 切れた後は、使っていない残りの復旧コードで始め直し、完了まで進める。使った 1 本は戻さない（`LIFE-24`・`LIFE-26`） | `AUDB-54/restart-after-session-expiry` |

1/6 の未決 7（再招待の道による `LIFE-30` の読み）には触れておらず、その道に依拠した試験は書いていない。

### 実装したもの

- `AUDB-54/complete-retry-same-session`: 注入点 7 つ × 5 回。開始まで済ませた後、注入つきの完了を 2 回（次の注入点を挟む）失敗させ、事前と等しいことを確かめる。
  続けて同じ復旧セッションの新しい完了の入力で完了が成功し、有効な passkey 1・未使用コードが新しい本数・復旧セッションと他セッションの有効が 0・passkey の行が 1 増え・使用済みコードが増えないことを項目名つきで確かめる。
  成功した後の同じセッションでの完了は `Rejected` で、観測が変わらない（復旧セッションは 1 回だけ）。
- `AUDB-54/restart-after-session-expiry`: 短い期限で開始 → commit 直前で失敗（事前と等しい）→ 期限より後の時刻で同じセッションの完了は `Rejected` で不変 →
  使った 1 本目のコードでの開始は `Rejected` で不変 → 残りのコードで始め直して成功（未使用が 1 減り、使用済みが 1 増える）→ 完了が成功し、期限切れで未失効だった最初のセッションも含め復旧セッションの有効が 0。
- 契約の trait・参照実装の本体は変えていない。ケース表は 2 件から 4 件になった。

### 偽の実装の陰性対照（`crates/db-tests/tests/recovery_flow_fake.rs`）

偽の実装にコード識別部・復旧セッションの期限を持たせた。既存の 4 つの誤り実装は、注入のケースに加え再試行のケースでも不合格になる
（別々の確定・注入の無視は [1][2][3]、使用済み印の保持は [1][2]、失効の保持は [1][2]）。新しい 3 つは [3] だけが不合格になる:
使用済みコードでの開始を通す（`consumed code reused`）・開始で残りのコードも使えなくする（`second start failed`）・期限を見ない（`expired session completed`）。

### 対象外（兄弟の issue）

開始の注入・同時の完了と開始・`list_credentials` の網羅は 6/6、全削除と通知の同一トランザクション・通知の数え方は 5/6、変異の対応づけは `TASK-624`。1/6 の未決 8 点は触れていない。

### 実行したコマンド

- `cargo test -p fandhe-auth-db-tests --locked --test recovery_flow_fake`: 8 件成功。
- `cargo test -p fandhe-auth-adapter-pg --locked --features fault-injection --test recovery_flow_contract_pg -- --ignored`: 1 件成功（`executed == 4`・`failed == 0`）。参照実装が期限切れで未失効の復旧セッションを完了で残す挙動は見つからなかった。

## 5/6 の結果: 全削除と失効の通知の記録が同じトランザクションで残ること

対象は `TASK-621`（#1628）の 5/6（#1633）。`AUDB-54`・`LIFE-30`〜`LIFE-33` は検討中のままで、充足・確定は主張しない。
参照実装・偽の実装の合格は組込み先の合格に数えない。ケースの id・定数・誤り実装の名前は仮称で、決める人は利用者である。

### 受け入れ条件と試験の対応

受け入れ条件「通知の記録だけが欠ける状態が 0 件である」を、`AUDB-54/credential-revocation-and-notice-same-tx` で確かめる。この段は読み替え（`D-2026-12-12-13` の (3)(b)）を使わない。

### 実装したもの

- 失効の印の数は `credential_rows - valid_credentials`、通知の数は `notices` の増分で表す。契約の trait・`RecoveryObservation`・参照実装の本体は変えていない。
- 失敗の注入（7 点 × 5 回）: 印も通知も増えないこと（`revocation_marks_changed`・`notices_changed`）と、片方だけの増加がないこと（`revocation_without_notice`・`notice_without_revocation`）。
- 注入なしの成功: 印の増分が旧い passkey の本数にちょうど等しく（`revocation_marks`）、通知が 1 件以上増え（`notices_recorded`）、有効な passkey が 1 件（`valid_credentials`）。
- 通知の個数の厳密値は固定しない（数え方は 1/6 の未決 5）。「0 件でない」までを要求し、期待は緩めも広げもしない。

### 偽の実装の陰性対照

- `DropNotice`（成功でも通知を記録しない）は、新しいケースだけが `notices_recorded` で不合格になる。
- `NoticeSurvivesRollback`（失敗しても通知だけが残る）は、新しいケースが `notice_without_revocation` で不合格になる。
- 既存の誤り実装は、失効を戻さない `KeepRevoked` が新しいケースでも `revocation_without_notice` で不合格になり、別々の確定と注入の無視は新しいケースも含めて不合格になる。ほかは従来の集合のまま。
- PostgreSQL（`crates/adapter-pg/tests/recovery_flow_contract_pg.rs`）: 5 ケース合格と、全ケースの後に宛先に結び付かない通知が 0 件であることの総点検を足した。

### 対象外（兄弟の issue）

同時の完了と開始・開始の注入・`list_credentials` の網羅・`LIFE-30`〜`LIFE-33` の対応づけは 6/6、変異の対応づけは `TASK-624`。1/6 の未決 8 点は触れていない。

### 実行したコマンド

- `cargo test -p fandhe-auth-db-tests --locked --test recovery_flow_fake`: 10 件成功。
- `cargo test -p fandhe-auth-adapter-pg --locked --features fault-injection --test recovery_flow_contract_pg -- --ignored`: 1 件成功（`executed == 5`・`failed == 0`・孤児の通知 0 件）。
