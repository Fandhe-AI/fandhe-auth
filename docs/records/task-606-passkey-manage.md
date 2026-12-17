# TASK-606 passkey の一覧・カウンタ・ハンドル引き当て・命名の記録

`TASK-606`（`AUDB-45`）の記録。判定と「確定」への変更は人が行う（ACPT-7）。
参照実装・模擬での合格を、組込み先の実装の合格にも、`AUDB-45` の確定の範囲の拡大にも数えない。

## 確定の範囲（この記録が言えること）

- PostgreSQL の参照実装（`crates/adapter-pg`。仮称・試験専用）と、`crates/db-tests` の試験専用の模擬・偽の実装に限る。
- 応答の署名の検証は契約の外で、公開鍵の保存・取得の操作も契約に無い。

## 契約が持つもの

`crates/core/src/db_contract/credential.rs` の `CredentialStore`（名前・形は仮称）の次の 4 操作。

- `list_credentials`: 本人ごとの一覧。未知の本人は空。
- `update_sign_count`: 条件付きの 1 文で更新し、保存値は減らない。
- `find_principal_by_handle`: 読み取りだけ。複数に一致したら `None`（`THRT-25`）。
- `rename_credential`: 本人と ID が一致したときだけ。
- どの操作も WebAuthn の state を読まず、消費しない（`AUDB-9`）。
- 拒否の種別（`Reused`・`AlreadyConsumed`）は仮置き。

## 境界

### `PKEY-30`（handle なしログイン）

- 契約に、credential ID や `userHandle` から本人を引く操作は無い。`find_principal_by_handle` はハンドルを入力する経路（`PKEY-1`）のための引き当てである。
- handle なしログインの登録・引き当て・`userHandle` の照合は、この契約の範囲の外。`PKEY-30`・`PKEY-45`〜`PKEY-47` が持ち、`TASK-33`・`TASK-204` が扱う。
- 契約に引き当ての操作を足すかは `TASK-204` の側の事柄（未決。決める人は利用者）。

### `PKEY-31`（署名カウンタ）

- この契約が持つのは、減らない条件付きの更新だけ。
- 後退の判定と拒否、`AuthEvent::CounterRegression` を出すこと、印と通知の連結は `PKEY-31` と `TASK-205` が持つ。本人への通知の配送・再送・表示は組込み先の担当。
- `update_sign_count` の `Reused` は、未知の ID・他の本人・進まない値を区別しない（`THRT-25`）。後退の判定の材料として読まない。
- 0 と 0 を `Ok(())` とするのは仮置き。`PKEY-31` の「常に 0 の authenticator の誤検知 0 件」と矛盾しない形と読むのは Claude の読みで、判定ではない。
- 自動で使えなくする経路は置いていない。
- 実機での検証は `TASK-78`（セキュリティキーが要る）。
- 置き場は予定（`D-2026-12-03-20`）で、規則 1 の記録までは今の行が有効。

## 試験の置き場

| 層 | 置き場 |
| --- | --- |
| core | `crates/core/tests/db_contract_credential.rs`・`db_contract_credential_manage.rs` |
| 契約の表 | `crates/db-tests/src/contract/credential/lifecycle.rs`・`counter_race.rs`、`crates/db-tests/tests/contract_domains.rs` |
| 偽の実装・模擬 | `crates/db-tests/tests/credential_lifecycle_fake.rs`・`credential_concurrent.rs` |
| 変異 | `crates/db-tests/tests/mutation/credential_counter_race.rs`・`credential_m1_1.rs` |
| PG（Docker が要る） | `crates/adapter-pg/tests/credential_manage_pg.rs`・`credential_lifecycle_pg.rs` |

## 実行の結果（事実。合否の判定ではない）

実行日 2026-12-15、`main` の `c259f226` の上。

- `cargo test -p fandhe-auth-core --locked --test db_contract_credential --test db_contract_credential_manage`: 3 passed と 6 passed、failed 0。
- `cargo test -p fandhe-auth-db-tests --locked --test credential_lifecycle_fake --test credential_concurrent --test contract_domains`: 6 passed、4 passed、20 passed、failed 0。
- `cargo test -p fandhe-auth-db-tests --locked --test mutation credential`: 14 passed、failed 0。
- `cargo test -p fandhe-auth-adapter-pg --locked --test credential_manage_pg --test credential_lifecycle_pg -- --ignored`（Docker）: 3 passed と 2 passed、failed 0。
- `make api-diff` は実行していない。

## 残り（未決。決める人は利用者）

- 拒否の種別の仮置き（`update_sign_count` の `Reused`・`rename_credential` の `AlreadyConsumed`）。
- 0 と 0 の扱い（`PKEY-31`・`TASK-205`）。
- ハンドルの大文字小文字・Unicode 正規化の同一視の規則。
- ハンドルを書き込む契約の操作（`TASK-620`）。
- 一覧の件数の上限とページ送り。
- 名前を消す操作。
- `rename_credential` を `HOST-11` の同じ単位の記録の対象にするか。
- 失効後の一覧からの除外とカウンタの更新の拒否（`TASK-201`・`TASK-614`）。
- handle なしログインの引き当ての操作（`TASK-204`）。
- 実機のカウンタ（`TASK-78`）。
- 仮称の名前（型・操作・準備用の trait）。
