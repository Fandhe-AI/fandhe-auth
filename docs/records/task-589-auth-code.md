# TASK-589 認可コードの一度だけの消費の記録

`TASK-589`（`AUDB-10`・`AUDB-11`・`ADB-3`）の記録。判定と「確定」への変更は人が行う（ACPT-7）。
参照実装・模擬での合格を、組込み先の実装の合格にも、`AUDB-10`・`AUDB-11` の確定の範囲の拡大にも数えない。

## 確定の範囲（この記録が言えること）

- PostgreSQL の参照実装（`crates/adapter-pg`。仮称・試験専用）と、`crates/db-tests` の試験専用の模擬に限る。
- 変異 M3-1〜M3-3 の検知は模擬だけで確かめた。PG での検知と全数の常設は `TASK-627`。

## 契約が持つもの

`crates/core/src/db_contract/auth_code.rs` の `AuthCodeStore`（名前・形は仮称）。

- 発行は 1 つの原子的な操作で、同じハッシュは上書きしない。
- 交換の成功は、未消費・`now_ms < expires_at_ms`・同じ文の中でセッションが有効、の 3 条件がそろうときだけ（`AUDB-11`）。
- 消費済みのコードの再提示は `AlreadyConsumed` で拒否し、同じ操作で最初の発行物（refresh と `jti`）を失効させる（`AUDB-10`）。
- 時刻は渡された値だけで判定し、`now == expires` は期限切れ（`AUDB-16`）。
- 付与は不透明な ID（`AuthCodeGrantId`）だけで持つ。

## 境界（Provider の側）

- 認可コードの発行条件（クライアント・scope・PKCE・redirect などの付与の中身）と有効期間の値は Provider の側にある（`AUDB-10` の末尾が `api-oidc-provider.md` の行を指す）。値・本文はここに写さない。
  - 期限切れの拒否は `OPRV-35`、有効期間の値は `OPRV-36`（検討中。決まったものとして扱わない）。
- この契約は有効期間を値（`expires_at_ms`）として受け取り、`now_ms` と比べるだけで、長さを決めない。
- `OPRV-31`（再使用の判定と系列の失効）の本体の部分は、再提示の扱いが受ける。
- `OPRV-32`（検証に失敗しても消費する）は、今の `exchange_auth_code` が検証の入力を持たないので受けていない。残りに書く。
- Provider の crate の名前と `LIB-15` の判定は未決。この記録は Provider の側を行の ID で引く。

## 試験の置き場

| 層 | 置き場 | 確かめること | 対象 |
| --- | --- | --- | --- |
| core | `crates/core/tests/db_contract_auth_code.rs` | 型・モデル（空の値の拒否・Debug に値を出さない） | `AUDB-10`・`AUDB-11` |
| 契約の表 | `crates/db-tests/src/contract/auth_code.rs` | 同時交換（64 並列を 100 回）・再提示の失効・失効後の交換・書き込みの直前の失効 | `ADB-3` |
| 模擬 | `crates/db-tests/tests/auth_code_concurrent.rs`・`auth_code_session_validity.rs` | 正しい実装は通り、壊れた実装は落ちる | `AUDB-10`・`AUDB-11` |
| 変異 | `crates/db-tests/tests/mutation/auth_code_m3.rs` | M3-1〜M3-3 の検知 | `ADB-3` |
| PG | `crates/adapter-pg/tests/auth_code_pg.rs`・`auth_code_contract_pg.rs` | 契約の表を参照実装に流す（Docker が要る） | `ADB-3` |

- M3-3（前の読みを持ち越す形）は、書き込みの直前で止めるケースだけが検知し、止めないと検知できない（`m3_3_is_detected_only_by_the_paused_case`・`m3_3_is_not_detected_without_the_pause`）。

## 実行の結果（事実。合否の判定ではない）

実行日 2026-12-15、`main` の `cfbde6b6` の上。

- `cargo test -p fandhe-auth-core --locked --test db_contract_auth_code`: 6 passed、終了コード 0。
- `cargo test -p fandhe-auth-db-tests --locked --test auth_code_concurrent --test auth_code_session_validity`: 3 passed と 3 passed、終了コード 0。
- `cargo test -p fandhe-auth-db-tests --locked --test mutation auth_code`: 8 passed、終了コード 0。
- `cargo test -p fandhe-auth-adapter-pg --locked --test auth_code_pg --test auth_code_contract_pg -- --ignored`（Docker）: 2 passed と 2 passed、終了コード 0。
- `make api-diff` は実行していない。

## 残り（未決。決める人は利用者）

- `exchange_auth_code` の未決 4 項目: セッション無効を `Expired`・未知の値を `AlreadyConsumed` とする仮置き、期限の後・セッション無効の後の再提示でも失効させるか、`HOST-11` の同じ単位の記録の対象にするか、`IssuedTokenSet` の形と `TASK-594` との共有。
- 仮称の名前（`AuthCodeIssuedReadBack`・`IssuedCounts`・`AuthCodePausedExchange`・`ExchangePause`・変異の枠の列挙子・M3-1 への `DropsUnconsumedCondition` の流用）。
- 同時交換で負けた側の再提示が勝った側の発行物を失効させることの扱い（人の確認待ち。合否には使っていない）。
- 系列（`TASK-594`）との結び付け。
- PG の M3 と全数の CI は `TASK-627`。
- `OPRV-32` の失敗でも消費する扱い。

2026-12-27 追記（#7906）: 上の「系列（`TASK-594`）との結び付け」と `IssuedTokenSet` の形は `D-2026-12-25-4` に基づいて実装した（`task-594-rotation.md` の 2026-12-27 の追記）。上の文は書き換えない。
