# TASK-593 一度だけの消費・期限・型の往復の変異の記録

`TASK-593`（`AUDB-15`・`AUDB-16`・`AUDB-36`）の記録。判定と「確定」への変更は人が行う（ACPT-7）。
参照実装・模擬での検知を、組込み先の実装の合格・`AUDB-36` の確定に数えない。

## 確定の範囲

- PostgreSQL（`dev/postgres` の 17 系）と、`crates/db-tests` の模擬に限る。

## 変異の検知

| 変異 | 層 | 置き場 | 不合格になるケース |
| --- | --- | --- | --- |
| M7-1 | 模擬 | `crates/db-tests/tests/mutation/consume_once_m7_1.rs` | 3/8 の置き場のとおり |
| M8-1 | 模擬 | `crates/db-tests/tests/mutation/expiry_m8_1.rs` | `ADB-8/state` |
| M8-1 | PG | `crates/adapter-pg/tests/expiry_boundary_pg.rs` | `ADB-8/state` |
| M21-2 | 模擬 | `crates/db-tests/tests/mutation/type_roundtrip_m21_2.rs` | `ADB-21/millis` |
| M21-2 | PG | `crates/adapter-pg/tests/type_roundtrip_pg.rs`（`m21_2_is_detected`） | `ADB-21/millis` |

- M21-2 はミリ秒の整数の書き込みを `(t / 1000) * 1000` に丸める形。uuid・bytea・text の 3 ケースは合格のままで、不一致の件数は秒の倍数でない値の件数と等しい。
- 型の往復のケース表は `type_roundtrip::cases`（4 件。`RoundTripKind::ALL` の順）。一式の通しは `contract_cases_pass_on_reference`。
- 変異は `tests/` の中の非公開の型だけで、feature・環境変数・`src/` の切り替えを足していない（DPOL-30〜32）。
- 実測なし・対照の不合格・不完全な実行は検知に数えない（AUDB-6）。結果は件数だけで、値を出さない（SECR-23〜27）。

## 境界

- M8-1 を state 以外の契約へ当てること・全数の検知の常設は `TASK-627`。
- 型の往復の試験の置き場は組込み先へ移る予定で、受け先の確認は人が記録する（`AUDB-36` の 2026-12-03 追記・規則 1）。
- 公開の提供形は `TASK-718`。`cases`・`CASE_SEED` などの名前は仮称。

## 実行の結果（事実。合否の判定ではない）

- 2026-12-15: `cargo test -p fandhe-auth-db-tests --locked --test mutation --test type_roundtrip_frame` は 148 件と 6 件が通った（失敗 0）。
- 2026-12-15: `cargo test -p fandhe-auth-adapter-pg --locked --test type_roundtrip_pg -- --ignored` は 4 件が通った（失敗 0。Docker の PostgreSQL 17 系）。
