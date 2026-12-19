# TASK-758 登録状態の契約の記録

`TASK-758`（親 Issue #5560）の記録の置き場。対象のビヘイビアは `IDLK-21`・`IDLK-25`（と `AUDB-79`）。
この文書は判断の材料の記述であり、判定・値の決定・「確定」への変更は人が行う（`ACPT-7`）。
`IDLK-21`・`IDLK-25`・`AUDB-79` のステータスは検討中のまま変えない。spec の本文は転記せず、ID で引く。
本番コード・公開 API・依存は変えない。「書き手の読み」と書いた箇所は決定ではなく、人が確かめる。

- 基準: base は `827dd0b6`、`docs/spec` の pin は `6a17f40`。この環境では submodule を取得しておらず、spec の原文は再確認していない（各段の記録の版に従う）。

## 6/6（#5566）

### 1. 段ごとの対応

| 段 | Issue | PR | 置き場 | 主な試験 |
| --- | --- | --- | --- | --- |
| 1/6 | #5561 | #7114 | `crates/core/src/db_contract/enrollment.rs` | `crates/core/tests/db_contract_enrollment.rs`・doc 試験 |
| 2/6 | #5562 | #7119 | `crates/adapter-pg/src/enrollment.rs`・`credential.rs` の `INSERT` | `crates/adapter-pg/tests/enrollment_pg.rs`（Docker） |
| 3/6 | #5563 | #7127 | 試験だけ（契約の doc を 1 行修正） | `crates/core/tests/db_contract_enrollment_no_revert.rs`・`crates/adapter-pg/tests/enrollment_no_revert_scan.rs`・`enrollment_monotonic_pg.rs`（Docker） |
| 4/6 | #5564 | #7140 | `crates/core/src/first_enrollment.rs` | `crates/core/src/first_enrollment/tests.rs` |
| 5/6 | #5565 | #7146 | `crates/db-tests/src/contract/enrollment.rs` | `crates/db-tests/tests/enrollment_memory/`・`tests/mutation/enrollment_idlk21.rs`・`crates/adapter-pg/tests/enrollment_contract_pg.rs`（Docker） |
| 6/6 | #5566 | この PR | この記録 | なし（記述と実行の記録） |

### 2. 使い方

名前は全て仮称で、人が確かめる。新しいコード片は書かず、compile される rustdoc の例（`CredentialEnrollment` と `EnrollmentStore` の doc）を読む。

- 使う型: `fandhe_auth_core::db_contract::{CredentialEnrollment, EnrollmentStore}`。状態は `NotEnrolled`・`Enrolled` の 2 つで閉じる。`Default` と真偽値からの変換は無い（doc の `compile_fail` で確認）。
- 読む側の義務: `credential_enrollment` は読み取りだけで、未知の本人は `Ok(None)`。`None` と `Err` を `NotEnrolled` と読まない（fail-closed。`AUDB-28`）。passkey の件数で代用しない（`IDLK-25`）。
- 保存を実装する側の義務:
  - 単独の書き込みの口は契約に無い。credential を保存する全ての操作が、同じ原子的な単位で、未登録のときだけの条件付き更新を行う（`AUDB-79`・`IDLK-21`）。
  - 今の契約で該当する操作は `register_credential`・`redeem_invitation`・`redeem_reinvitation`・`complete_recovery`。許可の消費は `TASK-759` で加わる。
  - 保存に失敗したら状態も変えない。登録済みから戻す操作を作らない。
  - 誤りに DB のコード・問い合わせ文を載せない（`AUDB-5`）。
- 参照実装の読み方: `adapter-pg` の `credential::INSERT` は保存と更新を 1 文にしている。`adapter-pg` は試験専用で本番の DB 実装ではない。`seed_not_enrolled` は試験の準備専用で、契約の操作ではない。
- 契約テストの流し方: `fandhe_auth_db_tests::contract::enrollment::cases()`（4 件）を `runner::run_cases` に渡す。必要な trait は `EnrollmentStore + CredentialStore + RevocationStore + EnrollmentSeed`。例は `crates/db-tests/tests/enrollment_memory/contract.rs`。`grant_suite` には結線していない。0 件の表を合格にしない（`AUDB-6`）。
- 最初の登録のモードの規則: `first_enrollment` は crate 内（非公開）で、組込み先が呼ぶ口ではない。`require_not_enrolled` は入口の事前確認で、読んだ後の競合は防げない。確定の判定は許可の消費の原子的な操作が行う（`TASK-759`）。結線は `TASK-782`。印は有効な許可の存在を意味しない（`IDLK-22`）。
- 変えるとき: 正当な書き込みを足すときは、2 つの走査（`db_contract_enrollment_no_revert`・`enrollment_no_revert_scan`）の列挙を意図して更新し、規則は緩めない（`AUDB-6`）。公開 API の変更は、破壊的変更の印の要否を `.claude/rules/conventional-commits.md` で確かめる。

### 3. 結果（2026-12-19 に新規に実行）

cargo 1.100.0・rustc 1.100.0。出力の全文は載せない。

| コマンド | 終了コード | 要点 |
| --- | --- | --- |
| `cargo test -p fandhe-auth-core --locked --test db_contract_enrollment` | 0 | 4 passed、0 failed |
| `cargo test -p fandhe-auth-core --locked --test db_contract_enrollment_no_revert` | 0 | 3 passed、0 failed |
| `cargo test -p fandhe-auth-core --locked --lib enrollment` | 0 | 8 passed、0 failed |
| `cargo test -p fandhe-auth-core --locked --doc enrollment` | 0 | 2 passed と 2 passed（2 つの doc 試験の実行）、0 failed |
| `cargo test -p fandhe-auth-db-tests --locked --test enrollment_memory` | 0 | 3 passed、0 failed |
| `cargo test -p fandhe-auth-db-tests --locked --test mutation enrollment_idlk21` | 0 | 8 passed、0 failed（0 件ではない） |
| `cargo test -p fandhe-auth-adapter-pg --locked --lib enrollment` | 0 | 3 passed、0 failed |
| `cargo test -p fandhe-auth-adapter-pg --locked --test enrollment_no_revert_scan` | 0 | 3 passed、0 failed |
| `cargo test -p fandhe-auth-adapter-pg --locked --test enrollment_pg --test enrollment_monotonic_pg --test enrollment_contract_pg -- --ignored`（Docker） | 0 | 1・3・4 passed、0 failed |
| `make build` | 0 | 警告・誤り 0 |
| `make test` | 0 | 296 件の結果行で合計 3650 passed、0 failed、195 ignored |
| `make lint` | 0 | 警告・誤り 0 |
| `make check` | 0 | editorconfig・shellcheck・各走査とも違反 0（検査不能なし） |

全て〔モック〕・メモリ実装・参照実装・走査の結果で、`IDLK-21`・`IDLK-25`・`AUDB-79` を満たしたことを意味しない（`ACPT-7`・`CG-2`）。組込み先の実装での合格でもない。

### 4. 受け入れ条件との対応

- 使い方の文書がある: 上の「使い方」。
- `cargo test` が通る: `make test` の行（`cargo test --workspace --locked`）。
- 結果の出力を記録している: 上の「結果」の表。

### 5. 限界・残り

| 残り | 追跡先 |
| --- | --- |
| 再招待・復旧コードの経路で更新しない変異と契約ケース | `TASK-796`（#5609） |
| 許可の発行・消費と、その中での登録状態の更新 | `TASK-759`（#5567。消費は #5573） |
| `start_first`／`finish_first` との結線 | `TASK-782`（#5578） |
| 外部ログイン・JIT で作った本人の作成直後の状態 | `IDLK-12`・`IDLK-13` |
| `IDLK-25` の操作の通し（行が定める回数） | 上の `TASK-759`・`TASK-782` の後。この段では未実行 |
| 拒否の理由の監査ラベルと公開の範囲（未決。決める人は利用者） | #6236 |
| メモリ実装の置き場・変異の公開の形 | `TASK-716`・`TASK-718` |
| 人のセキュリティレビュー | `TASK-83` |

- 〔モック〕・メモリ実装・参照実装・走査の合格は、組込み先の合格にも `IDLK-21`・`IDLK-25`・`AUDB-79` の充足・確定にも数えない。
- 走査は文字列の照合で、マクロ生成は見えない。
- 失効済みの行も数える変異は、失効を印で表す実装では見えない。
- この Issue が閉じても上の残りは解消しない。追跡は親 #5560。
- 人が決めること: 仮称の名前、spec の pin の扱い。

### 6. 判定

- 使い方の文書の扱い: 未記入。
- 結果の扱い: 未記入。
- 親 #5560 の成果物が spec とそろっているか: 未記入。

記入は人が行う。

### 7. 参照

- `05-tasks.md`: `TASK-758`
- `04-behavior/`: `IDLK-21`・`IDLK-25`・`AUDB-79`
