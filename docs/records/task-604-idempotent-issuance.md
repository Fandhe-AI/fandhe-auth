# TASK-604 冪等な発行（`AUDB-28`）

`TASK-604` の記録。5/6（#825）で COMMIT の前後の切断の試験を足した。6/6（#826）の変異の検知も、後でこのファイルに追記する。
設計と試験の記録で、判定・確定への変更は人が行う（`ACPT-7`）。参照実装での合格を組込み先の実装の合格に数えない。
`AUDB-28` は 2026-12-03 の置き場の予定の追記があるが、受け先の記録までは今の行の要求が有効で、それに従って試験を置く（`D-2026-12-03-20` の (4)(c)(i)）。

## 確定の範囲

- PostgreSQL（dev/postgres の 17 系・データは tmpfs）に限る。
- commit の応答の後の耐久性は含めず、`TASK-647` で扱う。
- 組込み先の DB の結果の根拠にしない。

## 5/6 の試験（`crates/adapter-pg/tests/issuance_disconnect_pg.rs`）

切断は `fandhe_auth_it_harness::fault::DbFaultProxy`（TLS は素通し）で入れる。参照実装は自動 commit の 1 文なので、次のように読み替えた。
PoC-1 の中継（`COMMIT` のメッセージを見分ける方式）は使わない。

| 試験 | 読み替え | 回数 |
| --- | --- | --- |
| `commit_then_cut_never_double_issues`（相 A） | commit 済み・応答は遅延で未着の間に接続を切る。commit は直結の別プールの行数で確かめてから切る | 100 |
| `cut_before_commit_never_double_issues`（相 B1） | 文を送る前に、確立済みの接続を切る | 100 |
| `cut_while_statement_waits_before_commit`（相 B2） | 文がロック待ちで commit できない間に client を切り、バックエンドも終わらせる | 100 |

各試行の判定: 1 回目が成功でない（相 A は `Unknown`）、再試行の前の照会が相 A は `true`・B は `false`、直結の再試行が相 A は `AlreadyIssued`・B は `Issued`、
要求 ID ごとの行数が最後に 1（二重の発行 0 件）、成功を返したのに行が無い件数 0。時間切れ・commit 済みの観測の失敗は不合格に数える（`AUDB-6`）。
遅延・待ち・回数は試験の条件で要件の値ではない（`THRT-29`）。相 A は文の準備の往復を先に済ませてから遅延を入れる（準備の応答が遅れると文が送られず commit に届かないため）。

## 実行の結果（事実。合否の判定ではない）

- 実行: 2026-12-14、`cargo test -p fandhe-auth-adapter-pg --locked --test issuance_disconnect_pg -- --ignored`、3 passed、終了コード 0。
- 相 A: 1 回目が `Unknown` 100・成功 0・`Unknown` 以外 0・commit の未観測 0・照会と再試行の不一致 0・行数が 1 でない 0。
- 相 B1: `Unknown` 100・`Retryable` 0・成功 0・不一致 0。
- 相 B2: `Unknown` 100・`Retryable` 0・成功 0・不一致 0。

## 残り

- 変異 M15-1（一意制約と再試行の前の照会を外し、切断の後に同じ発行を再実行する）の検知は 6/6（#826）。
  この試験は、M15-1 を当てると相 A の「再試行が `AlreadyIssued`」と「行数が 1」で落ちる形にしてある（6/6 で確かめる。未検証）。

## 6/6 の変異の検知（#826）

変異 M15-1（`ADB-15`・`AUDB-28`。定義は spec の `02-poc-plan.md` の行、PoC の実装は `03-poc/auth-db-contract` の `IssuanceStore for PgStore`）を 2 層で検知させた。
変異は `tests/` の中だけに置き、feature・環境変数では有効にならない（`DPOL-31`）。

| 層 | 置き場 | 表すもの |
| --- | --- | --- |
| 模擬 | `crates/db-tests/tests/mutation/issuance_m15_1.rs` | 要求 ID の一意を守らない部分だけ。契約ケースの `ADB-15/issue`・`ADB-15/lookup` が落ちる |
| PG | `crates/adapter-pg/tests/issuance_disconnect_pg.rs` の `m15_1_is_detected_by_commit_then_cut` | 一意制約を外した表と、切断の後に照会なしで直結から同じ発行を再実行する包み（最大 3 回） |

相 A の本体は対照と変異で共用する関数に切り出した。対照の 3 試験の assert と回数（100）は変えていない（`AUDB-6`）。
相 B1・B2 には変異を当てていない。相 A が PoC で落ちた主な項目（行数・成否不明の扱い）に当たり、受け入れ条件は検知 1 つで足りるため。

### 実行の結果（事実。合否の判定ではない）

- 実行: 2026-12-14、`cargo test -p fandhe-auth-db-tests --locked --test mutation --test issuance_fake`、`issuance_m15_1` の 3 件を含め全て passed、終了コード 0。
- 実行: 2026-12-14、`cargo test -p fandhe-auth-adapter-pg --locked --test issuance_disconnect_pg -- --ignored`、4 passed、終了コード 0。
- 変異の相 A（100 回）: 1 回目が成功 100・行数が 1 でない 100・再試行が `AlreadyIssued` でない 100・時間切れ 0・commit の未観測 0・成功を返したのに行が無い 0。
- 対照の相 A は上の 5/6 の結果のまま（`Unknown` 100・ほかは 0）。
- 5/6 が見込みとして未検証としていた「相 A で落ちる」は実測で確かめた。PoC の形の包みでは、1 回目の成功の項目も落ちた。

### 注

- 参照実装での検知で、組込み先の実装の合格にも `AUDB-28` の確定にも数えない（`ACPT-7`）。
- 変異の全数の常設は `TASK-627`、公開の提供形は `TASK-718` の範囲。
