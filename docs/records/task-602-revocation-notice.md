# TASK-602 失効の確定と通知の記録の原子性

`TASK-602`（`AUDB-62`・`ADB-13`）の記録。4/6（#803）で変異 M13-1 を足した。対応表（#804）と結果の記録（#805）も、後でこのファイルに追記する。
名前・型はすべて仮称で人の確認待ち。判定と「確定」への変更は人が行う（`ACPT-7`）。

## 4/6（#803）変異 M13-1

- 定義: 失効の確定を commit した後に、outbox への通知の記録を別のトランザクションで書く実装（`02-poc-plan.md` の ADB-13 の行・`05-tasks.md` の `TASK-602`・`AUDB-62`）。
- 置き場: `crates/db-tests/tests/mutation/revocation_notice_m13_1.rs`。本物のケース表 `notice_cases()` を流す。

| 層 | 置き場 | 表すもの | 不合格になるケース |
| --- | --- | --- | --- |
| 模擬の保存（対照） | 同ファイル | 失効・記録・通知を 1 つのトランザクションで書く | なし（2 件とも合格） |
| 模擬の保存（M13-1） | 同ファイル | 失効と記録を commit した後、別のトランザクションで通知を書く | `ADB-13/injection` |

- 通知の記録の後・commit の直前の注入で、失効と記録だけが残り通知が 0 件になる。理由は固定の文言 `revoked without notice` と件数だけで、ID・セッション値を出さない（SECR-23〜27）。
- 正常系 `ADB-13/normal` は変異でも合格する。検知には注入のケースが要る（試験 `normal_case_alone_does_not_detect_m13_1`）。
- 変異は `tests/` の中だけに置き、feature・環境変数・`src/` の切り替えを足していない（DPOL-30〜32）。既存のケースの assert と回数は変えていない（AUDB-6）。
- 偽の実装 `revocation_notice_fake.rs` の陰性対照（止めても書いた分を戻さない）は M13-1 より広く壊れているため、M13-1 として扱わない。

## 境界

- 失効から通知までの送信・再送は `RVPG-1`〜`RVPG-6`・`RVPG-28`〜`RVPG-37`（`revocation-propagation.md`）が持つ。この変異と `notice_cases()` は送信・再送を見ない。ID だけで引き、本文は写さない。対応表は #804。
- 配送・再送の実行は組込み先の担当。
- 系列（refresh・アクセストークンの `jti`）の失効は契約の操作が無く、満たしていない。
- PG 参照実装に当てる M13-1 の検知は `TASK-627`（PG の変異の全数）に残す。模擬での検知は `AUDB-62` の確定にも組込み先の合格にも数えない。

## 実行の結果（事実。合否の判定ではない）

実行日 2026-12-15。
- `cargo test -p fandhe-auth-db-tests --locked --test mutation`: `100 passed; 0 failed`（終了コード 0。M13-1 の 7 件を含む）。
- `make lint`・`make check`: 終了コード 0。`make test`: 終了コード 0（合計 2475 passed、0 failed）。
- `cargo build -p fandhe-auth-adapter-pg --features fault-injection --tests`: 成功。
- 未実行: PG の `#[ignore]` 試験（Docker）・`make api-diff`。

## 残り

- #804: `RVPG` との対応表。
- #805: 結果の記録、`OutboxNoticeSeed` の置き換え、空の `cases()` の扱い。
