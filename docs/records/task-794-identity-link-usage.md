# TASK-794 6/6 連結・解除の使い方と全体の確認（#5603）

`docs/records/` の 接頭辞 `task-794-` を付けた `identity-link-store.md`（`TASK-794` の記録）の `## 6/6` の本文。置き場の 30 KB の予算（`.claude/rules/context-budget.md`）のため主題で分けた。
名前・id は全て仮称〔提案〕。spec の本文は写さず ID で引く。`docs/spec` の原文は、この段では再確認していない。

## 1. 段ごとの対応

| 段 | Issue | PR | 内容 |
| --- | --- | --- | --- |
| 1/6 | #5598 | #7158 | 契約の形の整理 |
| 2/6 | #5599 | #7163 | 連結の保存の契約の trait |
| 3/6 | #5600 | #7273 | トランザクション境界の契約 |
| 4/6 | #5601 | #7281 | メモリ実装（解除を含む） |
| 5/6 | #5602 | #7292 | 契約テストと変異 |
| 6/6 | #5603 | この段 | 使い方と全体の確認 |

## 2. 使い方（`TASK-794` の増分だけ）

連結・引き当て・一覧の基本は `TASK-751` の記録（`docs/records/` の 接頭辞 `task-751-` を付けた `external-identity.md`）の 8/8 と `TASK-757` の記録（同 接頭辞 `task-757-` を付けた `linked-identities.md`）の 6/6 に委ねる。
コード例は書かない。compile される rustdoc の例（`crates/core/src/db_contract.rs` 周辺の `IdentityLinkStore`・`IdentityUnlinkOutcome` の doc）を読む。

### 2.1 公開の型と操作

- 解除 `unlink_external_identity`、入力 `ExternalIdentityUnlink`、結果 `IdentityUnlinkOutcome`（`Unlinked`・`NotLinked`・`Unsupported`。`non_exhaustive`）、拒否 `Rejection::LastLoginMethod`。
- 既定の実装は `Ok(Unsupported)` で、何も解除していない。呼び出し側は「解除済み」とも「連結が無い」とも読まない（`HOST-23`）。
- 既定の実装の形と、必須にするかは `D-2026-12-20-1` の (3)(a)(b)・(5)(a)。必須にするかは未決。

### 2.2 保存の実装を足すときに守ること

正は `IdentityLinkStore` の doc の「トランザクション境界」の節。

- 本人の行の固定、判定材料の読み取り、行の変更、記録（`ChangeKind::Link`・`Unlink`）を 1 つの単位に入れる。途中の状態は見えない（`AUDB-74`・`IDLK-7`・`HOST-11`・`HOST-12`）。
- 読んでから別の文で書かない（`AUDB-2`・`AUDB-15`）。
- 拒否・`Retryable` の `Err` では確定した変更が無い。`Unknown` は成否不明で、成功と読まない（`AUDB-28`）。
- 解除は本人と鍵の完全一致のときだけ行う。別の本人の鍵は `NotLinked`（`THRT-25`）。
- 残る認証手段（失効していない passkey と、有効と確認済みの接続）が 0 になる解除は `LastLoginMethod` で拒否し、行も記録も変えない（`IDLK-8`）。確かめられない接続は数えない。
- 無効な本人への連結は `AlreadyLinked` に寄せる（3/6 の Claude の案。人の確認待ち）。
- 同時の操作は、直列に実行した結果と一致する（`IDLK-20`）。
- 誤りに DB の中身を載せない（`AUDB-5`・`LIB-3`）。

### 2.3 契約テストの流し方

- `fandhe_auth_db_tests::contract::identity_link` の表を `runner::run_cases` で自分の実装に流す。例は `crates/db-tests/tests/identity_link_memory/contract.rs`。
- 表と件数（上の例の `assert_eq!` から）: `cases` 7・`summary::summary_cases` 3・`boundary::boundary_cases` 2・`unlink::unlink_cases` 12・`boundary::unlink_boundary_cases` 2。
- 実装側が用意する試験専用の trait（契約の操作ではなく、既定の実装を持たない）: 境界の表は `IdentityLinkInterrupted`・`IdentityLinkReadBack`、解除の表は `IdentityLinkConditionSeed`・`IdentityLinkReadBack`。注入点は `LINK_POINTS`・`UNLINK_POINTS`。
- `grant_suite` には結線していない。0 件の表を合格にしない（`AUDB-6`）。提供形は `TASK-718`。

### 2.4 メモリ実装と変異

- `MemoryIdentityLinkStore` は試験専用（`crates/db-tests/tests/identity_link_memory/`）。実 DB の実装と原子性は組込み先が持つ。
- `join_all` の同時は実質逐次。実スレッドの同時は `identity_link_memory/unlink.rs`・`main.rs` が持つ。
- 変異は `crates/db-tests/tests/mutation/` の `identity_link_m74.rs`・`identity_link_unlink_m74.rs`・`identity_link_idlk18.rs`。

### 2.5 変えるとき

- 列挙子・ケースを足すなら、網羅の `match`・表・変異・`STATE_FIELDS`・走査の許可リストを同じ PR で合わせる。期待は緩めない（`AUDB-6`）。
- 公開 API の変更は、破壊的変更の印の要否を `.claude/rules/conventional-commits.md` で確かめる。

## 3. 結果（新規に実行）

基準: base `3b7f84f9`、`cargo 1.100.0`・`rustc 1.100.0`。出力は件数と終了コードだけを載せる。
`--doc` と名前の絞り込みは該当 0 件でも終了コード 0 になるため、件数が 0 でないことを確かめた。

| コマンド | 終了コード | passed | failed | ignored | 警告 |
| --- | --- | --- | --- | --- | --- |
| `cargo test -p fandhe-auth-core --locked --test db_contract_identity_link` | 0 | 9 | 0 | 0 | 0 |
| 同 `--test identity_link_no_email_scan` | 0 | 3 | 0 | 0 | 0 |
| 同 `--test identity_link_stored_items_scan` | 0 | 4 | 0 | 0 | 0 |
| 同 `--doc identity_link` | 0 | 10 と 7（出力の 2 行） | 0 | 0 | 0 |
| `cargo test -p fandhe-auth-db-tests --locked --test identity_link_memory` | 0 | 55 | 0 | 0 | 0 |
| 同 `--test mutation identity_link` | 0 | 26 | 0 | 0 | 0 |
| `make build` | 0 | - | - | - | 0 |
| `make test`（`cargo test --workspace --locked`） | 0 | 4315（各 `test result` 行の合計） | 0 | 200 | 0 |
| `make lint` | 0 | - | - | - | 0 |
| `make check` | 0 | - | - | - | 0 |
| `make secret-scan` | 0 | - | - | - | 0 |

全て〔モック〕・メモリ実装・走査の結果で、`AUDB-74`・`IDLK-7`・`IDLK-8`・`IDLK-20` を満たしたことを意味しない（`ACPT-7`・`CG-2`）。

## 4. 受け入れ条件との対応

- 使い方の文書: 2 章。
- `cargo test` が通る: 3 章の `make test` と個別の行。
- 結果の記録: 3 章。

## 5. 限界と残り（この段では実装も起票もしない。追跡先だけ書く）

- 行の内部 ID の再利用禁止（`D-2026-12-12-16`・`ORST-4`）: 未実装。操作は `TASK-752`。1/6 の 6 章 2〜4 は人の判断待ち。
- 復元の後の再適用での解除のやり直しと、未適用の記録がある本人の拒否（`D-2026-12-12-17`）: 契約に操作も台帳も無い。受け先は `TASK-752`・`TASK-560`。
- `IDLK-20`: (2) 解除と passkey の最後の削除の同時は `TASK-753`。(3)(4) の同時の形は未確認。接続の無効化の後の新規の連結の拒否（`IDLK-10`）は契約の doc に無い。
- 解除でのセッションの失効（`Q-2026-10-30-11`・`IDLK-9`）は未決。
- 状態の欄の `TODO(TASK-794)` 1 件（`crates/core/src/db_contract/identity_link.rs`）は、親 #5597 を閉じると追跡先を失う。付け替えの要否は人の判断（`TASK-730` 8/8 と同じ扱い）。
- 3/6・4/6 の Claude の案（拒否の種類・判定材料の渡し方・接続の有効の既定・`STATE_FIELDS`）は人の確認待ち。
- 実 DB の原子性・複数プロセスの同時は組込み先。人のセキュリティレビューは `TASK-83`。
- この Issue を閉じても上は解消しない。追跡は親 #5597。この文書は規則 1 の確認の記録ではない。

## 6. 判定（人が記入する。AI は埋めない）

- 使い方の文書の扱い: 未記入
- 結果の扱い: 未記入
- 残り（`TODO` 1 件を含む）の扱い: 未記入
- 親 #5597 の成果物が spec とそろっているか: 未記入
