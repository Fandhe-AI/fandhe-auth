# TASK-796 5/6 の記録と 6/6 許可の保存の使い方と全体の確認（#5609・#5610）

`docs/records/` の 接頭辞 `task-796-` を付けた `grant-store.md`（`TASK-796` の記録）の `## 5/6` と `## 6/6` の本文。置き場の 30 KB の予算（`.claude/rules/context-budget.md`）のため主題で分けた。
`## 5/6` は原文のまま移した。名前・id は全て仮称〔提案〕。spec の本文は写さず ID で引く。判定・値の決定・「確定」への変更は人が行う（`ACPT-7`）。
型や試験があることを `AUDB-79` を満たしたことと読まない（`CG-2`）。

- 基準: 作業時の base は origin/main の `3f100d89`。`docs/spec` の pin は `503b0ee`。
  `AUDB-79`・`ORST-23`・`D-2026-12-12-15` の原文はこの段では読み直しておらず、ID と既存の記録・コードの doc から引いた。

## 5/6 契約テストを作る（#5609）

基準: `AUDB-79`・`ORST-23`・`D-2026-12-12-15`。名前は全て仮称で人の確認待ち。〔モック〕の合格は充足・確定の根拠にしない。

足したもの（`crates/db-tests`。core と既存の `cases` は不変。`grant_suite`・adapter-pg に結線しない）:

- `contract::enrollment::grant::grant_cases`（12 件）: 消費の往復・一度だけ・同時の消費（成功ちょうど 1）・期限の境界・結び付きの不一致の一様な拒否・
  登録済み・credential の重複の巻き戻し・再発行（有効は高々 1 件。順番と同時）・再発行と消費の競合・連結の解除／接続／本人の無効・読み取り・全部の取り消し後の消費 0 件（`ORST-23`）。
- `grant::injection::grant_injection_cases`（2 件）: 消費 5 点・再発行 4 点で `Unknown` を注入し、中間の状態が残らないことと再試行の成功を見る。
- 試験専用の口（既定の実装なし。`HOST-23`）: `FirstPasskeyGrantReadBack`・`FirstPasskeyGrantConditionSeed`・`FirstPasskeyGrantRestoreRevocation`・`FirstPasskeyGrantInterrupted`。
- メモリ実装: 通常と注入が同じ段の関数を通る。変異は `tests/mutation/enrollment_grant.rs`（9 種。受け入れ条件の「消費を 2 つに割る」は `audb79-split-consume-read-then-write`）。

案として置いた点（人に伺う）:

- 全部の取り消しは core の操作にせず、試験専用の口で模した。置き場と取り消しの記録の種別は未決で、core の `TODO(TASK-796)` は残す。登録状態の行は失効の対象にしない（記録者の読み）。
- 判定材料（連結の解除・接続・本人の無効）の入れ方も試験専用の口（`TASK-759` で未決）。

限界と残り:

- プロセス内のロックだけで、プロセスをまたぐ原子性（`AUDB-15`）の証拠にならない。`join_all` は決まった順の poll で、本物の並行性の代わりではない（`LIB-6`）。
- 未作成: 再招待・復旧コードの経路の表と変異（`AUDB-79` (6)・`IDLK-21`。差分が大きいため切り出し。要起票〔#5604 の配下〕）／2 プロセスの同時消費（同 (2)。6 章 9 の未決）／
  無効化・解除と消費の同時実行（`TASK-794` の解除の操作の後）／保存の障害での読み取りの `Err` の注入／受諾・JIT の発行の口。
- 受け入れ条件: (a) 表あり・(b) メモリ実装で 12/12・2/2・(c) 変異 9/9 検知。
- 判定: （空欄。記入は人）

## 6/6 使い方を文書にして全体を確かめる（#5610）

### 1. 段ごとの対応

| 段 | Issue | PR | 内容 |
| --- | --- | --- | --- |
| 1/6 | #5605 | #7166 | 契約の形の整理 |
| 2/6 | #5606 | #7192 | 許可の保存の契約の trait |
| 3/6 | #5607 | #7272 | 登録状態の保存の契約 |
| 4/6 | #5608 | #7279 | メモリ実装 |
| 5/6 | #5609 | #7286 | 契約テストと変異 |
| 6/6 | #5610 | この段 | 使い方と全体の確認 |

### 2. 使い方（`TASK-796` で増えた分だけ）

登録状態の基本（`CredentialEnrollment`・`credential_enrollment`・`cases()` の表）は `TASK-758` の記録（`docs/records/` の 接頭辞 `task-758-` を付けた `credential-enrollment.md`）の 6/6 に委ねる。
コード例は書かない。compile される rustdoc の例（`crates/core/src/db_contract/first_passkey_grant.rs` の型の doc）と `EnrollmentStore` の doc を読む。正は doc。

#### 2.1 公開の型と操作

- 型（`fandhe_auth_core::db_contract`）: `FirstPasskeyGrantId`・`FirstPasskeyGrantRoute`・`NewFirstPasskeyGrant`・`FirstPasskeyGrantRedemption`・`PendingFirstPasskeyGrant`。
- 操作（`EnrollmentStore`）: `issue_first_passkey_grant`（`Recorded<NewFirstPasskeyGrant>`）・`consume_first_passkey_grant`（`Recorded<FirstPasskeyGrantRedemption>` と `now_ms`）・`find_pending_first_passkey_grant`（本人・`sid`・`now_ms`）。
- 既定の実装は 3 つとも `Err(StoreError::Unknown)`。呼び出し側は成功とも「無い」とも読まない（`HOST-23`・`AUDB-28`）。
- 3 操作を既定の実装つきで `EnrollmentStore` に置いた形は利用者の答えによる。決定 ID は未付与で、付くまで ID を書かない。

#### 2.2 呼ぶ側の義務

- `now_ms` は `Clock` から読む。DB の時刻を使わない（`AUDB-16`）。
- `Unknown` は成功と読まず、登録状態を読み直す（`AUDB-28`）。
- `find_pending_first_passkey_grant` の `Err` を `None` と読まない（fail-closed）。
- WebAuthn の検証に失敗したときは消費を呼ばない（`IDLK-23`）。
- `sid` は確立済みのセッションのものを渡す。
- 発行は再発行の単位だけ。受諾・JIT の口は未決。

#### 2.3 保存を実装する側の義務

正は `EnrollmentStore` の各操作の doc。

- 発行: 未登録のときだけ成立する。旧い許可の取り消し・新しい許可の保存・記録（`FirstPasskeyGrantIssuance`）を 1 つの原子的な単位で行い、有効な許可は 1 本人に高々 1 件にする。
- 消費: 許可の条件付き更新・判定・credential の挿入・登録状態の条件付き更新・記録（`FirstPasskeyGrantConsumption`）を 1 つのトランザクションで行う。成功は高々 1 件（`AUDB-15`）。
- 拒否の種類: 結び付きの不一致・無い・取り消し・消費済み・連結の解除・接続や本人の無効は一様に `AlreadyConsumed`（`THRT-25`）。結び付きが一致して期限切れのときだけ `Expired`。重複と登録済みは `AlreadyRegistered`。
- 拒否と失敗の後は何も残さず、許可は未消費のまま残す。
- 許可の識別子を監査・ログ・URL に出さない（`IDLK-22`）。誤りに DB の中身を載せない（`AUDB-5`）。
- 判定材料（連結・接続・本人が有効か）の渡し方は未決（`TASK-759`）。
  - 2026-12-31 の追記（#5570。上の文は記録した時点のもので、書き換えない）: 入力では受けず、消費と同じトランザクションの中で保存された行から判定する形を doc に書いた（案で人の確認待ち）。

#### 2.4 契約テストの流し方

- `fandhe_auth_db_tests::contract::enrollment::grant::grant_cases`（12 件）と `grant::injection::grant_injection_cases`（2 件）を `runner::run_cases` で流す。例は `crates/db-tests/tests/enrollment_memory/contract.rs`。
- 必要な口は `GrantStore` の束（`EnrollmentStore`・`CredentialStore`・`EnrollmentSeed`・`FirstPasskeyGrantReadBack`・`FirstPasskeyGrantConditionSeed`・`FirstPasskeyGrantRestoreRevocation`）。注入の表にはさらに `FirstPasskeyGrantInterrupted` が要る。
- 試験専用の口は契約の操作ではなく、既定の実装を持たない（`HOST-23`）。
- `grant_suite`・adapter-pg には結線していない。0 件の表を合格にしない（`AUDB-6`）。

#### 2.5 メモリ実装と変異

- `MemoryEnrollmentStore` は試験専用（`crates/db-tests/tests/enrollment_memory/`）。プロセス内のロックだけで、`AUDB-15` の証拠にならない（`LIB-6`）。
- 変異は `crates/db-tests/tests/mutation/enrollment_grant.rs` の 9 種。「消費を 2 つに割る」は `audb79-split-consume-read-then-write`。

#### 2.6 変えるとき

- 操作・ケースを足すときは、走査（`db_contract_enrollment_no_revert`・`db_contract_classify`）・表・変異を同じ PR で合わせる。期待は緩めない（`AUDB-6`）。
- 公開 API の変更は、破壊的変更の印の要否を `.claude/rules/conventional-commits.md` で確かめる。契約テストの追加は印を付ける側に倒す（`LIB-12`）。

### 3. 結果（新規に実行）

base `3f100d89`、`cargo 1.100.0`・`rustc 1.100.0`。出力の全文は載せない。警告（`^warning` の行）は全て 0 件。

| コマンド | 終了コード | passed / failed / ignored |
| --- | --- | --- |
| `cargo test -p fandhe-auth-core --locked --test db_contract_first_passkey_grant` | 0 | 4 / 0 / 0 |
| 同 `--test db_contract_enrollment_no_revert` | 0 | 6 / 0 / 0 |
| 同 `--test db_contract_classify` | 0 | 22 / 0 / 0 |
| 同 `--doc first_passkey_grant` | 0 | 2 / 0 / 0 と compile fail の例 4 / 0 / 0 |
| `cargo test -p fandhe-auth-db-tests --locked --test enrollment_memory` | 0 | 16 / 0 / 0 |
| 同 `--test contract_domains` | 0 | 38 / 0 / 0 |
| 同 `--test mutation enrollment_grant` | 0 | 12 / 0 / 0（検知 9・対照 2・要約 1） |
| `make build` | 0 | 警告 0 |
| `make test`（`cargo test --workspace --locked`） | 0 | 324 件の `test result` 行の合計で 4531 / 0 / 217 |
| `make lint`・`make check`・`make secret-scan` | 0（3 つとも） | 指摘 0 件 |

- adapter-pg は許可の表に結線していないので、未実行・対象外。
- 全て〔モック〕・メモリ実装・走査の結果で、`AUDB-79`・`ORST-23` を満たしたことを意味しない（`ACPT-7`・`CG-2`）。

### 4. 受け入れ条件との対応

(a) 使い方の文書は 2 章。(b) `cargo test` は 3 章の `make test` の行。(c) 実行結果の記録は 3 章の表。

### 5. 限界・残り

| 残り | 追跡先 |
| --- | --- |
| 全部の取り消しの契約の操作の置き場と取り消しの記録の種別（`ORST-23`・`D-2026-12-12-15`） | core の `TODO(TASK-796)`。人に伺う |
| 走査 `db_contract_classify` の `impl` の頭の検知の抜け | #7219 |
| 再招待・復旧コードの経路の表と変異（`AUDB-79` (6)・`IDLK-21`） | 未起票。要起票（#5604 の配下） |
| 2 プロセスの同時の消費（`AUDB-79` (2)） | 1/6 の 6 章 9 で未決 |
| 解除と消費の同時実行 | `TASK-794` の解除の操作の後 |
| 読み取りの `Err` の注入 | 未対応 |
| 判定材料の入力の形 | `TASK-759`（#5570） |
| 受諾・JIT の発行の口 | 未決 |
| メモリ実装の置き場・変異の公開の形 | `TASK-716`・`TASK-718` |
| 人のセキュリティレビュー | `TASK-83` |

#5610 を閉じると sub-issue は 6 件とも閉じるが、上の残りは解消しない。親 #5604 の完了は主張しない。

### 6. 判定

- 使い方の文書の扱い: （空欄。記入は人）
- 結果の扱い: （空欄。記入は人）
- 親 #5604 の成果物が spec とそろっているか: （空欄。記入は人）

### 7. 参照

`05-tasks.md` の `TASK-796`、`04-behavior/` の `AUDB-79`・`IDLK-21`〜`IDLK-23`・`ORST-23`。
