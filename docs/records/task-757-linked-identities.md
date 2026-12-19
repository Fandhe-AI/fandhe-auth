# TASK-757 連結済みの外部 Identity の一覧の記録

`TASK-757`（親 Issue #5553）の記録の置き場。対象のビヘイビアは `IDLK-18`・`IDLK-19`。
この文書は判断の材料の記述であり、判定・値の決定・「確定」への変更は人が行う（`ACPT-7`）。
`IDLK-18`・`IDLK-19` のステータスは検討中のまま変えない。spec の本文は転記せず、ID で引く。
本番コード・公開 API・依存は変えない。「書き手の読み」と書いた箇所は決定ではなく、人が確かめる。

- 基準: base は `249db3f3`、`docs/spec` の pin は `6a17f40`。この環境では submodule を取得しておらず、spec の原文は再確認していない（各段の記録の版に従う）。

## 6/6（#5559）

### 1. 段ごとの対応

| 段 | Issue | PR | 置き場 | 主な試験 |
| --- | --- | --- | --- | --- |
| 1/6 | #5554 | #7115 | `crates/core/src/db_contract/identity_link.rs` | `crates/core/tests/db_contract_identity_link.rs`・doc 試験 |
| 2/6 | #5555 | #7125 | `crates/db-tests/tests/identity_link_memory/store.rs` | 同 `main.rs` の `idlk18_*` |
| 3/6 | #5556 | #7133 | 1/6 と同じファイルの `StoredIdentityLink` | 単体試験・doc 試験・`db_contract_identity_link.rs` |
| 4/6 | #5557 | #7144 | 試験だけ | `crates/core/tests/identity_link_stored_items_scan.rs`・`identity_link_memory/stored_items.rs` |
| 5/6 | #5558 | #7153 | `crates/db-tests/src/contract/identity_link/summary.rs` | `identity_link_memory/contract.rs`・`tests/mutation/identity_link_idlk18.rs` |
| 6/6 | #5559 | この PR | この記録 | なし（記述と実行の記録） |

### 2. 使い方

名前は全て仮称で、人が確かめる。新しいコード片は書かず、compile される rustdoc の例を読む。

- 使う型: `fandhe_auth_core::db_contract::{IdentityLinkStore, LinkedIdentitySummary, StoredIdentityLink}`。
- 一覧を呼ぶ側の義務:
  - `list_linked_identity_summaries` に渡す本人は、提示されたセッションから `SessionStore::authenticate_session` で引いた本人に限る。利用者の入力の本人 ID を渡さない（`IDLK-18`・`SESS-29`）。セッションを受ける入口は本体に無い。
  - 利用者に見せるのは要約だけにする。`list_external_identities` は subject の全体を含む引き当て用の口なので、外へ出さない。
  - 要約が持つのは接続 ID と 2 つの時刻だけ。接続の表示名は接続 ID から呼び出し側が引く（書き手の読み）。
  - 時刻の `None` は「値が渡されていない」の意味で、「未ログイン」と読まない。
  - 未知の本人は `Ok` の空で区別しない（`THRT-25`）。`StoreError::Unknown` を空の一覧と読まない（`AUDB-28`）。順序・件数の上限・ページ送りは約束しない。
- 保存を実装する側の義務:
  - 行に保存する項目は `StoredIdentityLink` の項目（本人・識別の組・連結日時・最後のログイン）に限る。外部のトークン・生の claims の列を持たない（`IDLK-19`・`PLG-12`）。
  - 型は表の列を縛れない。実物の列・ダンプ・バックアップの走査は組込み先の側で行う。
  - 時刻は UTC ミリ秒で、引数で受ける。要約は `LinkedIdentitySummary::from_stored` で作れる（本人・issuer・subject を写さない）。
  - 一覧の既定の実装は、鍵の一覧から接続 ID だけの要約を作り、時刻は `None` になる。時刻を返すなら上書きする。上書きでも引数の本人の分だけを返し、鍵の一覧と 1 対 1 にする。
  - 誤りに DB のコード・問い合わせ文を載せない（`AUDB-5`・`LIB-3`）。
- 契約テストの流し方: `fandhe_auth_db_tests::contract::identity_link::summary::summary_cases()`（3 件）を `runner::run_cases` に渡す。例は `crates/db-tests/tests/identity_link_memory/contract.rs`。連結の表 `identity_link::cases()` とは別の表で、`grant_suite` にも結線していないので、両方を流す。時刻の値は見ない。0 件の表を合格にしない（`AUDB-6`）。
- 走査と変異の読み方:
  - core の走査（`identity_link_stored_items_scan`）: R1 保存の型の欄の（名前, 型）が許可の組と完全一致、R2 コードにトークン・claims・JSON の語が 0 件、R3 保存の型に値を足す口が無い、R4 `IdentityLinkStore` の戻り値の型が許可の集合内。
  - メモリ実装の走査（`identity_link_memory/stored_items.rs`）: M1 保存の欄が許可の形だけ、M2 `store.rs` に外部のトークン・claims の語が 0 件、M3 保存した中身に外部の値の目印が無い。
  - 一覧の変異（`tests/mutation/identity_link_idlk18.rs`）は 5 種: 本人の絞り込みを落とす・共有の接続の漏れ・空の代替・要素の欠落・subject を接続 ID に使う。
- メモリ実装は試験専用で、保存するのは本人と鍵の組だけ。時刻を持たず、`StoredIdentityLink` を使っていない。
- 変えるとき: 保存の欄を足すなら、走査の許可の組を意図して更新し、規則は緩めない（`AUDB-6`）。公開 API の変更は、破壊的変更の印の要否を `.claude/rules/conventional-commits.md` で確かめる。

### 3. 結果（2026-12-19 に新規に実行）

cargo 1.100.0・rustc 1.100.0。出力の全文は載せない。

| コマンド | 終了コード | 要点 |
| --- | --- | --- |
| `cargo test -p fandhe-auth-core --locked --test db_contract_identity_link` | 0 | 5 passed、0 failed |
| `cargo test -p fandhe-auth-core --locked --test identity_link_stored_items_scan` | 0 | 4 passed、0 failed |
| `cargo test -p fandhe-auth-core --locked --test identity_link_no_email_scan` | 0 | 3 passed、0 failed |
| `cargo test -p fandhe-auth-core --locked --lib identity_link` | 0 | 5 passed、0 failed |
| `cargo test -p fandhe-auth-core --locked --doc identity_link` | 0 | 5 passed と 8 passed（結果行が 2 つ）、0 failed |
| `cargo test -p fandhe-auth-db-tests --locked --test identity_link_memory` | 0 | 31 passed、0 failed |
| `cargo test -p fandhe-auth-db-tests --locked --test mutation identity_link_idlk18` | 0 | 7 passed、0 failed（0 件ではない） |
| `make build` | 0 | 警告・誤り 0 |
| `make test` | 0 | 300 件の結果行で合計 3723 passed、0 failed、195 ignored |
| `make lint` | 0 | 警告・誤り 0 |
| `make check` | 0 | editorconfig・shellcheck・各走査とも違反 0 |

全て〔モック〕・メモリ実装・走査の結果で、`IDLK-18`・`IDLK-19` を満たしたことを意味しない（`ACPT-7`・`CG-2`）。組込み先の実装での合格でもない。

### 4. 受け入れ条件との対応

- 使い方の文書がある: 上の「使い方」。
- `cargo test` が通る: `make test` の行（`cargo test --workspace --locked`）。
- 結果の出力を記録している: 上の「結果」の表。

### 5. 限界・残り

| 残り | 追跡先 |
| --- | --- |
| 他の本人の外部 Identity を ID で指定した取得・解除が 0 件の確かめ | `TASK-794`（#5597） |
| 行の内部 ID・状態の欄 | `TASK-794`（#5597） |
| 連結・解除の処理、監査と通知 | `TASK-752`（#5519） |
| 実物の表の列・ダンプ・バックアップの走査 | 組込み先の担当（`IDLK-19`・`AUDB-74` の操作 (6)） |
| メモリ実装の置き場・契約テストの提供形 | `TASK-716`・`TASK-718`（#5230） |
| 人のセキュリティレビュー | `TASK-83` |
| セッションから本人を引いて一覧を返す入口の置き場 | 追跡先を確認できていない。決める人は利用者 |
| 連結日時を渡す口と、最後のログインの時刻を書く操作 | 追跡先を確認できていない。決める人は利用者 |

- 走査は文字列の照合で、マクロ生成は見えない。M3 は連結の口が鍵だけを受けるため空振りしうる（陽性対照で補っている）。
- この Issue が閉じても上の残りは解消しない。追跡は親 #5553。
- 人が決めること: 仮称の名前、spec の pin の扱い。

### 6. 判定

- 使い方の文書の扱い: 未記入。
- 結果の扱い: 未記入。
- 親 #5553 の成果物が spec とそろっているか: 未記入。

記入は人が行う。

### 7. 参照

- `05-tasks.md`: `TASK-757`
- `04-behavior/`: `IDLK-18`・`IDLK-19`（関係: `AUDB-74`・`SESS-29`・`PLG-12`）
