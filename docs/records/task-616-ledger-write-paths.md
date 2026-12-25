# TASK-616 (6/8): 台帳へ書く経路の一覧

`AUDB-68`・`ORST-9`・`ORST-12`・`ORST-16` の経路の記録。名前と形はすべて仮称で、Claude の案（人の確認待ち）。
この記録は `ORST-12`・`AUDB-68` の充足や確定を示さない（`ACPT-7`・`CG-2`）。

## 経路

本体で台帳へ追記するのは `crates/core/src/ledger_append.rs` の `write_ledger_first` の 1 か所で、順序は「判定 → 台帳へ追記 → DB の更新」。

| 経路 | 入口 | DB の操作 | 状態 |
|---|---|---|---|
| passkey の削除 | `delete_passkey_with_session`（`passkey_delete`。再認証の鮮度を確かめてから `remove_credential_ledger_first` を通す） | `revoke_credential_with_notice` | 入口と試験まで。本番の呼び出し元は無い |
| 復旧の旧い passkey の全削除 | `complete_recovery_ledger_first` | `complete_recovery` | 同上 |
| 本人の停止・再開・削除 | 専用の入口は無い（`write_ledger_first` が同じ順で扱える） | 契約の操作が無い | 未結線 |

走査は `crates/core/tests/ledger_write_paths_scan.rs`。見るのは `crates/core/src` の本番の部分だけで、マクロ・組込み先と参照実装の呼び出しは見えない。

## 記録が付いた呼び出しの義務（実装側）

- 状態の更新・番号の 1 件ずつの記録・適用済みの番号の前進を 1 つのトランザクションにする。
- 復旧の完了の入口は、失効と発行の 2 つの種別を渡す（`HOST-11`）。
- 番号は続けて済んでいる所までしか進めない。番号の行は最後にロックする（`D-2026-12-12-17`）。
- 削除: 本人の passkey が失効済みでも、残るセッションと系列を失効させ、番号を済みにして成功にする。未知・他人は拒否する。
- 復旧: 失効させた passkey に記録の無いものがある、または記録の対象が本人のものでなければ、全体を戻して拒否する。
- 番号を持てない実装は、何も変えず `Unknown` を返す（`fandhe-auth-minimal-host` のメモリの保存先）。

PostgreSQL の参照実装の試験は `crates/adapter-pg/tests/ledger_backed_ops_pg.rs`（`#[ignore]`。Docker が要り、CI では流れない）。

## 残り

| 残り | 追跡先 |
|---|---|
| 最後の 1 つの passkey の保護（`AUDB-66`）。並行の削除を DB が拒否すると記録が台帳に残り、再適用で最後の passkey が消えうる。解けるまで削除の入口を外へつながない | #2238 |
| 削除で残すセッション。今は操作中を含めて全て失効させる（`SESS-34`） | TASK-234 |
| 本人の状態の遷移の、実際の操作への結線 | #1870・#2349・#2692 |
| 外側の呼び出し元の切り替えと、全経路の照合。削除の再認証の鮮度（`SESS-38`）は `delete_passkey_with_session` が確かめる。CSRF の確認（と復旧の完了の前提）は呼び出し元が行う | #2120〜#2122 |
| 管理者の再招待で消す passkey の記録 | #2628 |
| 復旧の完了で、追記の前に拒否できる新しい passkey の ID は、本人の未失効の passkey と同じものだけ。本人の失効済みの ID と他の本人の ID は、旧い passkey の全件を追記した後に DB が拒否して全体が戻る。台帳には削除の記録だけが残り、再適用で旧い passkey が全て失効して新しい passkey は登録されないので、本人の passkey が 0 件になりうる。解けるまで復旧の完了の入口を外へつながない | #1582 |
| 記録が付いた呼び出しの義務（上の節）の契約テストが `crates/db-tests` に無い。記録を黙って無視する実装や、番号を同じトランザクションにしない実装も、今の契約テストを通る。確かめているのは PostgreSQL 参照実装の `#[ignore]` の試験だけ | `TASK-617`（#1546。再適用の試験は #1551・#1552）。Claude の案。これらの受け入れ条件にこの項目は無く、Issue への追記は未実施（利用者の承認が要る） |
| 復旧の追記が途中で失敗したとき、または追記の後に DB が失敗したとき、台帳の記録は残る。記録は消さずやり直す読みは未決 | #1582 |
| 連絡先・接続・署名鍵・API Key の経路 | #1732・#5537・#1588・#2570・#5668 |
| DB の更新に失敗した後の自動の再適用 | #2128 |

## 利用者の確認待ち

- 入口・構築子の名前と置き場、公開するかどうか。
- 失効済みの passkey の削除を、記録が付いたときだけ成功にすること。
- 破壊的変更の印の要否。
- 削除の側の構築子と読み取りの名前は `with_ledger_entry`・`ledger_entry`（`tests/db_contract_tombstone_ledger.rs` の L3 が、`ledger` と書き込みの語を持つ関数名を台帳へ書く別の口とみなすため。走査は変えない）。復旧の側は `with_ledger_records`・`ledger_records`。
- 固定の表の更新 2 件: `deprovision_call_site_scan.rs` に `ledger_append.rs` の失効の呼び出し 1 件を足し、`passkey_delete.rs` の同じ呼び出し 1 件を外した（`passkey_delete` が台帳先行の入口を通すため）。`free_text_judgement_scan.rs` に port の trait 3 件と `RecoveryCodeId` の分類を足した。
- 復旧の完了の入口は、完了の入力を呼び出し元から受けず、認証済みのセッションから組み立てる形にした（`SessionId` を `expose()` で比べないため）。
