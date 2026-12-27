# TASK-618: 台帳の印の記録

周期的に印を追記して台帳の番号を進めるための型と規則の記録（`AUDB-70`・`ORST-21`・`D-2026-10-17-57` の (3)）。
名前と形はすべて仮称で、Claude の案（人の確認待ち）。この記録は `AUDB-70` の充足や確定を示さない（`ACPT-7`・`CG-2`）。

## 1/8: 記録の種類と actor の規則（#1556）

- 種類 `LedgerEntryKind::Mark`、対象 `LedgerTarget::NoTarget`、構築子 `LedgerChange::automatic_mark()`。
- 印は空の記録で、番号の欄は足さない。これは記録者の読みで、利用者の決定の文ではない（`AUDB-70` の `D-2026-12-12-17` の (3)(a) に関する追記）。
- `accepts_actor` は印に自動の印だけを受ける。状態を変える種類は人の actor のまま（`AUDB-68`）。
- 拒否は `LedgerEntryError::AutomaticMarkRequired`。`write_ledger_first` に人の actor で印を渡すと、台帳も DB も呼ばない。
- 試験は `fandhe-auth-core` の単体と `tests/db_contract_*.rs`（`audb70_` で始まる試験と拒否の表）。

### 人の確認待ち

- 上の名前。
- 印を「対象なし」の列挙子で表すこと（`target()` の戻り値の型を変えないため）。
- 印に人の actor を拒むこと（`D-2026-10-17-57` の (3) の Claude の読み。安全側）。
- 誤りを `HumanActorRequired` と分けたこと。

### 残り

- 印の保存。PostgreSQL の参照実装と試験用の実装は、印の追記を `Unknown` で拒む（#1557）。PostgreSQL の参照実装は再適用も `Unknown` で拒む。
- 試験用の実装の再適用は印を拒まない（追記が拒まれるので、通常は印の記録が渡らない。#1558）。
- 印の再適用の適用先（#1558）。
- 番号の比較（#1559・#1560）。
- 検知できない窓（#1562）。
- 直前のクライアントの登録の記録の種類（#1590）。
