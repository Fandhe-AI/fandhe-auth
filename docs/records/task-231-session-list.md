# TASK-231: 認証セッションの一覧の記録

後続の段はここに節を足す。名前・id は仮称で人の確認待ち。ここの合格は組込み先の合格にも `SESS-36`・`SESS-37` の確定にも数えない（ACPT-7）。

## 1/8: 取得処理の範囲の契約テスト

### 既存と追加の区別

- 既存（この段で作り直していない）: 契約の操作 `SessionStore::list_principal_sessions`、行の型 `PrincipalSessionSummary`、crate 内の入口 `session_list_display`、PostgreSQL 参照実装とメモリ実装の取得処理。
- 追加: 公開の契約ケース表 `contract::session::session_list_cases`、偽の実装の陰性対照（`session_list_fake.rs`）、参照実装とメモリ実装への結線。
- 範囲の絞り込みは `SESS-37`、失効の前後の件数は `SESS-36` として ID を使い分けた（この読みは Claude の読み）。

### ケースと行の対応

| ケース id | 行 | 見るもの |
| --- | --- | --- |
| `SESS-37/only-own-valid-sessions` | `SESS-37` | 他の本人・失効済み・期限ちょうどの行が出ない。未知の本人は空 |
| `SESS-37/current-mark-only-on-own-valid-session` | `SESS-37` | 操作中の印は本人の有効な行にだけ付く |
| `SESS-36/revoking-others-leaves-one` | `SESS-36` | 他のセッションの失効で 2 件が操作中の 1 件になり、別の本人は変わらない |

### 実行した結果

- `make lint`・`make build`・`make test`・`make check`: いずれも終了コード 0。
- `cargo test -p fandhe-auth-db-tests --locked --test session_list_fake --test contract_domains`: 合格（14 件と 48 件）。
- `cargo test -p fandhe-auth-minimal-host --locked`: 合格（メモリ実装で 3 ケース）。
- `cargo test -p fandhe-auth-adapter-pg --locked --test session_contract_pg -- --ignored session_list`: 合格（Docker。3 ケース）。

### 未検証と未決（決める人は利用者）

- 組込み先の実装では流していない。`session_list_display` は crate 内のままで、本番の呼び出し元は無い。
- 表とケース id の名前、一覧の並び順。
- 無操作の期限（`SESS-19`）を条件に入れるか。
- 復旧セッションとスコープ未保存の行を保存先の一覧から除くか（今の契約は除かない。入口は操作中のセッションのスコープだけを確かめる）。
