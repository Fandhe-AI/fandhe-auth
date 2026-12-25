# TASK-241: 複数インスタンスでの失効の即時性の記録

`SESS-9`（検討中）の試験の手順と、段ごとの記録。仕様は spec の ID で引く（本文は写さない）。名前・置き場・数値は仮称で、人が確認する。
実行の事実の記録で、`SESS-9` を満たした・確定したという判定ではない（`ACPT-7`）。参照実装での合格は組込み先の実装の合格に数えない。

## 1/6 起動手順

根拠は `SESS-9`・`D-2026-12-19-2`。core の判定と DB の層で組み、2 つのインスタンスは同じ DB を共有する 2 つの呼び出し元で表す。HTTP では組まない。

### 手順

- 補助は `crates/adapter-pg/tests/common/two_instances.rs`。試験は `TwoInstances::start()` で立ち上げ、`pair(Direction)` で（操作する側, 確かめる側）を取り、`stop()` で止める。
- 起動順: DB、準備用のプール、表の作成、A、B。停止順: A・B・準備用のプール、DB。途中の失敗では `RunningHarness` の Drop が DB を止める。
- 流すコマンド（Docker が要る）。`make it-db` の対象にも入る。CI の `it-db-ci` では流れない。
  `cargo test -p fandhe-auth-adapter-pg --locked --test session_two_instances_pg -- --include-ignored`

### 構成と、この段で示したことの限界

- A と B は別々の接続プール（`application_name` が別）で、同じ DB を使う。保存先は `PgSessionStore`・`PgRevocationStore`。
- セッションのキャッシュは置かない。型の大きさの試験で保存先の欄の追加には気づけるが、静的変数のキャッシュは見つけられない。要求ごとの照会は 2/6 で確かめる。
- 示したのは、A・B が別の接続で起動し、片方が作ったセッションをもう片方が認証できること（両方向）まで。失効の後の拒否は見ていない。

### 試験が働くことの確認

B に A のプールの clone を渡す一時的な変更では、`two_instances_start_on_one_database` が `application_name` の照合で失敗した。変更は戻した。

### 結果

2026-12-25 に上のコマンドを実行し、2 件が成功・失敗 0 件（終了コード 0）。

## 残りと人の判断待ち

- core の判定の入口（`authenticate_presented_session`・`revoke_current_session`・`revoke_other_sessions`）は `pub(crate)` で、crate の外の試験から呼べない。
  この試験は公開の契約の操作で駆動し、入口を通らない。公開するか（`LIB-15`）と、公開した後に入口を通す試験を足すかは利用者が決める。
- 3/6 以降の判定の本体を `db-tests` に置くかは未定（3/6 の計画で決める）。
- 4/6 への申し送り: `revoke_other_sessions` は通常のスコープだけを通す。契約の操作だけで組むとこの検査を通らないので、
  スコープの保存（`assign_session_scope`）を準備に入れるかを 4/6 で決める。
- 要求ごとの照会と往復の回数は 2/6、失効の後の成功 0 件は 3/6〜5/6、入れ替えの繰り返しと記録は 6/6。
