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
- セッションのキャッシュは置かない。型の大きさの試験で保存先の欄の追加には気づけるが、静的変数のキャッシュは見つけられない。要求ごとの照会は 2/6 で確かめる（下の節）。
- 示したのは、A・B が別の接続で起動し、片方が作ったセッションをもう片方が認証できること（両方向）まで。失効の後の拒否は見ていない。

### 試験が働くことの確認

B に A のプールの clone を渡す一時的な変更では、`two_instances_start_on_one_database` が `application_name` の照合で失敗した。変更は戻した。

### 結果

2026-12-25 に上のコマンドを実行し、2 件が成功・失敗 0 件（終了コード 0）。

## 2/6 要求ごとの照会

認証はキャッシュに頼らず、要求ごとに DB のセッション行を照会して判定する（`SESS-9` の期待の一部）を、1/6 の構成で確かめた。両方向（A→B・B→A）で流す。

### 方法

- `each_request_follows_the_session_row`: 確かめる側で同じ提示値・同じ時刻のまま認証する。行が無いときは該当なし、操作する側が行を作ると成功する。
  その後、準備用のプールから期限の列を直接 10 回書き換え（期限切れと期限内を交互）、直後の認証が毎回行の状態と一致することを見る。
  直接の書き換えは試験の仕掛けで、契約の操作ではない（`SESS-18`）。
- `each_request_queries_the_session_row`: A・B の接続だけ、起動時に `log_statement=all` と `log_parameter_max_length=0` を組で渡す。
  確かめる側で目印と認証 1 回を 20 回繰り返し、コンテナのログを目印で 20 の窓に分ける。合否は、どの窓にもセッション行を引く文が 1 件以上あること。
  ログの行の中身は出力・失敗の表示に載せない（`SECR-23`・`SECR-24`）。
- core の入口が呼ぶたびに保存先を引き、状態を持たないことは、`crates/core/src/session_value/tests.rs` の
  `each_call_queries_the_store`・`revocation_between_calls_takes_effect_on_next_call`・`entry_point_holds_no_state` が〔モック〕で見ている。
  2 インスタンスの試験は入口を通らない。

### 試験が働くことの確認

`PgSessionStore::authenticate_session` に、最初の結果を覚える静的変数のキャッシュを一時的に入れると、`each_request_*` の 2 件が失敗し、
型の大きさの試験を含む残り 2 件は成功した。変更は戻した。

### 結果

2026-12-25 に次を実行した。

- `cargo test -p fandhe-auth-adapter-pg --locked --test session_two_instances_pg -- --include-ignored --nocapture`: 4 件が成功・失敗 0 件（終了コード 0）。
- `cargo test -p fandhe-auth-adapter-pg --locked --test session_roundtrip_pg -- --ignored --nocapture`: ログの補助を共有にした後の確認。1 件が成功（old=300・new=200・全体 506 行で、数は変わらない）。

1 回の認証あたりの文の数は、両方向とも最小 1・最大 1（20 要求で合計 20）。**参考値で、目標値・要件の値・合否の基準ではない。**

- 数えたのは認証だけの文の数で、ページの処理を含まない。`PoC-12` の回数や TASK-625 の表とは範囲が違う。
- 数えたのはログに出る execute・statement の行で、ネットワークの往復の総数ではない（プールの接続の確認などは数に入らないことがある）。

### 限界

参照実装での結果で、組込み先の実装の合格にも `SESS-9` の確定にも数えない（`ACPT-7`）。失効の後の拒否は見ていない。この試験は CI の `it-db-ci` では流れない。

## 3/6 ログアウトの直後の拒否

A でのログアウト（1 セッションの失効）の commit の後、B で旧い値の認証が成功する件数が 0 であること（`SESS-9` の期待の一部）を確かめた。向きは A→B だけ。

### 方法

`logout_on_one_instance_rejects_the_old_value_on_the_other`。次を 100 回繰り返す（回数と並行の本数 8 は試験の値で、要件の値ではない）。

1. A が、対象・同じ本人の別セッション・別の本人のセッションの 3 件を作る。
2. 陽性対照として、B で対象の値の認証を 8 本同時に出し、全件の成功を見る。
3. A が対象をログアウトする。core のログアウトの入口と同じ並びを、公開の契約の操作（`authenticate_session` と `revoke_session_with_notice`）で組む。
4. `Ok`（commit の完了）の直後、間に他の DB の操作を挟まずに、B で旧い値の認証を 8 本同時に出し、成功の件数を数える。
5. B で、残した 2 件が認証できることを見る（全てを拒否しているだけではないことの対照）。

認証に渡す時刻は、失効の時刻とその 1 前の 2 つを交互に使う（後者は B の時計の遅れに当たる）。`Err` は拒否に数えず、試験を失敗させる。
最後に、失効の行が 100 件あることを準備用のプールから数える。

判定の本体は `db-tests` に置かず、この試験ファイルに置いた（`db-tests` は公開 crate で API の追加になり、提供形を作り替えている途中のため）。
後で移すかは利用者が決める。

### 試験が働くことの確認

本番のコードへの次の一時的な変更で、新しい試験が失敗した。変更は戻した。

- `PgSessionStore::authenticate_session` に、値のハッシュごとに最初の成功を覚える静的変数のキャッシュを入れる: ログアウトの後の成功が 800 件になり失敗。
- 失効と同じトランザクションで同じ本人の他のセッションも失効させる: 別セッションの対照が失敗。

### 結果

2026-12-25 に次を実行し、5 件が成功・失敗 0 件（終了コード 0）。ログアウトの後の成功は 100 試行・800 要求で 0 件。

`cargo test -p fandhe-auth-adapter-pg --locked --test session_two_instances_pg -- --include-ignored --nocapture`

### 限界

- 参照実装・同じプロセスの中の 2 つのプールでの結果で、組込み先の実装の合格にも `SESS-9` の確定にも数えない（`ACPT-7`）。
- core のログアウトの入口は通らない。
- commit の前に始まった要求との競合は見ない（`AUDB-21`・`AUDB-59` の契約テストの範囲）。
- CI の `it-db-ci` では流れない。

## 残りと人の判断待ち

- core の判定の入口（`authenticate_presented_session`・`revoke_current_session`・`revoke_other_sessions`）は `pub(crate)` で、crate の外の試験から呼べない。
  この試験は公開の契約の操作で駆動し、入口を通らない。公開するか（`LIB-15`）と、公開した後に入口を通す試験を足すかは利用者が決める。
- 3/6 の判定は `adapter-pg` の試験ファイルに置いた。判定の本体を `db-tests` に移すかは利用者が決める。
- 4/6 への申し送り: `revoke_other_sessions` は通常のスコープだけを通す。契約の操作だけで組むとこの検査を通らないので、
  スコープの保存（`assign_session_scope`）を準備に入れるかを 4/6 で決める。
- 失効の後の成功 0 件のうち、他の全セッションの失効は 4/6、逆向き（B→A）は 5/6。入れ替えの繰り返しと記録は 6/6。
