# TASK-231 個別失効の件数・並行・途中の失敗の試験（#8031）

`task-231-session-list.md` の 5/8 の「残り」と `task-231-list-handle.md` 10 章の続き。行のステータスは変えない（`ACPT-7`）。下の決めは Claude の案で、決定ではない。
不足を持ち越して先の PR をマージした経緯は #8031 のコメントにある。

## 1. 件数の公開の契約（`SESS-29`・`AUDB-62`・`LIB-12`）

`contract::session::own_session_revocation_effect_cases`（名前は仮称）。`suite::session` にも入る。境界の trait は増えていない。

| ケース | 見るもの |
| --- | --- |
| `SESS-29/own-revoke-writes-its-effects` | 別のセッションと操作中のセッションの失効。指した行は記録 1・そのセッション宛ての通知 1・系列の失効・失効時刻。ほかの行は何も無い |
| `SESS-29/refused-own-revoke-writes-nothing` | 未知・他の本人・失効済み・操作中の条件の不成立。記録 0、通知・失効時刻・系列は拒否の前と同じ |
| `SESS-29/concurrent-own-revokes-write-once` | 同じ対象を 4 つの操作中のセッションから指す。成立 1、記録 1、通知 1。負けた側は `Rejected` か `Retryable` |

- 通知はセッション宛てだけを数える。系列宛ての通知の数え方は仮置き。
- 偽の実装（`tests/session_own_revoke_fake.rs`）で、通知・記録・系列の欠けと余分、拒否や負けた側の書き込みを検知することを見る。

`renew_session_value`・`rotate_session_with_notice` の doc に、識別子を保つ義務を足した（`SESS-29`・`SESS-37`）。
「回転で作る行に同じ値を保存する」は、旧い行の識別子の引き継ぎではなく、渡された記録の値をそのまま保存することと読んだ。

## 2. PostgreSQL の参照実装の試験

- 途中の失敗（`session_own_revoke_pg.rs`。`AUDB-62`）: `AfterSessions`・`AfterLineages`・`AfterRevoke`・`AfterRecord`・`AfterNotice`・`BeforeCommit` と、対象 2 種（別・操作中）。戻り値は `Unknown` で、失効・系列・通知・記録・対応表の件数が変わらない。`AfterCredentialMark`・`AfterAgents` はこの操作で通らない。
- 競合（`session_own_revoke_race_pg.rs`。`AUDB-2`・`AUDB-15`）: 別々のプールの 2 インスタンスから、互いを指す失効と、操作中・対象の行の値の入れ替え（`renew_session_value`）を両方の順で出す。確認と失効を分けた試験内の実装は同じ判定で不合格になる。

## 3. 本人の複数行を変える操作とデッドロック

行ロックの順は指定していない（個別失効の 2 行だけは `row_id` の順）。指定するかは未決（決める人は利用者）。

| 操作 | `auth_sessions` の複数行のロック | 打ち切られたときの戻り値（実測） |
| --- | --- | --- |
| 個別失効 | 最大 2 行。`row_id` の順 | `Retryable` |
| 本人単位の失効 | 順の指定なし | `Retryable` |
| 操作中以外の全セッションの失効 | 順の指定なし | `Retryable` |
| passkey の削除（台帳の記録つきは同じ文。試験はしていない） | 順の指定なし | `Retryable` |
| 復旧の完了 | 復旧の行を先に、その後でほかの行 | `Retryable` |

1 行だけを変える操作（延長・値の入れ替え・回転・単独の失効・認可コードの交換など）は、この表の対象外。

- 打ち切られた呼び出しは何も変えず、呼び直しは成功する（`session_own_revoke_deadlock_pg.rs`）。
- どちらの側を打ち切るかは DB が選ぶ。参照実装の内部で再試行はせず、呼び出し側が最初からやり直す。
- 推測（試していない）: 個別失効の `current` に復旧のスコープの行を渡すと、その行もロックするので、復旧の完了と循環しうる。
- 試験は操作の側の `deadlock_timeout` を短くして打ち切られる側を固定した。デッドロックが起きない根拠にはしない。

## 4. 流した結果と残り

base は `18cbdaea7`。

| コマンド | 結果 |
| --- | --- |
| `make lint`・`make build`・`make test`・`make check`・`make secret-scan`・`make secret-expose`・`make db-contract` | 終了コード 0（`secret-scan` 0 件、`secret-expose` は一覧の差分なし） |
| `cargo build -p fandhe-auth-adapter-pg --locked`（feature なし） | 終了コード 0 |
| `cargo test -p fandhe-auth-adapter-pg --locked --test <名前> -- --ignored --test-threads=2`（個別失効の 3 ファイルと `session_contract_pg`・`revocation_notice_pg`・`revocation_notice_contract_pg`・`session_two_instances_pg`・`recovery_flow_pg`） | 合格。競合とデッドロックの 2 ファイルは 5 回続けて合格（その後に陰性対照を直した競合のファイルは 1 回） |
| `cargo semver-checks -p <db-tests・core> --baseline-rev origin/main --release-type minor` | 各 208 件合格。版は上げない |

- `make api-diff` は未検証（`cargo-public-api` が入っていない）。上の `cargo semver-checks` は代わりで、署名の変化の一覧は見ていない。
- わざと壊して不合格を確かめ、戻した:
  - 注入の指定を通さない（途中の失敗の試験）
  - `LOCK_OWN_SESSIONS` の `FOR UPDATE` を外す（競合の試験）
  - 参照実装の系列の失効・記録の時刻・通知の宛先を 1 つずつ壊す（件数の契約）
  - メモリ実装の通知を外す（件数の契約）
- 残り: 複数プロセスからの個別失効の試験（`AUDB-15` の 2 プロセスの形）は未実施。組込み先の実装での合格はこの repo では見ない。
