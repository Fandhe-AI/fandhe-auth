# TASK-625 セッションの照会の往復の回数

名前・定数は仮称で、人の確認待ち。結果は事実の記録で、`AUDB-59` の確定ではない（`ACPT-7`）。
`AUDB-59` の測定の置き場は組込み先へ移る予定だが、受け先の記録（規則 1）までは今の行が有効で、この repo で測る。

## 方法

- 試験: `crates/adapter-pg/tests/session_roundtrip_pg.rs`（`#[ignore]`。Docker の PostgreSQL 17 で流す）。
- 1 要求 = 認証の段 + ページの内容の代わりの固定の 1 文（本人の ID は `$1` で渡す。`AUDB-43`）。
  - 旧い経路（基準）: 有効判定 → 本人の引き当ての 2 文（`session_principal_pg.rs` の組み方）+ ページの代わりの 1 文 = 3 文。組み直しで、過去の実装そのものではない。
  - 新しい経路: `authenticate_session`（`AUDB-59`。1 文）+ ページの代わりの 1 文 = 2 文。
- 測る接続は 1 本だけ（`max_connections(1)`・取得のたびの確認なし）。その接続に `SET log_statement = 'all'` を 100 要求の間だけ掛け、`RESET` で戻す。
  `log_parameter_max_length = 0` で束縛の値（セッションの値のハッシュ）をログに出さない。
- 窓の前後に固定の目印の文を流し、`docker logs` の標準エラーで目印の間の `execute` / `statement` の行を数える。数えるのは件数だけで、行の中身は出力に載せない。
- 窓の前に温め（準備済みの文のキャッシュ）、窓の前後に 5 要求ずつ（log off）流し、ログ全体の文の行が「窓の中 + 窓ごとの目印 2・RESET 1」と一致することで、窓の外を数えていないことを確かめる。
- PoC-12 は `ALTER SYSTEM` でサーバー全体に掛けた。ここは接続単位の `SET` で、他の接続とサーバー設定に広げない。

## 結果（2026-12-15。`cargo test -p fandhe-auth-adapter-pg --locked --test session_roundtrip_pg -- --ignored`。compose の `postgres:17.12`）

| 経路 | 100 要求の文の数 | 1 要求あたり |
| --- | --- | --- |
| 旧い経路（組み直し） | 300 | 3 |
| 新しい経路（`AUDB-59`） | 200 | 2 |

ログ全体の文の行は 506 件（= 300 + 200 + 目印・RESET の 6 件）。往復は 3 回から 2 回に減った。
PoC-12 の「/home で 3 回」は PoC の数字で、この表の値とは別。参考値を目標値として扱わない。

## 範囲の外

- 失効したセッションの契約ケース: #875（2026-12-15 に 4/6 で追加。下の節）。
- 本番の構成での時間の測定（`AUDB-60`。移管済みで、実行は組込み先）: #876・#877。
- `AUDB-59` の確定と目標値の決定は人が記録する。

## 失効したセッションの認証（4/6。2026-12-15）

契約ケースの表 `session::revoked_authentication_cases`（3 ケース。名前・id は仮称で人の確認待ち）を足した。
準備は試験専用の口 `SessionPresentedSeed`（契約の操作ではない）で行い、提示値から `SessionId` を導く方法は実装に任せる。

| id | 内容 | `race.rs`（TASK-598）との対応 |
| --- | --- | --- |
| `AUDB-59/after-commit` | 失効の commit の後に認証 8 本が全て拒否（成功 0 件）。続く延長も拒否 | [2] の認証版 |
| `AUDB-59/concurrent` | 失効 1・認証 4・延長 4 を同時に出し、終わった後は認証・延長とも拒否 | [0] の認証版 |
| `AUDB-59/agrees-with-touch` | 未失効・期限の境界・失効の後・未知の値で、認証と延長の判定がそろう | 判定の一致の確認 |

- 各ケースは、失効の前の認証が成功し本人が置いたものと一致すること、延長が成功することを陽性対照として確かめる。
- 止める口の認証版は置かない。認証は読み取りだけの 1 回の操作で、失効を打ち消す書き込みが無い。
- 実行（偽の実装〔モック〕）: `cargo test -p fandhe-auth-db-tests --test session_revoked_authentication` は 5 件が通った。欠陥の実装（失効を見ない・成否不明・最初の成功の保持・失効が何もしない）は全ケースが不合格、期限の境界を見ない実装は `agrees-with-touch` だけが不合格、常に拒否する実装は陽性対照で全ケースが不合格。
- 実行（参照実装）: `cargo test -p fandhe-auth-adapter-pg --test session_contract_pg -- --ignored` は 3 件が通った（新しい `revoked_authentication_cases_pass_on_reference_impl` は 3 ケース・不合格 0）。
- この合格は〔モック〕と参照実装の確認で、`AUDB-59`・`AUDB-21` を確定にしない（ACPT-7）。
- 対象外: `MemorySessionStore` の認証（接続 ID の失効の試験の範囲に及ぶため。TASK-716・TASK-598 の追跡）。
