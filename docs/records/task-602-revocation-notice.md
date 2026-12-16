# TASK-602 失効の確定と通知の記録の原子性

`TASK-602`（`AUDB-62`・`ADB-13`）の記録。4/6（#803）で変異 M13-1 を足した。対応表（#804）と結果の記録（#805）も、後でこのファイルに追記する。
（追記: 対応表は 5/6、結果の記録は 6/6 の節で足した。）
名前・型はすべて仮称で人の確認待ち。判定と「確定」への変更は人が行う（`ACPT-7`）。

## 4/6（#803）変異 M13-1

- 定義: 失効の確定を commit した後に、outbox への通知の記録を別のトランザクションで書く実装（`02-poc-plan.md` の ADB-13 の行・`05-tasks.md` の `TASK-602`・`AUDB-62`）。
- 置き場: `crates/db-tests/tests/mutation/revocation_notice_m13_1.rs`。本物のケース表 `notice_cases()` を流す。

| 層 | 置き場 | 表すもの | 不合格になるケース |
| --- | --- | --- | --- |
| 模擬の保存（対照） | 同ファイル | 失効・記録・通知を 1 つのトランザクションで書く | なし（2 件とも合格） |
| 模擬の保存（M13-1） | 同ファイル | 失効と記録を commit した後、別のトランザクションで通知を書く | `ADB-13/injection` |

- 通知の記録の後・commit の直前の注入で、失効と記録だけが残り通知が 0 件になる。理由は固定の文言 `revoked without notice` と件数だけで、ID・セッション値を出さない（SECR-23〜27）。
- 正常系 `ADB-13/normal` は変異でも合格する。検知には注入のケースが要る（試験 `normal_case_alone_does_not_detect_m13_1`）。
- 変異は `tests/` の中だけに置き、feature・環境変数・`src/` の切り替えを足していない（DPOL-30〜32）。既存のケースの assert と回数は変えていない（AUDB-6）。
- 偽の実装 `revocation_notice_fake.rs` の陰性対照（止めても書いた分を戻さない）は M13-1 より広く壊れているため、M13-1 として扱わない。

## 境界

- 失効から通知までの送信・再送は `RVPG-1`〜`RVPG-6`・`RVPG-28`〜`RVPG-37`（`revocation-propagation.md`）が持つ。この変異と `notice_cases()` は送信・再送を見ない。ID だけで引き、本文は写さない。対応表は #804。
- 配送・再送の実行は組込み先の担当。
- 系列（refresh・アクセストークンの `jti`）の失効は契約の操作が無く、満たしていない。
- PG 参照実装に当てる M13-1 の検知は `TASK-627`（PG の変異の全数）に残す。模擬での検知は `AUDB-62` の確定にも組込み先の合格にも数えない。

## 実行の結果（事実。合否の判定ではない）

実行日 2026-12-15。
- `cargo test -p fandhe-auth-db-tests --locked --test mutation`: `100 passed; 0 failed`（終了コード 0。M13-1 の 7 件を含む）。
- `make lint`・`make check`: 終了コード 0。`make test`: 終了コード 0（合計 2475 passed、0 failed）。
- `cargo build -p fandhe-auth-adapter-pg --features fault-injection --tests`: 成功。
- 未実行: PG の `#[ignore]` 試験（Docker）・`make api-diff`。

## 5/6（#804）RVPG との対応表

`05-tasks.md` の `TASK-602` が「関連」に挙げる `RVPG-1`〜`RVPG-6`・`RVPG-28`・`RVPG-37` について、本タスクで触れた範囲を並べる。基準は pin 済みの spec の `287e549` の `04-behavior/revocation-propagation.md`。本文は写さず、ID と行のステータスだけで引く。
`AUDB-62` は送信・再送の境界を `RVPG-1`〜`RVPG-6`・`RVPG-28`〜`RVPG-37` と範囲で書き、05 は 28 と 37 だけを個別に挙げる。表は 05 の 8 つで作り、`RVPG-29`〜`RVPG-36` は本タスクで見ていない。

| ID | 行のステータス | 置き場 | 本タスクで触れた範囲（事実） | 根拠の置き場 | 満たしていない期待（残り） | 追跡先 |
| --- | --- | --- | --- | --- | --- | --- |
| `RVPG-1` | Must・確定 | `split` | 本体の部分（失効と通知の記録を同じトランザクションにする契約）に、契約の 4 口の原子性と失敗の注入、変異 M13-1 の検知（模擬）で触れた | `RevocationStore` の 4 口、`notice_cases()`、`revocation_notice_m13_1.rs` | 行の操作の 4 種と契約の 4 口は切り口が違い、対応は断定しない。ログアウトの口は契約に無い。実際の経路で応答の直後に outbox を数える試験は無い。PG での原子性の実測は未実行 | `TASK-376`（#2370）・`TASK-233`（#3368）・`TASK-627`（#3254）。ストレージ実装の合格は組込み先 |
| `RVPG-2` | Must・確定 | `split` | 登録の失効と通知の記録の原子性に、`revoke_agent_registration_with_notice` と `expected()` の種別ごとの件数で触れた | `notice.rs`、`revocation_notice_fake.rs` | 系列（refresh・アクセストークンの `jti`）の失効は契約の操作が無い。失効していない登録への通知が 0 件であることは見ていない（数えるのは束の宛先だけ）。通知の内容の組み立てと受信・送信済みの扱いは本タスクの外。送受信の実行は組込み先 | `TASK-378`（#2379） |
| `RVPG-3` | Must・検討中 | `split` | 本人単位の失効（`revoke_principal_with_notice`。`expected()` はセッション 2・登録 1・通知 3）の原子性と注入で触れた | `notice.rs`、`revocation_notice_m13_1.rs` | 束は行の前提より小さい（2 セッション × 1 クライアント）。停止・本人の削除・復旧の経路は区別していない。passkey の削除は認証手段の口に分かれる | `TASK-376`（#2370）・`TASK-608`（#1475）・`TASK-233`（#3368） |
| `RVPG-4` | Must・検討中 | 追記なし | passkey の削除の口で、登録の失効 0 件・通知はセッション分の 1 件だけ、を `expected()` の期待として置いた（契約の水準） | `notice.rs` | 復旧の経路、`RVPG-2` と同じ経路の通知の形、前提の登録 2 つの束は無い | `TASK-378`（#2379） |
| `RVPG-5` | Must・検討中 | 追記なし | 触れていない。再認証の操作は本タスクに無い。通知だけを単独で記録する口を契約に置いていないことは、満たしたことを意味しない | なし | 再認証で通知が 0 件であること | `TASK-377`（#3074） |
| `RVPG-6` | Must・検討中 | 追記なし | 触れていない。期限切れの操作は本タスクに無い | なし | 期限切れで通知が 0 件であること | `TASK-377`（#3074） |
| `RVPG-28` | Must・確定 | `split` | 触れていない。通知の `jti` は記録のときに付けて再送で変えない、という口の doc の契約があるだけで、本タスクの試験では確かめていない | `revocation.rs` の口の doc | 再送対象の取り出しと変更のフィードの保証の定義。再送と pull の併用の実行は組込み先 | `TASK-390`（#2710）。取り出し（貸出）は `TASK-599` の範囲 |
| `RVPG-37` | 移管 | 組込み先 | `RVPG-37`（移管済み。実行は組込み先）。本タスクで触れた範囲は無い | なし | 無し | `TASK-395`（#2747） |

- 模擬・参照実装での合格は、`AUDB-62`・各 `RVPG` の確定にも組込み先の合格にも数えない。行のステータスは変えておらず、判定と確定への変更は人が行う（`ACPT-7`）。
- `split` の行の外へ移る部分は、受け先の行が同じ強さで持つことを人が確かめて 04 に記録するまで、今の行が有効（`D-2026-12-03-20` の (4)(c)(i)）。
- PG の `#[ignore]` 試験は未実行で、根拠にしていない。名前・型は仮称。

## 6/6（#805）結果の記録

### 実行の結果（事実。合否の判定ではない）

実行日 2026-12-15。実行したコミットは `b30cf9a1` に 6/6 の変更（コメント・doc・本記録だけ）を載せた作業ツリー。spec の基準は pin 済みの `287e549`。

| コマンド | 結果の行 | 終了コード |
| --- | --- | --- |
| `cargo test -p fandhe-auth-core --locked --test db_contract_revocation_notice` | `6 passed; 0 failed` | 0 |
| `cargo test -p fandhe-auth-db-tests --locked --test revocation_notice_fake` | `2 passed; 0 failed` | 0 |
| `cargo test -p fandhe-auth-db-tests --locked --test contract_domains` | `16 passed; 0 failed`（空の `cases()` が 0 件であることの試験を含む） | 0 |
| `cargo test -p fandhe-auth-db-tests --locked --test mutation` | `100 passed; 0 failed`（M13-1 の 7 件を含む） | 0 |
| `cargo test -p fandhe-auth-adapter-pg --locked --test revocation_notice_contract_pg --test revocation_notice_pg -- --ignored`（PG 参照実装。Docker） | `2 passed; 0 failed`（`revocation_notice_contract_pg`。失敗の注入と正常系）・`1 passed; 0 failed`（`revocation_notice_pg`） | 0 |
| `make lint` | 指摘 0 件 | 0 |
| `make test` | 合計 2494 passed、0 failed | 0 |
| `make check` | 指摘 0 件 | 0 |

- PG の実測は 4 種 × 注入点 3 の失敗注入の契約ケースと、正常系の 1 本。出力に ID・`jti`・セッション値・接続文字列は出ていない。
- `make check` は上の表のとおり終了コード 0。`make api-diff` は流していない（未実行）。

### 成果物との対応

| 成果物（05 の `TASK-602`） | 置き場 | PR |
| --- | --- | --- |
| 失効と outbox の契約の操作と実装 | `crates/core/src/db_contract/revocation.rs`・`crates/adapter-pg/src/revocation.rs` | #6812・#6817 |
| 失敗の注入の契約テスト | `crates/db-tests/src/contract/revocation/notice.rs`・`crates/adapter-pg/tests/revocation_notice_contract_pg.rs`・`crates/db-tests/tests/revocation_notice_fake.rs` | #6823 |
| 変異（M13-1） | `crates/db-tests/tests/mutation/revocation_notice_m13_1.rs` | #6828 |
| RVPG との対応表 | 本ファイルの 5/6 の節 | #6832 |

### 公開の契約の変更（LIB-12）

- #6812（`!`）: 公開 trait `RevocationStore` に、既定の実装の無い必須メソッドを 4 つ足した（`revoke_session_with_notice`・`revoke_principal_with_notice`・`revoke_credential_with_notice`・`revoke_agent_registration_with_notice`）。既存の実装者は 4 口を同時に実装する。
- #6817（`!`）: adapter-pg の `PgRevocationStore` が 4 口を実装した（上の必須化に追随）。
- #6823: db-tests の公開の項目を足した（`RevocationTargetKind`・`RevokeInjection`・`NoticeFixture`・`RevocationEffects`・`RevocationNoticeSeed`・`RevocationInterruptedRevoke`・`RevocationNoticeReadBack`・`notice_cases`）。名前・型は仮称で人の確認待ち。
- 6/6 の変更はコメントと doc だけで、公開 API は変えていない。

### `TODO(TASK-602)` の扱い（Claude の判断。人の確認待ち）

4 か所の `TODO(TASK-602)` は 0 件にした。

| 箇所 | 結論 | 理由 | 新しい追跡先 |
| --- | --- | --- | --- |
| `OutboxNoticeSeed`（`db-tests/src/contract/revocation.rs`） | 置き換えない。TODO を外し理由を doc に書いた | 記録の操作は通知の `entry_id`・`jti` を実装が付け、呼び出し側は選べない。貸出の表は投入した ID を数えて合否を決めるので、置き換えると集計の作り直しと既存ケースの期待の変更になる（`AUDB-6`） | なし |
| 空の `revocation::cases()` | 空のまま残す。TODO を外し doc を直した | 試験 `contract_domains` が 0 件を確かめる。`notice_cases` は追加の trait 境界を要り、入れると型が変わる。0 件の表は実測なしで充足の根拠にならない | なし |
| `SessionStore` の失効の 2 操作（`core/src/db_contract/session.rs`） | 中身は未決のまま、追跡先だけ移した。決める人は利用者 | 残すか畳むか、通知の義務を足すかは、呼び出しを通知つきの失効に結ぶ段の判断 | `TASK-376`（#2370） |
| `TokenStore` の系列の失効（`core/src/db_contract/token.rs`） | 追跡先を移した | 系列の失効は `AUDB-62` の 4 種の外で、refresh の系列を含む失効と通知の同じ単位は `AUDB-47` の成果物 | `TASK-608`（#1475） |

### `ACPT-7`

模擬・偽の実装・PG 参照実装での合格は、`AUDB-62` と各 `RVPG` の確定にも組込み先の合格にも数えない。行のステータスは変えておらず、判定と「確定」への変更は人が行う。AI のレビューの合格を安全の確定として扱わない（`CG-2`）。名前・型は仮称。

## 残り

- 系列（refresh・`jti`）の失効と通知: `TASK-608`（#1475）。
- `SessionStore` の失効の 2 操作の扱い（未決。決める人は利用者）: `TASK-376`（#2370）。
- PG に当てる M13-1 の検知: `TASK-627`（#3254）。
- 呼び出しの経路での 4 種 × 100 回と本人単位の 4 経路: `TASK-376`・`TASK-233`（#3368）。
- `RVPG` の各「残り」: 5/6 の表の追跡先のとおり。
- `AUDB-62`（28〜37）と 05（28・37）の範囲の書き方の差を spec 側で揃えるか: spec repo の作業で、決める人は利用者。
- `make api-diff` は未実行。

2026-12-15 の追記（TASK-594 4/6・#780。上の文は記録した時点のもので、書き換えない）: refresh の再利用の経路の通知の記録は、#780 で参照実装（`crates/adapter-pg`）に入った。`AUDB-47` の本人単位の失効と通知の契約の操作は `TASK-608` のまま。
