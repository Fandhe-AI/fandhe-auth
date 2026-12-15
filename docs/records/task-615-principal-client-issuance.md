# TASK-615 本人 × クライアントの発行の記録

`TASK-615`（#1539。`AUDB-67`）の記録。1/6（#1540）で、書く操作・引く操作の署名の下書きと、外へ返す口を作らない方針を足した。2/6 以降も、このファイルに節を追記する。
名前・型・形はすべて仮称で、人の確認待ち。この記録は `AUDB-67`・`RVPG-25` を確定にしない（`ACPT-7`）。
spec の本文は写さず ID で引く。基準は pin 済みの spec の `287e549`。組込み先の名前・ID・値は書かない。
この段はコードを変えない。trait に必須メソッド、`NewIssuance` に必須欄を足すと、`IssuanceStore` の実装箇所（参照実装・契約テストの模擬・doctest）が全て壊れ、2/6・3/6 の範囲と重なるため、設計だけを記録する。
置き場は、対応表で `AUDB-67` が core の契約（仮称 `IssuanceStore`）になっている。2026-12-03 の線引きで移る予定は見当たらず、今の行の要求で設計する（移る予定が無いことの断定はしない）。

## 1/6（#1540）現状

- `IssuanceStore`（`crates/core/src/db_contract/issuance.rs`。`TASK-604`）: `issue_with_request_id(&NewIssuance)`・`issuance_exists(&IssuanceRequestId)`。`NewIssuance` は要求 ID だけを持ち、欄の追加は後の TASK に委ねてある（破壊的変更）。
- ほかの発行の口: `AuthCodeStore::exchange_auth_code`（`TASK-589`）、`TokenStore::rotate_refresh`（`TASK-594`）、`DeviceRequestStore::exchange_device_request`。いずれも本人と `client_id` を引数に持たない。
- `db_contract` に汎用のクライアント ID の型は無い。あるのは監査用の `AuditClientId`（`audit.rs`）と、`client_registry.rs` の crate 内限定の `ClientId` だけ。
- 失効と通知: `RevocationStore::revoke_principal_with_notice`（`TASK-602`）は、通知を失効した `sid` の行ごと・登録ごとに積む。本人単位の通知の宛先を発行の記録から決める形は無い（本人単位の通知は `TASK-386`・`TASK-387`、宛先の制限は `TASK-389`）。
- `AUDB-67` の記録に当たる表・操作は、契約にも参照実装にも無い。

## 1/6 節 1: 書く操作の下書き

擬似シグネチャで、コンパイルしない。すべて仮称。核は、`AUDB-67` (b) の「発行と同じトランザクションで書く」と、`AUDB-2`・`AUDB-3`（トランザクションを外に出さない）の両立である。
発行の後に、記録だけを書く呼び出しを別に出す形は (b) を満たせないので採らない。

```rust
// 値の型（仮称）。欄は private。Debug は値を出さない（SECR-23）。空の ID は作れない。
PrincipalClientIssuance::new(principal: PrincipalId, client: IssuedClientId, at_ms: i64)

// 案 W1: 発行の入力が記録を必須の欄で持つ。
NewIssuance::new(request_id: IssuanceRequestId, record: PrincipalClientIssuance)
// 操作は今の署名のまま。発行の操作自身が、同じ原子的な操作の中で記録を書く。
fn issue_with_request_id(&self, new: &NewIssuance) -> impl Future<Output = Result<IssuanceOutcome, StoreError>> + Send;
```

- 案 W1（Claude の推す案。決定ではない）: `(本人, client_id)` に一意の条件を置き、既にあれば何もしない 1 文の条件付きの書き込みにする。同じ組の 2 回目以降も発行は成功し、行は 1 行のまま（(a)）。記録の重複を `Rejected` にせず、発行の結果を変えない。
- 記録が書けないときは発行ごと失敗にする（「発行したのに記録が無い」0 件。(b)）。型では縛れず、実装の義務で、4/6 の失敗の注入で確かめる。
- 時刻は引数（`at_ms`。`AUDB-16`）。成否不明は `Unknown`（`AUDB-28`）、拒否は再試行しない（`AUDB-30`）、DB の誤りを運ばない（`AUDB-5`）、既定の実装を置かない（`HOST-23`）。
- 案 W2: 発行の口とは別に、記録だけを書く口 `record_principal_client_issuance(&PrincipalClientIssuance)` を足す。(b) を満たすには、実装が発行と同じトランザクションの中から内部で呼ぶことになり、契約の口としては外から単独で呼べてしまう。単独で呼べる口は「記録だけ」「発行だけ」の状態を作りうるので、W1 を推す。
- `Recorded<…>` を引数に取るか: `HOST-11` の記録は監査の記録（`AUDB-52`。`TASK-619` の範囲）を指し、発行の記録（`AUDB-67`）は別物と読む。W1 は発行の操作の引数の形に従い、`Recorded` を足すかは `TASK-619` と合わせて決める未決として置く（断定しない）。
- 他の発行の口（`exchange_auth_code`・`rotate_refresh`・`exchange_device_request`）に同じ欄を足すかは未決（節 4）。足さない間、その経路の発行は記録に載らない欠けになる。
- 2/6 への申し送り: `crates/core/src/db_contract/` の doc・コードには、`scripts/check-db-contract.sh` が見る語（問い合わせ文の語など）と、禁止の名前（trait 名・関連型名・引数名）を使わない。

## 1/6 節 2: 引く操作の下書き

```rust
// 置き場の案は節 4。仮称。
fn issued_clients_of_principal(
    &self,
    principal: &PrincipalId,
) -> impl Future<Output = Result<Vec<IssuedClientId>, StoreError>> + Send;
```

- 読み取りだけで 1 文。トランザクション・接続・ロックを外に出さない（`AUDB-2`・`AUDB-3`）。
- 返すのは、その本人の行のクライアント ID だけ。他の本人の行を含めない（(d)）。未知の本人は `Ok(vec![])`（`list_credentials` と同じ形。`THRT-25`）。並び順は保証しない。
- 失敗は空に倒さず `Err`（`Retryable`・`Unknown`）にする。空に倒すと通知の宛先の漏れになる（`RVPG-25`）。
- 入力は本人だけ。クライアントから本人を引く逆引き、複数の本人をまとめて引く口、ページ送りのカーソルは作らない。
- (c)（停止・削除の確定と別クライアントの発行の同時）: 案 R1（Claude の推す案。決定ではない）は、本人単位の失効・通知の操作が、自分の原子的な単位の中で記録を読んで宛先を決める。一覧を呼び出し側が読んで失効の入力にする 2 往復は作らない（`AUDB-2`。`TASK-608` の記録の (C) と同じ規則）。
  加えて、発行の操作は、停止・削除が確定した本人への発行を拒否する（または同じ行のロックで直列化する）ことを実装の義務とし、5/6 で確かめる。(c) の期待は spec 上も書き手の読みである。
  案 R2 は、引く口を組込み先の通知の組み立てが別に呼ぶ形で、競合の窓が残るので推さない。

## 1/6 節 3: 外へ返す口を作らない方針

- 引く口は、`crates/core/src/db_contract/` の中の保存の契約の口（組込み先のストレージへ渡す口）にだけ置く。`scripts/check-audit-ids.sh` の境界 B に当たる。
- 作らないもの:
  - `db_contract` の外の公開の関数・型で、本人と発行済みクライアントの対応を返すもの。
  - 組込み先・利用者・クライアントへ、対応を照会させる口。
  - クライアントから本人の一覧を引く逆引き。
  - クライアントをまたぐ対応（ある本人が他にどのクライアントを使っているか）をクライアントへ返す経路。
  - 名前が `View` で終わる・`Export` を含む型と、カーソル付きの一覧。
- 本体の中の使い道は、本人単位の通知の宛先の決定（`RVPG-25`。`TASK-386`・`TASK-389`）に限る。通知の本文に他のクライアントの ID を載せない（`AAUD-22`・`AAUD-42` と同じ向き）。
- 新しい型の `Debug` は値を出さない。ログ・誤り応答に本人 ID とクライアント ID の対応を出さない（`SECR-23`・`AUDB-5`）。
- 確かめ方（3/6・6/6 向け）: `make audit-ids`（`make check` に入る）が 0 件のままであること。発見的な走査で、合格を `AUDB-67`・`AAUD-42` の確定の根拠にしない（`CG-2`・`ACPT-7`）。新しいクライアント ID の型を走査の内部 ID の集合に足すかは未決（人に伺う）。

## 1/6 節 4: 未決（決める人は利用者）

- 書く操作を W1 と W2 のどちらにするか。W1 なら、他の発行の口のどれに欄を足すか（どれが `AUDB-67` の「発行」に当たるか）。`Recorded` を足すか（`TASK-619` と合わせる）。
- 引く操作の置き場: `IssuanceStore` に足すか、`RevocationStore` の失効の操作の中だけで読む（公開の引く口を持たない）か、新しい trait か。
- クライアント ID の型: (i) 新しい不透明な型（仮称 `IssuedClientId`）を `db_contract` に置く、(ii) `AuditClientId` を共用する、(iii) 登録の口の `ClientId` を公開して使う。
- 停止・削除された本人への発行を拒否する形と、その拒否の種別。
- 有効化の通知（`TASK-387`）で、停止中に記録が増えないことの扱い。
- 記録の保持期間・削除の扱い（`AUDB-67` は更新・削除を禁じていない。本人の削除の後に行を残すか）。
- 名前（すべて仮称）。

## 1/6 節 5: 段との対応

| 段 | 受け持つ下書き |
| --- | --- |
| 2/6（#1541） | 節 1 の書く操作。同じ組で何度書いても 1 行 |
| 3/6（#1542） | 節 2 の引く操作。他の本人の行を含まない・外へ返す口が無い（節 3） |
| 4/6（#1543） | (a) 100 回発行して 1 行、(b) 途中失敗の注入で「発行したのに記録が無い」0 件 |
| 5/6（#1544） | (c) 停止（削除）の確定と別クライアントの発行の同時 100 試行。期待は書き手の読みと注記 |
| 6/6（#1545） | 4 通りの一式の実行と `RVPG-25` への対応づけ |

## 2/6（#1541）書く操作の実装

- 採った形は案 W1（Claude の案で、決定ではない。節 4 の未決は残る）。`NewIssuance` が記録 `PrincipalClientIssuance`（本人・クライアント・時刻）を必須の欄で持ち、`IssuanceStore::issue_with_request_id` が同じ原子的な操作の中で記録を書く。trait の署名は変えていない。
- 型の名前はすべて仮称で人の確認待ち。クライアント ID は節 4 の選択肢 (i) の不透明な型 `IssuedClientId`（空は作れない・`Debug` は固定の文字列）。記録を外へ返す口は作っていない（節 3）。
- PostgreSQL 参照実装（試験の準備専用の表。migration ではない）: 記録の表 `principal_client_issuances` に `(principal_id, client_id)` の一意制約を置き、発行は data-modifying CTE の 1 文で書く。記録の重複は `DO NOTHING` で吸収する。外側の `issuances` の 1 行だけが影響行数になるので、同じ組の 2 回目以降も `Issued` になり、既存の `outcome`・`classify` が使える。要求 ID の重複は文全体が巻き戻り、記録は増えず `AlreadyIssued` になる。
- 顕在化した未決（決める人は利用者）: 同じ要求 ID で記録の中身が違う発行は、今は `AlreadyIssued` で記録を足さない。同じ組・別の時刻の発行は、先に書いた行を残す。
- 他の発行の口（`exchange_auth_code` など）には記録の欄が無い。`Recorded` も足していない。
- 確かめたこと: 契約ケース `AUDB-67/record-same-pair`、偽の実装（組の重複を拒否に写す変種で不合格）、PG の `make it-db`（同じ組で 5 回発行して 1 行・再発行で増えない・別の組は別の行）。合格を `AUDB-67` の確定の根拠にせず、参照実装の合格を組込み先の合格に数えない（`CG-2`・`ACPT-7`）。

## 3/6（#1542）引く操作の実装

- 置き場は `IssuanceStore`（節 2 の下書きのとおり。Claude の案で、決定ではない。節 4 の未決は残る）。必須メソッド `issued_clients_of_principal(&PrincipalId) -> Result<Vec<IssuedClientId>, StoreError>`（仮称）を足した。既定の実装は置かない（`HOST-23`）。新しい型は足していない。
- 契約: 読み取りだけ。その本人の記録のクライアント ID だけを返し、他の本人の行を含まない（`AUDB-67` の (d)）。同じクライアントは 1 回だけ。未知の本人は `Ok(vec![])` で区別しない（`THRT-25`）。失敗は空に倒さず `Err`（`RVPG-25`・`AUDB-28`）。並び順・件数の上限・ページ送りは置かない（未決）。
- 外へ返す口・逆引き・複数の本人をまとめて引く口は作っていない。本体の中の使い道は本人単位の通知の宛先の決定に限る。案 R1（失効の操作の中で読む）への結線は 5/6 以降。
- 契約ケース `AUDB-67/read-own-records`（本人 0xA4〜0xA6・クライアント 0xC4〜0xC6・要求 ID の末尾 20〜24）。集合で比べ、他の本人の行・重複・`Err` を不合格に数える。偽の実装の変種（全部を返す・常に空・重複・失敗）はこのケースだけが不合格になる。
- PostgreSQL 参照実装: `principal_client_issuances` から `principal_id = $1` の `client_id` を引く 1 文。変換できない値は捨てず `Unknown`、誤りは既存の `classify_lookup`。
- 確かめたこと: `make lint`・`make test`・`make check`（`audit-ids` を含む）が終了コード 0。`git grep` で新メソッドの使用箇所が `crates/core`・`crates/db-tests`・`crates/adapter-pg` の中だけであること。`make it-db` と `make lib-api` は未検証。発見的な確かめで、`AUDB-67`・`AAUD-42` の確定の根拠にしない（`CG-2`・`ACPT-7`）。
- 未決のまま: `IssuedClientId` を `check-audit-ids.sh` の内部 ID の集合に足すか（人に伺う）、並び順・上限、R1 の結線。
- 件数の扱い（未決。決める人は利用者）: 上限・ページ送り・カーソルは決めておらず、今の契約は本人の記録を全件返す。件数が多い本人でも切り詰めず、1 回の読み取りで全件を返す。通知の宛先の決定で想定する規模は未確定で、上限やカーソルの契約は決定の記録の後に足す。

## 4/6（#1543）発行と同じ原子的な操作で書く試験

- 足した契約ケース（`crates/db-tests/src/contract/issuance.rs`）: `AUDB-67/hundred-issues-one-record`（(a)。同じ組へ別の要求 ID で 100 回発行しても全て `Issued`、引くと 1 件）と、`AUDB-67/issued-implies-recorded`（(b) のうち契約から見える部分。`Issued` を返した 100 の別々のクライアントが引いた記録とちょうど一致）。失敗の注入は契約の側からできず、参照実装の試験が持つ。回数は試験の条件で要件の値ではない（`THRT-29`）。
- 偽の実装（`tests/issuance_fake.rs`）: 「`Issued` を返すのに組を記録しない」変種を足し、新ケースで不合格になることを確かめる。引く操作の変種は、不合格になるケースの ID の集合を明示して比べる形に直した。ケースの件数は 4 から 6。
- PostgreSQL 参照実装（`crates/adapter-pg/tests/issuance_record_tx_pg.rs`。`#[ignore]`）:
  - 試験 A: 同じ組で 100 回発行して記録は 1 行、発行の行は 100、`first_issued_at_ms` は 1 回目のまま。
  - 試験 B: 試験ファイルの中だけの DDL（制御の表とトリガー）で、`issuances` と記録の表の BEFORE・AFTER の 4 点に失敗を注入する。新しい組で各点 100 回、既存の組（記録を書かない経路）で 3 点各 100 回。全て `Err(Unknown)`、発行の行・記録とも残らず、記録は不変。「発行したのに記録が無い」件数は 0。CTE 内の 2 つの書き込みの順序は保証されないので、4 点全部に注入して順序を断定しない。
  - 対照: 2 文に分けた書き手では同じ数え方が 1 件を数える。数え方の確かめで、参照実装の集計には含めない。
- 確かめたこと: `make lint`・`make test`・`make check` と、`cargo test -p fandhe-auth-adapter-pg --locked --test issuance_record_tx_pg -- --ignored`・`--test issuance_contract_pg -- --ignored`（結果は PR 前の確認に記す）。合格は参照実装の範囲で、`AUDB-67` の確定の根拠にしない（`CG-2`・`ACPT-7`）。
- 範囲外・未決（決める人は利用者）: 同時の発行と停止・削除との競合は 5/6、4 通りの一式と `RVPG-25` への対応づけは 6/6。ほかの発行の口は記録の欄を持たず、この試験の範囲外のまま。

## 5/6（#1544）停止（削除）の確定と別クライアントの発行の同時の試験

- 足したもの: 契約ケース表 `issuance::stop_race_cases`（`AUDB-67/stop-race`〔同時〕・`AUDB-67/issue-then-stop`・`AUDB-67/stop-then-issue`。各 100 試行）と、試験の準備専用の trait `IssuanceStopSeed`（仮称。契約の操作ではない。既定の実装は置かない）。既存の `cases()` の境界は広げていない。
- 判定: 確定の前に成功した発行と、`Issued` を返した発行のクライアントは、後で引いた記録に含まれる（漏れ 0 件）。`Rejected` は種別を問わず可（拒否の種別は未決。`THRT-25`）で、拒否した発行の記録が残れば不合格。`Unknown`・`Retryable` は不合格（`AUDB-6`）。
- 注記（書き手の読み。決定ではない）: (c) の期待は spec 上も書き手の読みである。契約に本人の停止・削除の操作は無いので、確定は本人単位の失効 `revoke_principal_with_notice`（`RVPG-3` の停止・削除が起こす失効）で代えた。後で引く形は確定の後も記録が残ることを暗に求めるが、記録の保持・削除（節 4）は未決で、決定として扱わない。
- 見られないこと: 宛先を決めた後に書かれた発行の漏れ（`A-2026-10-16-20` の (3) の競合）。失効が記録を読んで宛先を決める結線（案 R1）が未結線のため。`TASK-386`・`TASK-389` で扱う。
- 偽の実装（`tests/issuance_stop_race_fake.rs`）: 正しい実装と、確定の後の発行を拒否して記録しない変種は合格。確定の後の発行が `Issued` で記録しない・確定が記録を消す・拒否したのに記録を書く変種は、新しいケースだけが不合格になる。
- PostgreSQL 参照実装（`crates/adapter-pg/tests/issuance_stop_race_pg.rs`。`#[ignore]`）: 表を 3 ケースで流して不合格 0。実並行（別タスク・別接続で 100 試行）は、含まれた 100・拒否 0・漏れ 0・その他 0。参照実装は停止済みの本人への発行の拒否を持たないので、拒否の分岐は通らなかった。
- 未決（決める人は利用者）: 停止・削除が確定した本人への発行の拒否の義務と種別、記録の保持・削除、型・ケースの名前（すべて仮称）。4 通りの一式と `RVPG-25` への対応づけは 6/6（#1545）。
- 合格は参照実装の範囲で、`AUDB-67` の確定の根拠にしない（`CG-2`・`ACPT-7`）。

## 6/6（#1545）4 通りの一式の実行と `RVPG-25` への対応づけ

- 一式の入口: 既存の 2 つの表（`issuance::cases`・`issuance::stop_race_cases`）を同じ実装に流し、4 通りの各ケース ID がちょうど 1 回実行され、不合格 0 であることを ID で照らす試験を足した（件数で代えない。`AUDB-6`）。公開 API は足していない。
- 4 通りと試験の対応:

| 通り | 契約のケース ID | 参照実装の試験（`crates/adapter-pg/tests/`。`#[ignore]`） |
|---|---|---|
| (a) | `AUDB-67/hundred-issues-one-record` | `issuance_record_tx_pg.rs::hundred_issues_of_one_pair_keep_one_record_row`、`issuance_pg.rs::principal_client_record_is_one_row_per_pair` |
| (b) | `AUDB-67/issued-implies-recorded`（契約から見える部分） | `issuance_record_tx_pg.rs::injected_failure_never_leaves_issue_without_record`（失敗の注入。本体） |
| (c) | `AUDB-67/stop-race`・`AUDB-67/issue-then-stop`・`AUDB-67/stop-then-issue` | `issuance_stop_race_pg.rs::contract_cases_pass`・`real_concurrency_never_loses_an_issued_record` |
| (d) | `AUDB-67/read-own-records` | `issuance_pg.rs::issued_clients_are_read_per_principal_without_writes` |

  `AUDB-67/record-same-pair` は書く操作の前提で (a) の補助。4 通りには数えない。一式の試験は偽の実装が `issuance_stop_race_fake.rs::record_suite_*`、PostgreSQL が `issuance_stop_race_pg.rs::record_suite_passes_on_one_database`（記録の表の組の重複 0 も確かめる）。
- `RVPG-25` への対応づけ（本人単位の通知の宛先は発行の記録で決める。書き手の読み）: (a) は宛先の重複の元を作らない。(b) は記録の漏れで宛先から落ちることが無い。(c) は確定と競う発行が宛先から漏れない（宛先を決めた後の発行は見られない）。(d) は他の本人のクライアントへ誤送せず、未発行のクライアントを返さない。
- 範囲: `TASK-615` が供給するのは記録と本人ごとに引く操作だけ。失効の操作が記録を読んで宛先を決める結線・絞り込み・送出は `TASK-386`・`TASK-389`。`RVPG-25` のセッション単位の半分も範囲外。`AUDB-67`・`RVPG-25` は検討中のままで、確定は人が行う（`ACPT-7`・`CG-2`）。
- 実行結果: `cargo test -p fandhe-auth-db-tests --locked --test issuance_stop_race_fake` は 9 passed, 0 failed。`cargo test -p fandhe-auth-adapter-pg --locked --test issuance_contract_pg --test issuance_pg --test issuance_record_tx_pg --test issuance_stop_race_pg -- --ignored` は 1・4・2・3 passed、failed 0（実並行は recorded=100 rejected=0 leaked=0 other=0）。合格は参照実装の範囲で、確定の根拠にしない。
- 未決は 1/6 節 4 と 5/6 のとおり（停止した本人への発行の拒否の義務と種別、記録の保持と削除、件数の上限、名前は仮称、ほかの発行の口に記録の欄が無いこと）。
