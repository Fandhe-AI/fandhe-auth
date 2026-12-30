# TASK-793 進行中の状態の保存と一度だけの消費（`FlowStateStore`）の記録

`TASK-793`（親 Issue #5503、MS-4）の記録の置き場。対象のビヘイビアは `AUDB-73`（Must・検討中）。
1/6（Issue #5504）の節を埋め、2/6〜6/6 は見出しだけ置く。コードと試験は 2/6 以降、使い方の文書は 6/6 で扱う。
2026-12-17 追記: 2/6〜6/6 の節も埋めた（上の文は書いた時点のもの）。

この文書は設計の整理で、判定・値の決定・「確定」への変更は人が行う（`ACPT-7`）。
型や試験があることを `AUDB-73` を満たしたことと読まない（CG-2）。spec の本文は転記せず、ID と位置で引く。
名前（`FlowStateStore`・`put`・`consume_once`・`StateKey` ほか）は全て仮称〔提案〕。

- 基準: `docs/spec` の pin（`9d9f12c…`）の `04-behavior/db-contract.md` の `AUDB-73` の行と「`AUDB-73` の項目ごとの保存形」の表、
  `05-tasks.md` の `TASK-793`。実装は origin/main の `1884b33c` の `crates/core/src/external_login/` の仮の契約（`TASK-729` 5/10・8/10）を読んだ。

## 1/6 契約の形の整理（#5504）

### 1. 目的と分担

- `AUDB-73` は、外部ログインの進行中の状態（`FlowState`）の保存と一度だけの消費の契約（`FlowStateStore::put`・`consume_once`）を求める。
- 置き場は `split`（`AUDB-73` の 2026-12-05 追記。`D-2026-12-05-4`）。
  - 本体に残る部分（core）: 契約 trait の操作の意味・原子性・契約テストの期待。
  - 外へ移る部分（予定の置き場は組込み先）: 契約を満たすストレージ実装と、`code_verifier` を暗号化する鍵の保管。
    受け先の行が同じ強さで持つことを人が確かめて 04 に記録するまで、行の要求値は今のまま有効（`D-2026-12-03-20` の (4)(c)(i)）。
- 本体は I/O・時刻・ログを持たない（`DPOL-1`）。時刻は引数で受ける（`AUDB-16`）。

### 2. 契約の項目の一覧（名前は全て仮称〔提案〕）

| 項目 | `AUDB-73` の前提にあるか | 保存形（`AUDB-73` の表） | 取り出し・照合 | 今のコード | 根拠 |
| --- | --- | --- | --- | --- | --- |
| 保存の鍵 `state` | ある | 鍵なしの SHA-256 | 提示値のハッシュで引く。取り出さない | `StateKey`（組込み先の `StateKeyPort::derive` が作る秘密値の型。空は作れない） | `SECR-34`・`PLG-5` |
| 期限 `expires_at` | ある（値は設定で未決） | UTC の Unix ミリ秒 | 消費の判定に使う | `FlowState` の `expires_at_ms`（`i64`） | `PLG-4`・`AUDB-16` |
| 接続 ID | ある | 状態に固定 | 消費の結果で取り出せる | `PinnedConnection` の中 | `PLG-1` |
| Plugin の ID | 列挙に無い | （表に無い） | 取り出せる | `PinnedConnection` の中にある | 差。足すかは 5 章 |
| 目的 | ある（ログイン／連結／step-up） | 状態に固定 | 取り出せる | `FlowPurpose` | `PLG-1` |
| 処理 ID | ある | （表に無い） | 取り出せる | `FlowId` | `PLG-2` |
| ブラウザとの結び付けの値 | ある | 比較用のハッシュ | 取り出さず、提示値のハッシュと比べる | `BindingDigest` | `PLG-2` |
| `nonce` | ある | 比較用のハッシュ | 取り出さず、提示値のハッシュと比べる | `Option<NonceDigest>`（OIDC だけ） | `PLG-7` |
| `code_verifier` | ある | 組込み先の鍵で暗号化 | コード交換のときだけ復号。ログ・監査・イベントに出さない | `SealedCodeVerifier` | `PLG-6`・`HOST-13` |

- 今の `FlowState` は欄が非公開で、作る口は crate 内の `FlowState::pin` だけ。
  組込み先の保存の実装が、保存先から組み立て直す公開の口が無い（`external_login.rs` の `TODO(TASK-793)`）。5 章に入れる。

### 3. 操作・結果・誤りの一覧

| 操作 | 期待 | 結果・誤り | 今のコード |
| --- | --- | --- | --- |
| `put(key, state)` | 既存の鍵を上書きしない（消費済みを未消費に戻さない） | `Stored`／`AlreadyExists`。失敗は `FlowStoreError` | `store_flow_state` は `AlreadyExists` も失敗も fail-closed で拒否し、保存が成功するまで IdP へ進めない |
| `consume_once(key, now_ms)` | 未消費で `now_ms < expires_at_ms` のときだけ中身を返し、同時に消費済みにする。判定と印は 1 つの条件付きの更新（`AUDB-2`）。消費の後は中身を残さず印だけ残す | `Consumed(FlowState)`・`AlreadyConsumed`・`Expired`・`NotFound`（`PLG-3`） | `consume_flow_state` が期限を確かめ直し（`PLG-4`）、外向きの失敗は `CompleteError` の 1 種類に畳む（`PLG-32`） |

- 誤りの型: 今は `FlowStoreError { Retryable, Unknown }`。`Unknown` を成功と読まない（`AUDB-28`）。
  `db_contract` の共通の `StoreError`（`Retryable`・`Rejected(Rejection)`・`Unknown`。`AUDB-5`・`AUDB-30`）とは別の型で、この差を 5 章で扱う。
- `db_contract` の規則との照合:
  - `AUDB-1`（汎用の CRUD を置かない。書き込みの操作は領域の意味を持つ名前）: 汎用 CRUD ではない。ただし `put` は領域の意味が薄く合わない可能性がある（先例は `issue_webauthn_state`・`consume_webauthn_state`）。名前は仮称で、置き場と一緒に人が決める。
  - `AUDB-2`・`AUDB-3`（読んでから書く 2 呼び出しに割らない）: `consume_once` は 1 操作で、合う。
  - `DPOL-37`・`LIB-3`（DB の具象型・トランザクションを出さない）: 今の trait は出していない。合う。
- 先例は `db_contract/webauthn_state.rs`（`AUDB-9`）。`consume_webauthn_state(&id, now_ms) -> Result<Option<_>, StoreError>` は、
  期限切れ・消費済みを `Rejected(..)` で返し、無ければ `Ok(None)` を返す。今の `ConsumeOutcome` の 4 区分とは形が違う。
- `HOST-11`（状態を変える操作の記録を同じ単位で書く）が挙げるのは、発行・失効・連結・解除・本人の作成である。
  進行中の状態の保存・消費が入るかは原文から読み切れない。先例の WebAuthn の state は `Recorded` を取らない。これは書き手の読みで、人が確かめる。

### 4. 一度だけの消費の期待（受け入れ条件 (b)(c)）

`AUDB-73` の操作 (1)〜(5) ごとの、期待・今の確かめ・受け持つ段。

| 操作 | 期待 | 今の確かめ（`TASK-729`。crate 内） | 受け持つ段 |
| --- | --- | --- | --- |
| (1) 同じ `state` を同時に消費 | 成功はちょうど 1 件（`AUDB-15` と同じ形。2 プロセス × 32 接続） | プロセス内だけ（`aud2_concurrent_consumes_have_exactly_one_winner`・契約テスト）。メモリ実装はプロセスをまたぐ原子性の証拠にならない（`LIB-6`） | 3/6 メモリ、4/6 参照実装、5/6 契約テスト |
| (2) 期限の境界 3 点と過去側・近傍・未来側の時刻 | 「有効・期限切れ・期限切れ」。結果は渡した時刻だけで決まる（`AUDB-16`） | 一部（`plg4_expiry_boundary_uses_the_given_time_only`・`flow_expiry_tests`） | 5/6 で契約テストへまとめる |
| (3) 消費の後の再提示 | 成功 0 件（`AlreadyConsumed`） | 確かめ済み（`plg3_second_consume_is_rejected_by_contract_and_by_function`） | 5/6 で契約テストに含める |
| (4) 保存の全体のダンプの走査 | `state`・`nonce`・結び付けの値・`code_verifier` の平文（各形）の一致が 0 件。`code_verifier` は暗号化した形で、コード交換のときだけ復号 | 確かめていない | 4/6・5/6 |
| (5) 消費を「読んでから無条件に書く」2 操作に分ける変異 | 契約テストで検知される | メモリだけ（`plg3_split_consume_is_found_only_by_the_concurrent_check`） | 5/6 で参照実装にも当てる |

- 接続・目的は消費の結果で取り出せる。結び付けの値と `nonce` は取り出さず、ハッシュで比べる。
  別の接続・目的・ブラウザでの完了の拒否は本体の判定（`PLG-1`・`PLG-2`）で、契約の外。
- 復元の後の失効し直し（候補）: `ORST-23` の 2026-12-12 の追記（`D-2026-12-12-15`）と `05-tasks.md` の `TASK-793` の 2026-12-12 の扱いは、
  外部ログインの進行中の状態も、復元の後の手順 (b) で失効し直す対象に入るとする（Claude の案。`TASK-566` より後に着手するときは本タスクが対象と試験に足す）。
  2026-12-14 時点で `TASK-566`（#3219）は着手前で、本タスクが先に着手する。まとめて失効し直す操作をこの契約に足すか、どの段で足すか、`TASK-566` に任せるかは人が決める（5 章）。
  1/6 では操作を足さず、候補として挙げるだけにする。

### 5. 決まっていないこと（人が決める。`ACPT-7`）

1. 置き場: `external_login::flow_store`（crate 内）に残すか、`db_contract` の領域 trait として移すか。`db_contract` の説明は「Plugin の登録簿の口は AUDB の契約ではないので移さない」とするが、`FlowStateStore` は `AUDB-73` の契約である。crate を分けるかは `LIB-15` の判定の記録まで行わない（`D-2026-12-03-20` の (5)(d)・`DPOL-38`）。
2. 公開の範囲: `pub(crate)` から `pub` へ変えるか。公開するなら、互換を壊す追加にあたるか（破壊的変更の印の要否）を確かめる。
3. 誤りの型: `FlowStoreError` を残すか、`StoreError` に揃えるか。結果の 4 区分を列挙のまま残すか、先例の形（`Result<Option<_>, StoreError>`）に寄せるか。
4. 組込み先が保存先から `FlowState` を組み立て直す公開の口の形と、その安全条件。要求の値から接続・Plugin を作る経路を持たないこと（`PLG-1`）を保つ。
5. Plugin の ID を契約の項目として足すか（`AUDB-73` の列挙に無く、コードにはある）。
6. `put` の `AlreadyExists` の扱い（今は fail-closed）を契約の期待にするか。
7. 復元の後の失効し直しの操作（4 章の最後の項）。
8. `HOST-11` の当てはめ（保存・消費の記録を同じ単位で書くか）。
9. 期限の値（`PLG-4`。#5294・#5295 で追跡）。
10. 名前・module は全て仮称。

### 6. 2/6 以降への申し送り

- 2/6（trait）は 5 章の 1〜4 の答えを待つ。答えが無い間は安全側をとり、今の crate 内の形を崩さず、期待を緩める変更をしない。
- 3/6 はメモリ実装、4/6 は参照実装で、4 章の (1)(4)(5) を担う。5/6 は契約テストで (1)〜(5) を担い、期待を緩めない（`AUDB-6`）。
- 6/6 は使い方の文書。
- 値・鍵・`state`・`nonce`・`code_verifier` の実例を記録・試験名・ログに書かない（`SECR-23`）。

### 受け入れ条件との対応

- (a) 契約の項目の一覧: 2 章。
- (b) `AUDB-73` に沿っているか: 2〜4 章で、各項目・操作を `AUDB-73` の前提・操作・期待と並べた。差（Plugin の ID・誤りの型・組み立て直しの口）は 5 章。
- (c) 一度だけの消費の期待: 3 章の `consume_once` の行と 4 章。

## 2/6 契約の trait（#5505）

5 章 1〜4 に答えが無いため、今の crate 内の形（`crates/core/src/external_login/flow_store.rs`。`pub(crate)`）を変えず、
`AUDB-73` と照らして確かめ、doc と形を固定する試験だけを足した（`ACPT-7`・6 章の申し送り）。名前は全て仮称〔提案〕。

- 操作: `put`（`PutOutcome`: `Stored`・`AlreadyExists`）、`consume_once`（`ConsumeOutcome`: `Consumed`・`AlreadyConsumed`・`Expired`・`NotFound`）。誤りは `FlowStoreError`（`Retryable`・`Unknown`）。

| 観点 | 今の形 | 証拠の試験 | 限界 |
| --- | --- | --- | --- |
| 消費の 4 区分（`PLG-3`） | `ConsumeOutcome` | `audb73_outcome_kinds_are_fixed`・`plg3_second_consume_is_rejected_by_contract_and_by_function` | - |
| 期限は引数の時刻だけ（`AUDB-16`） | `now_ms` を引数で受ける | `plg4_expiry_boundary_uses_the_given_time_only` | - |
| 判定と消費済みの印が 1 つの更新（`AUDB-2`） | trait の doc で要求 | `aud2_concurrent_consumes_have_exactly_one_winner`・契約テストの `Mutant` | 型では縛れない |
| 既存の鍵を上書きしない | `AlreadyExists` | `put_never_overwrites_pending_or_consumed` | - |
| 失敗を成功と読まない（`AUDB-5`・`AUDB-28`） | `Unknown` は fail-closed | `port_and_store_failures_are_rejected_fail_closed` | - |
| `Send + Sync`・future が `Send` | trait 境界 | `futures_are_send` | - |

- 足したもの: trait・module の doc の整理、`audb73_outcome_kinds_are_fixed`。
- 変えていないもの: 置き場・公開の範囲・誤りの型・組み立て直しの口（5 章 1〜4）。答えが出たら別の段で行い、公開するなら破壊的変更の印の要否を確かめる。
- 型や試験があることを `AUDB-73` を満たしたことと読まない（CG-2・`ACPT-7`）。
- 受け入れ条件: (a) trait がある、(b) 保存と消費の操作を持つ、(c) ビルドは PR 本文の検証結果を引く。

## 3/6 メモリ実装

置き場は `crates/core/src/external_login/memory_flow_store.rs`（`#[cfg(test)]`。TASK-729 5/10 で入ったもの）。新しく作らず、`AUDB-73` と照らして確かめ、
足りない試験だけを足した（`ACPT-7`）。名前は全て仮称〔提案〕。

| 観点 | 証拠の試験 | 限界 |
| --- | --- | --- |
| 二重消費の拒否（`PLG-3`） | `plg3_second_consume_is_rejected_by_contract_and_by_function`・`audb73_consumed_row_keeps_only_the_mark`（本段で追加） | - |
| 同時消費で成功 1 件（`AUDB-2`） | `aud2_concurrent_consumes_have_exactly_one_winner`・`plg3_memory_store_passes_the_once_contract` | プロセス内だけ。2 プロセスの原子性の証拠にならない（`AUDB-15`・`LIB-6`） |
| 期限の境界（`AUDB-16`） | `plg4_expiry_boundary_uses_the_given_time_only` | - |
| 期限切れの試みで状態を変えない（`PLG-4`） | `plg4_expired_attempt_leaves_row_pending`（本段で追加） | - |
| 上書きしない | `put_never_overwrites_pending_or_consumed`・`put_rejects_existing_key_without_touching_the_row`（本段で追加） | - |
| ロックの失敗は fail-closed（`AUDB-5`・`AUDB-28`） | `audb28_poisoned_lock_is_unknown_not_success`（本段で追加） | - |
| 消費の後は中身を残さず印だけ | `audb73_consumed_row_keeps_only_the_mark`（本段で追加） | - |

追記（2026-12-30。上の表は記録した時点のもの）: 期限切れの試みは、値を返さず中身を消して消費済みにする形に変え、試験 `plg4_expired_attempt_leaves_row_pending` は無くなった（`D-2026-12-30-9` の (3)(d)）。`SealedCodeVerifier` は `SealedValue` に替わり、組み立て直しは crate 内の `open_flow_state` が行う（`t743-sealed-flow.md`）。

- 足したもの: module doc の整理、上の 4 本の試験（同じ module の `mod tests`。中身を覗く口は足していない）。
- 変えていないもの: 実装の振る舞い・置き場・公開の範囲・誤りの型・組み立て直しの口（5 章 1〜4）・既存の試験と変異の件数。
- 限界: 4 章 (1) の 2 プロセス × 32 接続と (4) のダンプの走査は本段で確かめていない（4/6・5/6 の受け持ちで、4 章の表のまま）。
- 4/6 への申し送り: trait が `pub(crate)` のままでは crate の外の参照実装から実装できず、5 章 1・2 の答えが要る。
  メモリ実装を試験用 feature・別 crate へ出すかは `LIB-6` の読みと `D-2026-12-12-1` の (5)(a) とあわせて人が決める。
- 型や試験があることを `AUDB-73` を満たしたことと読まない（CG-2・`ACPT-7`）。判定の欄は空のまま。
- 受け入れ条件: (a) メモリ実装がある、(b) 同じ鍵の 2 回目の消費は拒否される（上の試験）、(c) 試験の結果は PR 本文の検証結果を引く。

## 4/6 参照実装

置き場は `crates/adapter-pg`（仮称。`publish = false`。#714 の前例を当てた Claude の読みで、本段では確かめていない）の `flow_state.rs`。
core の `FlowStateStore`・`StateKey`・各結果の型は `pub(crate)` で、`FlowState` を保存先から組み立て直す公開の口も無く、5 章 1〜4 は人の判断待ちである。
そのため trait にはつないでいない。行の水準（鍵・期限・不透明な本体のバイト列）の同じ意味の操作を crate 内の型で作った。
答えが出たら薄い `impl FlowStateStore` で 1 対 1 に写せる形にしてある。名前は全て仮称〔提案〕。

| crate 内の型 | core の型 |
| --- | --- |
| `PgPutOutcome` | `PutOutcome` |
| `PgConsumeOutcome`（4 区分） | `ConsumeOutcome` |
| `PgFlowStoreError` | `FlowStoreError` |
| `PgFlowKey` | `StateKey`（組込み先が作る不可逆な鍵のバイト列。`SECR-34`） |

| 観点 | 証拠の試験（`tests/flow_state_pg.rs`・`mod tests`） | 限界 |
| --- | --- | --- |
| 同時消費で成功 1 件（4 章 (1)。`AUDB-2`・`AUDB-15` の形） | `flow_state_concurrent_consume_has_exactly_one_winner_and_no_plaintext`（2 つのプール × 32 接続、20 鍵、成功 1・`AlreadyConsumed` 63、実行件数も表明） | 2 プロセスは接続プールを分けた 2 つの store で表す。OS のプロセスの分離は 5/6 |
| 再提示（4 章 (3)） | `flow_state_put_and_consume_on_postgres` | - |
| 期限の境界と過去側・未来側の時刻（`AUDB-16`） | 同上と `mod tests` の分類関数 | - |
| 上書きしない・消費済みを戻さない | 同上 | - |
| 消費の後は印だけ残す | 同上（表の CHECK でも縛る） | - |
| 全表の走査（4 章 (4) の一部） | 上の同時消費の試験（`state` の平文の生と 16 進の一致 0 件） | `nonce`・結び付けの値・`code_verifier` の保存形は core の直列化の担当で未確認 |
| 誤りの分類（`AUDB-28`） | `mod tests` の `classify` | 原因・SQLSTATE を運ばない |

- 受け入れ条件: (a) 参照実装がある。ただし契約の trait にはつないでいないため、一部の充足。(b) 消費は 1 文の条件付き更新で、同時消費の試験で成功 1 件。(c) 開発用 DB の試験は PR 本文の検証結果を引く。
- 変えていないもの: core の公開の範囲・誤りの型・組み立て直しの口・依存の辺。`ORST-23` の失効し直しの操作は足していない（`TASK-566` は着手前で、5 章 7 が人の判断待ち）。
- 5/6 への申し送り: trait への結線は 5 章 1・2 の答え待ち。OS のプロセスを分けた同時消費、「読んでから無条件に書く」変異の参照実装への適用（4 章 (5)）、`code_verifier` の暗号化した形の走査（core の直列化の後）。
- 型や試験があることを `AUDB-73` を満たしたことと読まない（CG-2・`ACPT-7`）。判定の欄は空のまま。

## 5/6 契約テスト（#5508）

同じケース ID（`AUDB-73/<名前>`）の表を 2 か所で流した。core の trait は crate 内で、5 章 1・2（公開・移動）に人の答えが無いため、`db-tests` への結線と `FlowStateStore` の公開はしていない。

| 置き場 | ファイル | 相手 |
| --- | --- | --- |
| core | `crates/core/src/external_login/flow_store_contract_tests.rs` | メモリ実装と 5 つの変異（`make test`） |
| adapter-pg | `crates/adapter-pg/tests/flow_state_contract_pg.rs` | 参照実装（2 プール × 32 本の同時消費・2 操作の変異。`make it-db`） |
| adapter-pg | `crates/adapter-pg/tests/flow_state_multiprocess_pg.rs` | 参照実装（2 OS プロセス × 32 接続。`make it-db`） |

ケース ID: `not-found`・`roundtrip`・`replay`・`boundary`・`time-placement`（過去側・近傍・未来側 × 境界の 3 点）・`expired-leaves-pending`・`consumed-any-time`（`i64::MIN`・`i64::MAX - 1` を含む）・`no-overwrite`・`keys-independent`・`concurrent-once`・`split-consume-detected`（後 2 つは同時の形）。流した ID の並びを両方で表明し、0 件を合格にしない（`AUDB-6`）。（→ 2026-12-30: 期限切れの試みは、値を返さず中身を消して消費済みにする形に変えた。`D-2026-12-30-9` の (3)(d)・`t743-sealed-flow.md`。ケース `expired-leaves-pending` は `expired-erases-content` に替えた）

`AUDB-73` の操作ごとの状態:

| 操作 | 状態 |
| --- | --- |
| (1) 同時消費 | メモリ・2 プール × 32 本・2 OS プロセス × 32 接続で成功 1 件 |
| (2) 期限の境界 | 3 点 × 3 つの置き方を両方で確かめた |
| (3) 再提示 | 確かめた |
| (4) ダンプの走査 | `state` の平文の走査だけ（4/6）。`nonce`・結び付けの値・`code_verifier` の形の走査と「交換のときだけ復号」は未充足（core の直列化と 5 章 4 の答え待ち） |
| (5) 2 操作の変異 | メモリと参照実装の両方で検知（関門なしは逐次で見つからず、関門ありは同時で成功が複数になる） |

限界（一部の充足）:

- `fandhe-auth-db-tests` への結線はしていない（5 章 1・2 の答え待ち）。
- 2 か所の表の一致は ID の文字列を手で揃えているだけで、機械では縛っていない。
- 置き方の向きの確かめ（`TimePlacement::check_against`。DB の現在時刻との比較）は両方とも流していない。core は時計を読まず（`DPOL-1`）、参照実装の側にも足していない。
- 参照実装での合格は組込み先の合格にも `AUDB-73` の確定にも数えない（`ACPT-7`）。
- 変えていないもの: core の公開の範囲・誤りの型・組み立て直しの口、`db-tests` の公開 API・依存の辺、`ORST-23`。
- 6/6 への申し送り: 使い方の文書に 2 か所の流し方（`make test` と `make it-db`）を書く。

## 6/6 使い方の文書（#5509）

名前は全て仮称〔提案〕。spec・Issue の本文は写さず ID で引く。基準の pin は冒頭の行のまま、今回流した時点の pin は「結果」に書く。

### 段ごとの対応

| 段 | Issue | PR | 置き場 | 主な試験 |
| --- | --- | --- | --- | --- |
| 1/6 | #5504 | #6773 | 記録のみ | なし |
| 2/6 | #5505 | #6776 | `crates/core/src/external_login/flow_store.rs` | `flow_store_tests.rs` |
| 3/6 | #5506 | #6781 | `memory_flow_store.rs`（試験専用） | 同 module の `mod tests` |
| 4/6 | #5507 | #6787 | `crates/adapter-pg/src/flow_state.rs` | `tests/flow_state_pg.rs` |
| 5/6 | #5508 | #6966 | 試験のみ | `flow_store_contract_tests.rs`・`tests/flow_state_contract_pg.rs`・`tests/flow_state_multiprocess_pg.rs` |

### 使い方

1. 今の公開の範囲。core の `FlowStateStore`・`StateKey`・`PutOutcome`・`ConsumeOutcome`・`FlowStoreError` は `pub(crate)` で、crate の外から実装も呼び出しもできない。adapter-pg の `PgFlowStateStore` ほかは `pub use` されるが（`publish = false` の crate）、core の trait にはつないでいない。5 章の 1〜4（置き場・公開・誤りの型・組み立て直しの口）は人の判断待ちで、組込み先が今すぐ呼べる手順は無い。以下は、公開されたときの役割分担と今の試験の流し方。
2. 役割分担。core が持つのは操作の意味・原子性の要求・契約テストの期待で、I/O・時刻・ログは持たない（`DPOL-1`・`AUDB-16`）。契約を満たす保存の実装と `code_verifier` を暗号化する鍵の保管は外へ移る予定（置き場 `split`。`D-2026-12-05-4`）。受け先の行が同じ強さで持つことを人が確かめるまで、要求値は今のまま（`D-2026-12-03-20` の (4)(c)(i)）。
3. 保存の実装を足すときに守ること。
  - `put` は既存の鍵を上書きしない（消費済みを未消費に戻さない）。
  - `consume_once` は判定と消費済みの印を 1 つの条件付きの更新で行い、2 操作に分けない（`AUDB-2`・`AUDB-3`）。
  - 期限は渡された時刻だけで決め、有効なのは `now < expires_at` のとき（`AUDB-16`・`PLG-4`）。期限切れの試みは状態を変えない。（→ 2026-12-30: 期限切れの試みは、値を返さず中身を消して消費済みにする形に変えた。`D-2026-12-30-9` の (3)(d)・`t743-sealed-flow.md`）
  - 消費の後は中身を残さず印だけ残す。失敗・不明は成功と読まない（`AUDB-5`・`AUDB-28`）。
  - `state` は不可逆な鍵で保存する（`SECR-34`）。値をログ・試験名・失敗の文言に出さない（`SECR-23`・`24`・`26`・`27`）。
  - ケース ID の表（`AUDB-73/<名前>`）の全件を通す。0 件は合格にしない（`AUDB-6`）。
4. 試験の流し方。
  - core（メモリ実装と試験の中の変異）: `make test`。個別なら `cargo test -p fandhe-auth-core --lib --locked external_login`。
  - 参照実装（Docker が要る。`#[ignore]`。CI 外）: `make it-db`（`scripts/it-db.sh`）が adapter-pg の ignored の試験を全て流す。個別なら `cargo test -p fandhe-auth-adapter-pg --locked --test <flow_state_pg | flow_state_contract_pg | flow_state_multiprocess_pg> -- --ignored`。
  - メモリ実装はプロセスをまたぐ原子性の証拠にならない（`AUDB-15`・`LIB-6`）。
5. 変えるときの手順。結果の区分を足すときは、網羅の `match` と 2 か所のケース ID の表を同じ PR で合わせる。落ちた試験を通すために期待を緩めない（`AUDB-6`。緩める変更は人に伺う）。5 章 1・2 に答えが出たら、薄い `impl FlowStateStore` で参照実装をつなぎ、`db-tests` への結線を別の段で行う。公開するときは破壊的変更の印の要否を確かめる（`conventional-commits.md`）。

### 結果（2026-12-17 に新規に実行）

| コマンド | 終了コード | 要点 |
| --- | --- | --- |
| `cargo test -p fandhe-auth-core --lib --locked external_login` | 0 | 189 passed、0 failed |
| `make test` | 0 | 全 `test result` 合計 3113 passed、0 failed、177 ignored |
| `make build` | 0 | 警告・誤り 0 |
| `make lint` | 0 | 警告・誤り 0 |
| `cargo test -p fandhe-auth-adapter-pg --locked --test flow_state_pg -- --ignored` | 0 | 2 passed、0 failed |
| 同 `--test flow_state_contract_pg` | 0 | 1 passed、0 failed |
| 同 `--test flow_state_multiprocess_pg` | 0 | 2 passed、0 failed |

`make it-db` 全体（harness の試験を含む）は流していない（未検証）。環境は cargo 1.100.0・rustc 1.100.0、base は `9c3aceaa`、`docs/spec` の pin は `287e549`。出力は件数と終了コードだけを写した。

### 受け入れ条件との対応

| 条件 | 対応 |
| --- | --- |
| (a) 使い方の文書 | 「使い方」 |
| (b) `cargo test` が通る | 「結果」の `make test` |
| (c) 結果の出力を記録 | 「結果」の表 |

### 限界・残り

- `AUDB-73` の操作 (4): `state` の平文の走査だけ。`nonce`・結び付けの値・`code_verifier` の保存形の走査と「交換のときだけ復号」は未充足（5 章 4 の答え待ち）。
- `fandhe-auth-db-tests` への結線と、core の trait の公開・移動（5 章 1・2）。
- 2 か所のケース ID の表は機械では縛っていない。`TimePlacement::check_against` は流していない。
- `ORST-23`（`D-2026-12-12-15`）の復元の後の失効し直し（`TASK-566` は着手前、5 章 7 は人の判断待ち）。期限の値（`PLG-4`。#5294・#5295）。人のセキュリティレビュー（`TASK-83`）。
- この Issue が閉じても上の残りは解消しない。追跡は親 #5503。
- 参照実装での合格は組込み先の合格にも `AUDB-73` の確定にも数えない（`ACPT-7`・CG-2）。

## 判定（人が記入。AI は埋めない）

- 形の整理の扱い: 未記入
- 5 章の 1〜10 への答え: 未記入
- 使い方の文書の扱い: 未記入
- 結果の扱い: 未記入
- 残りの扱い: 未記入
