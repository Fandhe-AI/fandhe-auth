# TASK-622 1/6: 現状の再利用検知の各トランザクションの一覧

対象は `TASK-622`（#1635）の 1/6（#1636）で、対象のビヘイビアは `AUDB-55`。
調べた実装は base の `c54f40c8` 時点の `crates/core/src/db_contract/`・`crates/adapter-pg/src/`・`crates/db-tests/`。
spec は `docs/spec` の `05-tasks.md` の `TASK-622` と `04-behavior/db-contract.md` の `AUDB-55` を原文で確かめた。
行番号は書かず、名前と原文の場所で引く（実装が動くため。`TASK-595` 3/8 などで `token.rs`・`revocation.rs` が変わりうる）。

## 位置づけ

- この文書は設計の段の整理である。判定・確定への変更は人が行う（`ACPT-7`）。`AUDB-55`・`AGCR-31`・`AGCR-35`・`AGCR-37` は検討中のままで、充足・確定は主張しない。
- コード・契約の trait・試験は変えない。1 操作にまとめる実装（2/6）・ロックの順序（3/6）・各段の失敗注入（4/6）・窓の実測（5/6）・一式（6/6）は兄弟の issue の範囲である。名前・型はどれも仮称。
- 区分の「0 件」を充足の根拠にしない（`AUDB-6`）。〔モック〕・参照実装の結果を組込み先の合格に数えない。
- 根拠は ID と原文の場所で引き、spec の本文は写さない。他所有者・組込み先の値・名前は書かない。
- 区分: S = 既に 1 トランザクションで揃っている / P = 部品はあるが束ねる形が無い / N = 契約に操作が無い。

## 要点

refresh の再利用の検知（`TokenStore::rotate_refresh` の再利用の分岐）と、エージェントの登録の失効（`RevocationStore::revoke_agent_registration_with_notice`）は、
契約の上で別の 2 操作で、どちらも自分の 1 トランザクションで完結する。前者は系列だけを失効し、登録の行を読まず・書かない。
再利用の検知から登録の失効を起動する経路は、`crates/` の本番コードに見当たらない（`ReuseDetected` を参照する箇所は契約・参照実装・試験・監査の種類の定義だけ。着手時に grep で再確認した）。
したがって「系列だけが失効し、登録は生きたまま」の状態を、契約の操作だけで作れる。

## 一覧（受け入れ条件）

| # | 箇所 | 今のトランザクション境界 | 触れる対象 | 区分 | 備考 |
| --- | --- | --- | --- | --- | --- |
| 1 | `TokenStore::rotate_refresh`・参照実装の `revoke_on_reuse` と `record_notice` | 1 トランザクション。系列の失効（`REVOKE_LINEAGE`）→ 系列内の全 jti の失効の記録（`INSERT_REVOCATION_RECORD`）→ 通知 1 件と系列の結び付け（`AUDB-18`）。再利用でも commit する | 系列・jti の記録・通知（outbox と `refresh_lineage_notice_targets`） | S（系列の分） | 分かれ目。`refresh_lineage_owners` を読まず、`agent_registrations` に触れない。登録は失効しない |
| 2 | `RevocationStore::revoke_agent_registration_with_notice`・参照実装の `revoke_agent_statements` | 1 トランザクション。登録の失効（`REVOKE_AGENT`）→ 登録に属する系列の失効（`REVOKE_AGENT_LINEAGES`）と jti の記録 → 記録（`revocation_change_records`）→ outbox（登録の分と系列ごとの分）（`AUDB-62`・`AGCR-37`） | 登録・系列・jti の記録・通知 | S（登録の分） | 再利用の検知から起動される経路は契約にも参照実装にも無い |
| 3 | 2 つを束ねる操作 | 無い | 系列・登録・通知 | N | 呼び出し側が 2 操作を続けて呼ぶ形になる。窓は 2 操作の間。「呼び出し側が分けている」とは断定せず、束ねる操作が契約に無いことだけを記す |
| 4 | ロックの順序（再利用の経路） | `CONSUME` の `WITH l AS (... FOR SHARE OF l)` で系列の行を共有ロック → 0 行なら分類の読み → `REVOKE_LINEAGE` で同じ系列の行を更新 | 系列の行（共有から更新へ上げる） | P | 登録の行を一度も取らない。目標の順序（登録の行 → 系列の refresh の行。`TASK-622` の成果物・`AUDB-55` の推奨）と異なる |
| 5 | ロックの順序（登録の失効） | `REVOKE_AGENT` で登録の行を更新 → `REVOKE_AGENT_LINEAGES` で系列の行を更新 | 登録の行 → 系列の行 | S | 再利用の経路と逆向きに登録を先に取る。再利用の経路に登録を足して「登録 → 系列」に揃えると、交換・回転の側が「系列 → 登録」を取る実装のとき逆順の待ちが生じうる（未検証。3/6 の入力） |
| 6 | 通知の数え方 | 再利用の経路は系列ごとに 1 件。登録の失効は登録の分に系列ごとの分が加わる（`record_and_notify`） | 通知 | P | 2 操作を順に流すと、同じ系列の通知が 2 件になりうるか、登録の失効側で 0 件の系列が漏れるかは未検証。`AGCR-31` の期待（記録が 1 件ずつ）との整合は 2/6 で決める。数え方は仮置きで、決める人は利用者 |
| 7 | 失効の理由の欄 | `AgentRegistrationRevocation` にも `agent_registrations` の表にも理由の欄が無い | 登録 | N | `AGCR-31` の「理由（再利用）」の期待に対する欠け。値は決めない |
| 8 | 持ち主が登録でない系列 | 契約に挙動が無い（`refresh_lineage_owners` は session か agent のどちらか一方） | 系列 | N | 束ねる操作で、持ち主がセッションの系列に対し登録の失効を行わないことを 2/6 の未決として渡す |
| 9 | 失効済みの系列への再提示 | 再利用の経路は `REVOKE_LINEAGE` が 0 行なら記録・通知を重ねず `ReuseDetected` を返す | 系列 | P | 系列だけ失効して登録が生きている状態（今の実装で作れる）で再提示されても、登録を失効させる機会が無い。冪等の読みは未決 |
| 10 | 他の失効の口 | 本人単位（`revoke_principal_with_notice`）は セッション → 登録 → 系列を 1 トランザクション。セッション単位・本人の全セッション・認証手段は登録を変えない（`AGCR-41`・`RVPG-4`） | 系列・登録・セッション | S | 分かれていない箇所。完全性のために載せる |
| 11 | 試験 | `reuse_cases`（`ADB-10/reuse`）は系列の効果だけを読む。登録の失効側は `notice_cases`（`ADB-13`）と `AUDB-47` 系。再利用 × 登録の失敗注入のケースと変異は無い。`ReuseFault`（再利用の経路の注入点 3 つ）と `RevocationFault`（失効の経路の注入点）は別々 | — | N | 4/6 の入力。模擬（`token_fake.rs`・`revocation_notice_fake.rs`）は登録と系列を分けて持つ |
| 12 | 別系統（範囲外） | 監査の `FailedAttemptReuseDetected` は失敗の監査の種類で、系列と登録の失効の分離とは別の経路 | — | — | 混同しないよう区別だけ記す |

名前（関数・表・定数・ケース）は `git grep` で base に実在することを確かめた。

## 後続への対応

| 後続 | 受け取る行 |
| --- | --- |
| 2/6（1 操作にまとめる） | 1・2・3・6・7・8・9 |
| 3/6（ロックの順序） | 4・5 |
| 4/6（各段の失敗注入） | 11。注入位置の候補は、系列の失効後・jti の記録後・登録の失効後・通知の記録後・commit の直前。既存の `ReuseFault`・`RevocationFault` の流儀（`fault-injection` feature 限定・rollback の完了を待って `Unknown`）に揃えられる |
| 5/6（窓の実測） | 3（窓は 2 操作の間）と下の未決 1 |
| 6/6（一式） | 全体。`AGCR-31`・`AGCR-35`・`AGCR-37` への対応づけ |

## セキュリティ上の確認点（設計）

- 「系列だけ失効」「登録だけ失効」「失効だけで通知なし」を残さない（`AUDB-55`）。登録の失効は本人・持ち主の条件を含め、別の本人の登録を触らない（`AGCR-40`）。拒否は区別せず一様（`THRT-25`）。
- 誤り・`Debug` に jti・ID・秘密部を出さない（`SECR-23`・`SECR-24`）。保存は SHA-256 のまま（`DPOL-47`）。SQL を足す場合は `$n` のパラメータだけ。
- この文書は人のレビュー（`TASK-83`）の代わりにならない。

## 利用者に伺う未決（Claude の案を添える。決めない）

1. 交換（`TASK-701`・`TKEX-5` の (f)）は本体の範囲外で実装が無い。3/6 の「交換と同じ順序」と 5/6 の「窓に commit した交換の件数」をどう扱うか。案: 交換相当の模擬は置かず、その部分は未検証と注記する。影響する兄弟は #1638・#1640。
2. 束ねる操作の置き場（`TokenStore` に足すか、`RevocationStore` か、新しい trait か）。必須メソッドの追加は破壊的変更の印が要る。案: 新しい trait（互換を保つ追加）。
3. 失効の理由の欄の持ち方（列挙の値・欄の位置）。
4. 通知の数え方（系列の分と登録の分を足すか、登録 1 件に畳むか）。
5. 系列だけ失効済み・登録が生きている状態への再提示の冪等の読み。
6. 組込み先が同じ強さで持つかの確認は、規則 1 の確認の記録に当たらず、今は記録が無い。
7. 注入位置の数と試験の回数（試験の値で要件の値ではない）。

## 2/6 の実装（回転・系列の失効・登録の失効・通知の記録を 1 つの操作にする）

`AUDB-55` は検討中のまま。参照実装の合格は組込み先の合格に数えない（ACPT-7）。

- 実装: `TokenStore::rotate_refresh` の再利用の分岐（`token.rs` の `revoke_on_reuse`）の末尾で、系列の持ち主が未失効の登録なら、同じトランザクションで登録の失効・登録に属する他の未失効の系列の失効・jti の記録・通知の記録を書く（`revocation.rs` の `revoke_registration_of_lineage`）。登録の判定は条件付きの 1 文（`$n` の束縛だけ・DB の時計なし）。trait の署名は変えない。
- 契約テスト: `db-tests` の `token::agent_reuse`（試験専用の準備・読み返しの trait と 5 ケース。ID は仮に `AUDB-55/...`。ADB の番号は TASK-624 の決定の後）。参照実装の確認は `token_contract_pg.rs`・`token_pg.rs`（Docker が要る `#[ignore]`）。

### 仮置き（決める人は利用者。自動運転の安全側の既定）

| 1/6 の未決 | 2/6 での扱い |
| --- | --- |
| 2. 束ねる操作の置き場 | 新しい trait は足さず、既存の `rotate_refresh` の分岐を拡張した（署名不変の義務の追加）。新 trait 案は残る |
| 3. 失効の理由の欄 | 足していない。`AGCR-31` の `refresh_reuse` は未充足のまま（6/6 で対応づけ） |
| 4. 通知の数え方 | 再利用した系列 1 件・登録 1 件・登録に属する他の系列ごと 1 件。同じ系列は二重に数えない |
| 5. 系列だけ失効・登録が生きている状態 | 登録を失効させる（fail-closed）。登録も失効済みなら何も書かず `ReuseDetected` のまま |
| 6. 規則 1 の確認 | 記録しない |

### 3/6 以降への申し送り

- ロック順: 再利用の経路は「系列、登録」で、`revoke_agent_statements`（「登録、系列」）と逆向き。同時に流れると 40P01 で片方が `Retryable` になりうる（正しさは壊れない）。揃えるのは 3/6。
- 4/6: 登録の失効の後・通知の後などの注入点は未追加（今の `ReuseFault` 3 点は登録の失効の前）。登録つきの全か無かの確認は `token_pg.rs` に 1 件だけ置いた。
- 5/6: 交換相当は未実装のため、窓の件数は未検証。
- `AUDB-55`・`AGCR-31`・`AGCR-35`・`AGCR-37` は検討中のまま。`AGCR-31` の理由の欄は未充足。

## 3/6 の実装（ロックの順序: 登録の行、系列の refresh の行）

`AUDB-55` は検討中のまま。参照実装の合格は組込み先の合格に数えない（ACPT-7）。

- 実装: 持ち主が登録の系列では、回転・再利用（`rotate_statements`）と系列 1 本の失効（`revoke_by_presented`）が、系列より先に登録の行を `FOR NO KEY UPDATE` でロックする（`token.rs` の `LOCK_OWNER_REGISTRATION`。結果は判定に使わない。`$n` の束縛だけ・DB の時計なし）。登録の失効（`revoke_agent_statements`）は変えていない。trait の署名・公開型は変えていない。
- 順序: 回転・再利用は「セッション（登録の系列では 0 行）、登録、系列、refresh」。登録の失効は「登録、系列」。本人単位の失効は「セッション、登録、系列」で変えていない。
- 試験: `crates/adapter-pg/tests/agent_lock_order_pg.rs`（Docker が要る `#[ignore]`）。登録の行を別接続が持つ間に回転・再利用が系列に触れず待つこと、登録の失効が登録を先に取ること、逆順の対照が 40P01 になること、回転・再利用・登録の失効・系列の失効の混在でデッドロックと確定しない失敗が 0 件で整合が保たれることを確かめる。試行回数・並列数は試験の値で要件の値ではない（AUDB-23）。
- 変異の確認（手元。コミットしない）: 回転側の登録のロックの呼び出しを外すと、順序の試験と混在の試験が落ちた。戻して通ることを確かめた。
- 実行の証拠: `make lint` は終了コード 0。`make it-db` で `mixed_rotate_reuse_revoke_never_deadlocks` は ok（整合の検査は登録の未失効も数える形に直した後）。`make it-db` 全体は別の試験 `concurrent_exchange_and_replay_leave_no_live_issued_tokens`（`auth_code_contract_pg.rs`）が落ち終了コード 2 で、3/6 の変更の外。`make it-db` は CI に載せない（TASK-6）ので、継続の担保は手元の実行に限り、CI への組み込みは決める人の判断に残す。

### 仮置き（決める人は利用者）

- ロックの強さ: 回転の経路は最初から `FOR NO KEY UPDATE` で取る。共有から更新への格上げは、同じ旧値の同時提示で格上げの競合を再発させるため採らない。代償は同じ登録の別系列の回転が直列になること（参照実装の試験用の選択で、性能の要件ではない）。組込み先の実装に強いない。
- 交換（`TASK-701`）は本体の範囲外で実装が無く、交換側の順序との一致は未検証。確かめたのは登録の失効の経路との一致まで。

### 4/6 以降への申し送り

- 4/6: 登録の失効の後・通知の後などの注入点の追加と全段の網羅。
- 5/6: 窓の実測。交換が無いので窓に commit した交換の件数は未検証。
- 6/6: 契約テスト一式、`AGCR-31`・`AGCR-35`・`AGCR-37` への対応づけ、失効の理由の欄。
- デッドロック 0 件は参照実装・この試験の試行回数での観測で、`AUDB-55`・`AGCR-31`・`AGCR-35`・`AGCR-37` は検討中のまま。

## 4/6 の実装（各段の後の失敗注入）

`fault-injection` feature（既定で無効）の `ReuseFault` に登録の失効の段の 6 点を足し、再利用の 1 操作の全 9 点に失敗を注入できるようにした。止めた誤りは必ず rollback して `Unknown` で返す。新しい 6 点は再利用で登録も失効する場合だけ当たり、`revoke_refresh_lineage_interrupted`（系列 1 本の失効）では当たらない。既定の build の公開面・SQL・trait の署名は変えていない。

| 点（契約側 / 参照実装側） | 位置（`revoke_registration_of_lineage` の文の後） |
| --- | --- |
| `AfterRegistrationRevoke` | 登録の失効の 1 行の後 |
| `AfterSiblingLineages` | 他の系列の失効の印の後、jti の記録の前 |
| `AfterSiblingRecords` | 他の系列の jti の記録の後、変更記録の前 |
| `AfterChangeRecord` | 変更記録の後、outbox の前 |
| `AfterRegistrationNotice` | outbox の後、宛先の結び付けの前 |
| `BeforeCommit` | 全部を書いた後、commit の直前 |

既存 3 点（系列の失効・jti の記録・系列の通知の後）は登録の失効より前にある。

- 役割分担: 契約テスト `token::agent_reuse::injection::agent_reuse_injection_cases`（`AUDB-55/reuse-injection`。点ごとに 100 回。登録・主の系列・同じ登録の別の系列を置く）は、注入つきの再提示が `Unknown` だけを合格にし、読み返しが注入前と同じで、注入なしの再提示で確定し、2 回目で通知が増えないことを見る。`adapter-pg/tests/token_pg.rs` は PG 固有の全表の比較（refresh の 3 表・登録・変更記録・通知の結び付け）を点ごとに 1 回行う。
- `partial_state`: 完全に未変更か完全に確定した状態だけが `None`。ほかは `lineage_only`（登録が未失効で有効な refresh が減った）・`registration_only`（登録が失効し有効が残る）・`notice_missing`（失効したのに通知が足りない）・`other`。自己試験で、`None` が 2 状態だけで分類が当たることを確かめた（空振りでない。`AUDB-6`）。
- 契約テストの jti の印: `agent_reuse` の `TAG_AGENT` が系列の失効の試験の印と同じ値で、同じ DB で jti が重なり `AUDB-48/lineage-revoke` の準備が落ちていたため、`TAG_AGENT` を別の値に改めた。
- 変異の確認（手元。コミットしない）: 登録の失効の直後の注入点を外すと `AUDB-55/reuse-injection` が「not interrupted」で落ちた。戻して通ることを確かめた。
- 実行の証拠: `cargo test -p fandhe-auth-adapter-pg --test token_contract_pg --test token_pg -- --ignored`（Docker）を実行。`token_contract_pg` は 1 passed、`token_pg` は 4 passed、failed 0（終了コード 0）。`make lint`・`make test`・`make check` を新規に実行し、いずれも終了コード 0。
- 注入の trait の分け方: `AgentReuseInterrupted`（再利用の経路・`AgentReuseInjection` の 9 点）は、既存の `RefreshInterruptedRotate`（回転の成立の経路・`RotateInjection` の 3 点）と操作が違う（メソッド名も別）ため分けたまま置く。再利用の経路は回転の trait の注記（「注入は回転の成立の経路だけ」）で既に分けている。
- 5/6: 窓の実測。6/6: 契約テスト一式と `AGCR-31`・`AGCR-35`・`AGCR-37` への対応づけ。「系列だけ失効済み・登録が生きている」状態から始める注入は範囲外（2/6 のケース (e) が通常経路を見る）。
- `AUDB-55` は検討中のままで、参照実装の合格は組込み先の合格にも確定にも数えない（ACPT-7）。ケース ID の `AUDB-55/...` と点の名前は仮称で、ADB の番号は `TASK-624` の決定の後。

## 5/6 の実装（窓の実測）

試験: `crates/adapter-pg/tests/agent_reuse_window_pg.rs`（Docker が要る `#[ignore]`、`make it-db`）。窓とは、登録が生きたまま系列だけが失効して見える状態。

### 方法

- 交換（`TASK-701`・`TKEX-5` の (f)）は本体の範囲外で実装が無いので、登録の行を共有ロックで読み、同じ登録の失効済みの系列の本数を数えて commit する模擬の読み手（`TKEX-12` の形）で代えた。模擬は交換そのものではない。
- 窓に commit した読みとは、登録が未失効かつ失効済みの系列が 1 本以上の状態を見て commit した読み。commit 時刻（`track_commit_timestamp`）による測定ではなく、読み手の観測で数える（PoC-13 とは測り方が違い、値を比べない）。
- 試行 100 回、読み手は試行ごとに 2 本。試験の値で要件の値ではない（AUDB-23）。各試行で登録・系列 3 本を置き、失効の前と後の読みが出るまで待つ。最終状態（登録が失効・有効な系列 0・通知の結び付けあり）も確かめる。
- 形 A は再利用の 1 操作（`rotate_refresh` の再利用の分岐）。対照は系列の失効と登録の失効を 2 回に分けた旧い形の再現で、道具が窓を検知できることの確認であり、窓の実測値ではない（`AUDB-6`: 空振りの測定を合格にしない）。

### 結果（手元で 1 回の実行。終了コード 0、2 passed）

| 形 | 試行 | 失効前の読み | 窓の読み | 失効後の読み |
| --- | --- | --- | --- | --- |
| 形 A（1 操作） | 100 | 792 | 0 | 757 |
| 対照（2 回に分けた形） | 100 | 815 | 199 | 780 |

- 対照の経過（クライアント側で 2 回の呼び出しの前後を測った上限寄りの値。commit 時刻の定義とは別物）は p50 約 2.6 ms・最大約 5.5 ms。形 A は 1 操作のため測っていない。
- 参照実装の観測で、`AUDB-55`・`AGCR-31`・`AGCR-35`・`AGCR-37` は検討中のまま。参照実装の結果は組込み先の合格にも確定にも数えない（ACPT-7）。

### 未検証

- 窓の中の交換が系列の失効を確かめれば窓が閉じるか（`TKEX-5` の (f) は登録の状態を見る形）。
- 実物の交換での窓に commit した件数（交換の実装は `TASK-701` の後）。
- commit 時刻による測定。
- 組込み先の実装での窓。
- `make it-db` の CI への搭載（`TASK-6`）。

### 6/6 への申し送り

契約テスト一式、`AGCR-31`・`AGCR-35`・`AGCR-37` への対応づけ、失効の理由の欄。

## 6/6 の実装（契約テストを一式で流す）

`AUDB-55`・`AGCR-31`・`AGCR-35`・`AGCR-37` は検討中のままで、参照実装の合格は組込み先の合格にも確定にも数えない（ACPT-7）。

### 一式

- 表: `token::agent_reuse::agent_reuse_cases`（5 ケース）と `token::agent_reuse::injection::agent_reuse_injection_cases`（1 ケース）。計 6 ケース。
- 欠けを防ぐ試験: `contract_domains.rs` の `audb_55_suite_is_complete_and_ids_are_unique`。6 つの ID がそろい、重複が 0 であることを見る（`AUDB-6`）。
- PG 参照実装の実行: `token_contract_pg` の `rotation_contract_cases_pass` が token 領域の表を一式で流す。ほかに `token_pg`・`agent_lock_order_pg`・`agent_reuse_window_pg` が PG 固有の確認を持つ。

### 対応づけ（試験の意図の対応で、期待の充足の判定ではない。判定は人が行う）

| ケース | AGCR-31（検知と、系列・登録・通知を 1 つの単位で） | AGCR-35（失効のドメイン規則と所有者の検査） | AGCR-37（失効・系列・通知を 1 トランザクションで） |
| --- | --- | --- | --- |
| `reuse-registration` | 対応 | 登録の失効側は対象外 | 対応 |
| `reuse-sibling-lineage` | 対応 | - | 対応（系列側） |
| `reuse-idempotent` | 対応（2 回目で通知が増えない） | - | - |
| `reuse-unowned` | - | 対応（持ち主の無い系列がほかに触れない） | - |
| `reuse-lineage-only-revoked` | 補助（系列だけ失効の状態の fail-closed） | - | - |
| `reuse-injection` | 対応 | - | 対応（9 点・各 100 回で部分状態 0 件） |

- 登録の失効単独の規則・原子性は `AUDB-47` 系・`AUDB-62` が持ち、本タスクの対象外。

### 実行の証拠（手元の新規の実行）

- `cargo test -p fandhe-auth-db-tests --locked --test contract_domains audb_55`: 1 passed。
- `cargo test -p fandhe-auth-adapter-pg --locked --test token_contract_pg --test token_pg --test agent_lock_order_pg --test agent_reuse_window_pg -- --ignored`（Docker）: `agent_lock_order_pg` 4・`agent_reuse_window_pg` 2・`token_contract_pg` 1・`token_pg` 4 が passed、failed 0。

### 未充足・未検証

- 未充足: `AGCR-31` の登録の失効の理由 `refresh_reuse`。理由の欄が無く、値の決定は人。
- 未検証: 窓の中の交換が系列の失効を確かめれば窓が閉じるか（交換は `TASK-701`）、commit 時刻による窓の測定、組込み先の実装での確認、`make it-db` の CI への搭載（`TASK-6`）、`make it-db` 全体（TASK-622 の外の既存の失敗の有無）、このタスクでの変異の再確認（4/6 で実施済み）。

2026-12-29 追記（#5236。上の文は記録した時点のもの）: `agent_reuse` の 2 表の変異は `crates/db-tests/tests/mutation/agent_reuse_audb55.rs` に置いた（検知の結果は `t718-detect-storage.md`。〔モック〕）。
