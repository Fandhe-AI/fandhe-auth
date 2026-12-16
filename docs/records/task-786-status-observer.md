# TASK-786 状態の観測の契約（`AuthStatusObserver`）と発行の停止の観測の記録

`TASK-786`（親 Issue #5685、MS-6）の記録の置き場。対象のビヘイビアは `RVPG-62`・`AVLB-39`（どちらも Must・検討中）。
1/10（Issue #5686）の節を埋め、2/10〜10/10 は見出しだけ置く。型・trait は 2/10、`probe` は 3/10・4/10、写しの古さは 6/10、
世代と版は 5/10、設定の検査は 7/10、イベントの欄は 8/10、契約テストは 9/10、使い方の文書は 10/10 で扱う。

この文書は設計の整理で、判定・値の決定・「確定」への変更は人が行う（`ACPT-7`）。
型や記録があることを `RVPG-62`・`AVLB-39` を満たしたことと読まない（CG-2）。spec の本文は転記せず、ID と項で引く。
名前（`AuthStatusObserver`・`observe`・`probe`・`StatusSnapshot`・`AuthStatus` ほか）は全て仮称〔提案〕。

- 基準: `docs/spec` の pin（`9d9f12c…`）の `04-behavior/revocation-propagation.md` の `RVPG-62`、`04-behavior/availability.md` の `AVLB-39`、
  `05-tasks.md` の `TASK-786`、`migration/library-boundary-map.md` の 2 行。実装は origin/main の `9962ade4` の `crates/core/` を読んだ。

## 1/10 契約の形の整理（#5686）

### 1. 目的と分担

- 契約の所有者と実装は本体、呼ぶ側は組込み先。Rust の公開 API であり、HTTP の表現は組込み先が持つ（`RVPG-62` の前提）。
- `RVPG-62` の置き場は `split`（2026-12-03 追記。`D-2026-12-03-20`）。
  - 本体に残る部分（core）: 状態の語彙・版・発行の停止の状態。
  - 外へ移る部分（予定の置き場は組込み先）: 運用と表示。受け先の行が同じ強さで持つことを人が確かめて 04 に記録するまで、
    行の要求値は今のまま有効（同 (4)(c)(i)）。期待は狭めない。
- `AVLB-39` の置き場は `core`（対応表）。
- 本体はランタイムと I/O を持たない（`DPOL-1`）。`probe` を回す周期は組込み先が決める。

### 2. 契約の項目の一覧（名前は全て仮称〔提案〕）

| 項目 | 出典 | 持つ型・操作（仮称） | 今のコード | 差・受け持つ段 |
| --- | --- | --- | --- | --- |
| `observe` | `RVPG-62` (1)(6)(7) | 写しだけを読み、保存のポートを呼ばない。失敗しない構造体 `AuthStatus`（`Result` にしない。`#[non_exhaustive]`）を返す。頻度・並行の呼び出しを制約しない | 無い | 2/10 |
| `probe` | `RVPG-62` (2)、`AVLB-39` (2) | 写しを作る唯一の経路。同時に実行されるのは 1 つだけ。未送出のイベントを再送する契機にもなる | 無い | 3/10・4/10（再送は 8/10） |
| 写し: DB の状態 | `RVPG-62` (3) | `ok`・`error`・`timeout`・不明の列挙（`#[non_exhaustive]`） | 無い | 2/10 |
| 写し: 未配送の件数 | `RVPG-62` (3) | 不明を 0 と区別できる型。DB に届かないときは不明で、最後の値を持ち越さない | 数える口が無い（`NoticeOutbox`〔`RVPG-60`〕は core に無く、`db_contract::RevocationStore` は貸出・完了だけ） | 2/10・4/10。口の形は 5 章 |
| 写し: 世代と最後に反映した版 | `RVPG-62` (3) | `probe` が確認した値 | 無い | 2/10・5/10 |
| 写し: 作った時刻 | `RVPG-62` (3) | `Clock` の時刻 | `ports::Clock` は `pub(crate)` | 5 章 |
| `AuthStatus` の欄 | `RVPG-62` (6)、`AVLB-39` (1) | 上の 4 欄、写しの古さ、発行の停止の状態、インスタンス ID | 無い | 2/10 |
| 発行の停止の状態 | `AVLB-39` (1)(2) | 停止中か・開始・理由・止めた操作の種別 | 判定そのものが core に無い | 2/10・5 章 |
| 理由の語彙 | `AVLB-39` (2) | 世代の不一致・DB の世代を読めない・DB の外の保存先に届かない・`ledger_ahead`（`ORST-17` の状態）。`#[non_exhaustive]` | 無い | 2/10 |
| 止めた操作の種別 | `AVLB-39` (2) | `AVLB-15` の操作と `AVLB-16`〜`AVLB-18` の対象。`#[non_exhaustive]` | 無い | 2/10 |
| インスタンス ID | `AVLB-39` (2) | 本体が起動のたびに `Rng` から採番。128 ビットの乱数から作る 16 進 32 文字。配備の情報を含まない | 型が無い。`ports::Rng` は公開 | 2/10 |
| イベント | `AVLB-39` (2) | `IssuanceHaltStarted`・`IssuanceHaltEnded` に（インスタンス ID・連番）を足す。連番はインスタンスごとに単調で、再送でも同じ値 | `auth_event_sink.rs` の 2 種は欄が無く、`TODO(TASK-786)` がある | 8/10 |
| 送出と再送 | `AVLB-39` (2)(3)、`HOST-12` | `AuthEventSink::record` を通す。失敗したら保持し、`probe` のたびに再送（少なくとも 1 回）。失敗しても判定は変えない | 無い | 8/10 |
| 設定 | `RVPG-62` (5)、`HOST-17` | 確認の周期と有効期間。値は置かず、未設定は拒否。検査関数が持つのは関係（有効期間 ≥ 周期）だけ | `auth_config.rs` に 2 欄（`Option<Duration>`。未設定を表せる）。検査は #5294・#5295 が受け持ち、まだ無い | 7/10 |
| 含めないもの | `RVPG-62` (7)、`AVLB-39` (2)、`SECR-23` | ホスト名などの配備の情報・秘密・本人の識別情報 | - | 全段 |

### 3. `AVLB-39`・`RVPG-62` の操作の割り当て（受け入れ条件 (b)）

| 操作 | 期待（要約。原文は ID と項で引く） | 受け持つ段 |
| --- | --- | --- |
| `AVLB-39` (a)(b) | `ORST-17` の各状態で停止させ、`observe` の停止の状態が作った状態と一致する | 9/10 |
| `AVLB-39` (c) | 送出失敗中は保持し、成功後の `probe` で再送される。受け手の重複除去後に欠落 0・重複 0 | 8/10・9/10 |
| `AVLB-39` (d) | 停止が続く間の繰り返しの判定で、開始・終了が各 1 件 | 8/10・9/10 |
| `AVLB-39` (e)(f) | 新しいインスタンスのインスタンス ID が旧と異なる。`observe` は自分の状態だけを返す | 9/10 |
| `AVLB-39` 共通 | 停止中も `observe` が返る。送出に失敗しても発行の成功は 0 件。秘密を含む記録は 0 件 | 8/10・9/10 |
| `RVPG-62` (a) | 遅延・遮断・失敗の全てで、`observe` が保存のポートを呼ぶ回数が 0 回 | 5/10・9/10 |
| `RVPG-62` (b)(c)(d) | DB の状態の 4 値、件数の一致、届かない間は不明 | 3/10・4/10・9/10 |
| `RVPG-62` (e)(f) | 発行の停止中も呼べる。複数インスタンスで自分の値だけを返す | 8/10・9/10 |
| `RVPG-62` (g) | 古さが有効期間の内側・ちょうど・超えの 3 点 | 6/10 |
| `RVPG-62` (h) | `probe` の同時実行の最大が 1。多数の並行の `observe` が全て返る | 4/10・9/10 |
| `RVPG-62` (i) | 世代と最後に反映した版が写しの値と一致する | 5/10・9/10 |
| `RVPG-62` (j) | 周期・有効期間が未設定の設定を拒否する | 7/10 |

- 待たないことは呼び出しの回数で確かめ、時間の数値で合否を決めない（`RVPG-62` の期待）。
- 本体の合否に入れないもの（組込み先の運用試験が受け持つ）: 周期・有効期間の実際の値、HTTP の応答、途絶の検知、警報、SLO の集計、
  複数インスタンスの食い違いの評価、終了のない開始の補正の規則（`AVLB-39`）。

### 4. 写しがメモリ上にある前提（受け入れ条件 (c)）

- `observe` が読むのはメモリ上の写しだけである。保存のポート（`NoticeOutbox`・`CredentialStore` など DB に届く全てのポート）を呼ぶ回数は、
  DB の応答が遅延・遮断・失敗のどれでも 0 回（`RVPG-62` の前提 (1)）。
- 写しを作る・更新するのは `probe` だけ（前提 (2)）。
- 古さは `Clock` の現在時刻と写しを作った時刻の差。有効期間を超えたら、DB の状態・件数・失効の状態を不明にして返す。
  内側とちょうどの境界では写しの値を返す（前提 (4)・期待）。
- DB の停止・遅延を `observe` の失敗にしない。
- 写しはインスタンスごとにプロセスの中だけにあり、他のインスタンスに依存しない。再起動で消え、インスタンス ID も変わる。

### 5. 決まっていないこと（人が決める。`ACPT-7`）

1. 置き場・module 名・公開の範囲: `split` の core の部分をどの module に置くか。`pub` にするなら、互換を壊す追加にあたるか。
2. `Clock` は `pub(crate)` のままで、公開の `observe`・`probe` が時刻をどう受けるか。`Clock` を公開する（`ports.rs` が引く #5234 の判断）か、時刻を引数で受けるか。
3. `probe` が呼ぶ状態の口の形: DB の状態・未配送の件数・世代と版を返す口。`NoticeOutbox`（`TASK-787`）と共用するか別にするか。同期か `async` か（`HOST-21`）。
4. 行の間の差（ここでは解かない）:
    - インスタンス ID は `AVLB-39` (1) にあるが、`RVPG-62` (6) の `AuthStatus` の欄の列挙には無い。
    - 古さが有効期間を超えたときに不明にする対象に、発行の停止の状態は挙がっていない。
5. 停止の判定（`AVLB-15`〜`AVLB-18`・`ORST-13`・`ORST-17`）がどの TASK で core に入るか。それまで写しの停止の状態を誰が書くか。
6. `ORST-17`・`ORST-23` の 2026-12-12 の追記（再開の条件）と停止の終了のイベントの関係。
    `docs/implement-issue-tree-run/run-guard-late-additions.md` の「規約に反映しない点」に当たる部分は実装の根拠にしない。ここで挙げても扱いを決めたことにならない。
7. 未送出のイベントを保持する件数の上限と、超えたときの扱い（spec に値は無い）。
8. 周期と有効期間の値（未決。値を置かない）。
9. 名前は全て仮称。

### 6. 2/10 以降への申し送り

- 答えの無い間は安全側をとり、期待を緩めない（`AUDB-6`）。既定の値を置かない。`Result` を返す `observe` にしない。
- 値・秘密・配備の情報の実例を記録・試験名に書かない（`SECR-23`）。

### 受け入れ条件との対応

- (a) 契約の項目の一覧: 2 章。
- (b) `AVLB-39` に沿っているか: 2・3 章。差は 5 章。
- (c) 写しがメモリ上にある前提: 4 章。

## 2/10 型と trait（#5687）

`crates/core/src/status_observer.rs`（module 名は仮称）に型と `observe` だけの trait を置いた。名前は全て仮称〔提案〕で、
この型があることは `RVPG-62`・`AVLB-39` を満たしたことを意味しない（CG-2・`ACPT-7`）。

### 作ったもの

| 型・trait（仮称） | 出典 | 備考 |
| --- | --- | --- |
| `AuthStatusObserver::observe` | `RVPG-62` (1)(6)(7) | `&self` だけを取り、`AuthStatus` を返す。保存のポート・`Clock`・`Rng` を引数に取らず、失敗しない。`probe` と既定の実装つきのメソッドは置かない（`HOST-23`） |
| `StatusSnapshot` | `RVPG-62` (3) | DB の状態・件数・失効の状態・作った時刻（UTC ミリ秒）。`Default` なし |
| `DbState`・`PendingNotices`・`RevocationState` | `RVPG-62` (3) | 4 値・不明を 0 と区別する件数・世代と版（不明あり）。`#[non_exhaustive]` |
| `RevocationGeneration`・`AppliedVersion` | `RVPG-62` (3) | 中身は仮の `u64`。形は 5/10 で決める |
| `AuthStatus`・`SnapshotAge` | `RVPG-62` (6)・`AVLB-39` (1) | `Result` で包まない。インスタンス ID は両方の行を満たすため含める |
| `IssuanceHalt`・`HaltReason`・`HaltedOperation(s)` | `AVLB-39` (1)(2)・`AVLB-15`〜`AVLB-18`・`ORST-17` | 止めた操作は整列・重複なし・空を拒む |
| `InstanceId` | `AVLB-39` (2) | `Rng` から 16 バイト。失敗時は値を作らない（`HOST-2`）。表示は小文字の 16 進 32 文字 |

crate 内（`pub(crate)`）にとどめた。置き場と公開の判断（1/10 の 5 章 1・2）が人の判断待ちで、公開は公開 API の追加になるため。

### 作らなかったもの（受け持つ段）

`probe`（3/10・4/10）、古さの計算（6/10）、世代と版の形（5/10）、設定の検査（7/10）、イベントの欄と再送（8/10）、
契約テスト（9/10）、使い方の文書（10/10）、停止の判定そのもの。

### 未決（人が決める）

- 置き場・公開・`Clock` の受け方（1/10 の 5 章 1・2 のまま）。
- 停止の状態を誰が書くか（同 5 章 5）。
- 古さで不明にする対象に停止の状態を含めるか（行の間の差。6/10 で伺う。今は古さで包まない独立の欄）。
- `HaltedOperation` に `AVLB-16` の 2026-12-12 追記の対象を足すか（`docs/implement-issue-tree-run/run-guard-late-additions.md` の「規約に反映しない点」との関係を伺う。列挙は `#[non_exhaustive]` で、足すのは互換を保つ追加）。
- 16 進の大文字小文字は spec に無く、小文字を選んだ（Claude の選択）。

## 3/10 `probe`（#5688）

`crates/core/src/status_observer/probe.rs` に写しを作る骨組みを置いた。名前・形は全て仮称〔提案〕で、
この型があることは `RVPG-62`・`AVLB-39` を満たしたことを意味しない（CG-2・`ACPT-7`）。

### 作ったもの

| 型・メソッド（仮称） | 出典 | 備考 |
| --- | --- | --- |
| `StatusSource`・`StatusSourceError` | `RVPG-62` (3) | DB に届くか・未配送の件数・失効の世代と版を読む口。`StatusSourceError` は `Error`・`Timeout` だけで欄を持たない。既定の実装つきのメソッドなし（`HOST-23`）。`pub(crate)` |
| `SnapshotObserver::probe` | `RVPG-62` (2) | 写しを作る唯一の経路。1 回呼ぶと 1 回確認する。DB が `Ok` でなければ件数と失効の状態の口を呼ばず不明にする。前の写しを持ち越さない |
| `SnapshotObserver` の `observe` | `RVPG-62` (1)(6) | 写しだけを読み口を呼ばない。ロックの毒化でも値を返す。写しが無ければ `before_first_probe` |
| `SnapshotObserver::new` | `AVLB-39` (2) | `Rng` の失敗はそのまま返す。停止の状態は受けた値を返すだけ |

周期・タイマー・スレッド・ランタイムは本体に置かず、組込み先が自分の周期で `probe().await` を呼ぶ形にした（`DPOL-1`）。

### 作らなかったもの（受け持つ段）

同時実行 1（4/10）、世代と版の形（5/10）、古さによる不明化（6/10。今は古さを返すだけで、有効期間を超えても不明にしない暫定）、
設定の検査（7/10）、イベントの欄と再送（8/10）、契約テスト（9/10）、使い方の文書（10/10）。
同時実行 1 と古さの不明化が無い間の危険（古い結果が新しい結果を上書きしうる・古い値を返しうる）は、`pub(crate)` で呼ぶ側が無い段階に限る。

### 未決（人が決める）

- `probe` を trait（仮称 `AuthStatusObserver::probe`）に置くか具象の型の固有のメソッドに置くか。今は `async` で dyn 互換を保つため具象に置いた（`dyn` の取り方は `TASK-714`）。
- 状態の口の形（`async`・名前）と `NoticeOutbox` と共用するか（1/10 の 5 章 3）。
- 写しの時刻を確認の開始時点に寄せた選択（古さが大きく出る安全側。Claude の選択）。
- 時計の巻き戻りで古さを 0 とする暫定（6/10 で見直す）。
- 停止の状態の書き手（1/10 の 5 章 5）。置き場・公開・`Clock` の受け方（同 1・2）。

## 4/10 `probe` の同時実行（#5689）

`probe` が同時に 1 つだけ動く制御を `crates/core/src/status_observer/probe.rs` に入れた。公開 API は変えない（全て `pub(crate)`）。
この段で `RVPG-62`・`AVLB-39` を満たした・確定にしたとは読まない（CG-2・`ACPT-7`）。

### 作ったもの

| 名前（仮称） | 出典 | 中身 |
| --- | --- | --- |
| `probing`（`AtomicBool`） | `RVPG-62` (2) | `compare_exchange` の 1 操作で取る。取れなければ状態の口にも時計にも触れず返る |
| `ProbeGuard` | `RVPG-62` (2)(h) | `Drop` で旗を戻す。future の取り消し・状態の口の panic でも解放される |
| `ProbeOutcome`（`Ran`・`Skipped`） | 同上 | `probe` の戻り値。試験から飛ばしたことを確かめる |

- 待たずに飛ばす方式。core はランタイムを持たず（`DPOL-1`）、待つ仕組みを作らない。
- `observe` は旗を見ず写しを読むだけで、`probe` が止まっていても返る。

### 試験と受け入れ条件

| 受け入れ条件 | 試験 |
| --- | --- |
| 2 つの `probe` が同時に動かない | `rvpg62_second_probe_skipped_while_first_running`（決定的）・`rvpg62_concurrent_probes_max_one`（発見的。8 スレッド） |
| 競合・取り消し・panic で壊れない | `rvpg62_cancelled_probe_releases_slot`・`rvpg62_panicking_source_releases_slot`・`rvpg62_concurrent_probes_max_one`（join が全て `Ok`） |
| 多数の並行の `observe` が全て返る | `rvpg62_observe_returns_while_probe_parked` |

時間の数値では合否を決めない。

### 未決（人が決める）

- 飛ばすか待つか（Claude の選択。PoC-15 と同じ形）。
- 飛ばしたことを呼ぶ側に返すか、`ProbeOutcome` の名前。
- 状態の口が返らないまま future も落とされないと、以後の `probe` は全て飛ばされる。期限は組込み先が持ち、古さの不明化は 6/10 に依存する。

## 5/10 世代と版（#5690）

`observe` が写しだけを読むことの試験を `crates/core/src/status_observer/observe_tests.rs` に足した。製品のコードは変えない（コメントの直しだけ）。
この段で `RVPG-62`・`AVLB-39` を満たした・確定にしたとは読まない（CG-2・`ACPT-7`）。契約テストは 9/10 で、ここは crate 内の試験。

### 作ったもの

- 状態の口の 3 つのメソッド（`check_db`・`count_pending_notices`・`read_revocation_state`）の呼び出しを 1 つの数に合計する試験用の口。
  `observe` の前後の増分で判定する（絶対値では判定しない）。
- 遅延は「止まった後に戻る」、遮断は「止まったまま戻らず future を落とす」で表す。時間の数値で合否を決めない。

### 試験と受け入れ条件

| 確かめること | 試験 |
| --- | --- |
| `RVPG-62` (a) 失敗（3 か所 × `Error`・`Timeout`）で 100 回呼んでも増分 0、値は写しのまま | `rvpg62_observe_calls_no_port_when_source_fails` |
| 同 遮断（各段で止めて future を落とす。写しの有無の両方）で増分 0 | `rvpg62_observe_calls_no_port_while_probe_stalled_and_after_cancel` |
| 同 遅延（止めている間と戻った後）で増分 0。戻った後は新しい写し | `rvpg62_observe_calls_no_port_while_probe_delayed_and_after_it_returns` |
| 最初の `probe` の前で増分 0 | `rvpg62_observe_calls_no_port_before_first_probe` |
| 口が変わっても `probe` なしでは確認し直さない | `rvpg62_observe_does_not_recheck_after_source_changes` |
| 止めている間の複数スレッドの `observe`（発見的） | `rvpg62_concurrent_observe_calls_no_port_while_probe_stalled` |
| `RVPG-62` (i) 世代と版が写しの値と一致する（境界値を含む） | `rvpg62_observe_returns_generation_and_version_of_snapshot` |

### 数える対象の範囲

- 数えたのは観測器が持つ `StatusSource` の 3 メソッドだけ。`NoticeOutbox`・`CredentialStore` は観測器が持たず、構造の上で呼べない（この試験が確かめたことではない）。
- 古さによる不明化は 6/10、契約テストは 9/10 の範囲で、ここでは確かめない。

### 未決（人が決める）

- 世代と版の中身の形。仮の `u64` のまま。04 に形の規定は見当たらず、この段では決めない。
- 遅延と遮断を上の 2 つの形で表した読み（Claude の選択）。

## 6/10 古さの扱い（#5691）

`SnapshotObserver::observe`（`crates/core/src/status_observer/probe.rs`）が、写しの古さが有効期間を超えたら 3 欄（DB の状態・件数・失効の状態）を不明にする。
名前・形は全て仮称〔提案〕で、これがあることは `RVPG-62`・`AVLB-39` を満たしたことを意味しない（CG-2・`ACPT-7`）。

### 作ったもの

| 名前（仮称） | 出典 ID | 中身 |
| --- | --- | --- |
| `SnapshotObserver::new` の有効期間 | `RVPG-62` (5)、`HOST-17` | 有効期間。必ず受け、既定値・定数を持たない。7/10 で検査済みの `StatusTiming` から受ける形に替えた |
| `observe` の判定 | `RVPG-62` (4)(g) | 古さ `>` 有効期間で 3 欄を不明にする。内側とちょうどは写しの値。古さの欄は実際の値を返す |
| `SnapshotAge::Indeterminate` | `RVPG-62` (4) | 時計が写しの作成時刻より前のとき。古さを計れず、3 欄も不明にする |

- 時刻は `Clock` だけから得る。`observe` は `&self` のままで、状態の口は呼ばない。`status_observer` に `SystemTime`・`Instant` は無い。
- 写しを読んだ後に時刻を読む。発行の停止の状態とインスタンス ID は古さで変えない。

### 試験と受け入れ条件

| 確かめること | 試験 |
| --- | --- |
| 有効期間を超えると 3 欄が不明（超えたのに値を返す件数 0） | `rvpg62_snapshot_past_max_age_is_unknown` |
| 境界 3 点（内側・ちょうど・超え。`probe` を挟まず時計だけ進める） | `rvpg62_snapshot_inside_max_age_returns_values`・`rvpg62_snapshot_at_max_age_returns_values`・上の試験 |
| 古くなっても `observe` は口を呼ばない | `rvpg62_stale_observe_calls_no_port` |
| 古くなった後の `probe` で値が戻る | `rvpg62_probe_after_stale_restores_values` |
| 毒化したロックでも古さの判定が掛かる | `rvpg62_poisoned_lock_still_applies_max_age` |
| 時計の巻き戻りは不明 | `rvpg62_clock_rewind_is_unknown` |
| 有効期間 0・1 ms 未満の端数 | `rvpg62_zero_max_age_only_exact_returns_values`・`rvpg62_sub_millisecond_max_age_truncates_to_stricter` |

### 未決（人が決める）

- 有効期間の値（置かない）と、`ValidConfig` からの結線・周期との関係式（7/10）。
- 時計の巻き戻りを不明にする選択と、古さの欄を `Indeterminate` で表すこと（Claude の選択）。
- 停止の状態を古さで包まないこと（行の間の差。1/10 の 5 章 4）。
- 有効期間の 1 ms 未満の端数の切り捨て（厳しい側。Claude の選択）。
- 古さを計る間に `probe` が止まっている場合は、写しが置き換わらないので同じ判定になる（専用の試験は置かない）。

## 7/10 設定の検査（#5692）

`RVPG-62` (5)(j)・`HOST-17`。名前・置き場は全て仮称〔提案〕で、`pub(crate)`。

### 作ったもの

| 名前（仮称） | 出典 ID | 中身 |
| --- | --- | --- |
| `StatusTiming::from_config`（`status_observer/timing.rs`） | `RVPG-62` (5)、`HOST-17` | `AuthConfig` の周期と有効期間を検査する。欄は非公開で、これ以外に作る口は無い（試験用の口も検査を通す） |
| `StatusTimingError` | `HOST-17` | 周期の未設定・有効期間の未設定・有効期間が周期より短い、の 3 種。項目名だけを持ち、設定の値を持たない |
| `SnapshotObserver::new` | `RVPG-62` (5) | 生の `Duration` に替えて `StatusTiming` を受ける。検査を通らない値で観測器を作る経路は 0 件 |

- 既定値・数値の下限・上限・0 の拒否は置かない（出典が無い）。検査が持つのは「有効期間 ≥ 周期」だけ。
- 両方が未設定なら周期の誤りを返す（どちらでも拒否。Claude の選択）。

### 試験と受け入れ条件

| 確かめること | 試験 |
| --- | --- |
| 周期だけ・有効期間だけ・両方の未設定を拒否（(j)） | `rvpg62_j_*`（`timing_tests.rs`） |
| 関係の境界（下回る・等しい・上回る） | `rvpg62_5_max_age_*` |
| 1 ms 未満の端数を切り捨てて比べる | `rvpg62_5_sub_millisecond_part_*` |
| 誤りが項目名を含み値を含まない | `host17_errors_name_the_item_and_hide_values` |

### 未決（人が決める）

- 起動の拒否は項目ごとの検査までで、`validate` への結線は #5294、時間の関係式との一本化は #5295。全体の経路としての「起動しない」は未検証。
- 周期と有効期間の値、0・下限・上限を置くか。
- 関係を切り捨てた有効期間で比べること（`observe` に揃える。厳しい側。Claude の選択）。
- `RVPG-62` を満たした・確定にしたとは読まない（検討中。`ACPT-7`）。

## 8/10 イベントの欄と再送（#5693）

発行の停止の開始・終了のイベントを `AuthEventSink` へ送る（`AVLB-39` (2)(3)・`HOST-12`・`HOST-13`）。名前・形は全て仮称〔提案〕で、
これがあることは `RVPG-62`・`AVLB-39` を満たしたことを意味しない（CG-2・`ACPT-7`）。契約テストは 9/10、使い方の文書は 10/10。

### 作ったもの

| 名前（仮称） | 出典 ID | 中身 |
| --- | --- | --- |
| `HaltEventDetail`（`pub`。`auth_event_sink` から再公開） | `AVLB-39` (2)、`HOST-13` | 欄は非公開で外から作れない。インスタンス ID・連番・時刻・理由・止めた操作。公開の読み取りは `instance_id()`・`sequence()` だけ |
| `InstanceId`（`pub` に上げた） | `AVLB-39` (2) | 受け手が重複を除くために `Display`・`Hash`・`Eq` を使える。`generate` は crate 内のまま |
| `AuthEvent::IssuanceHaltStarted`・`IssuanceHaltEnded` の欄 `detail` | `HOST-13` | 互換を保つ追加（`non_exhaustive` の変種への欄）。`Debug` は手書きで列挙子名だけを出す |
| `SnapshotObserver::report_halted`・`report_running` | `AVLB-39` (3)・`HOST-12` | 遷移を連番つきで待ち行列に積んで送る。判定そのものは持たない。同じ状態の繰り返しはイベントを作らない |
| `HaltReport` | `HOST-12` | 遷移の種類・送出の結果（失敗の種別）・連番が尽きたか。失敗を握りつぶさない |
| `probe` の末尾の再送 | `AVLB-39` (2) | 後続のイベントが無くても `probe` のたびに先頭から連番の順で再送する。取り除くのは `Ok` の後で、連番が同じときだけ |

- 状態の書き換え・連番の採番・待ち行列への追加は 1 つのロックの中で行い、ロックは `.await` の前に離す（`HOST-25`）。
- 送出の失敗で停止の状態を戻さない。`observe` は待ち行列にも sink にも触れない。
- 連番は 1 から。尽きたら状態は書き換えるがイベントは作らず、`HaltReport` で知らせる（同じ値を使い回さない）。

### 試験と受け入れ条件

| 確かめること | 試験（`halt_event_tests.rs`） |
| --- | --- |
| 開始・終了が 1 件ずつ届き、値が報告と `observe` に一致 | `avlb39_started_event_matches_reported_state`・`avlb39_ended_event_follows_started` |
| 同じ状態の繰り返しで増えない | `avlb39_repeating_same_state_makes_no_event` |
| 失敗 3 種で保持し、遷移なしの `probe` で再送。受け手の重複除去で 1 件 | `avlb39_failed_send_is_kept_and_resent_by_probe_without_new_events` |
| 連番の順の再送 | `avlb39_events_resent_in_sequence_order` |
| future を落としても欠落せず、同時の送出で取り除きは 1 回 | `avlb39_dropped_send_keeps_event_and_next_probe_delivers`・`avlb39_concurrent_sends_remove_head_once` |
| `observe` は sink を呼ばない | `avlb39_observe_does_not_touch_sink` |
| インスタンスごとに独立 | `avlb39_instances_do_not_share_state_or_ids` |
| 初期値が停止なら最初の `probe` で開始が届く | `avlb39_initial_halt_sends_started_on_first_probe` |
| 停止中に理由が変わると終了と開始が続く | `avlb39_changed_reason_ends_old_and_starts_new` |
| 連番が尽きても使い回さない | `avlb39_exhausted_sequence_is_reported_and_never_reused` |
| `Send`・`Debug` | `host25_observer_and_futures_are_send`・`host13_debug_of_halt_event_shows_only_the_name` |

### 未決（人が決める）

- 公開の範囲。`HaltEventDetail`・`InstanceId` と 2 つの読み取りを公開したことは、1/10 の 5 章 1 への答えではない。時刻・理由・操作の読み取りを公開するか。
- 停止の状態の書き手（判定の呼び手の結線。5 章 5）と、待ち行列の上限（5 章 7。上限を置かず、停止と再開の繰り返しで伸びうる）。
- 停止中に理由・操作が変わったときの扱い、連番の始まりと尽きたときの扱い（Claude の選択）。
- `HOST-13` の「含めてよい項目」と `AVLB-39` (2) の「止めた操作の種別」の差（解かず、期待を狭めない側で含めた）。
- 送出が応答しない間は `probe` も返らず、写しが古くなって `observe` は不明を返す（安全側）。期限は組込み先が持つ（`SinkError::Timeout`）。
- 開始と終了で `at_ms` の意味を分けた形。

## 9/10 契約テスト（#5694）

検査関数 `check` を 1 つ置き、本物（代替アダプターの上の `SnapshotObserver`）に当てて違反 0 を、変異に当てて出るべき違反だけを見る
（空の検査にしない。`HOST-24`）。期待は本番の実装から導かず、リテラルで持つ。名前・置き場は全て仮称〔提案〕。

### 作ったもの

| 場所 | 中身 |
| --- | --- |
| `crates/core/src/status_observer/fake.rs`（`#[cfg(test)]`） | `MemoryStatusSource`（3 つの口の結果の差し替え・段ごとの門・呼び出し数・実行中の数と最大値）、`StepClock`、`SwitchSink`（結果を実行時に切り替え、`Ok` を返した分だけ保管） |
| `crates/core/src/status_observer/contract_tests.rs`（`#[cfg(test)]`） | 試験用の窓 `Subject`、`check`、本物への適用、変異 15 件 |

### ケースと試験の対応

| 出典 | ケース | 違反 |
| --- | --- | --- |
| `RVPG-62` (a) | `a-fail-*`・`a-delay-*`・`a-block-*`・`a-before-first-probe`（`observe` を 100 回呼び、状態の口の呼び出しの増分が 0） | `ObserveCalledPort` |
| `RVPG-62` (b)(c)(d)(i) | `b-db-*`・`c-pending`・`d-unreachable-*`・`i-revocation` | `WrongDbState`・`WrongPending`・`StaleValueReturned`・`WrongRevocation` |
| `RVPG-62` (h) | `h-probe-concurrency`（実行中の最大が 1）・`h-observe-many`（8 スレッドの `observe` が全て返る） | `ConcurrentProbe`・`ObserveDidNotReturn` |
| `RVPG-62` (e)・`AVLB-39` (a)(b) | `e-halt-*`（`HaltReason` の 4 値） | `HaltMismatch` |
| `AVLB-39` (c) | `avlb-c-resend-*`（送出失敗 3 種の後、成功後の `probe` で開始が 1 件） | `HaltDroppedOnSendFailure`・`EventLost`・`RepeatedEvent` |
| `AVLB-39` (d) | `avlb-d-repeat`（同じ状態の繰り返しで開始・終了が各 1 件） | `RepeatedEvent` |
| `RVPG-62` (f)・`AVLB-39` (e)(f) | `f-instances`・`f-restart` | `InstanceCoupled`・`SameInstanceId` |
| `RVPG-62` (g) | 6/10 の試験が持つ（ここでは作り直さない） | - |
| `RVPG-62` (j) | 7/10 の試験が持つ（ここでは作り直さない） | - |

### 変異

| 変異 | 出る違反 |
| --- | --- |
| `observe` が毎回・DB が `Ok` でないとき・最初の `probe` の前だけ、状態の口を呼ぶ（3 件） | `ObserveCalledPort`（場合の集合はリテラルで照合） |
| 届かない間に前の件数を持ち越す | `StaleValueReturned` |
| `probe` の同時実行を許す | `ConcurrentProbe` |
| 停止を隠す | `HaltMismatch`・`HaltDroppedOnSendFailure` |
| 同じ状態の繰り返しを新しい遷移にする | `RepeatedEvent` |
| 送出の失敗を成功とみなして捨てる | `EventLost` |
| インスタンス ID を固定する／停止の状態をインスタンス間で共有する | `SameInstanceId`／`InstanceCoupled` |
| 送出失敗で停止の状態を戻す | `HaltDroppedOnSendFailure` |
| 並行の `observe` が止まる | `ObserveDidNotReturn` |
| DB の状態・件数・失効の欄の誤り（3 件） | `WrongDbState`・`WrongPending`・`WrongRevocation` |

全ての違反の種別が少なくとも 1 つの変異で出ること、変異が 15 件以上あることを試験する。

### 数える対象の範囲

数えたのは `StatusSource` の 3 つの口の呼び出し（future を作った時点）だけで、`NoticeOutbox`（`RVPG-60`）の未配送の件数ではない。
件数は代替アダプターが返す値である。

### 限界

- 停止は `report_halted`・`report_running` からだけ起こす。`ORST-17` の状態を作る判定は core に無い（1/10 の 5 章 5）。
  `AVLB-39` (a) の「再適用と世代の同期で再開」は、遷移の口で表した代わりの形である。
- 「送出に失敗しても発行の成功が 0 件」は、発行の経路が結線されていないため、停止の状態が戻らないことでしか確かめていない。
- 受け手の重複除去は試験の中の参照の実装で、重複の違反（同じ（ID・連番）の複数件）は直接の単体試験（`receiver_dedup_counts_by_instance_and_sequence`）で見る。
- 秘密を含む記録が 0 件であることは、8/10 の `host13_debug_of_halt_event_shows_only_the_name` と、違反が値を持たない形で見ている。
- `ORST-17`・`ORST-23` の 2026-12-12 の追記は根拠にしていない。
- 〔モック〕の単体試験で、通ることは `RVPG-62`・`AVLB-39` を満たしたことも確定にしたことも意味しない（CG-2・`ACPT-7`）。

### 未決（人が決める）

- 代替アダプター・窓・変異の名前と置き場（仮称）。
- 遅延・遮断を段の門と future の drop で表したこと（Claude の選択）。
- 新しいインスタンスを seed の差で表したこと。実際の `Rng` で ID が互いに異なることは `HOST-2` の範囲である。

## 10/10 使い方の文書（#5695）

組込み先が今呼べる手順ではない。使い方は crate の中の呼び出しの順と、口を実装する側の義務を書く。名前は全て仮称〔提案〕。
spec の本文は転記せず、ID と項で引く。

### 段ごとの対応

置き場は `crates/core/src/status_observer` の下。試験の数は `cargo test -p fandhe-auth-core --lib --locked status_observer -- --list` の出力で確かめた。

| 段 | Issue | PR | 置き場 | 主な試験 |
| --- | --- | --- | --- | --- |
| 1/10 | #5686 | #6795 | 本文書 | - |
| 2/10 | #5687 | #6801 | `status_observer.rs` | `tests`（12 件） |
| 3/10・4/10 | #5688・#5689 | #6803・#6807 | `probe.rs` | `probe_tests` |
| 5/10 | #5690 | #6808 | 試験のみ | `observe_tests`（7 件） |
| 6/10 | #5691 | #6813 | `probe.rs` | 古さの試験 |
| 7/10 | #5692 | #6816 | `timing.rs` | `timing_tests`（8 件） |
| 8/10 | #5693 | #6820 | `probe.rs`・`status_observer.rs`（`HaltEventDetail`）・`auth_event_sink.rs` の再公開 | `halt_event_tests`（14 件） |
| 9/10 | #5694 | #6825 | `fake.rs` | `contract_tests`（7 件）・`fake::tests`（3 件） |

`probe_tests` は 25 件で、3/10・4/10・6/10 の試験を含む。親の成果物は `TASK-786` の欄と ID だけで結ぶ。

### 使い方

1. 今の公開の範囲。`pub` は `InstanceId` と `HaltEventDetail` だけで、`HaltEventDetail` の読み取りは `instance_id()`・`sequence()` の 2 つ。
  どちらも `auth_event_sink` から再公開している。ほかは全て `pub(crate)` で、下の結果の走査のとおり本番の経路からの呼び出しは 0 件。
2. crate の中での呼び出しの順（結線されたときの想定）。
  1. `StatusTiming::from_config(&AuthConfig)` で周期と有効期間を検査する。未設定と「有効期間 < 周期」は拒否し、既定値は置かない（`HOST-17`）。
  2. `SnapshotObserver::new(source, clock, rng, halt, sink, timing)` で作る。`Rng` の失敗はそのまま返る。`halt` が停止中なら開始のイベントを 1 件積む。
  3. 組込み先が自分の周期で `probe().await` を呼ぶ。同時に動くのは 1 つで、実行中の呼び出しは `Skipped` を返す。未送出の停止のイベントの再送もこのとき行う。
  4. `observe()` は何度呼んでもよい。写しだけを読み、状態の口・sink を呼ばない。有効期間を超えたら 3 欄を不明にして返す。
  5. 停止の遷移は `report_halted`・`report_running` で知らせ、結果は `HaltReport` で受ける。誰が呼ぶかは未決。
3. 口を実装する側の義務。
  - `StatusSource`: 3 つのメソッド（DB の確認・未配送の件数・失効の世代と版）を持ち、期限は実装の側が持ち、超えたら `Timeout` を返す。
    失敗の種別に値・原因を入れない（`SECR-23`）。既定の実装つきのメソッドを置かない（`HOST-23`）。
  - `AuthEventSink`: 受け手は（インスタンス ID・連番）で重複を除く。届くのは少なくとも 1 回。
4. 持ち分。組込み先は周期・有効期間の値、期限、HTTP の表現、警報・SLO、`probe` を回すタイマー（`DPOL-1`）。本体は型・判定・検査・契約テスト。
5. 試験の流し方: `cargo test -p fandhe-auth-core --lib --locked status_observer`。`make test` にも入る。
6. 変えるときの注意。落ちた試験を通すために期待を緩めない（`AUDB-6`）。変異は 15 件以上を保つ。試験の数値は要件の値ではない。
  周期・有効期間の既定値・推奨値はここに書かない。

### まだできないこと（待ち先）

- `validate` への結線（#5294）と、時間の関係式の一本化（#5295）。
- 停止の状態の書き手（1/10 の 5 章 5）、待ち行列の上限（同 7）、置き場・公開・`Clock` の受け方（同 1・2）、状態の口の形（同 3）、世代と版の形。
  1/10 の 5 章 1〜9 は全て未決のままで、この節はどれにも答えていない。
- `ORST-17`・`ORST-23`・`AVLB-16` の 2026-12-12 の追記は根拠にしていない。
- `RVPG-62` は `split` の予定で、受け先の記録までは今の行の要求値が有効（`D-2026-12-03-20` の (4)(c)(i)）。

### 結果

- 基準: base は origin/main の `bb1631e5`、`docs/spec` の pin は `287e549`。道具は rustc 1.100.0・cargo 1.100.0。
  上の 1 行目の基準（`9d9f12c…`・`9962ade4`）は 1/10 を書いた時点の値で、書き換えない。
- 全て新しく流した。

| 順 | コマンド | 終了コード | 要点 |
| --- | --- | --- | --- |
| 1 | `cargo test -p fandhe-auth-core --lib --locked status_observer` | 0 | 76 passed・0 failed |
| 2 | `make build` | 0 | - |
| 3 | `make test` | 0 | `test result` 190 行の合計で 2468 passed・0 failed・56 ignored |
| 4 | `make lint` | 0 | - |
| 5 | 本番の呼び出しの走査 | - | `SnapshotObserver::new`・`StatusTiming::from_config`・`.report_halted(`・`.report_running(` の `status_observer` の外での件数は 0 |

`make check`・`make secret-scan` は、記録を `git add` した後、コミット前に別に流した。出力の値・パスはここに写さない。

### 受け入れ条件との対応

| 条件 | 置き場 |
| --- | --- |
| 使い方の文書がある | 使い方 |
| `cargo test` が通る | 結果の 1・3 |
| 結果の出力を記録している | 結果 |

### 限界・残り

- 合格は〔モック〕〔仮想〕の単体試験で、`RVPG-62`・`AVLB-39` を満たしたことも確定にしたことも意味しない（CG-2・`ACPT-7`）。
- 9/10 の限界（停止は遷移の口からだけ起こす・発行の経路は未結線・受け手の重複除去は参照の実装）は、9/10 の「限界」の節のとおり。
- この Issue を閉じても上の残りは解消しない。追跡は親 #5685。

## 判定（人が記入。AI は埋めない）

- 形の整理の扱い: 未記入
- 5 章の 1〜9 への答え: 未記入
- 10/10 使い方の文書と全体の確かめ: 未記入
