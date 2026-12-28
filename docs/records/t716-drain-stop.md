# TASK-716 最小の組込み先の、進行中の流れを待つ停止の記録（#8208）

型の名前・形・置き場は仮称で、Claude の案（人の確認待ち）。結果は〔仮想〕〔モック〕で、`AVLB-33`・`LIB-4`〜`LIB-7` を確定にしない（`ACPT-7`・`CG-2`）。
前提の案は [task-716-harness-wiring.md](task-716-harness-wiring.md) の「型の変更の候補」。子プロセスと接続のプールの順（#8209）は扱わない。

## 形

| 口 | 振る舞い |
| --- | --- |
| `MinimalHost::accept`・`accept_shared` | 受け付け中だけ、1 件数えて `AcceptedFlow` を返す。手放すと 1 件減る |
| `HostState::Draining`・`HostError::Stopping` | 停止中は新規を断る。受付済みの流れは `AcceptedFlow` を通して続けられる |
| `begin_stop`・`stop_and_wait(limit)`・`in_flight` | 受付を閉じ、0 件まで上限つきで同期に待つ。時間切れは `DrainTimedOut` で `Draining` のまま |
| `MinimalHost::stop` | `stop_and_wait(Duration::ZERO)` |
| `HostHandle::accept`・`with` | lock は共有を写す間だけ握る |
| `HostComponent::with_stop_limit` | 指定が無ければ待たない。時間切れは `StopFailed`。`Component::stop` を直接呼ぶ場合だけ再び `stop` できる（`Harness::start` 経由は `RunningHarness::stop` がハーネスを消費するので不可） |

上限の値は呼び出し側が引数で渡す。この作業は値を決めない。

## 限界

- `store()`・`ports()` を組込み先から直接呼ぶ口は状態を見ない。停止後も届く（準備と読み返しの口）。流れは受付の値を通すのが契約。
- `Clone` できる保存先を流れの中で複製して持ち出すと、停止後も届く。
- 時間切れの後も残る流れは操作を続けうる。その結果は成否不明で、合格に数えない。
- `mem::forget` した受付の値は減らず、待ちは時間切れ（失敗の側）になる。
- `stop_and_wait` は同期で待つ。非同期の runtime では専用のスレッドで呼ぶ。流れの中から呼ぶと時間切れになる。
- 停止と同時の `HostHandle::accept` は、拒否されるまでの短い間だけ共有を持つ。停止の成功の直後に保存先がまだ解放されていないことがありうる。
- `load-harness` の実物の経路は、受付ごとに lock を取る分、測る時間に含まれるものが変わる。

## 試験と変異

試験は `crates/minimal-host/tests/drain.rs`、`AcceptedFlow` の doctest、`crates/it-harness/tests/host.rs`。
`tests/drain.rs` は 20 回続けて流して失敗なし。子プロセス・DB 版（`make it-db`）はこの作業では未検証。
変異を 1 つずつ入れて流し、毎回戻した（コミットしていない）。

| 変異 | `drain.rs`（11 件） | `it-harness` の `host.rs`（12 件） |
| --- | --- | --- |
| 加算を外す（数えない） | 9 件失敗 | 3 件失敗 |
| `Draining` でも受け付ける | 4 件失敗 | 1 件失敗 |
| 上限を無視して待つ（600 秒） | 1 件失敗（見張り） | 2 件失敗（見張り） |
| `Drop` の減算を外す | 8 件失敗 | 6 件失敗 |
| 状態の確認と加算を別々の lock にする（間に `yield_now`） | 3000 回中 11 回失敗（時々） | 失敗なし |
| `AcceptedFlow` の `session_call` の口が受け直す | 2 件失敗 | 1 件失敗 |

確認と加算を分ける変異は、`no_flow_runs_after_stop_succeeds` が受付の値を持つ間の状態を確かめることで時々落ちる（隙間が狭く、確実には落ちない）。
この不変条件は `drain.rs` のコードのレビューでも保つ。この確認は後から足したもので、表のほかの行の件数は足す前の値。

## 人の確認

次は人の確認待ち: `AcceptedFlow`・`Draining`・`Stopping`・`DrainTimedOut`・各口の名前と形、時間切れで `Draining` のままにすること、上限の指定が無い `HostComponent` が待たずに失敗にすること。

人の判定: 未記入。
