# TASK-716 最小の組込み先の、進行中の流れを待つ停止の記録（#8208）

型の名前・形・置き場は仮称で、Claude の案（人の確認待ち）。結果は〔仮想〕〔モック〕で、`AVLB-33`・`LIB-4`〜`LIB-7` を確定にしない（`ACPT-7`・`CG-2`）。
前提の案は [task-716-harness-wiring.md](task-716-harness-wiring.md) の「型の変更の候補」。子プロセスと接続のプールの順は、下の「子プロセスと DB 版（#8209）」。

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

## 子プロセスと DB 版（#8209）

`adapter-pg` の試験だけの変更。行の形・操作名・型の名前は仮称で、Claude の案（人の確認待ち）。

### 形

| 対象 | 振る舞い |
| --- | --- |
| 行 | `mh-req <番号> <操作名> [値...]` と `mh-res <番号> <語>`。番号は増える。番号が読めない・増えない行は `mh-res - bad` |
| 子 | 行の順に `accept_shared` し、流れは別のスレッドで処理して、応答を書いてから手放す |
| `host.stop <ミリ秒>` | 次の行を読む前に受付を閉じ、別のスレッドで待つ。`ok` はプールを閉じた後。待ち切れなければ閉じずに `timed-out` |
| stdin の終わり | 受付中なら 10 秒を上限に待って閉じる。打ち切り済み・時間切れは閉じずに非 0 で終わる |
| `flow.park`・`flow.release` | 流れを途中に置く試験の子だけの操作。`crates/*/src/` に口は無い |
| プールを閉じる順 | `PgHostStores::close` の doc と `drain_then_close`。停止の `Ok` の後に閉じる |

待ち切れなかった操作は、反映されたか不明として扱い、合格に数えない（`AUDB-28`）。

### 試験と変異

試験は `tests/minimal_host_drain_pg.rs`（子の入口を除き、メモリ版 4 件・DB 版 4 件）と `tests/minimal_host_restart_pg.rs`。
DB 版は `make it-db` が CI で流れないので、手元で流す。くり返し 5 回と停止の上限は試験の値。
変異を 1 つずつ入れ、`minimal_host_drain_pg` を `--include-ignored` で流して戻した（コミットしていない）。

| 変異 | 失敗した試験 |
| --- | --- |
| 停止を待たない（上限 0） | 4 件（待つ停止のメモリ版、交換・回転の再起動、閉じる順） |
| 待つ前にプールを閉じる | 2 件（閉じる順、打ち切り） |
| 停止中も受け付ける（`drain.rs` の受付を変える） | 4 件（待つ停止のメモリ版、交換・回転の再起動、閉じる順） |
| 打ち切りを `ok` で返す | 2 件（打ち切りのメモリ版・DB 版） |
| 応答を書く前に受付の値を手放す（間に `yield_now`） | 時々（メモリ版を 100 回流して 11 回） |

表の最後の順序は確実には落ちないので、コードのレビューでも保つ。

2026-12-28 の手元の結果（base `44f109e1f` に本変更を足した作業ツリー。`cargo test -p fandhe-auth-adapter-pg --locked --test <名前> -- --include-ignored`）:
`minimal_host_drain_pg` 10 件（続けて 5 回も失敗なし）・`minimal_host_restart_pg` 12 件・`minimal_host_pg` 2 件・`minimal_host_fault_pg` 6 件・
`issuance_resend_pg` 5 件・`issuance_sigkill_pg` 3 件・`issuance_sigterm_pg` 3 件・`outbox_stop_restart_pg` 2 件が全て通過（件数は子の入口を含む）。
Docker なしの `minimal_host_drain_pg`・`minimal_host_restart_pg` は 20 回続けて失敗なし。

### 限界・人の確認

- 本物の `SIGTERM` の受け取り・HTTP の受付・outbox の送出の途中を待つ停止・複数の子の同時の停止は扱わない。
- outbox の送出の途中を待つ停止は、`outbox_stop_restart_pg.rs` の印が指す #7880 の本文の残りに載っていない。追跡先は未定で、利用者に伺う。
- 打ち切りの後の再送は成否を決めつけず、発行が 1 件で二重が 0 件であることだけを見る。
- 人の確認待ち: 行の形・操作名・`timed-out` の語、`flow.park`・`flow.release`、`ChildStores`・`drain_then_close` の名前、打ち切った子を非 0 で終わらせること、くり返しの回数と上限の値。
