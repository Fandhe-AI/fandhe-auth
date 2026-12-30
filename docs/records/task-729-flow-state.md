# TASK-729 外部ログインの進行中の状態（FlowState）の記録

`TASK-729`（親 Issue #5385）の記録の置き場。対象のビヘイビアは `PLG-1`〜`PLG-5`（検討中）。
10/10（Issue #5395）の節として、使い方と全体の確かめを記す。

この文書は設計の整理であり、判定・値の決定・「確定」への変更は人が行う（`ACPT-7`）。
`PLG-1`〜`PLG-5` のステータスは検討中のまま変えない。型・試験があることや試験の合格を、これらの行を満たしたことと読まない（CG-2）。
spec の本文・Issue 本文は写さず、ID で引く。

- 基準: `docs/spec` の pin は `9d9f12c`、実装の base は `74aa8b0`。
- 名前（`begin_external_login`・`FlowState`・`FlowStateStore`・`StateKeyPort`・`BrowserBindingPort`・`FlowTtl`・`FlowExpiry`・
  `store_flow_state`・`consume_flow_state`・`verify_browser_binding`・`verify_completion_target`・`MemoryFlowStateStore` ほか）は全て仮称で〔提案〕。
  最終の名前は人が決める。

## 1. 段ごとの対応

| 段 | Issue | PR | 置き場（`crates/core/src/`） | 主な試験 |
| --- | --- | --- | --- | --- |
| 1/10 開始の入口 | #5386 | #6261 | `external_login.rs` | `external_login/begin_tests.rs` |
| 2/10 `FlowState` | #5387 | #6266 | `external_login.rs` | `external_login/flow_state_tests.rs` |
| 3/10 `state` | #5388 | #6561 | `external_login.rs` | `external_login/state_tests.rs` |
| 4/10 結び付け | #5389 | #6595 | `external_login/binding.rs` | `external_login/binding_tests.rs` |
| 5/10 保存と消費 | #5390 | #6610 | `external_login/flow_store.rs`・`memory_flow_store.rs` | `external_login/flow_store_tests.rs` |
| 6/10 期限の設定 | #5391 | #6612 | `external_login/flow_ttl.rs` | `external_login/flow_ttl_tests.rs` |
| 7/10 期限切れ | #5392 | #6643 | 同上 | `external_login/flow_expiry_tests.rs` |
| 8/10 消費の契約テスト | #5393 | #6650 | （試験のみ） | `external_login/flow_store_contract_tests.rs` |
| 9/10 負の試験 | #5394 | #6660 | `external_login/completion_target.rs` | `external_login/completion_negative_tests.rs` |

親の成果物は、`FlowState` の契約と実装（`external_login.rs`）と、一度だけの消費の契約テスト（`flow_store_contract_tests.rs`）である。

## 2. 使い方

### 2.1 今の公開の範囲

開始の入口・保存と消費・結び付けと目的の照合は、今は全て `pub(crate)` で、crate の外から呼ぶ道は無い。
公開の範囲と契約の置き場は `TASK-793` が受け持つ。「組込み先が今すぐ呼べる手順」ではなく、公開されたときの役割分担と、今の試験の流し方を書く。
`pub` の型（`FlowState`・`StateToken`・`BrowserBinding`・`BeginRequest`・`BeginOutcome`・`PinnedConnection` ほか）は名前と形を保つために公開で、
外から作れないことは doctest の `compile_fail` で確かめている。

### 2.2 公開されたときの役割分担

- 組込み先が持つもの: 接続の登録簿（`ConnectionLookup`）、`state` から不可逆な鍵を作る口（`StateKeyPort`。`SECR-34`）、
  結び付けの値のハッシュ化と定数時間の比較（`BrowserBindingPort`。`DPOL-47`）、判定と消費済みの印を 1 つの条件付きの更新で行う保存（`FlowStateStore`。`AUDB-2`）、
  Cookie の発行、状態コード・本文・応答時間。（→ 2026-12-29: 接続の登録簿は本体の `ConnectionRegistry` で、組込み先は設定の全件を渡す）
- 本体が持つもの: 判定と型。I/O・時刻・ログは持たない（`DPOL-1`）。

### 2.3 呼び出しの順

1. 開始: 登録済みの接続だけを選べる（`PLG-1`）。`state` は 128 ビット以上（`PLG-5`）。期限は `FlowTtl::from_config` の検査を通した `FlowExpiry` だけを受ける（`HOST-17`・`PLG-4`）。
2. `store_flow_state` が成功してから IdP へリダイレクトする。保存できない・既存の鍵は全て拒否（fail-closed）。
    - 2026-12-24 追記（#7776）: `store_flow_state` は保存の前に秘密の確かめの印 `BeginSecretsVerified` が要る（`HOST-5`。順序は `external_login/start.rs`）。
3. 完了: `consume_flow_state` を先に行い、1 回だけにする（`PLG-3`）。期限は `now < expires_at` のときだけ有効。後段で失敗しても消費は戻らない。
4. `verify_browser_binding` で結び付けを照合する（`PLG-2` の (1)）。
5. `verify_completion_target` で接続・目的を照合する（`PLG-1`・`PLG-2` の (3)(4)）。
6. 外向きの失敗は `CompleteError` の 1 種類に畳む（`PLG-32`）。内部の分類は外へ出さない。

### 2.4 試験の流し方

```
cargo test -p fandhe-auth-core --lib --locked external_login
cargo test -p fandhe-auth-core --doc --locked external_login
```

どちらも `make test` に入っている。メモリ実装は試験専用で、プロセスをまたぐ原子性の証拠にならない（`AUDB-15`・`LIB-6`）。

### 2.5 変えるときの手順

- 消費の結果の種別を足すときは、網羅の `match` と契約テストを合わせる。
- 保存の実装を足すときは、`flow_store_contract_tests` の契約を通す。
- 期限の境界を変えるときは、`flow_ttl_tests`・`flow_expiry_tests` を合わせる。
- 落ちた試験を通すために期待を緩めない（`AUDB-6`）。緩める変更は人に伺う。

## 3. 結果

### 結果 1: 全体の確かめ（新規に実行）

| コマンド | 終了コード | 要点 |
| --- | --- | --- |
| `cargo test -p fandhe-auth-core --lib --locked external_login` | 0 | 104 passed・0 failed |
| `cargo test -p fandhe-auth-core --doc --locked external_login` | 0 | 17 passed・0 failed（`compile_fail` を含む） |
| `make test` | 0 | 全 `test result` 行の合計で 1607 passed・0 failed |
| `make build` | 0 | — |
| `make lint` | 0 | — |
| `make check` | 0 | 文書を足した後に実行 |
| `make secret-scan` | 0 | 文書を add した後に実行 |

`cargo 1.100.0`・`rustc 1.100.0`。実行日 2026-12-14。

### 結果 2: 変異による契約テストの検知力

worktree の外の一時コピーで、1 つずつ本番コードを書き換えて同じ試験を流した。基準線（変異なし）は終了コード 0・104 passed。
各変異は 1 ファイルだけの差分で、一時コピーは削除済み。この worktree に変異は残していない。落ちた試験の名前は列挙せず、件数だけ記す。

| 変異 | 対象 | 終了コード | 検知 |
| --- | --- | --- | --- |
| v1 消費済みの印を付けない | `memory_flow_store.rs` | 101 | あり（8 件以上が失敗） |
| v2a 保存側の期限の判定を `>` にする（境界） | `memory_flow_store.rs` | 101 | あり（4 件） |
| v2b 本体の期限の再確認を `<=` にする（境界） | `flow_store.rs` | 101 | あり（3 件） |
| v3 結び付けの不一致を通す | `binding.rs` | 101 | あり（8 件以上） |
| v4 接続 ID を比べない | `completion_target.rs` | 101 | あり（4 件） |
| v5 既存の鍵を成功と扱う | `flow_store.rs` | 101 | あり（1 件） |

5 種（6 件）の変異が全て検知された。変異は代表例で、網羅ではない。検知は試験の十分性の判定ではない。

## 4. 受け入れ条件との対応

| 条件 | 根拠 |
| --- | --- |
| 使い方の文書がある | 2 章 |
| `cargo test` が通る | 結果 1 |
| 結果の出力を記録している | 結果 1・結果 2 |

## 5. 限界・残り

- `FlowMismatch`（別の処理の `state`。`PLG-2` の (2)）は未実装。期待する処理 ID の口の形は人が決める。
- 期限の `validate` からの呼び出しと数値の下限・上限は #5294・#5295。値は未決（`PLG-4`・`AUDB-73`・`HOST-17`）。
- 連結・step-up の目的での開始（今は拒否）は `TASK-752`。
- 入口と保存の契約の公開・置き場、鍵の保存形の検証は `TASK-793`。
- 完了の入口 `complete_external_login`・監査への受け渡し・Plugin の trait・接続の登録の検査は `TASK-724`・`TASK-738`・`TASK-743`。無効化された接続は `TASK-746`。
- `nonce`・`code_verifier` は `TASK-730`。`return_to` は `TASK-774`。
- 2 プロセスにまたがる原子性（`AUDB-15`）は、組込み先の実装向けの提供形（`TASK-718`・`TASK-793`）が受け持つ。
- 実応答・応答時間は組込み先で、`THRT-29` の持ち越し。
- この Issue が閉じても上の残りは解消しない。追跡は親 #5385。

## 6. 判定（人が記入。AI は埋めない）

- 使い方の文書の扱い: 未記入
- 結果の扱い: 未記入
- 残りの扱い: 未記入
