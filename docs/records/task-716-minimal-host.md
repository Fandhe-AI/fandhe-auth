# TASK-716 最小の組込み先（minimal-host）の記録

## 9/10 本番ビルドへの非混入の検査（#5210）

### 目的と範囲

試験専用の crate（`crates/minimal-host` など）が、本番の crate・Plugin の依存解決に入らないことを機械で確かめる。
根拠は `LIB-4`・`LIB-6`。「依存されない」の読みは `D-2026-12-12-1` の (3)(a) と `D-2026-12-19-2` の (3)(b)(iii)（`dev-dependencies` も含める）。

区分（段階 1・段階 2・試験専用）は `.claude/rules/coding-rust.md` の「workspace と crate」の表から読む。名前の表は新しく持たない。

### 検査の中身

`scripts/check-crate-deps.sh`（`make crate-deps`。`make lint` 経由で CI の lint ジョブでも流れる）。

| 検査 | 内容 | 追加の時期 |
| --- | --- | --- |
| 直接の辺 | 許可表との照合と、区分による拒否（試験専用でない member から試験専用の member への normal・build・dev・optional の辺） | 9/10 より前 |
| 推移の到達 | 段階 1・2 の member ごとに `cargo tree`（normal・build・dev、全 target、`--all-features`、`--locked`、深さ制限なし）を流し、試験専用の crate が現れたら失敗 | 9/10 |

推移の検査を足した理由は、直接の辺の検査が `fandhe-auth-*` でない crate を飛ばすため（workspace の外の path crate を経由すると通る）。
推移の検査の形は Claude の案で、決定ではない。

終了コードは、混入があれば 1。`cargo tree` の失敗・起点の crate の行が無い出力・陽性対照（試験専用の crate を起点にすると自分の名前が返る）の失敗は 2。
検査を外す引数・環境変数・許可リストは無い（`DPOL-30`〜`DPOL-32`）。

### 受け入れ条件との対応

| 条件 | 対応 |
| --- | --- |
| 本番ビルドに試験用の crate が入らない検査がある | 上の表の 2 つ。release 成果物の走査は `crates/e2e-harness/tests/prod_build_scan.rs` が持つ（今回は変えていない） |
| 混入させると失敗する試験がある | `scripts/hooks/test-hooks-7.sh` の `crate-deps: reach:`（直接・区分・経由の各形と正の対照）。normal の区分による拒否は `crate-deps: map:` が持つ |
| 検査が通る | 下の結果 |

### 結果

- `make crate-deps`: 終了コード 0（14 members、推移の到達を調べた crate は 6 件）
- `bash scripts/hooks/test-hooks-7.sh`: `passed 277, failed 0`（終了コード 0）
- `make lint`・`make check`: 終了コード 0。`make test-hooks`: `passed: 4227, failed: 0`（終了コード 0）
- `cargo test -p fandhe-auth-minimal-host --locked`: 終了コード 0
- 検査のスクリプトを追加前の版に戻して同じ試験を流すと、8 件が失敗した（経由の 4 件、検査できないときの 3 件、成功時の出力の文言を照合する 1 件）

### 限界

- 見るのはこの repo の workspace の依存解決だけ。組込み先の本番ビルドは対象外で、組込み先側の確認になる。
- 依存ではないソースの取り込み（`#[path]`・`include!`）は見えない。本番の `src` は `scripts/check-test-paths.sh` が見る。
- 別の workspace の `crates/trial-deps/fuzz` は対象外。
- 合格は `LIB-4`・`LIB-6` を確定にしない（`ACPT-7`）。人のレビューの代わりにもならない。

### 人の判定

未記入。
