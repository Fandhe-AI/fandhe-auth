# TASK-682 依存の更新の追随の記録

`TASK-682`（親 #1050、対象 `DPOL-43`）の記録の置き場。段ごとの節を各 issue が追記する。置き場とファイル名は〔提案〕で暫定。
事実だけを書く。結果の判定・方針の決定・例外の承認・「確定」への変更は人が行う（`ACPT-7`）。`DPOL-43` を満たした・確定したとは述べない。
spec の本文は写さない。道具の生の出力・絶対パス・ホスト名は書かない（パスは `<tmp>` と書く）。

## 1/4 更新の差（#1051）

### 1. 基準

| 項目 | 値 |
| --- | --- |
| 実行日時（UTC） | 2026-12-23T14:49:38Z 〜 2026-12-23T14:49:40Z |
| 対象の repo の commit | `386c3c78d1032ff0dfb4e9c85f8f09b77f4268b0` |
| `Cargo.lock` の blob | `f4332209569f06bc88f704694c610b361a59c4b8` |
| `crates/trial-deps/fuzz/Cargo.lock` の blob | `91248f83baba770f52e3c644adc2c49f24c67423` |
| cargo | 1.100.0（`3acc79c0c` 2026-11-05） |
| `rust-version` | ルートの `Cargo.toml` は `1.100`。fuzz の `Cargo.toml` には指定が無い |
| コマンド | 各 workspace で `cargo update --dry-run` と `cargo update --dry-run --verbose` |
| 終了コード | 2 つの workspace の 2 コマンドとも 0 |
| 2 つの `Cargo.lock` の sha256 | 実行の前後で一致 |

### 2. 手順

対象の commit の `Cargo.toml`・`Cargo.lock`・`crates` を `git archive` で repo の外の `<tmp>` に展開し、
ルートと `crates/trial-deps/fuzz`（別の workspace）で上のコマンドを流した。repo の `Cargo.lock` は更新していない。

### 3. 差の要約

| lockfile | Updating | Adding | Removing | 出力の `Locking N packages` |
| --- | --- | --- | --- | --- |
| `Cargo.lock` | 22 | 1 | 1 | 23（`highest Rust 1.100 compatible versions`） |
| `crates/trial-deps/fuzz/Cargo.lock` | 7 | 0 | 0 | 7（`highest Rust 1.100.0 compatible versions`） |

どちらも N は Updating と Adding の和と一致し、Removing を含まない。

### 4. 差の一覧

#### `Cargo.lock`

| 種類 | crate | 今の版 | 差の版 |
| --- | --- | --- | --- |
| Updating | autocfg | 1.5.1 | 1.5.2 |
| Updating | aws-lc-rs | 1.19.0 | 1.20.0 |
| Updating | aws-lc-sys | 0.47.0 | 0.48.0 |
| Updating | block-buffer | 0.12.2 | 0.12.3 |
| Updating | cc | 1.11.2 | 1.15.0 |
| Updating | cpufeatures | 0.3.1 | 0.3.2 |
| Updating | find-msvc-tools | 0.1.15 | 0.1.18 |
| Removing | fs_extra | 1.3.0 | - |
| Updating | getrandom | 0.4.3 | 0.4.4 |
| Updating | jobserver | 0.1.35 | 0.1.36 |
| Updating | libc | 0.2.191 | 0.2.192 |
| Updating | memchr | 2.8.3 | 2.8.4 |
| Updating | pem | 4.0.0 | 4.0.1 |
| Updating | psl | 2.1.278 | 2.1.283 |
| Updating | r-efi | 6.0.0 | 7.2.0 |
| Updating | rand | 0.10.4 | 0.10.5 |
| Updating | smallvec | 1.16.6 | 1.16.7 |
| Updating | thiserror | 2.0.21 | 2.0.24 |
| Updating | thiserror-impl | 2.0.21 | 2.0.24 |
| Updating | tokio | 1.54.2 | 1.55.0 |
| Updating | tracing | 0.1.44 | 0.1.45 |
| Updating | tracing-core | 0.1.36 | 0.1.37 |
| Updating | tracing-subscriber | 0.3.23 | 0.3.24 |
| Adding | windows-link | - | 0.101.0 |

#### `crates/trial-deps/fuzz/Cargo.lock`

| 種類 | crate | 今の版 | 差の版 |
| --- | --- | --- | --- |
| Updating | cc | 1.11.2 | 1.15.0 |
| Updating | find-msvc-tools | 0.1.15 | 0.1.18 |
| Updating | getrandom | 0.4.3 | 0.4.4 |
| Updating | jobserver | 0.1.35 | 0.1.36 |
| Updating | libc | 0.2.191 | 0.2.192 |
| Updating | psl | 2.1.278 | 2.1.283 |
| Updating | r-efi | 6.0.0 | 7.2.0 |

### 5. 補足: 差に含まれない新しい版

`--verbose` の `Unchanged ... (available: ...)` の行。#1053 の材料で、上の差の件数には数えない。

| lockfile | crate | 今の版 | 利用できる版 |
| --- | --- | --- | --- |
| `Cargo.lock` | base64 | 0.22.1 | 0.23.1 |
| `Cargo.lock` | metrics | 0.24.6 | 0.25.1 |

`crates/trial-deps/fuzz/Cargo.lock` にはこの行が無かった。

### 6. 読み方と限界

- 結果は実行時点の crates.io の index による。別の日に流すと変わりうる。
- cargo は出力に示した Rust の版に合う範囲で版を選んでいる。版の選び方の決定は `D-2026-11-21-2`。
- `--dry-run` は解決の差だけを見る。差を当てた後のビルド・試験・監査は未検証で、確かめるのは `TASK-120`。
- `r-efi` は 2 つの lockfile とも 6.0.0 から 7.2.0 へのメジャー版をまたぐ差である。`deny.toml` の例外は `r-efi@=6.0.0` の版の完全一致で、
  版が変わると `scripts/check-license-exceptions.sh` の L1 に当たる作りである。

### 7. 残り

重複版の件数は #1052、方針の案は #1053、方針の決定は #1054、実際の更新の継続は `TASK-120`。
