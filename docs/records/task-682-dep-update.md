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

## 2/4 重複版の件数（#1052）

### 1. 基準

| 項目 | 値 |
| --- | --- |
| 実行日時（UTC。`cargo-deny` の主と補足の実行） | 2026-12-23T15:12:09Z 〜 2026-12-23T15:12:11Z |
| 対象の repo の commit | `d7b484b07e8956c9f21c3ab9974f47243be0c4e5` |
| `Cargo.lock` の blob | `f4332209569f06bc88f704694c610b361a59c4b8`（1/4 と同じ） |
| `crates/trial-deps/fuzz/Cargo.lock` の blob | `91248f83baba770f52e3c644adc2c49f24c67423`（1/4 と同じ） |
| `deny.toml` の blob | `02903d472ee4a771b80c599bbaf31ca45bcd95c3` |
| 道具 | cargo-deny 0.19.8、cargo 1.100.0（`3acc79c0c` 2026-11-05） |
| 終了コード | 主・補足とも、2 つの workspace で 0 |
| 2 つの `Cargo.lock` の sha256 | 実行の前後で一致 |

対象の commit を `git archive` で repo の外の `<tmp>` に展開し、ルートと `crates/trial-deps/fuzz` のそれぞれを cwd にして、
`scripts/run-dependency-audit.sh` の bans の検査と同じ引数で流した。

```bash
cargo-deny --locked --format json check --config "<tmp>/deny.toml" --disable-fetch bans
```

### 2. 数え方

- 件数は、`code` が `duplicate` の診断の数。crate 名ごとに 1 件で、版の数ではない。`docs/records/task-101-strict-rerun.md` の `duplicate` と同じ呼び名である。
- どの実行も、この件数は集計行の bans の `warnings` と一致した。
- `deny.toml` の `[graph]` に `targets` の指定は無い。
- `cargo tree -d` の行数は件数に使っていない。

### 3. 件数

| lockfile | `duplicate`（主の件数） | errors | 終了コード |
| --- | --- | --- | --- |
| `Cargo.lock` | 4 | 0 | 0 |
| `crates/trial-deps/fuzz/Cargo.lock` | 0 | 0 | 0 |

### 4. 一覧（`Cargo.lock`）

直接の依存元は `cargo tree --locked --workspace --all-features --target all -i <crate>@<版>` の 1 段目。

| crate | 版 | 古い側の版を直接引く crate | 新しい側の版を直接引く crate |
| --- | --- | --- | --- |
| getrandom | 0.2.17／0.4.3 | ring | jobserver・jsonwebtoken・rand |
| hashbrown | 0.16.1／0.17.2 | hashlink・sqlx-core | indexmap |
| syn | 2.0.119／3.0.10 | zeroize_derive | serde_derive・thiserror-impl・tokio-macros などの複数 |
| windows-sys | 0.52.0／0.61.2 | ring | etcetera・mio・socket2・tokio |

`Cargo.lock` の対象を Linux の 1 target（`x86_64-unknown-linux-gnu`）に絞った一時の設定では、`windows-sys` は現れなかった。

### 5. 補足: dev-dependencies を含めた件数

`<tmp>` の `deny.toml` の写しの `[bans]` に `multiple-versions-include-dev = true` を足した設定の件数。repo の `deny.toml` は変えていない。
主の件数には足さない。

| lockfile | `duplicate` | errors | 終了コード |
| --- | --- | --- | --- |
| `Cargo.lock` | 6 | 0 | 0 |
| `crates/trial-deps/fuzz/Cargo.lock` | 0 | 0 | 0 |

主の件数から増えるのは次の 2 件。

| crate | 版 | `crates/trial-deps` の dev-dependencies からだけ入る版 |
| --- | --- | --- |
| base64 | 0.22.1／0.23.1 | 0.23.1（jsonwebtoken・pem 経由） |
| untrusted | 0.7.1／0.9.0 | 0.7.1（aws-lc-rs 経由） |

### 6. 違反に数えていないこと

重複版の 4 件は違反に数えていない。

- 診断の `severity` は `warning` で、errors は 0、終了コードは 0 だった。
- `deny.toml` の `[bans]` の `multiple-versions` は `warn` で、`scripts/check-deny-settings.sh` はこの値が `warn` であることを検査する。
- `scripts/run-dependency-audit.sh` は、cargo-deny の合否を終了コードと errors の件数で決める。warnings の件数は表示するだけである。

### 7. 読み方と限界

- 件数は実行時点の `Cargo.lock` の値で、依存を更新すると変わりうる。1/4 の更新の差を当てた後の件数は測っていない。
- `multiple-versions` を `deny` に上げるかは未決で、人が決める（`docs/records/task-680-deps-audit-ci.md` の (d)）。

### 8. 残り

方針の案は #1053、方針の決定は #1054、実際の更新の継続は `TASK-120`。
