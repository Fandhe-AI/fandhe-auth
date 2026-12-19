# TASK-668 厳格版 deny.toml の記録

`TASK-668`（親 Issue #321）の記録の置き場。根拠は `DPOL-15`・`DPOL-16`（関連は `DPOL-18`・`DPOL-20`・`TASK-669`・`TASK-680`）。
3/6・4/6・5/6（Issue #324・#325・#326）の節を埋め、6/6 は見出しだけ置く。

この文書は実行したコマンドと出力の事実だけを書く。判定・「確定」への変更・例外の承認は人が行う（`ACPT-7`）。
判定の欄は空けてある。spec の本文は転記せず ID で引く。

## 1/6 bans の rsa の deny（#322）

PR #7104 で `deny.toml` に `[graph] all-features = true` と `[bans]` の `rsa` の deny が入った。

## 2/6 advisories の厳格な設定（#323）

PR #7106 で `deny.toml` に `[advisories]` が入った。

## 3/6 rsa の有無の対照（#324）

### 1. 目的と範囲

- 本番の `deny.toml` を変えずに、bans の検出力を `rsa` の有無の対照で取る。
- 記録だけの段で、スクリプト・Makefile・CI は変えない。常設の検査は `TASK-669`・`TASK-680` の範囲。

### 2. 基準

- base: `origin/main` の `ef4c4b9c`。`deny.toml` の blob hash: `b2442fb8490740aeb3b0599a77a0904030d6675f`。
- spec の pin: `6a17f4069c6ab89936aeb2e00c7778b5df679d5e`（`docs/spec`。本文は読んでいない）。
- ツールの版: cargo 1.100.0 (3acc79c0c 2026-11-05)、cargo-deny 0.19.8。
- 陽性で解決された `rsa`: 0.9.10。取得日: 2026-12-19。

### 3. 構成と手順

構成は `mktemp -d` で repo の外（`<tmp>`）に作る。2 つは `[dependencies]` の `rsa` の 1 行だけが違う。
`rsa` を名指す manifest・lockfile は repo に置かない。

共通の `Cargo.toml`（`<name>` は陽性 `fx-pos`・陰性 `fx-neg`）と `src/main.rs`（`fn main() {}`）:

```toml
[package]
name = "<name>"
version = "0.1.0"
edition = "2024"
publish = false
license = "MIT OR Apache-2.0"

[workspace]

[dependencies]
```

陽性だけ `[dependencies]` に次を足す。

```toml
rsa = { version = "=0.9.10", default-features = false }
```

各構成で `cargo generate-lockfile` を流し、次を実行した。

```text
cargo deny --manifest-path <tmp>/<pos|neg>/Cargo.toml --locked --format json check --config <worktree>/deny.toml bans
```

`--config` で repo の `deny.toml` を明示した。構成は repo の外にあるため、明示しないと既定の設定が読まれ、陰性が無条件に通る。
実の workspace の行は worktree のルートで `cargo deny --locked --format json check bans` を流した。

### 4. 結果

| 構成 | Cargo.lock の `rsa` | lock の package 数 | 終了コード | error（code 別） | warning（code 別） | 判定 |
|---|---|---|---|---|---|---|
| 陽性（`rsa` あり） | 1 件（0.9.10） | 35 | 2 | 1（`banned` 1。名指しは `rsa 0.9.10`） | 0 | |
| 陰性（`rsa` なし） | 0 件 | 1 | 0 | 0 | 0 | |
| 実の workspace | 0 件 | 未計測 | 2 | 10（`wildcard` 10。`banned` 0） | 4（`duplicate` 4） | |

### 5. 読み（書き手の読み）

- 陽性と陰性の差は `rsa` の 1 行だけで、`banned` の 1 件はその差から出た。
- cargo-deny の終了コードは検査ごとのビットで、bans の失敗は 2。

### 6. 実の workspace の行

- `banned` は 0 件。bans は `wildcard` の error（10 件。`version` の無い path 依存と読む）で失敗している。
- このため実の workspace は「含まない構成」の対照に使っていない。終了コード 2 が `rsa` の有無を区別しないため。
- 直していない。`allow-wildcard-paths` の追加・`wildcards` の値の変更は例外に当たり、期限つきの人の承認が要る（`DPOL-20`）。追跡先は未起票で、利用者の判断を待つ。

### 7. 限界

- 名前で当たる bans の検出力だけを見た。advisories・licenses・sources は見ていない。
- cargo-deny は 1 版だけで流した（版を変えた確認は 6/6）。
- `crates/trial-deps/fuzz` は見ていない。
- 構成は実行時に作るもので、推移の依存の版（陽性の package 数）はその日の解決による。

## 4/6 cargo-deny と cargo-audit の照合（#325）

### 1. 目的と範囲

- `DPOL-16` のうち、同じ `Cargo.lock`・同じ advisory DB で、cargo-deny の advisories と cargo-audit の脆弱性（vulnerability）の指摘が一致するかを取る。
- 記録だけの段で、`deny.toml`・スクリプト・Makefile・CI は変えない。常設の検査は `TASK-669`・`TASK-679`・`TASK-680` の範囲。
- unmaintained・unsound・yanked は比べない（5/6）。

### 2. 基準

- base: `origin/main` の `3ac9ea40`。`deny.toml` の blob hash: `b2442fb8490740aeb3b0599a77a0904030d6675f`。
- spec の pin: `6a17f4069c6ab89936aeb2e00c7778b5df679d5e`（`docs/spec`。本文は読んでいない）。
- ツールの版: cargo 1.100.0 (3acc79c0c 2026-11-05)、cargo-deny 0.19.8、cargo-audit 0.22.2。実行日: 2026-12-19。
- 読ませた DB: `<cargo-home>/advisory-dbs/advisory-db-<hash>`（`cargo deny fetch` を 1 回流した後の cargo-deny の DB）。HEAD の commit は `5b2b7853b76ff541d8c5af72de0f8b919abed179`、tree は `20d6af32f3a4be4bcfd7edcb8070085d3dc5ade3`。
  これは観測した事実で、`DPOL-33` の DB の版の記録・取得日の記録ではない（`TASK-679` で決める）。
- 参考: cargo-audit が既定で読む `<cargo-home>/advisory-db` は HEAD が `34c4348eb368207fb6b5322181ae126a39881ce6`、tree が `3a3a23bc98db05d23be06b93d45ba0b4526e79a3` で、cargo-deny の DB と違った。この照合では使っていない。
- lockfile の blob hash（実行の前後で一致）: 陽性 `cffd3fe770bbcd51a65a756e57cf1b2db148e17d`、陰性 `db698dfafe885e9dace19e2fcdca0f2d84d35e90`、実の workspace `1c31adb579f1238ee25f8d003b54cc0389782df9`、`crates/trial-deps/fuzz` `579049c1ae090c0cb225efa397c68ea4d39b8da0`。実の workspace は `git diff --exit-code Cargo.lock` も 0。

### 3. 構成と手順

- 構成は 3/6 と同じ形で `mktemp -d` の repo の外（`<tmp>`）に作った（陽性は `rsa = { version = "=0.9.10", default-features = false }` の 1 行あり、陰性は依存なし）。`cargo generate-lockfile` の結果、陽性の `rsa` は 0.9.10。`rsa` を名指す manifest・lockfile は repo に置いていない。
- 取得は worktree のルートで `cargo deny fetch` を 1 回だけ流した（終了コード 0）。以後は取得しない。
- 同じ DB を読ませるため、cargo-audit に cargo-deny の DB のディレクトリを `--db` で渡した。
- 各構成で次を流した。`scripts/check-audit-config.sh fetch`（設定ファイルが無いことの検査。終了コード 0）を cargo-audit の直前に、同じ cwd（worktree のルート）で流した。

```text
cargo deny --manifest-path <manifest> --locked --format json check --config <worktree>/deny.toml --disable-fetch advisories
cargo-audit audit --no-fetch --db <cargo-home>/advisory-dbs/advisory-db-<hash> --file <lockfile> --json
```

- 脆弱性の集合は (advisory ID, crate 名, 版) の組をソートした一覧で `diff` した。cargo-deny は診断の `code` が `vulnerability` のもの、cargo-audit は `vulnerabilities.list` から取った。

### 4. 結果

| 構成 | lock の package 数 | cargo-deny 終了コード・脆弱性 | cargo-audit 終了コード・脆弱性 | 集合 | 判定 |
|---|---|---|---|---|---|
| 陽性（`rsa` あり） | 35 | 1・1 件（`RUSTSEC-2023-0071` `rsa` 0.9.10） | 1・1 件（`RUSTSEC-2023-0071` `rsa` 0.9.10） | 一致 | |
| 陰性（`rsa` なし） | 1 | 0・0 件 | 0・0 件 | 一致（空） | |
| 実の workspace | 208 | 0・0 件 | 0・0 件 | 一致（空） | |
| `crates/trial-deps/fuzz` | 12 | 0・0 件 | 0・0 件 | 一致（空） | |

package 数は `Cargo.lock` の `name =` の行数。cargo-deny の summary は陽性が advisories の errors 1、他は全て 0（errors・warnings とも）。cargo-audit の `warnings` は実の workspace で空。

### 5. 読み（書き手の読み）

- 陽性で 2 つの道具が同じ advisory を同じ crate・版に名指した。陰性・実の workspace・fuzz の 3 つは両方 0 件。
- 終了コードは cargo-deny の advisories の失敗が 1、cargo-audit の脆弱性ありが 1。3/6 で bans の失敗が 2 だったのは別のビットで、`check advisories` に絞ったため混ざらなかった。
- 実の workspace の 0 件の一致は、陽性のような既知の脆弱性を持たない構成での一致で、それだけでは検出力を示さない。

### 6. 限界

- `--db` の指定は入口の固定の argv から外れる。この段は記録のための 1 回の実行で、正式な入口ではない。
- 1 つの DB の 1 時点だけで流した。cargo-deny は 1 版だけで流した（版を変えた確認は 6/6）。
- 木の範囲が違う。cargo-deny は `all-features = true` の metadata の木、cargo-audit は lockfile 全体を走査する。今回の 4 構成では脆弱性の集合に差は出なかった。
- 偽の DB・`HOME` の差し替えは防げない（`TASK-679` の限界）。
- 結果は参考結果で、`DPOL-16`・`DPOL-34` の合格とは書かない。判定は人が行う。

## 5/6 unmaintained・unsound・yanked の確認（#326）

### 1. 目的と範囲

- `DPOL-16` のうち、厳格版の設定（`unmaintained = "all"`・`unsound = "all"`・`yanked = "deny"`・`ignore = []`）で unmaintained・unsound・yanked の指摘の件数を取る。
- 記録だけの段で、`deny.toml`・スクリプト・Makefile・CI は変えない。脆弱性の一致は 4/6、版を変えた終了コードは 6/6。常設の検査は `TASK-669`・`TASK-679`・`TASK-680` の範囲。

### 2. 基準

- base: `origin/main` の `5bd63d69`。`deny.toml` の blob hash: `b2442fb8490740aeb3b0599a77a0904030d6675f`（4/6 と同じ）。
- spec の pin: `6a17f4069c6ab89936aeb2e00c7778b5df679d5e`（`docs/spec`。本文は読んでいない）。
- ツールの版: cargo 1.100.0 (3acc79c0c 2026-11-05)、cargo-deny 0.19.8。実行日: 2026-12-19。
- DB: `<cargo-home>/advisory-dbs/advisory-db-<hash>`。`cargo deny fetch` を 1 回流し（終了コード 0、出力なし）、以後は取得しない。HEAD の commit は `5b2b7853b76ff541d8c5af72de0f8b919abed179`、tree は `20d6af32f3a4be4bcfd7edcb8070085d3dc5ade3`（4/6 と同じ）。
  これは観測した事実で、`DPOL-33` の DB の版の記録・取得日の記録ではない（`TASK-679` で決める）。
- lockfile の blob hash（実行の前後で一致）: 実の workspace `1c31adb579f1238ee25f8d003b54cc0389782df9`、`crates/trial-deps/fuzz` `579049c1ae090c0cb225efa397c68ea4d39b8da0`。`git diff --exit-code` も 0。

### 3. 手順

```text
cargo deny --locked --format json check --disable-fetch advisories
cargo deny --manifest-path crates/trial-deps/fuzz/Cargo.toml --locked --format json check --config <worktree>/deny.toml --disable-fetch advisories
```

- 出力は repo の外の一時ファイルに受けた（JSON は stderr に出る）。診断の `code` ごとに数え、summary と終了コードを読んだ。

### 4. 結果

| 構成 | lock の package 数 | 終了コード | unmaintained | unsound | yanked | vulnerability | その他の診断 | summary（errors・warnings・notes・helps） | 判定 |
|---|---|---|---|---|---|---|---|---|---|
| 実の workspace | 208 | 0 | 0 | 0 | 0 | 0 | 0 | 0・0・0・0 | |
| `crates/trial-deps/fuzz` | 12 | 0 | 0 | 0 | 0 | 0 | 0 | 0・0・0・0 | |

診断（`type` が `diagnostic`）は両構成とも 0 件で、summary の行だけが出た。

### 5. yanked の索引

- yanked は advisory DB ではなく crates.io の索引で判定する。`--disable-fetch` のため手元の索引の状態で判定している。
- 出力に索引の読み込みの失敗の診断は無かった。手元の索引のキャッシュ（`<cargo-home>/registry/index/` の下の `.cache`）に、実の workspace の lockfile の registry 由来の 194 crate の項目が全てあった。
- ただし、cargo-deny がこのキャッシュを読んだことと、キャッシュの yanked の欄が実行日に新しいことは、今回の実行では確かめていない。yanked の 0 件は「診断が出なかった」までで、索引の鮮度を含めた確認は未検証。

### 6. 読み（書き手の読み）

- 厳格版の設定のもとで、2 構成とも unmaintained・unsound・yanked の指摘は 0 件だった。
- 例外（`ignore`）は空のままで、設定・依存の版は変えていない。

### 7. 限界

- 陽性の対照（unmaintained・unsound・yanked を含む構成）は取っていない。0 件だけでは検出力を示さない。
- 1 つの DB の 1 時点、1 つの索引の状態、cargo-deny の 1 版だけで流した（版を変えた確認は 6/6）。DB と索引は日々動くので、別の日には件数が変わり得る。
- `all-features = true` の metadata の木で見た。本番の木（feature を絞った木）とは範囲が違う。
- 偽の DB・`HOME` の差し替えは防げない（`TASK-679` の限界）。
- 結果は参考結果で、`DPOL-16`・`DPOL-34` の合格とは書かない。判定は人が行う（`ACPT-7`）。

## 6/6 版を変えた終了コード（#327）

未記入。
