# TASK-668 厳格版 deny.toml の記録

`TASK-668`（親 Issue #321）の記録の置き場。根拠は `DPOL-15`・`DPOL-16`（関連は `DPOL-18`・`DPOL-20`・`TASK-669`・`TASK-680`）。
3/6（Issue #324）の節を埋め、4/6〜6/6 は見出しだけ置く。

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

未記入。

## 5/6 unmaintained・unsound・yanked の確認（#326）

未記入。

## 6/6 版を変えた終了コード（#327）

未記入。
