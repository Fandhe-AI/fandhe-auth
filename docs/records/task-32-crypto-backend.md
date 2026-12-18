# TASK-32 暗号の backend を揃える相手の版の確認の記録

`TASK-32`（親 Issue #205。本節 #206）の記録の置き場。根拠は `DPOL-46`、`D-2026-10-17-34` の (6)、`D-2026-10-28-2`。
`DPOL-46` のステータス・期待は変えない。

この文書は、実行したコマンドと出力・読んだソースの事実だけを書く。判定・案の選択・値の決定は人が行う（`ACPT-7`）。
「検証済み」「問題ない」とは書かず、判定の欄は空けてある。spec の本文は転記せず、ID で引く。
配布物はビルド・実行しておらず、読むだけにした（展開物は非信頼として扱った）。

## 1. 基準

- 実行時の base: `origin/main` の `b8557b0068cfc8604dea021f37f9acb4394af743`。
- spec の pin: `fbc28b71fff94cf78244afc2923ce7a82c915c00`（`git ls-tree origin/main docs/spec` の値）。
- ツールの版: cargo 1.100.0 (3acc79c0c 2026-11-05)、rustc 1.100.0 (0ef1bc386 2026-11-09)。
- 実施日: 2026-12-18（UTC）。
- 対象 repo: `Fandhe-AI/fandhe-backend`（public）。固定した `main` の commit: `036a827ecaee208707a830ffd9b4fd9ddad9563d`。
- `Cargo.lock` を最後に変えた commit: `ebc80fbd611ee1945c53fd601a3e0c875f2f06fb`（2026-12-10T13:39:55Z）。同 SHA の `Cargo.lock` の blob: `e676138fa95913cfa35f57780ad18690ad5ef401`。
- tag `v0.6.0`: 注釈付き tag `276dfb7362c9f66ac6f1a16ae11378f8c25fde09` が指す commit `107162279f09a821cefe9841b216c21037e47230`。
- tag `v0.6.1`: 注釈付き tag `2411458e652435be698b6db2885161b64c7aca55` が指す commit `9a75278f68d7fb537867787ee83fc1b550dd2ca8`。
- 取得物は repo の外の一時ディレクトリ（以下 `<tmp>`）に置き、コミットしていない。

## 2. 確かめる場所（書き手の案）

tag に `Cargo.lock` が無い（`D-2026-10-28-2`。下の 4 章で取り直した）。tag 以外のどこで確かめるかは決まっておらず、次の 3 つを並べて材料にした。どれを正とするかは人が決める。

- (i) main の固定した commit の `Cargo.lock`: 所有者の workspace が今解決している版。限界: main は `0.6.1` より後で、公開された成果物ではない。
- (ii) `v0.6.1` と main の workspace の `ring` の要求: 下流が受ける範囲。限界: 要求は範囲で、解決される版を決めない。
- (iii) 公開済みの配布物（`fandhe-backend-plugin-jwt` 0.6.1）の正規化された要求と同梱の `Cargo.lock`: 下流の解決に使われる要求。限界: ライブラリの `Cargo.lock` は下流の解決に使われず、下流の版は下流の workspace の解決で決まる。

## 3. 測り方

| 確かめたこと | コマンド | 結果 |
|---|---|---|
| main の SHA | `gh api repos/<repo>/commits/main --jq .sha` | 1 章の値 |
| lock の最終変更 | `gh api "repos/<repo>/commits?path=Cargo.lock&sha=<main の SHA>&per_page=1"` | 1 章の値 |
| tag の lock | `gh api "repos/<repo>/contents/Cargo.lock?ref=<tag>"`（`v0.6.0`・`v0.6.1`） | 2 件とも終了コード 1、`HTTP 404` |
| tag の commit | `gh api repos/<repo>/git/ref/tags/<tag>` と `git/tags/<SHA>` | 1 章の値（2 件とも注釈付き） |
| main の lock の読み | 生の `Cargo.lock` を `<tmp>` に取り、`name = "ring"` 等を `grep -n -A1` で読み、`"ring` を依存に持つ項を `awk` で抽出 | 4 章 |
| workspace の要求 | `Cargo.toml` を `v0.6.1` と固定した main の SHA で取り、`ring`・`aws-lc` を `grep -n` | 4 章 |
| 配布物の取得 | `https://static.crates.io/crates/fandhe-backend-plugin-jwt/fandhe-backend-plugin-jwt-0.6.1.crate`（汎用の User-Agent） | 取得できた |
| 配布物の sha256 | `sha256sum` と `https://index.crates.io/fa/nd/fandhe-backend-plugin-jwt` の `cksum` の照合 | 一致（`436d89e4dd4edb7a7a31bb213822cb51773bd9850c01a95da174a6146dbb158f`） |
| 配布物の読み | `tar -xzf` の後、`python3 -I` の `tomllib` で `Cargo.toml` を読み、`Cargo.lock` を `grep` | 4 章 |

## 4. 1/4 の結果（#206）

| 確かめた場所 | ref | パスと行 | `ring` の版または要求 | `aws-lc-rs` | 備考 |
|---|---|---|---|---|---|
| `Cargo.lock` | main `036a827…` | `Cargo.lock` の行 1887-1888 | 解決された版 `0.17.14`（`ring` の項は 1 件） | 項なし（`aws-lc-sys` も項なし） | `ring` を依存に持つ項: `fandhe-backend-plugin-hub-wiring`・`fandhe-backend-plugin-jwt`・`rcgen`・`rtc-crypto`・`rustls`・`rustls-webpki`・`x509-parser`。`rustls` は `0.23.48`、`rustls-webpki` は `0.103.17` |
| `Cargo.lock` | `v0.6.0`・`v0.6.1` | 同上 | ファイルなし（HTTP 404） | - | 3 章のとおり |
| workspace の `Cargo.toml` | `v0.6.1` | 行 94（`[workspace.dependencies]`） | 要求 `0.17` | `aws-lc` の語の出現なし | main `036a827…` でも行 94 で同じ要求 |
| `crates/plugin-jwt/Cargo.toml` | `v0.6.1`・main | 行 28 | `ring = { workspace = true }`（継承。feature の指定なし） | 出現なし | 両 ref で同じ |
| `crates/plugin-hub-wiring/Cargo.toml` | `v0.6.1`・main | 行 73 | `ring = { workspace = true }`（継承。feature の指定なし） | 出現なし | 両 ref で同じ |
| 配布物 `fandhe-backend-plugin-jwt` 0.6.1 の `Cargo.toml` | crates.io | `[dependencies.ring]`（行 117-118） | 要求 `0.17`（`default-features`・`features` の指定なし） | 依存に無い（`aws-lc` の出現 0 件） | `[target.*]` の依存は 0 件。dev 依存は `fandhe-backend-routes`・`tokio` |
| 配布物の同梱 `Cargo.lock` | crates.io の同 `.crate` | `Cargo.lock` の行 149-150 | 解決された版 `0.17.14` | `aws-lc` の出現 0 件 | 同梱の `Cargo.lock` は 374 行 |

`fandhe-backend` の値は、上の ref で観測した事実で、`fandhe-auth` の要求ではない（`D-2026-10-15-21`）。判定の欄: （空。人が記入する）

## 5. 参考（後段への引き継ぎ）

この repo の `Cargo.lock` にも `ring`（`0.17.14`）と `aws-lc-rs`（`1.19.0`）の項がある。現状との差は #207 で扱う。

## 2/4 (ア)(イ) の比較（#207）

未着手。

## 3/4 決定記録の草案（#208）

未着手。

## 4/4 DPOL-46 の更新案（#209）

未着手。
