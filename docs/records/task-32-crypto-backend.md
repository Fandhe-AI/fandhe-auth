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
| `Cargo.lock` | main `036a827…` | `Cargo.lock` の行 1887-1888（`name = "ring"` の項） | 相手の repo・commit・位置で参照する（版は写さない） | 相手の repo・commit の同ファイルを参照する | `ring` を依存に持つ項と周辺の版は、同 commit の `Cargo.lock` で `grep -n` して読む |
| `Cargo.lock` | `v0.6.0`・`v0.6.1` | `Cargo.lock` | ファイルなし（HTTP 404） | - | 3 章のとおり |
| workspace の `Cargo.toml` | `v0.6.1`・main `036a827…` | `Cargo.toml` の行 94（`[workspace.dependencies]`） | 相手の repo・ref・位置で参照する（要求は写さない） | 同ファイルの `aws-lc` の語を `grep -n` で確かめる | 両 ref の同じ行を読み比べる |
| `crates/plugin-jwt/Cargo.toml` | `v0.6.1`・main | 行 28 | 相手の repo・ref・位置で参照する（宣言は写さない） | 同ファイルの `aws-lc` の語を確かめる | 両 ref の同じ行を読み比べる |
| `crates/plugin-hub-wiring/Cargo.toml` | `v0.6.1`・main | 行 73 | 相手の repo・ref・位置で参照する（宣言は写さない） | 同ファイルの `aws-lc` の語を確かめる | 両 ref の同じ行を読み比べる |
| 配布物 `fandhe-backend-plugin-jwt` 0.6.1 の `Cargo.toml` | crates.io の同 `.crate`（sha256 は 3 章） | `[dependencies.ring]`（行 117-118） | 相手の配布物の同位置で参照する（要求は写さない） | 同ファイルの `aws-lc` の語を `grep` で確かめる | `[target.*]` の依存・dev 依存も同ファイルで読む |
| 配布物の同梱 `Cargo.lock` | crates.io の同 `.crate` | `Cargo.lock` の行 149-150 | 相手の配布物の同位置で参照する（版は写さない） | 同ファイルの `aws-lc` の語を `grep` で確かめる | 同梱の `Cargo.lock` の全体は同 `.crate` で読む |

`fandhe-backend` の値・宣言は写さず、相手の repo・commit・位置で引く（`D-2026-10-15-21`）。判定の欄: （空。人が記入する）

## 5. 参考（後段への引き継ぎ）

この repo の `Cargo.lock` にも `ring`（`0.17.14`）と `aws-lc-rs`（`1.19.0`）の項がある。現状との差は #207 で扱う。

## 2/4 (ア)(イ) の比較（#207）

2/4 の節は、(ア) と (イ) の比較表と、現状 (ウ) との差の記録である。向きは `D-2026-12-19-4` の (3)(f) で決まっており、この節はその記録で、優劣の判定を含まない。
`DPOL-46` は検討中のまま有効で、この節は置き換えも確定もしない（`ACPT-7`）。判定・`DPOL-46` への反映は親の #205 で人が行う（同 (5)(g)）。
(ア)＝`rustls` の `aws_lc_rs` に揃える、(イ)＝`fandhe-backend` の側の `ring` に揃える（版などの値は写さず、1/4 の 4 章の repo・commit・位置で引く）、(ウ)＝今の 2 つのまま許す。

### 2/4-1. 基準

- 実行時の base: `origin/main` の `1086091f24f56b903ef3c0c6baac9636abc03392`。
- spec の pin: `2598f1fdd9d603c5c0ce971c0d1ab62cf7710e74`（`git ls-tree origin/main docs/spec` の値）。
- ツールの版: cargo 1.100.0 (3acc79c0c 2026-11-05)、rustc 1.100.0 (0ef1bc386 2026-11-09)。
- 実施日: 2026-12-20（UTC）。

### 2/4-2. 測り方

いずれも `--locked`、この repo の `Cargo.lock` に対して新しく実行した。

| 確かめたこと | コマンド | 終了コード・結果 |
|---|---|---|
| `ring` の根 | `cargo tree --locked --workspace -e normal,build,dev --target all -i ring` | 0。2/4-4 の表 |
| `aws-lc-rs` の根 | 同 `-i aws-lc-rs` | 0。`jsonwebtoken` v12.0.0 経由で `trial-deps` の dev 依存のみ |
| `rustls` の根 | 同 `-i rustls` | 0。`sqlx-core` v0.9.1 経由で `adapter-pg` のみ |
| `rustls` の feature | `cargo tree --locked --workspace -e features --target all -i rustls` | 0。`rustls` の feature `ring` が `sqlx` の `tls-rustls`（`adapter-pg` の依存）から有効になる |
| `openssl`・`rsa` | 同 `-i openssl`・`-i rsa` | `openssl` は 101（`package ID specification ... did not match any packages`）。`rsa` も同じ誤りで、いずれも lock に無い |
| 段階 1 の 5 crate（本体 4 crate と同梱 Plugin）の `ring` | `cargo tree --locked -p fandhe-auth-<crate> -e normal --target all -i ring` | `core`・`plugin-oidc` は 0（`nothing to print`）。`secret`・`db-tests`・`client` は 101（lock のグラフに `ring` が無い） |
| 段階 1 の 5 crate（本体 4 crate と同梱 Plugin）の `aws-lc-rs` | 同 `-i aws-lc-rs` | 5 crate とも 101（グラフに無い） |
| crate の性質 | `cargo metadata --locked --format-version 1` を `python3 -I` で読む | 2/4-3 の比較表で `cargo metadata` を出典とする項目（揃える相手の宣言・ライセンス・`rust_version`・ビルド時の依存・`links`・feature の例・FIPS） |

### 2/4-3. (ア)(イ) の比較表

| 観点 | (ア) `aws-lc-rs` | (イ) `ring` | 出典 |
|---|---|---|---|
| 揃える相手の宣言 | `rustls` の feature `aws_lc_rs`（`rustls` 0.23.49 の `features` に `aws-lc-rs`・`aws_lc_rs` がある） | `fandhe-backend` の側の `ring` の宣言。版などの値は写さず、相手の repo・commit・位置で引く | 1/4 の 4 章（`D-2026-10-15-21`）、`cargo metadata` |
| この repo の lock の版 | `aws-lc-rs` 1.19.0（`aws-lc-sys` 0.47.0） | `ring` 0.17.14 | `Cargo.lock` |
| ライセンス | `ISC AND (Apache-2.0 OR ISC)`（`aws-lc-sys` は複数の許諾の連結） | `Apache-2.0 AND ISC` | `cargo metadata` の `license` |
| `rust_version` | 1.71.0（本 repo の MSRV は 1.100） | 1.66.0 | `cargo metadata` |
| ビルド時の依存 | `aws-lc-sys`（optional）。`aws-lc-sys` は build 依存に `cc`・`cmake`・`dunce`・`fs_extra`・`pkg-config`（必須）と `bindgen`（optional） | build 依存は `cc` のみ（必須） | `cargo metadata` の `kind = build` |
| `links` | `aws_lc_rs_1_19_0_sys` | `ring_core_0_17_14_` | `cargo metadata` |
| feature の例 | `fips`・`non-fips`・`ring-io`・`ring-sig-verify`・`prebuilt-nasm` など | `wasm32_unknown_unknown_js`・`less-safe-getrandom-*` など | `cargo metadata` の `features` のキー |
| JWT の部品の受け方 | `jsonwebtoken` の feature `aws_lc_rs`（`trial-deps` の dev 依存。採否は未定） | 未確認 | `crates/trial-deps/Cargo.toml`。`DPOL-10`・`DPOL-11`・`DPOL-17` |
| `DPOL-34` の 4 検査・`openssl`・`rsa` | 2/4-2 のとおり `openssl`・`rsa` は lock に無い。4 検査は未実行 | 同左 | 2/4-2 |
| wasm 対応 | 未確認 | `wasm32_unknown_unknown_js` の feature がある。実際の対応は未確認 | 未確認 |
| FIPS | `fips` の feature がある。範囲は未確認 | feature が無い | `cargo metadata` |
| 性能 | 未確認 | 未確認 | - |

語のずれ（評価なしで並べる）: (ア) の原文は TLS（`rustls`）の provider の選択として書かれている。一方、`D-2026-10-30-1`・`D-2026-12-03-20` の行内の分担と `D-2026-12-19-4` の (3)(f) では、TLS の実装は組込み先が選び、本体は固定しない。試験専用の `ring` は残す。

判定: （空。人が記入する）

### 2/4-4. 現状 (ウ) との差

(ウ) の今の lock には `ring` 0.17.14 と `aws-lc-rs` 1.19.0 の両方があり、1/4 の 5 章の版から変わっていない。根は次のとおり。

| crate | 本番か試験専用か | `ring` の辺 | `aws-lc-rs` の辺 | `rustls` 経由 |
|---|---|---|---|---|
| `adapter-pg` | 試験専用 | normal（直接）と dev | なし | `sqlx` の `tls-rustls` が `rustls` の `ring` を有効にする |
| `rp-stub` | 試験専用 | normal（直接） | なし | なし |
| `it-harness` | 試験専用 | dev（直接）。`rp-stub` 経由で normal | なし | なし |
| `load-harness` | 試験専用 | dev のみ（直接も `rp-stub` 経由も dev。`[dependencies]` は空） | なし | なし |
| `core` | 本体 | dev のみ（`-e normal` の `-i ring` は 0 件） | なし | なし |
| `plugin-oidc` | 同梱 Plugin（本体に含めない。`LIB-14`・`PLG-26`） | dev のみ（`-e normal` の `-i ring` は 0 件） | なし | なし |
| `secret`・`db-tests`・`client` | 本体 | なし（`db-tests` は `core` 経由の dev のみ） | なし | なし |
| `trial-deps` | 試験専用 | なし | dev（`jsonwebtoken` の `aws_lc_rs` と直接） | なし |

`D-2026-12-19-4` の (3)(f) の 4 点（本体の向き・試験専用の `ring` を残すこと・TLS は組込み先が選ぶこと・`fandhe-backend` の部品の `ring` で完全には 1 つにならないこと）との対応は次のとおり並べる。
- 本体の向き: 段階 1 の 5 crate（本体 4 crate と同梱 Plugin）の normal の辺に `ring`・`aws-lc-rs` は 0 件。
- 試験専用の `ring`: `adapter-pg`・`rp-stub`・各 harness の辺がこれに当たる。
- TLS: `rustls` の根は `adapter-pg` の `sqlx` だけで、選ぶ feature は `ring`。
- `aws-lc-rs`: 根は `trial-deps` の dev だけ。

どの辺を変えるかの案は書かない。#208・#209 と人の判定に残る。

## 3/4 決定記録の草案（#208）

3/4 の節は、`TASK-32` の成果物「決定記録（`D-`）」に当たる利用者の答えを引く記録の草案である。新しい決定 ID は作らず、決定の正は spec の `D-2026-12-19-4` の (3)(f) である。
決めたのは利用者で、この記録は判定・選択・確定をしない（`ACPT-7`）。`DPOL-46` は検討中のまま有効で、この節は置き換えも確定もしない。成果の判定と `DPOL-46` への反映は親の #205 で人が行う（同 (5)(g)）。

### 3/4-1. 基準

- 実行時の base: `origin/main` の `6a6424c69c9d467210756d1999f13d72d04992a0`。
- spec の pin: `2598f1fdd9d603c5c0ce971c0d1ab62cf7710e74`（`git ls-tree origin/main docs/spec` の値）。
- 実施日: 2026-12-20（UTC）。
- 引いた spec の箇所: `D-2026-12-19-4` の (3)(f)・(4)(i)・(5)(g)、`D-2026-10-17-34` の (6)、`05-tasks.md` の `TASK-32`、`DPOL-46` の 2026-12-19 の追記。

### 3/4-2. 決定の記録（草案）

| 欄 | 内容 | 出典 |
|---|---|---|
| 問いの元 | 暗号の backend を揃える相手の持ち越し。(ア)(イ)(ウ) の定義は 2/4 の節の冒頭を引く | `D-2026-10-17-34` の (6) |
| 決めた人と日付 | 利用者。2026-12-19 | `D-2026-12-19-4` の (3)(f) |
| 選ばれた選択肢 | 題は「aws-lc-rs に揃える (推奨)」。説明文は同 (3)(f) を参照する | 同 (3)(f) |
| 決定に含まれる点 | 本体の暗号の backend の向きは `aws-lc-rs`。TLS の実装は組込み先が選ぶ。試験専用の `ring` は残す。`fandhe-backend` の部品が `ring` を使うので、完全に 1 つになるとは限らない | 同 (3)(f) |
| 決定に含まれないこと | `DPOL-46` の置き換え・確定、成果の判定 | 同 (3)(f)・(5)(g) |
| 残る未決と伺う時期 | `DPOL-46` への反映と成果の判定。伺う時期は #209 の下書きができたとき（記録者の案） | 同 (5)(g) |
| #208 の範囲 | この決定を引く記録を repo に書くところまで（記録者の読み） | 同 (4)(i) |

`TASK-687` の扱いの行は spec の 05 側の反映で、この repo の作業に含めない（同 (4)(i)）。

### 3/4-3. 2/4 の記録との対応（評価なしで並べる）

- 語のずれ: 2/4-3 の (ア) は TLS（`rustls`）の provider の選択として書かれている。決定は、本体の暗号の backend の向きを `aws-lc-rs` とし、TLS は組込み先が選ぶ、である。このため「(ア) が選ばれた」とは書かず、「向きは `aws-lc-rs`」と書く。
- 現状: 2/4-4 の表のとおり、段階 1 の 5 crate（本体 4 crate と同梱 Plugin）の normal の辺に `ring`・`aws-lc-rs` は 0 件で、試験専用の `ring` の根と、`trial-deps` の dev だけの `aws-lc-rs` の根がある。
- どの辺を変えるかの案は書かない。#209 と人の判定に残す。
- `fandhe-backend` の値・宣言は写さない（1/4 の 4 章の repo・commit・位置で引く。`D-2026-10-15-21`）。

判定: （空。人が記入する）

## 4/4 DPOL-46 の更新案（#209）

4/4 の節は、`TASK-32` の成果物「`DPOL-46` の期待を絞った版（更新案）」の下書きである。決定の正は spec の `D-2026-12-19-4` の (3)(f) で、決めたのは利用者である。
この節は spec を変えず、`DPOL-46` を置き換えも確定もしない。ステータスは検討中のままで、今の行が有効である。判定と反映は親の #205 で人が行う（同 (5)(g)、`ACPT-7`）。
規則 1 の確認の記録（`D-2026-12-03-20` の (4)(c)(i)）にも、`LIB-15` の判定にも当たらない。要求値を緩めない（`D-2026-10-30-1`）。

### 4/4-1. 基準

- 実行時の base: `origin/main` の `80033c5c36669979eeb9daf373962515cad30e50`。
- spec の pin: `2598f1fdd9d603c5c0ce971c0d1ab62cf7710e74`（`git ls-tree origin/main docs/spec` の値）。
- 実施日: 2026-12-20（UTC）。
- 引いた spec の箇所: `DPOL-46` の期待と 2026-10-30・2026-11-20・2026-12-03 の追記、`05-tasks.md` の `TASK-32`・`TASK-687`、`D-2026-12-19-4` の (3)(f)・(4)(i)・(5)(g)、`D-2026-10-17-34` の (5)(6)、`D-2026-11-20-4`。
- 事実の確かめ: 段階 1 の 5 crate（`core`・`secret`・`db-tests`・`client`・`plugin-oidc`）で `cargo tree --locked -p fandhe-auth-<crate> -e normal --target all -i <ring|aws-lc-rs|rustls>` を新しく実行した。`secret`・`db-tests`・`client` は 3 つとも 101（グラフに無い）。`core`・`plugin-oidc` は `ring` が 0（`nothing to print`）、`aws-lc-rs`・`rustls` は 101。2/4-4 と同じで、normal の辺に `ring`・`aws-lc-rs` は 0 件。

### 4/4-2. 今の期待の要素（短い言い換え）

`DPOL-46` の行は写さない。期待を要素に分け、ラベルを付ける。

| ラベル | 要素の言い換え |
|---|---|
| E1 | 選んだ crate・feature・TLS の backend を本項に記録する |
| E2 | 外向き HTTP クライアントの crate を 1 つにし、送信器（`RVPG-50`）と JWKS の取得（`OCL-32`）で共用する |
| E3 | 設定で渡した CA だけを信頼する（`RVPG-50`） |
| E4 | `native-tls`・`openssl` を新たに引かず（`DPOL-10` の範囲）、`rsa` を含まず（`DPOL-18`）、`DPOL-34` の 4 検査が通る |
| E5 | `reqwest` の `rustls-tls-manual-roots`（PoC-10 の構成）の 1 つにして共用する |
| E6 | 暗号の backend を 2 つ持つ今の状態について、(ア)(イ) のどちらかに決める |
| E7 | 持ち越しと、決まるまでの (ウ) の扱い |

### 4/4-3. 更新案の表

| 要素 | 案 | 根拠 | 要求値への影響 |
|---|---|---|---|
| E1〜E4 | 変えない | `D-2026-12-19-4` の (3)(f) は、これらに触れていない | なし |
| E5 | 変えない。外向き HTTP クライアントを `reqwest` の 1 つにする決定（`D-2026-10-17-34` の (5)）は、この下書きで変えていない | 同 (3)(f) の決定に含まれる点は暗号の backend と TLS の実装の分担で、クライアントの crate には触れない | なし |
| E6 | 絞る案。(ア)(イ) のどちらかに決める形を、向きの 4 点（`D-2026-12-19-4` の (3)(f)）に置き換える。向きは本体の暗号の backend が `aws-lc-rs`、TLS の実装は組込み先が選び本体は固定しない、試験専用の `ring` は残す、`fandhe-backend` の部品が `ring` を使うので完全に 1 つになるとは限らない | 「(ア) が選ばれた」とは書かず「向きは `aws-lc-rs`」と書く（3/4-3 の語のずれ）。本体の今の状態は 2/4-4 のとおり、段階 1 の 5 crate の normal の辺に `ring`・`aws-lc-rs` が 0 件。試験専用の `ring` を許す範囲は 2/4-4 の表の試験専用 crate。`fandhe-backend` の部品の分は 1/4 の 4 章の repo・commit・位置で引く（値は写さない。`D-2026-10-15-21`）。「本体の normal の辺に TLS の実装の crate を固定しない」は書き手の案で、新しい値・閾値は作らない | 絞る案。確かめられる条件は増やさず、向きの記録に置き換える。`openssl`・`rsa` の禁止と `DPOL-34` の検査は残る |
| E7 | 絞る案。持ち越しは、向きは決まったが成果の判定は #205 で人が行う、という書き方にする。決まるまでの (ウ) の扱いは、判定までは今の行のとおり検討中のままとする | 同 (5)(g)。`D-2026-10-17-34` の (6) の持ち越し | ステータスは検討中のまま |
| 優先度・ステータス・確定の範囲・前提・操作 | 変えない | - | なし |

2026-10-30・2026-11-20・2026-12-03 の追記による置き場の予定（組込み先へ移る部分）も、この下書きでは動かさない。受け先の行が同じ強さで持つことを人が確かめるまで今の行が有効である（`D-2026-12-03-20` の (4)(c)(i)）。

### 4/4-4. 反映の文の下書き

spec は記録時点の文を書き換えず追記する慣行なので、日付付きの追記の形で下書きする。日付と決定 ID は判定の後に入れる。

> **（日付）追記（（決定 ID））**: 暗号の backend の向きは、本体では `aws-lc-rs` とする。TLS の実装は組込み先が選び、本体は固定しない。試験専用の `ring` は残す。`fandhe-backend` の部品が `ring` を使うので、依存が完全に 1 つになるとは限らない。外向き HTTP クライアントを `reqwest` の 1 つにする決定は変えない。優先度・ステータス（検討中）・確定の範囲は変えない。

反映先の順序は備考として書く。`04-behavior/dependency-policy.md` の `DPOL-46` を先に直し、次に `spec.md` の写し、`05-tasks.md` の `TASK-32`・`TASK-687` を追随させる。この repo では行わない。

### 4/4-5. 人に伺う点（決めない）

- 追記の形にするか、期待そのものを書き換えた版にするか（`D-2026-12-19-4` の (6) は期待を変えていない）。
- E1 の「TLS の backend を本項に記録する」と、「TLS は組込み先が選び本体は固定しない」をどう読み合わせるか。
- 伺う時期は同 (5)(g) のとおり、この下書きができたとき。spec repo への PR は利用者の指示を待つ。

### 4/4-6. 変えないこと

`reqwest` を 1 つにする決定、CA の限定・リダイレクトを追わないこと・打ち切り時間の契約（`HOST-7` の `OutboundHttp`）、`openssl`・`rsa` の禁止、`DPOL-34` の 4 検査、署名の crate の選定（`D-2026-10-16-4` の (1)）、置き場の予定。`TASK-687` の扱いは spec の 05 側の反映で、この repo の作業に含めない。

判定: （空。人が記入する）

## fandhe-backend 0.8.1 での確かめ直しと利用者の決定（2026-12-22。#205）

1/4 の節は 0.6.1 の時点の記録で、書き換えない。利用者の指示で、最新の版で確かめ直した。

- 対象: 公開済みの配布物 `fandhe-backend-plugin-jwt` 0.8.1（sha256 `540e0174975cf65e3897ac0798535a1e194a23c11229666aa677c9f62307cb6c`。index の `cksum` と一致）と、main の `7b0bec29b6` の `Cargo.toml`・`Cargo.lock`。配布物は読むだけにし、ビルド・実行していない。
- 結果: 暗号の依存は 0.6.1 と同じ形で、`ring` だけである。0.6.1・0.7.0・0.8.0・0.8.1 の index の依存の一覧に `aws-lc-rs` は無い。値は相手の配布物の `[dependencies.ring]` の位置で引く。
- 限界: 変更記録（`CHANGELOG.md`）を語で探した範囲では、`ring` をやめる予定は見当たらなかった。計画が無いことの証明ではない。

利用者の決定（選択肢への回答。伺ったのは Claude で、問いと説明の文も Claude が書いた）: `TASK-32` の成果を受け入れる。`DPOL-46` への反映は 2026-12-19 の追記で足り、期待の文は変えない（#205 の 2026-12-22 のコメント）。選ばれた説明文の要点: `TASK-687`・`TASK-401` は、本体に残る分だけに絞る案を作ってから始める。
`DPOL-46` のステータスは検討中のまま（`ACPT-7`）。要求値は緩めない。
Claude の読み（決定ではない）: TLS についての期待は、組込み先が選ぶという 2026-12-19 の記録で受ける。この読みを利用者には個別に伺っていない。
