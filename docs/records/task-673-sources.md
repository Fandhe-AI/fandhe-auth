# TASK-673 sources の記録

`TASK-673`（親 Issue #353）の 5/6（Issue #358）の記録。根拠は `DPOL-25`。6/6（Issue #359）の licenses と sources の結果も、ここに追記する。
licenses の記録は同じディレクトリの既存の記録（予算の 30 KB を超えないよう、sources は主題で分けた）。

この文書は実行したコマンドと出力の事実だけを書く。判定・「確定」への変更・例外の承認は人が行う（`ACPT-7`）。
判定の欄は空けてある。spec の本文は転記せず ID で引く。一時の場所は `<tmp>`・`<worktree>` と書く。

## 1 目的と範囲

- `deny.toml` に `[sources]` を足し、取得元を crates.io の registry だけにする。`unknown-registry`・`unknown-git` は `deny`、`allow-git` は空（`DPOL-25`）。
- 範囲は設定を入れることと、設定に検出力があることの確認まで。本番の依存解決での 0 件の確認は #359（6/6）、CI への結線は `TASK-680`。

## 2 基準

- 道具は cargo 1.100.0・cargo-deny 0.19.8。実行は `cargo deny --locked --offline --format json check --config <設定> sources`（git の対照だけ `--offline` なし）。
- 対象はルートと `crates/trial-deps/fuzz` の 2 つの workspace。

## 3 構成と手順

1. 変更前の `deny.toml`（`origin/main` の写し）で `sources` を流した。
2. `[sources]` を足した `<worktree>/deny.toml` で同じ 2 つを流した。
3. 陰性対照。写しと一時の crate は `<tmp>` の下だけに置き、repo には置かない。
  - (a) `allow-registry = []` の写し（diff 4 行 = 2 行の差し替え）。
  - (b) (a) の `unknown-registry` を `"warn"` にした写し。
  - (c) `file://` の git 依存を 1 つ持つ一時の crate。`CARGO_HOME` は `<tmp>`、`cargo generate-lockfile` は `--offline` なし。
  - (d) (c) を `unknown-git = "warn"` の写しと、変更前の設定でも流した。

## 4 結果

| 対象 | 終了コード | errors | warnings | `source-not-allowed` | 判定 |
|---|---|---|---|---|---|
| 変更前・ルート | 0 | 0 | 0 | 0 | |
| 変更前・fuzz | 0 | 0 | 0 | 0 | |
| 変更後・ルート | 0 | 0 | 0 | 0 | |
| 変更後・fuzz | 0 | 0 | 0 | 0 | |
| (a) `allow-registry = []`・ルート | 8 | 190 | 0 | 190 | |
| (b) (a) + `unknown-registry = "warn"` | 0 | 0 | 190 | 190 | |
| (c) git 依存・変更後の設定 | 8 | 1 | 0 | 1 | |
| (d) git 依存・`unknown-git = "warn"` | 0 | 0 | 1 | 1 | |
| (d) git 依存・変更前の設定 | 0 | 0 | 1 | 1 | |

`Cargo.toml` の走査（`git grep`）: `git =` 0 件、`registry` 0 件、`[patch` 0 件、`.cargo/` 無し。2 つの lockfile の `source` は全て crates.io の registry（ルート 194 行、fuzz 10 行）。lockfile は変更していない。

## 5 読み（書き手の読み。判定ではない）

- 変更前は `[sources]` が無く、git 依存は warn のまま通る（終了コード 0）。変更後は同じ構成が終了コード 8 で止まる。
- `deny` の値が効いているかは (b)(d) で、`warn` に戻すと終了コード 0 に戻ることで見た。
- 今の 2 つの workspace は、設定の追加前後とも 0 件で通る。

## 6 限界

- path 依存・`[patch]` の path・`.cargo/config` の source 置換は `[sources]` に出ない。
- 検査の範囲は 2 つの workspace だけ。参考結果で、CI への結線は `TASK-680`、本番の依存解決での結果は #359。
- cargo-deny は 1 版だけで見た。別の registry の実物での対照は無い（(a)(b) は設定の写しによる代わりの確かめで、registry 側は git の結果から推し量らない。未検証）。

## 7 未決・人が決めること

- `[sources]` の形（`allow-git` が空・`unknown-*` が `deny`）を守る常設の検査を足すか。足すなら置き場（`check-license-exceptions.sh` の拡張か `TASK-680`）。先例の 2/6・4/6 は記録だけで、利用者が決める。
- `DPOL-25` を満たしたかの判定は人が行う。

## 6/6 本番の依存解決での licenses と sources（Issue #359）

根拠は `DPOL-22`〜`DPOL-25`。licenses の 1〜5/6 の記録は同じディレクトリの `licenses-sources` の記録（予算の 30 KB のため、6/6 の licenses の結果もここに置く）。
判定の欄は空けてある。この節も実行した事実だけを書く。

### 6.1 目的と範囲

- 今までの記録は、ルートの workspace 全体（全メンバー・`all-features = true`）と `crates/trial-deps/fuzz` で流した結果だった。ここでは本番の依存解決で `licenses` と `sources` を流し、結果を並べる。
- 「本番の依存解決」の範囲は書き手の読み（提案）で、決定ではない。`scripts/check-openssl-vendored.sh` の `PROD_PKGS`（6 件）・`TEST_ONLY_PKGS`（8 件）と、`.claude/rules/dependency-policy.md` の本番の木の規則に合わせた。
  - 本番メンバー 6 件（core・secret・db-tests・client・plugin-oidc・backend）。試験専用 8 件は `--exclude`。
  - 依存の種類は normal・build（`--exclude-dev`）。feature は既定（`PROD_FEATURES` は今は空）。target は全て。
- `deny.toml`・lockfile・scripts・CI は変えていない。

### 6.2 基準

- base は `origin/main` の `c8ba197c`。`deny.toml` の blob は `c9a8c13a`、`Cargo.lock` は `28a607d7`、`crates/trial-deps/fuzz/Cargo.lock` は `579049c1`。
- cargo 1.100.0・cargo-deny 0.19.8。取得日は 2026-12-20。実行は全て `--locked --offline`。

### 6.3 構成と手順

1. `cargo metadata --no-deps` のメンバー 14 件が、`PROD_PKGS` と `TEST_ONLY_PKGS` の和と一致した（未分類 0・重なり 0）。
2. `<tmp>/deny.toml` は repo の `deny.toml` から `all-features = true` の 1 行だけを外した写し（`diff` は 1 行）。
3. P1: 上の写しと `--exclude-dev`・`--exclude`×8 で `check licenses sources`。P2: P1 と同じ範囲に repo の `deny.toml` をそのまま当てた。
4. R1: ルートで repo の設定のまま全メンバー（5/6 と同じ形）。R2: `crates/trial-deps/fuzz` で repo の設定のまま（試験専用の参考）。
5. 陰性対照は P1 の範囲で、写しは `<tmp>` の下だけ。N1 は `allow-registry = []`（`diff` 4 行）。N2 は `allow` から `"BSD-3-Clause",` を外した（`diff` 2 行。`"MIT",` を外すと全 crate が `MIT OR Apache-2.0` のため通り、検出力の確かめにならなかった。subtle だけが BSD-3-Clause）。
6. グラフの突き合わせ: P1 の範囲の `cargo deny list -l crate` と、本番メンバー 6 件それぞれの `cargo tree -e normal,build --target all` の和を、名前と版で比べた。
7. `Cargo.toml` と lockfile の走査は base で新しく流した（`.agents/` 配下の sample は除く）。

### 6.4 結果

| 実行 | 終了コード | errors | warnings | `rejected` | `source-not-allowed` | 判定 |
|---|---|---|---|---|---|---|
| P1 本番の範囲（`all-features` なし） | 0 | 0 | 9 | 0 | 0 | |
| P2 本番の範囲・repo の設定のまま | 0 | 0 | 9 | 0 | 0 | |
| R1 ルート全メンバー・repo の設定 | 0 | 0 | 2 | 0 | 0 | |
| R2 fuzz・repo の設定（参考） | 4 | 1 | 9 | 1（`libfuzzer-sys@0.4.13`） | 0 | |
| N1 P1 + `allow-registry = []` | 8 | 5 | 9 | 0 | 5 | |
| N2 P1 + BSD-3-Clause を外す | 4 | 1 | 9 | 1（`subtle@2.6.1`） | 0 | |

- warnings の内訳。P1・P2 は `license-not-encountered` 8 件（Apache-2.0 WITH LLVM-exception・BSD-2-Clause・BSL-1.0・CDLA-Permissive-2.0・ISC・MPL-2.0・Unicode-3.0・Zlib）と `license-exception-not-encountered` 1 件（`r-efi@=6.0.0`）。R1 は `license-not-encountered` 2 件（BSD-2-Clause・MPL-2.0）。R2 は `license-not-encountered` 9 件。いずれも `error` ではなく、使われていない許可の項目を外す根拠にしない（`DPOL-24`）。
- R2 の `rejected` は `(MIT OR Apache-2.0) AND NCSA`。
- P1 のグラフは 11 package（自社 6・外部 5）。ライセンスの内訳は MIT と Apache-2.0 が各 10 件・BSD-3-Clause が 1 件（`subtle`）。
- 自社 6 件は本番メンバー 6 件と一致。試験専用 8 件・`whoami`・`sqlx*`・`libfuzzer-sys`・`r-efi` は P1 のグラフに 0 件。
- グラフの突き合わせ: `cargo deny list` の 11 件と、`cargo tree` の 9 件の差は `serde 1.0.230`・`serde_core 1.0.230` の 2 件（`cargo deny` 側だけ）。`secret` の dev-dependencies が自分自身を `serde` feature つきで参照する形と関係すると書き手は読むが、未検証。
- `Cargo.toml` の走査: `git =` 0 件、`registry` 0 件、`[patch` 0 件、`.cargo/` 無し。`source = ` の行は `Cargo.lock` 194 件・fuzz の lockfile 10 件で、crates.io の registry 以外は 0 件。

### 6.5 読み（書き手の読み。判定ではない）

- 本番の範囲では、許可リストの外のライセンスの `rejected` は 0 件、crates.io 以外の registry・git の `source-not-allowed` は 0 件だった。`Cargo.toml` の git 依存も 0 件。
- 検出力は N1（`source-not-allowed` 5 件 = 外部 crate 5 件）と N2（subtle の `rejected` 1 件）で見た。
- 全メンバー・`all-features` の R1 と本番の範囲 P2 も 0 件。差が出たのは試験専用の fuzz の workspace（R2）の `libfuzzer-sys` だけで、5/6 までの記録と同じ。

### 6.6 限界

- 「本番の依存解決」の範囲の定義は書き手の読みで、人が決めていない。
- path 依存・`[patch]` の path・`.cargo/config` の source 置換は `[sources]` に出ない（5/6 と同じ）。
- 組込み先の最終バイナリの依存は対象外。cargo-deny は 1 版だけで見た。
- CI への結線は `TASK-680`。この結果は参考結果で、常設の検査ではない。

### 6.7 未決・人が決めること

- 本番の範囲の定義（メンバー・feature・dev の扱い）。
- 本番の範囲での実行を常設にするか。置き場（`TASK-680` か scripts）。
- NCSA の扱い（`D-2026-11-20-9`・`TASK-668`）。R2 の `libfuzzer-sys` に関わる。なお `.claude/rules/dependency-policy.md` の許可リストの記述は NCSA を含み、`deny.toml` の `allow` は含まない。この食い違いは事実として書くだけで、直していない。
- `DPOL-22`〜`DPOL-25` を満たしたかの判定は人が行う。
