# TASK-673 sources の記録

`TASK-673`（親 Issue #353）の 5/6（Issue #358）の記録。根拠は `DPOL-25`。6/6（Issue #359）の sources の結果も、ここに追記する。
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
