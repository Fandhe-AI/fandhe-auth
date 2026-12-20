# 注記がある 11 か所の here-string の表

`.claude/rules/makefile.md` の「注記（`#6203`）がある 11 か所」の直後の表を原文のまま移した（context-budget 規約）。判定の扱いは元の場所の文を読む。

| 所在 | 流れる中身 | 秘密値が無いと見た根拠 |
| --- | --- | --- |
| `scripts/check-crate-deps.sh` の workspace 一覧の読み取り | `members_out` | `cargo tree --depth 0`（`-e normal,build,dev`）の出力。crate 名・版・path 依存のローカルの絶対パス |
| `scripts/check-crate-deps.sh` の member ごとの normal・build の辺の読み取り | `prod_out` | `cargo tree`（`-e normal,build`）の出力。crate 名・版・path 依存のローカルの絶対パス |
| `scripts/check-crate-deps.sh` の member ごとの全辺の読み取り | `deps_out` | `cargo tree`（`-e normal,build,dev`）の出力。同上（`-e features` が無いので feature 名は出ない） |
| `scripts/check-lib-deps.sh` の木から禁止の名前を拾う処理（`find_violations`） | 関数の引数 `$1`（木の本文） | `cargo tree`（`-e features,normal,build`）の出力（`pkg_tree` が返す）。crate 名・版・feature 名・path 依存のローカルの絶対パス |
| `scripts/check-lib-deps.sh` の木に起点の crate があるかを確かめる処理（`pkg_tree`） | `t` | `run_tree` が返す `cargo tree`（`-e features,normal,build`）の出力。同上 |
| `scripts/check-lib-deps.sh` の違反の表示（本体の検査の主処理） | `viol` | `find_violations` の出力（crate 名と区分） |
| `scripts/check-openssl-vendored.sh` の workspace 一覧の読み取り | `out` | `run_tree --workspace --depth 0` の出力（`-e features,normal,build`）。crate 名・版・path 依存のローカルの絶対パス（深さ 0 で feature の行は出ない、は Claude の読み。cargo は流して確かめていない） |
| `scripts/check-openssl-vendored.sh` の規則の数え上げ（`count_rule`） | `tree` | `cargo tree`（`-e features,normal,build`）の出力。crate 名・版・feature 名・path 依存のローカルの絶対パス |
| `scripts/check-openssl-vendored.sh` の `openssl-sys` の数え上げ | 関数の引数 `$1`（木の本文） | `cargo tree`（`-e features,normal,build`）の出力。crate 名・版・feature 名・path 依存のローカルの絶対パス |
| `scripts/hooks/test-hooks-lib.sh` の `check_scan` の漏れ確認 | `leak_needles` | 試験の中で実行時に組み立てた、秘密値の形の例示値。実際の秘密値ではない（この 11 か所の中では、例示値を扱うのはここだけ。ほかの試験の part も例示値を使う） |
| `scripts/hooks/shellcheck-staged.sh` の大きさの照合 | `wc_out` | `wc -c` の出力（staged の `*.sh` の大きさとファイル名） |
