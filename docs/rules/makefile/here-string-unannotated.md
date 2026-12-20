# 注記が無い 7 か所の here-string の表

`.claude/rules/makefile.md` の「注記が無い 7 か所」の直後の表を原文のまま移した（context-budget 規約）。判定の扱いは元の場所の文を読む。

| 所在 | 流れる中身 | 読んだ中身 |
| --- | --- | --- |
| `scripts/ci-changes.sh` の親の取得 | `parents` | `git rev-list --parents -n 1 HEAD` の出力（commit ID） |
| `scripts/pr-base-check.sh` の timeline の読み取り | `tl_result` | `jq` が整えた 2 語の出力（1 語目は `same`/`diff`、2 語目は時刻の数値か `none`） |
| `scripts/check-lib-deps.sh` の feature 指定の分解（`build_feature_args`） | 引数 `$1` | `PROD_FEATURES`（`<crate>/<feature>` のカンマ区切り。feature 名） |
| `scripts/check-lib-deps.sh` の feature 指定の対象の確認（`check_feature_targets`） | 引数 `$1` | 同上 |
| `scripts/check-safe-html.sh` の workspace members の読み取り | `members` | `Cargo.toml` の members 配列のパス文字列 |
| `scripts/hooks/test-hooks-14.sh` の octopus merge の確認 | `git rev-list --parents -n 1 HEAD` の出力 | 試験用の一時リポジトリの commit ID |
| `scripts/check-ci-complete.sh` の別の workflow の job 名の検査 | `oparsed` | `awk` が workflow ファイルから取り出した job 名と job ID（エラー行があれば here-string の前に終了コード 2 で止まり、流れない） |
