# `jwt-accept` の契約

`.claude/rules/makefile.md` の「ターゲットの契約」の表の `jwt-accept` の本文。`jwt-accept` の入口・出力・終了の扱いを変える前に読む。名前・出力の形は暫定（TASK-371 7/8）。

## 流す範囲

| 組 | コマンド（`--show-output` を付けて流す） | 範囲 |
| --- | --- | --- |
| client | `cargo test -p fandhe-auth-client --locked --lib -- downstream_` | 薄い検証部。解析と署名は偽物〔モック〕 |
| core | `cargo test -p fandhe-auth-core --locked --lib -- issued_tokens` | core の発行経路の実署名のトークン → core の `jws_verify` |

CI では専用の step を持たない。同じ試験は `build-test` の `make test-ci-1` で流れる。

## 合格の条件

- cargo の終了コードが 0
- 集計行がちょうど 1 つで、passed が 1 以上、failed と ignored が 0
- スクリプトの必須の試験名が全て `test <名前> ... ok` の行として出ている。試験を改名・追加するときは、同じ PR でこの一覧と絞り込みも直す
- client は `accepted=0` と `failed=0` の要約行が 1 つずつあり、total が 1 以上。具体の件数は試験側の assert が固定し、スクリプトには書かない

## 終了コード

0 = 合格、1 = 失敗、2 = 誤用（引数）。1 と 2 の区別は直接実行のときだけで、`make jwt-accept` は失敗をどれも 2 にする。

## 出力の範囲

- 合格のときだけ、形式の行・commit・作業ツリーが clean か dirty か・`rustc -V`・組ごとの passed と必須の試験名・固定の形に行全体が一致する件数の行を出す。
- 失敗のときは捕捉した出力を再掲せず、固定の文言だけを出す（`SECR-23`）。子の標準エラーは捨て、`RUST_TEST_NOCAPTURE` は渡さない。
- 検査を外す引数・環境変数は置かない（`DPOL-32`）。

## 限界

- core の組は件数を表示しないので、区画ごとの件数は出力に出ない（試験の assert が固定する）。
- 合格は `SIGN-48`・`SIGN-51` の確定ではなく、人のセキュリティレビュー（`TASK-83`）の代わりにもならない（`ACPT-7`・`CG-2`）。実物の下流・自社 RP での受理は含まない。
