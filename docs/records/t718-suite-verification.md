# TASK-718 2/10 の検証の記録

[`t718-items.md`](./t718-items.md) の「検証の記録（2/10）」を原文のまま移したもの。文中の「上の」は移す前のファイルの節を指す。

## 検証の記録（2/10）

`9d48e501` の上に置いた隔離 worktree で実行した。

| コマンド | 結果 |
| --- | --- |
| `make build`・`make lint`・`make test` | 終了コード 0（`make test` は Review の指摘の修正の後に流し直して 6051 件合格・不合格 0・`#[ignore]` 276 件） |
| `make check`・`make test-hooks`（4408 件合格）・`make secret-scan` | 終了コード 0 |
| `make crate-deps`・`lib-deps`・`db-contract`・`secret-impl`・`crypto-scan`・`sign-deps`・`db-deps`・`audit-ids` | 終了コード 0（`no-vendored` も 0。`9d48e501` を取り込む前） |
| `make html-scan` | make の終了コード 2（script は 1 = 違反あり。CI の結線は #5802）。`origin/main`（`38a034fc`）の取り込み後は違反 261。取り込み前にこの変更で増えていた `tests/suite_entries.rs` の 2 件は、書き方を変えて無くした |
| 照合の負の確認（`suite` の一覧から表を 1 つ一時的に外す） | `tests/suite_entries.rs` の照合が失敗した（確認の後に戻した） |
| 許可表の負の確認（第三者役の通常の依存に `db-tests` を一時的に置く） | `make crate-deps` が 1（確認の後に戻した） |
| `cargo tree -p fandhe-auth-third-party-host -e normal,build --target all` | `fandhe-auth-db-tests` 0 件 |
| `cargo semver-checks --release-type minor -p fandhe-auth-db-tests --baseline-rev d2fa54fd` | 終了コード 100。不合格 3 件（`runner::Report` の削除、`CaseOutcome` の `id`・`failure` の非公開化）で、意図した変更 |
| `make api-diff` | 未検証（`cargo-public-api` が無い） |
| adapter-pg の変えた試験ファイル 16 本の `#[ignore]` の試験（Docker） | 全て合格（`9d48e501` の上） |
| `make it-db` の全体 | 未検証（10 分で打ち切り。打ち切りまで不合格 0） |

`origin/main`（`38a034fc`）を取り込んだ後の流し直し: `make lint`・`check`・`test`（6072 件合格・不合格 0・`#[ignore]` 276 件）・`test-hooks`（4408 件合格）・`ops-impl`・`pid-exits`・`crate-deps`・`lib-deps`・`db-contract`・`secret-impl`・`audit-ids`・`secret-scan` は終了コード 0。`ops-impl`・`pid-exits` の `TEST_ONLY_DIRS` には `third-party-host` を足した。Docker を使う試験は、取り込み後には流していない。

`origin/main`（`3bd5f72a`）を取り込み、第三者役の本人の拒否条件を直した後の流し直し: `make build`・`lint`・`test`（6097 件合格・不合格 0・`#[ignore]` 278 件）・`check`・`test-hooks`（4408 件合格）・`secret-scan`・`crate-deps`・`lib-deps`・`db-contract`・`secret-impl`・`crypto-scan`・`sign-deps`・`db-deps`・`audit-ids`・`no-vendored`・`ops-impl`・`pid-exits` は終了コード 0。`make html-scan` は時間の上限（280 秒）で打ち切り、未検証。`api-diff`・`semver-checks`・Docker を使う試験は流していない。

`origin/main`（`3b944f6c`。版 0.0.2）を取り込んだ後。head は `0b197e5f` と取り込みの作業中の差分（コミット前）、base は `3b944f6c`。

| コマンド | 版 | 結果 |
| --- | --- | --- |
| `make api-diff`（`API_BASELINE_REV=3b944f6c`） | 0.0.2 | script の終了コード 1。不合格は `db-tests` だけ（`struct_missing`・`struct_pub_field_missing`・`struct_pub_field_now_doc_hidden`・署名の変化 `run_cases`・`run_all`） |
| `cargo semver-checks --release-type minor --baseline-rev 3b944f6c`（5 crate） | 0.0.2 と 0.0.3 | `db-tests` は 100（不合格 3 件。`runner::Report` の削除、`CaseOutcome` の `id`・`failure`）。`core`・`secret`・`client`・`plugin-oidc` は 0。版を上げる前後で項目は同じ |
| `make api-diff` | 0.0.3 | script の終了コード 3（走る検査は 4 crate とも 0 件。署名の変化は上の `run_cases`・`run_all` の 2 件で、人の確認が要る） |
| `make lint`・`make test`（6628 件合格・不合格 0・`#[ignore]` 316 件） | 0.0.3 | 終了コード 0 |
| `make lib-api` | 0.0.3 | 対応表に `suite` の行を足す前は 1（区分の無い項目 49 件、全部 `suite`）。足した後は 0 |
| `make check` の内容を 4 並列で実行（16 検査）・`make secret-scan`・`make test-hooks`（4454 件合格・不合格 0） | 0.0.3 | 終了コード 0 |
| Docker を使う試験 | — | 流していない（型の確認とビルドだけ） |

続けて `origin/main`（`fa90c0ff`。版 0.0.2）を取り込んだ後。head は `1d7ba459` と取り込みの作業中の差分（コミット前）、base は `fa90c0ff`。main で増えたのは `own_revoke` のケース 1 件で、新しい表は無い。`src/contract/` のケース表は 78 個のまま（入口が流す 73 個と `EMPTY_TABLES` の 5 個）。上の「入口ごとの実行」の `session` の件数は 55 に直した（実測）。

| コマンド | 結果 |
| --- | --- |
| `make lint`・`make test`（6709 件合格・不合格 0・`#[ignore]` 316 件） | 終了コード 0 |
| `make check` の内容を 4 並列で実行（16 検査）・`make secret-scan`・`make lib-api`・`make test-hooks`（4460 件合格・不合格 0） | 終了コード 0 |
| `make api-diff`（`API_BASELINE_REV=fa90c0ff`） | script の終了コード 3（走る検査は 4 crate とも 0 件。署名の変化は `run_cases`・`run_all` の 2 件で、人の確認が要る） |
| `cargo semver-checks --release-type minor --baseline-rev fa90c0ff` | `db-tests` は 100（不合格 3 件。前の節と同じ項目）。`core`・`client` は 0 |
| Docker を使う試験 | 流していない |

続けて `origin/main`（`3ad28889`。版 0.0.2）を取り込み、監査の指摘を直した後。head は `b8a730af` と取り込み・修正の作業中の差分（コミット前）、base は `3ad28889`。直したのは `suite` の文書の「確かめていない範囲」、入口の説明、`runner::TableRun` の `#[must_use]`、この記録の残り、秘密値の型の一覧の分割。main は `db-tests` と保存先の契約を変えていないので、表の数と件数は上と同じ。

| コマンド | 結果 |
| --- | --- |
| `make lint`・`make test`（6722 件合格・不合格 0・`#[ignore]` 316 件） | 終了コード 0 |
| `make check` の内容を 4 並列で実行（16 検査）・`make secret-scan`・`make lib-api` | 終了コード 0 |
| `make api-diff`（`API_BASELINE_REV=3ad28889`） | script の終了コード 3（走る検査は 4 crate とも 0 件。署名の変化は `run_cases`・`run_all` の 2 件で、人の確認が要る） |
| `cargo semver-checks --release-type minor --baseline-rev 3ad28889` | `db-tests` は 100（不合格 3 件。前の節と同じ項目で、`#[must_use]` の追加で増えない）。`core`・`client`・`plugin-oidc` は 0 |
| `RUSTDOCFLAGS='-D warnings' cargo doc -p fandhe-auth-db-tests --no-deps` | 101。誤りは `src/contract/` の既存の文書のリンクだけで、`suite.rs`・`runner.rs` には無い |
| `make test-hooks` | main の取り込み分のほかに `scripts/` を直していないので流していない |
| Docker を使う試験 | 流していない |

続けて再監査の指摘を直した後（base は同じ `3ad28889`）。直したのは `suite` の module の文書とこの記録だけで、ケースは足していない。上の表の全体の試験（`make test`）と差分検査は、この文書の直しの前の木の結果である。

| コマンド | 結果 |
| --- | --- |
| `make lint`・`cargo test --locked -p fandhe-auth-db-tests`（800 件合格・不合格 0・`#[ignore]` 0 件） | 終了コード 0 |
| `make check` の内容を 4 並列で実行（16 検査）・`make secret-scan` | 終了コード 0 |

続けて `origin/main`（`c2b56a01`。版 0.0.2）を取り込んだ後の、取り込み中の木の結果。head は `d204fdd6` と取り込みの作業中の差分、base は `c2b56a01`。main に入った設定項目の走査（#8011）に合わせて、`TASK-726` の設定項目の被覆の記録にある crate の割り当てに `third-party-host`（対象外）を足し、試験の冒頭のコメントに `backend` を足した。`scripts/` は変わっていない。

| コマンド | 結果 |
| --- | --- |
| `make lint`・`make test`（6759 件合格・不合格 0・`#[ignore]` 316 件） | 終了コード 0 |
| `make check` の内容を 4 並列で実行（16 検査）・`make secret-scan`・`make lib-api` | 終了コード 0 |
| `make api-diff`（`API_BASELINE_REV=c2b56a01`） | script の終了コード 3（走る検査は 4 crate とも 0 件。署名の変化は `run_cases`・`run_all` の 2 件で、人の確認が要る） |
| `cargo semver-checks --release-type minor --baseline-rev c2b56a01` | `db-tests` は 100（不合格 3 件。前の節と同じ項目）。`core`・`client`・`plugin-oidc`・`secret` は 0 |

#8009 で `session`・`token` の入口の試験を足した後（base は `b99fbb072`）。`session` は 15 表 55 件、`token` は 10 表 22 件で、どちらも不合格 0（実測。〔モック〕）。
