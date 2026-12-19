---
paths:
  - "Makefile"
  - "scripts/**"
description: >
  Makefile・scripts/ を編集する際の方針。Makefile は scripts/*.sh を 1 行で呼ぶだけの薄い入口とし、
  処理の定義は scripts/ にのみ置く。ターゲット追加・改名・削除の手順、各ターゲットの契約、
  新規スクリプトの規約を規定する。scripts/hooks/** の書き方は git-hooks-scripts.md の担当。
---

# Makefile・scripts 編集ルール

## 目的

ローカル（`make <target>`）・Git hooks（`lefthook.yml`）・CI（`.github/workflows/ci.yml`）は同じコマンド契約を
共有する。入口は複数でも処理の定義は `scripts/` の 1 か所に置き、Makefile・CI・hooks で二重定義しない。
一般的な設計指針は make スキル（`.claude/skills/make/SKILL.md`、特に `references/architecture/command-contracts.md`）を参照する。

`scripts/hooks/**` の書き方（fail-closed・ロケール・`git diff` の扱い等）は `.claude/rules/git-hooks-scripts.md` が担当する。
本ルールはそれ以外の `scripts/*.sh` と `Makefile` を対象とする。

## Makefile の書き方

- レシピは `@scripts/<name>.sh [args]` の 1 行呼び出しに限定する
  - 派生リポジトリで言語ネイティブのコマンドが 1 行で済むもの（`cargo build` 等）は直書きしてよい
  - 複数行・`for` / `if` などの条件分岐・環境依存の処理（`curl`・`docker` 等）は `scripts/` へ移す
  - 例外は `help` のみ（`## ` コメントから一覧を生成する 1 行の `awk`）
- 全ターゲットを `.PHONY` に列挙する。`.DEFAULT_GOAL := help` を維持する
- 各ターゲットに `## <説明>。直接: scripts/<name>.sh` 形式のコメントを付ける
  - `help` は正規表現 `^[a-zA-Z0-9_-]+:.*## ` に一致する行だけを表示する。`## ` が無いターゲットは一覧に出ない
  - ターゲット名の表示幅は `%-11s`（`secret-scan` でちょうど 11 文字）。12 文字以上の名前を足す場合は幅も広げる
- 中身の無いターゲット（`@true`・`echo` だけ等）は置かない。呼び出し元が終了コードを信用して素通りするため
- GNU Make 3.81（macOS 標準）互換を保つ。`.ONESHELL`・`.RECIPEPREFIX`・`define` + `$(eval)` の多用など 3.82+ 前提の機能は使わない
- Makefile 冒頭のコメント（役割・3.81 互換・help の仕組み）は削らない

## ターゲットを追加・改名・削除するときの手順

1. 処理の実体を `scripts/<name>.sh` に書く（下記「スクリプトの規約」）
2. `Makefile` に 1 行レシピ・`.PHONY`・`## ` コメントを追加する
3. `scripts/help.sh` の一覧を同じ変更で更新する（手動で保守する一覧であり、自動同期の仕組みは無い）
4. 呼び出し元を洗い出して更新する

    ```bash
    grep -rn "make \|scripts/" .github lefthook.yml README.md scripts .claude/rules
    ```

    - `ci.yml` の `make check` / `make test-hooks`、`lefthook.yml`、README の「コマンド」表・「派生リポジトリでの拡張」が主な呼び出し元
5. `make help` と `scripts/help.sh` の表示が一致すること、`make check` が通ることを確認する
6. 改名・削除は終了コードや引数の互換を壊す変更として PR 本文に明記する

## ターゲットの契約（本リポジトリに実在するもの）

| ターゲット | 実体 | 契約 |
| --- | --- | --- |
| `help` | Makefile の `awk`（Make 非依存の一覧は `scripts/help.sh`） | 一覧の表示のみ |
| `doctor` | `scripts/doctor.sh` | 読み取りのみ。何も導入・更新・修復しない。必須ツール欠落時は非 0 |
| `setup` | `scripts/setup.sh` | 冪等（再実行しても安全）。`lefthook install` と `.env` 雛形の配置のみで、既存の `.env` は上書きしない。ツール本体は導入しない |
| `check` | `scripts/check.sh` | ソースを変更しない（自動修正しない）。editorconfig-checker + shellcheck + crypto-scan（`scripts/check-crypto-primitives.sh`。TASK-715 4/4）+ ci-needs（`scripts/check-ci-complete.sh`。TASK-6 10/10）+ secret-impl（`scripts/check-secret-impl.sh`。TASK-511 8/8）+ db-contract（`scripts/check-db-contract.sh`。TASK-584 8/8）+ audit-ids（`scripts/check-audit-ids.sh`。TASK-785 4/4）+ db-writes（`scripts/check-db-writes.sh`。TASK-663 4/4）。CI の `check` ジョブと同一 |
| `test-hooks` | `scripts/hooks/test-hooks.sh`（入口。本体は `test-hooks-N.sh`、共有部は `test-hooks-lib.sh`） | 一時 git リポジトリで検証し作業ツリーを変更しない。依存は bash + git が基本で、part 7（crate-deps）と part 12（lib-deps）と part 22（db-deps）と part 21（non-exhaustive。clippy も要る）だけ cargo、part 13（ci-timing）と part 15（pr-base-check）だけ jq が要り（part 7 の crate-deps の試験と part 12・13・15・21・22 は、無ければローカルは TAP の `# SKIP`、CI では失敗。part 12 と part 22 の作業場所は repo の `target/` の下）、part 16（ci-needs）は script 本体が bash・awk・sort・comm・uniq・grep・cut・head・tr・wc・od・dirname・basename を使う（試験の準備は sed・cp・ln・chmod 等も使う）（part 16 に skip の経路は無く、道具が無ければ script が 2 を返す）。CI の `test-hooks` ジョブと同一 |
| `secret-scan` | `scripts/hooks/secret-scan.sh --tracked` | 検査のみ。追跡ファイル全体の秘密情報の混入を規則表で検査し、規則 ID ごとの件数・合計・ファイル名だけを出す（値は出さない）。0 件で 0・検出で 1・検査不能で 2。CI の `secret scan (tracked files)` ジョブは `scripts/secret-scan-ci.sh` 経由で本検出器を呼ぶ（#51。TASK-6）。名前は暫定 |
| `scan-canary` | `scripts/secret-scan-canary.sh` | 検査のみ。元の index・作業ツリー・object store を変えない。実行時に組み立てたダミーを足した一時 index で、検出器が 1 を返し、`--summary` の出力が許可した集計行の集合と完全に一致し（余計な行があれば失敗）、ダミーの値が出力に無ければ 0。検出能力の異常は 1、検出器が検査不能（2 等）・準備や読み取りの失敗は 2。元のリポジトリの hooks は起動しない。CI の `secret scan (tracked files)` ジョブは `scripts/secret-scan-ci.sh` 経由で本検出器を呼ぶ（#51。TASK-6）。名前は暫定 |
| `build` | `cargo build --workspace --locked`（直書き） | ソースを変更しない。`--locked` で `Cargo.lock` の外を解決しない。`--all-features` は付けない（DPOL-31）。CI の `build-test` ジョブと同一（TASK-6）。名前は暫定 |
| `test` | `cargo test --workspace --locked`（直書き） | ソースを変更しない。`--locked`・`--all-features` なし。CI の `build-test` ジョブと同一（TASK-6）。名前は暫定 |
| `fmt` | `cargo fmt --all`（直書き） | rustfmt を適用する（ソースを書き換える唯一の make ターゲット） |
| `lint` | `scripts/lint.sh` | 検査のみ。`cargo fmt --check`・clippy `-D warnings`・`crate-deps`・`no-vendored`・`lib-deps`（#5164）・`db-deps`（末尾。TASK-663 4/4）・`ssl-roots`・`ssl-direct`・`jwt-backend`（末尾。TASK-665 5/6）。CI の `lint` ジョブと同一（TASK-6） |
| `crate-deps` | `scripts/check-crate-deps.sh` | 検査のみ。crate 間の依存の向きを許可表と照合する。表に無い member・辺は失敗（fail-closed） |
| `lib-deps` | `scripts/check-lib-deps.sh` | 検査のみ。本体の crate の通常の依存に禁止の crate が 0 件かを `cargo tree` と陰性対照で確かめる（LIB-2・TASK-714）。終了コードは 0 合格・1 違反・2 検査不能（直接実行のとき）。名前は暫定 |
| `db-deps` | `scripts/check-db-deps.sh` | 検査のみ。RP 向け・共有型・frontend の crate の推移の依存（dev・全 feature を含む）に DB 実装・DB ドライバーが 0 件かを `cargo tree` と陰性対照で確かめる（DPOL-7・TASK-663 2/4）。終了コードは 0 合格・1 違反・2 検査不能（直接実行のとき）。`lint` の末尾から呼ばれる（4/4）。名前は暫定 |
| `db-writes` | `scripts/check-db-writes.sh` | 検査のみ。RP 向け・共有型・frontend の crate のソースに、SQL の書き込み・DDL（W1。表の名前は問わない）・ストレージ契約の名指し（W2）・`*.sql`（W3）が 0 件かを走査と陰性対照で確かめる（DPOL-7・TASK-663 3/4）。終了コードは 0 合格・1 違反・2 検査不能（直接実行のとき）。`check` の末尾から呼ばれる（4/4）。名前は暫定 |
| `no-vendored` | `scripts/check-openssl-vendored.sh` | 検査のみ。`openssl-sys` の `vendored` が依存解決に 0 件かを陰性対照つきで確かめる（DPOL-13・TASK-667）。終了コードの 1（違反）・2（検査不能）の区別はスクリプトの直接実行に適用される（make 経由ではレシピが 1 で終了しても make 自体は 2 を返す）。名前は暫定 |
| `ssl-roots` | `scripts/check-openssl-roots.sh` | 検査のみ。`openssl`・`openssl-sys` の逆依存の根（直接の親）が許可表の正確な名前の中だけで、来源が crates.io であることを `cargo tree --prefix depth` で確かめる（DPOL-10・DPOL-11・TASK-665 2/6）。範囲は `no-vendored` の走査 A と同じ。許可表と読みは〔提案〕で暫定。自己試験つき。終了コードの 1（違反・自己試験の失敗）・2（検査不能）の区別は直接実行に適用される。`lint` の末尾から呼ばれる（5/6）。名前は暫定 |
| `ssl-direct` | `scripts/check-openssl-direct.sh` | 検査のみ。`openssl`・`openssl-sys` の直接宣言が本番の `Cargo.toml` に 0 件であることを tomllib と `cargo metadata --no-deps` で確かめる（DPOL-10・DPOL-11・TASK-665 3/6）。規則は〔提案〕で暫定。自己試験つき。終了コードの 1・2 の区別は直接実行に適用される。`lint` の末尾から呼ばれる（5/6）。名前は暫定 |
| `test-paths` | `scripts/check-test-paths.sh` | 検査のみ。試験用の経路を示す feature 定義・`cfg(…)` の分岐を、`Cargo.toml`（tomllib）とソース（字句解析で述語を閉じ括弧まで）から走査すると入力の経路 E1〜E6（環境変数・設定・引数・ヘッダ・ビルド時の値・標準入力等。`mod` の木で本番の領域を決める。`list I4` は一覧のみ）を走査する（DPOL-28・DPOL-30・DPOL-32・HOST-22・TASK-676 2/8・3/8）。合否は本番メンバーの F1〜F5・E1〜E6、試験専用メンバーは `T:` の参考。許可リストなし。規則・語の表は〔提案〕で暫定。自己試験つき。終了コードの 1・2 の区別は直接実行に適用される。`make check`・CI へは未結線（8/8）。名前は暫定 |
| `jwt-backend` | `scripts/check-jwt-backend.sh` | 検査のみ。JWT の署名・検証が `aws-lc-rs`・`ring` に限られることを木で確かめる（DPOL-10・DPOL-11・TASK-665 4/6）。規則は〔提案〕で暫定。自己試験つき。`lint` の末尾から呼ばれる（5/6）。名前は暫定 |
| `jwt-features` | `scripts/check-jwt-features.sh` | 検査のみ。`jsonwebtoken` の暗号 backend の feature が `aws_lc_rs` だけ（`rust_crypto` 無し）を `cargo tree -e features` で確認（DPOL-17・TASK-669 1/4）。規則は〔提案〕で暫定・自己試験つき。RP 向けが範囲外なら 2。`lint` へはまだ 4/4。名前は暫定 |
| `rsa-absent` | `scripts/check-rsa-absent.sh` | 検査のみ。bans の `banned` 診断と `cargo tree -i rsa` の両方で `rsa` 0 件・`deny.toml` の形（C1）を確認（DPOL-18・TASK-669 2/4）。規則は〔提案〕で暫定・自己試験つき。RP 向けが範囲外なら 2。`lint` へはまだ 4/4。名前は暫定 |
| `crypto-scan` | `scripts/check-crypto-primitives.sh` | 検査のみ。暗号の基本処理の自作を発見的に走査する（LIB-21・DPOL-4・DPOL-47・TASK-715 3/4）。`check` からも呼ばれる（4/4）。合否は本番メンバーの規則 C1〜C5、試験専用メンバーと N1・N2 は参考の警告。陽性・陰性対照の自己試験つき。終了コードの 1（違反）・2（検査不能）の区別は直接実行に適用される。名前は暫定 |
| `ci-needs` | `scripts/check-ci-complete.sh` | 契約の本文は `docs/rules/makefile/ci-needs-contract.md` に原文のまま移した（context 予算。#5219）。`ci.yml` のジョブの追加・`ci-complete` の変更・`pr-title.yml` の変更の前に読む |
| `html-scan` | `scripts/check-safe-html.sh` | 検査のみ。HTML の出力が SafeHtml に限られることを発見的に走査する（UISF-2・UISF-18・TASK-771 2/8）。合否は本番メンバーの規則 H0〜H3、試験専用メンバーは参考の警告。自己試験つき。終了コードの 1（違反）・2（検査不能）の区別は直接実行に適用される。`check` への結線は #5802。名前は暫定 |
| `secret-impl` | `scripts/check-secret-impl.sh` | 検査のみ。秘密値の型の実装が workspace に 1 つ（`crates/secret`）かを発見的に数える（SECR-15・SECR-31・TASK-511 7/8）。合否は S1 が 1 件で場所が正しく S2 が 0 件、R1・R2 は参考。自己試験つき。終了コードの 1（違反）・2（検査不能）の区別は直接実行に適用される。`check` からも呼ばれる（TASK-511 8/8）。名前は暫定 |
| `db-contract` | `scripts/check-db-contract.sh` | 検査のみ。契約テストの本体に DB 固有の語が無いこと（W1。AUDB-3）と汎用 CRUD の trait が無いこと（G1〜G3。AUDB-1）を発見的に数える（TASK-584 6/8・7/8）。合否は W1・G1〜G3 が 0 件、X1・X2 は参考。自己試験つき。終了コードの 1（違反・自己試験の失敗）・2（検査不能）の区別は直接実行に適用される（make 経由ではレシピの失敗で make は 2 を返す）。`check` からも呼ばれる（TASK-584 8/8）。名前は暫定 |
| `audit-ids` | `scripts/check-audit-ids.sh` | 検査のみ。内部の本人 ID・認証イベント ID が公開 API の戻り値・照会の口・カーソルに出ないことを発見的に数える（AAUD-42・TASK-785 2/4）。合否は R1〜R3 が 0 件、X2・試験専用メンバーは参考。自己試験つき。終了コードの 1（違反・自己試験の失敗）・2（検査不能）の区別は直接実行に適用される。`check` からも呼ばれる（TASK-785 4/4）。名前は暫定 |
| `plugin-args` | `scripts/check-plugin-args.sh` | 検査のみ。`ExternalLoginPlugin` の引数が当該の接続と流れに限られることを発見的に走査する（PLG-20・TASK-737 2/6）。合否は規則 P1〜P3、trait が無い間は P0 で検査不能（終了コード 2）。自己試験つき。`check` へは結線しない。名前は暫定 |
| `audit-cfg` | `scripts/check-audit-config.sh fetch` | 検査のみ。取得の前の段で、`CARGO_HOME` が未設定か空であることも確かめる（取得なしの段も同じ）。cargo-audit が読む設定（cwd の `.cargo/audit.toml`・`CARGO_HOME` の `audit.toml`・repo 内の同名ファイル）が無いことを確かめる。cargo-audit は流さない。0 合格・1 違反・2 検査不能で、1・2 の区別は直接実行に限る（DPOL-34・TASK-679。名前は暫定） |
| `audit-cfg-nofetch` | `scripts/check-audit-config.sh no-fetch` | 検査のみ。取得なし（`--no-fetch`）の前の段で、`audit-cfg` の検査に加えて、advisory-db が git の作業ツリーの最上位で advisory が 1 件以上あり、変更（未追跡・無視されたファイルを含む）が無いことを確かめる。0・1・2 の意味は同じ（DPOL-33・DPOL-34・TASK-679。名前は暫定） |
| `pg-check` | `scripts/dev-pg-check.sh` | 起動中の開発・検証用 PostgreSQL の起動の確かめ。起動・停止はしない。CI へは載せない（TASK-6）。名前は暫定。手順の正は `dev/postgres/README.md` |
| `it-db` | `scripts/it-db.sh` | ハーネス（`crates/it-harness`）の Docker を使う結合試験（`#[ignore]`）の明示の入口。Docker 必須・CI 外（TASK-6）。パスワードは試験プロセスの中で生成する。名前は暫定 |
| `it-db-ci` | `scripts/it-db-ci.sh` | CI の DB ジョブの入口。Docker・openssl 必須。枠の試験（`db_job_frame`）だけを `--ignored` で流し、一致 0 件は失敗（AUDB-6 の向き）。CI の `it-db-ci` ジョブと同一（TASK-6 5/10）。パスワードは試験プロセスの中で生成する。名前は暫定 |
| `e2e-chrome` | `scripts/e2e-chrome.sh` | ハーネス（`crates/e2e-harness`）の Chrome の仮想 authenticator の E2E（`#[ignore]`）の明示の入口。chromedriver 必須・CI 外（TASK-6）。結果は〔仮想〕で実機・Safari に数えない。名前は暫定 |
| `e2e-firefox` | `scripts/e2e-firefox.sh` | ハーネス（`crates/e2e-harness`）の Firefox の仮想 authenticator の E2E（`#[ignore]`）の明示の入口。geckodriver・Firefox 必須・CI 外（TASK-6）。結果は〔仮想〕で実機・Safari に数えない。名前は暫定 |
| `load-trial` | `scripts/load-trial.sh` | ハーネス（`crates/load-harness`）の小さな試し実行（`trial_run`）の明示の入口。Docker 不要・CI 外（TASK-12 10/10）。一致 0 件は失敗（AUDB-6 の向き）。記録は試験の一時ディレクトリに書かれ成功時に消えるため、`--show-output` で本文を標準出力に出す。本文は試験が秘密値の照合を通した後に固定の開始行・終了行で挟んで出し、入口は集計行が合格 1 件（無視 0 件）かつ区画がちょうど 1 件のときだけ区画の中身を出して 0 を返す（集計行の不一致のときは捕捉した出力を再掲せず固定の文言だけを出して 1。試験の捕捉を外す `RUST_TEST_NOCAPTURE` は子プロセスへ渡さない。区画が 1 件でない・開始行が終了行より後・区画が空または記録の形式の行が無いときは固定の文言（件数を含む）を出して 1。失敗時は捕捉した出力を再掲しない）。stub の結果を実物に数えない（`A-2026-10-28-9`）。名前は暫定 |
| `ci-timing` | `scripts/ci-timing.sh report` | 読み取りのみ（GitHub の REST の GET だけ。`gh api` に `-f`・`-F`・`-X`・`--input` を渡さない）。gh の認証・jq・ネットワーク必須・CI 外。許可した列（runner の名前・step・URL・ブランチ名と jobs API の `labels` の欄は出さない。ジョブ名に含まれる matrix の値は出る）だけを集計し、0 件の取得は失敗（TASK-6 9/10・#56）。名前は暫定 |
| `fault-trial` | `scripts/fault-trial.sh` | ハーネス（`crates/it-harness` の `fault`）の試し実行（`fault_trial`）の明示の入口。Docker 不要・CI 外（TASK-13 8/8）。一致 0 件は失敗（AUDB-6 の向き）。記録は試験の一時ディレクトリに書かれ成功時に消えるため、`--show-output` で基準線と注入ありの 2 つの本文を標準出力に出す。本文は試験が行ごとの許可リストで照合した後に固定の開始行・終了行で挟んで出し、入口は集計行が合格 1 件（無視 0 件）かつ区画がちょうど 1 件で、記録の形式の行が 2 件・`run_mode` の baseline と fault が 1 件ずつ（baseline が先）のときだけ区画の中身を出して 0 を返す（不一致のときは捕捉した出力を再掲せず固定の文言だけを出して 1。`RUST_TEST_NOCAPTURE` は子プロセスへ渡さない）。stub の結果を実物に数えない（`A-2026-10-28-9`）。名前は暫定 |
| `api-diff` | `scripts/check-api-diff.sh` | 検査のみ。基準の rev（`API_BASELINE_REV`。既定値なし、無ければ 2）との公開 API の差分を検査する（LIB-8・TASK-717）。base と版が同じ crate は `cargo-semver-checks --release-type minor`、版を上げた crate だけ上げ幅から判定し、走った検査が 0 件は版を major に上げたときだけ合格（`D-2026-12-17-2`・`D-2026-12-17-3`）。補完の `cargo-public-api` は署名の変化を数え、人の確認を 3 で求める。自己試験つき。終了コードは 0 合格・1 破壊的・2 検査不能・3 人の確認。CI の `api-diff` ジョブは `API_DIFF_SEMVER_ONLY=1` で補完を省く（TASK-717 3/8）。名前は暫定 |
| `deprecation` | `scripts/check-deprecation.sh` | 検査のみ。基準の rev（`API_BASELINE_REV`。既定値なし、無ければ 2）で削除された公開項目が、基準の木で `#[deprecated]` を持ち、版が major に上がっていることを見る（`LIB-9`・`TASK-717` 4/8。規則 `DP0`〜`DP3` は書き手の提案）。`cargo-semver-checks` が要る。自己試験つき。終了コードは 0 合格・1 違反・2 検査不能。CI・`make check` には結線しない（未決）。名前は暫定 （→ 2026-12-18: 結線しないことは `D-2026-12-18-4` の (3)(a) で決まり、結線するかは最初の crates.io 公開の前に api-diff の見直しと同時に決める。ターゲット名は同 (3)(f) でこのまま。上の文は記録した時点のもので、書き換えない） |
| `non-exhaustive` | `scripts/check-non-exhaustive.sh` | 検査のみ。本体の 4 crate の公開の列挙型・構造体に `#[non_exhaustive]` が付いているかを clippy（`exhaustive_enums`・`exhaustive_structs`）を `--force-warn` で流して見る。付けない型は直前の doc に理由の行が要る（`LIB-22`・`TASK-717` 6/8。規則 `NE1` は書き手の提案）。自己試験つき。終了コードは 0 合格・1 違反・2 検査不能。CI・`make check` には結線しない（未決）。名前は暫定 |

派生リポジトリでターゲットを足す場合の契約:

- `check` を拡張する場合も検査専用を保つ。自動修正は別ターゲット（例: `fix`）に分ける
- 生成物の削除（例: `clean`）はそのリポジトリが生成したディレクトリだけを対象にし、共有キャッシュ（`~/.cargo`・pnpm store 等）や追跡ファイルを消さない
- CI で呼ぶターゲットは、CI 側で独自のロジックを足さずに済む形にする（`.claude/rules/github-actions.md`）

## スクリプトの規約

- 先頭は `#!/usr/bin/env bash` と役割を説明する日本語コメント、続けて `set -euo pipefail`
- `scripts/lib.sh` を source し、その関数を使う

    ```bash
    unset CDPATH  # 相対パスの cd が CDPATH に左右されないよう DIR の解決より前に外す
    DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    # shellcheck source=./lib.sh
    source "${DIR}/lib.sh"
    ```

    - 引数を取らないスクリプトは `reject_args "$(basename "$0")" "$@"`（誤用は終了コード 2）
    - 外部コマンドは `require_cmd <name>` で確認する（導入は試みない。案内は `doctor.sh` / README の役割）
    - 進捗は `log`（stderr）。作業ディレクトリは `cd "${ROOT_DIR}"` で固定し、cwd に依存しない
- 実行時の出力（`log`・エラーメッセージ・usage）は英語、コード内コメントは日本語（既存スクリプトに合わせる）
- 実行権限を付ける（`chmod +x`。git 上で `100755` になっていること）
- shellcheck を通す（`.shellcheckrc` により source 先の `lib.sh` も追って検査される）。`make check` で確認する
- macOS 標準の bash 3.2 でも動く書き方にする（`mapfile`・連想配列・`${var,,}` は使わない）
- here-string（`<<<`）に秘密値を流さない（bash は here-string を一時ファイルに落とすことがある）。後で足す箇所は、流す中身を確かめる
  （Claude の案で、文言は決定ではない。#6203 で、「#6203 の注記がある 11 か所」は `SECR-23` の登録簿の秘密値に当たらないと利用者が判定した。注記の無い here-string 7 か所はこの判定に含まれない（扱いは #6203 で追う）。判定は今の中身に限り、後で足す箇所・中身が変わった箇所には及ばない。注記は目印で、判定の根拠は流れる中身である。この規範は判定済みの 11 か所にも掛かる（判定は規範の除外ではない）。所在は下の表。`D-2026-12-12-1` の (3)(d)・(4)(e)。利用者の一括の答え「1. ok」の範囲は示した表の推奨の欄と補足の文までで、項ごとの確認ではない。`D-2026-12-12-1` の (1)(3)・(4)(a)）
  （→ 2026-12-12 の 2 回目の答え: 注記の無い 7 か所も、今の中身に限り秘密値に当たらないと判定された。spec の `D-2026-12-12-3` の (3)(c)（利用者の一括の答え「全て推奨で」。範囲は「伺っていること」への推奨の答えの部分まで〔理由の文は含まない。同 (4)(a)〕。利用者の答えは「秘密値に当たらない」まで）。「今の中身に限り」「後で足す箇所・中身が変わった箇所に及ばない」は同 (4)(d)（記録者の読み）で、利用者の答えの字句ではない。この規範が判定済みの箇所にも掛かる点は変わらない。上の文は記録した時点のもので、書き換えない）

here-string の所在（2026-12-12。origin/main `1ea3bda` のスクリプトの原文を 1 か所ずつ開いて確かめた。行番号は書かない。根拠の列は Claude の読み）。

注記（`#6203`）がある 11 か所。判定は利用者（`D-2026-12-12-1` の (3)(d)）で、根拠の列だけが Claude の読み:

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

注記が無い 7 か所。判定はまだ無い。#6203 で追う（中身は原文から読んだもので、判定ではない）:

（→ 2026-12-12 の 2 回目の答え: 7 か所とも、`D-2026-12-12-3` の (3)(c) で、秘密値に当たらないと利用者が答えた（「今の中身に限り」は同 (4)(d)。記録者の読み）。7 か所のスクリプトの行に、11 か所と同じ形の注記（コメントだけ。処理は変えない）を足した。上の「判定はまだ無い」の文は記録した時点のもので、書き換えない。流れる中身は 2026-12-12 に原文で 1 か所ずつ確かめ、秘密値が流れうるものは無かった）

| 所在 | 流れる中身 | 読んだ中身 |
| --- | --- | --- |
| `scripts/ci-changes.sh` の親の取得 | `parents` | `git rev-list --parents -n 1 HEAD` の出力（commit ID） |
| `scripts/pr-base-check.sh` の timeline の読み取り | `tl_result` | `jq` が整えた 2 語の出力（1 語目は `same`/`diff`、2 語目は時刻の数値か `none`） |
| `scripts/check-lib-deps.sh` の feature 指定の分解（`build_feature_args`） | 引数 `$1` | `PROD_FEATURES`（`<crate>/<feature>` のカンマ区切り。feature 名） |
| `scripts/check-lib-deps.sh` の feature 指定の対象の確認（`check_feature_targets`） | 引数 `$1` | 同上 |
| `scripts/check-safe-html.sh` の workspace members の読み取り | `members` | `Cargo.toml` の members 配列のパス文字列 |
| `scripts/hooks/test-hooks-14.sh` の octopus merge の確認 | `git rev-list --parents -n 1 HEAD` の出力 | 試験用の一時リポジトリの commit ID |
| `scripts/check-ci-complete.sh` の別の workflow の job 名の検査 | `oparsed` | `awk` が workflow ファイルから取り出した job 名と job ID（エラー行があれば here-string の前に終了コード 2 で止まり、流れない） |
