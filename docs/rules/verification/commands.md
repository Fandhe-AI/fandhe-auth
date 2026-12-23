# この repo のコマンド（完了ゲートの個別コマンド）

`.claude/rules/verification.md` の節「この repo のコマンド」を原文のまま移した（context-budget 規約）。

現時点で存在するもの:

| 変更の対象 | コマンド | 内容 |
| --- | --- | --- |
| 全般（文書・ルール・scripts を含む） | `make check` | editorconfig-checker + shellcheck + 暗号の自作の走査 + 秘密値の型の実装の数の走査 + 監査の記録の内部 ID の走査 + 表への書き込みの走査（`db-writes`。DPOL-7・TASK-663 4/4）+ 試験用の経路と入力の経路の走査（`test-paths`。DPOL-28・DPOL-30・DPOL-32・TASK-676 8/8）+ ブラウザ側のストレージ API の使用の走査（`storage-api`。PKEY-9・TASK-190 6/8）+ 値の SQL への埋め込みの走査（`sql-embed`。TASK-632 1/6）+ 秘密値の取り出しの呼び出し箇所と一覧の照合（`secret-expose`。TASK-515 3/4）+ `Set-Cookie` を組み立てる箇所の走査（`set-cookie`。SESS-1・TASK-214 5/8）+ console の分離の走査（`console-iso`。SESS-41・SESS-42・TASK-239 3/4）（CI の `check` ジョブと同一） |
| `crates/` のブラウザ側のストレージ API の使用 | `make storage-api` | B1〜B3 が 0 件で自己試験が通る（終了コード 0）。発見的な走査で、人のレビュー（TASK-83）の代わりにならず、PKEY-9 を満たしたとは扱わない。`make check` にも入る（TASK-190 6/8。名前は暫定） |
| sqlx に依存する crate の SQL への値の埋め込み | `make sql-embed` | Q1〜Q4 が 0 件で自己試験が通る（終了コード 0）。発見的な走査で、人のレビュー（TASK-83）の代わりにならず、AUDB-43 を確定にしない。`make check` にも入る（TASK-632 1/6。名前は暫定） |
| 秘密値の取り出し（`expose`・`reveal` 系）の呼び出し箇所 | `make secret-expose` | `scripts/secret-expose-list.txt` と一致し自己試験が通る（終了コード 0。1 = 不一致か自己試験の失敗、2 = 検査不能）。発見的な走査で、人のレビュー（TASK-83）の代わりにならず、SECR-16 を確定にしない。`make check` にも入る（TASK-515 3/4。名前は暫定） |
| `crates/` の `Set-Cookie` を組み立てる箇所 | `make set-cookie` | 発行と消去の部品の境界の件数が一致し、ほかは 0 件で、自己試験が通る（終了コード 0。1 = 違反か自己試験の失敗、2 = 検査不能）。発見的な走査で、人のレビュー（TASK-83）の代わりにならず、SESS-1 を確定にしない。`make check` にも入る（TASK-214 5/8。名前は暫定） |
| console 固有の表と console の stub への依存・会話 session の識別子との混同 | `make console-iso` | T1・N1・N2・D1〜D3・C1〜C3 が 0 件で自己試験が通る（終了コード 0。1 = 違反か自己試験の失敗、2 = 検査不能）。発見的な走査で、人のレビュー（TASK-83）の代わりにならず、SESS-41 の確定の範囲を広げず、SESS-42 を確定にしない。`make check` にも入る（TASK-239 1/4〜3/4。名前は暫定） |
| `scripts/hooks/`・`lefthook.yml` | `make test-hooks` | フックスクリプト自体の回帰テスト（CI の `test-hooks` ジョブと同一） |
| Rust のソース・`Cargo.toml` | `make lint` | `cargo fmt --check`・clippy `-D warnings`・crate 間の依存の向き・vendored の検査・本体の禁止の依存の検査（`lib-deps`）・DB 実装への依存の検査（`db-deps`。DPOL-7・TASK-663 4/4）・openssl の根・直接宣言・JWT の backend の検査（`ssl-roots`・`ssl-direct`・`jwt-backend`。DPOL-10・DPOL-11・TASK-665 5/6）・JWT の feature の検査（`jwt-features`。DPOL-17・TASK-669 4/4）・ライセンスの例外 2 件（`r-efi`・`libfuzzer-sys`）の前提の検査（`license-exceptions`。TASK-673 3/6）・秘密値の型の crate の依存と参照の検査（`secret-deps`。DPOL-41・TASK-686 3/6）（CI の `lint` ジョブと同一。TASK-6・#5164） |
| Rust のソース・crate の構成 | `make build`・`make test` | `cargo build`・`cargo test`（`--workspace --locked`。CI の `build-test` ジョブと同一。TASK-6。名前は暫定） |
| crate 間の依存 | `make crate-deps` | 許可表との照合（`scripts/check-crate-deps.sh`） |
| 本体の crate の依存 | `make lib-deps` | 禁止の crate が 0 件の検査（`scripts/check-lib-deps.sh`。LIB-2・TASK-714。`make lint` の末尾からも呼ぶ〔#5164〕。名前は暫定） |
| 秘密値の型の crate の依存と参照 | `make secret-deps` | 自己試験が通り、`fandhe-auth-secret` の依存が許可の表と直接の宣言の範囲で禁止の依存が 0 件、同名の package が 1 件、`core`・`client`・`db-tests` に normal の辺がある（終了コード 0。1 = 違反か自己試験の失敗、2 = 検査不能）。`make lint` の末尾でも流れる。人のレビュー（TASK-83）の代わりにならない（DPOL-41・TASK-686 3/6。名前は暫定） |
| `openssl-sys` の `vendored` | `make no-vendored` | `cargo tree -e features` の 0 件の検査と、静的リンクを強いる設定が無いことの検査（`make lint` にも入る。DPOL-13・TASK-667。名前は暫定） |
| 公開 API の差分（本体の 4 crate） | `API_BASELINE_REV=<rev> make api-diff` | 終了コード 0（1 破壊的・2 検査不能・3 署名の変化を人が確認）。詳細は `.claude/rules/github-actions.md` の api-diff の段落と `docs/records/task-717-versioning.md`（LIB-8・TASK-717。名前は暫定）。LIB-8 を確定にしない |
| jsonwebtoken の暗号 backend の feature | `make jwt-features` | 自己試験が通り、本番の木で `rust_crypto` が無く `aws_lc_rs` がある（終了コード 0。1 = 違反か自己試験の失敗、2 = 検査不能）。`jsonwebtoken` が 0 件でも合格だが `DPOL-17` を満たしたとは言わない。発見的な検査で、人のレビュー（TASK-83）の代わりにならない。`make lint` の末尾で流れ、CI の lint ジョブで実行される（DPOL-17・TASK-669 1/4・4/4。名前は暫定）。RP 向け crate（`fandhe-auth-client`）が走査の範囲に無ければ 2（TASK-669 3/4）。 |
| 本番 crate 全体の `rsa` の混入 | `make rsa-absent` | 自己試験が通り、bans の `banned`・本番の木の逆引き・`deny.toml` の形が 0 件（終了コード 0。1 = 違反か自己試験の失敗、2 = 検査不能）。bans に別の error が残る間は `DPOL-18` を満たしたとは言わない。発見的な検査で、人のレビュー（TASK-83）の代わりにならない。CI の lint ジョブの別 step で実行される（cargo-deny が要るため `make lint` には入れない。DPOL-18・TASK-669 2/4・4/4。名前は暫定）。RP 向け crate（`fandhe-auth-client`）が走査の範囲に無ければ 2（TASK-669 3/4）。RP 向け crate（`fandhe-auth-client`）を根にした bans の error（全 code）が 1 件以上なら違反（規則 RB。`DPOL-21`・TASK-370 6/8）。 |
| `deny.toml` の例外（`r-efi` の LGPL・`libfuzzer-sys` の NCSA）の前提 | `make license-exceptions` | 自己試験が通り、`cargo metadata --locked --all-features` と `Cargo.lock` で `r-efi` が crates.io 由来・6.0.0・`MIT OR Apache-2.0 OR LGPL-2.1-or-later` の 3 項の OR で、`libfuzzer-sys` が crates.io 由来・0.4.13・`(MIT OR Apache-2.0) AND NCSA` で `crates/trial-deps/fuzz` の外に無く、`deny.toml` の例外がこの 2 件だけで、`[licenses]` の節が想定の形・`allow` が既知の項目だけ（終了コード 0。1 = 違反か自己試験の失敗、2 = 検査不能）。`make lint` の末尾からも呼ぶ。`cargo deny` 単独の実行では例外がそのまま効く。発見的な検査で、人のレビュー（TASK-83）の代わりにならない（DPOL-22・DPOL-24・TASK-673 3/6。名前は暫定）。追跡された `Cargo.toml` が検査する workspace の外にあれば違反（#7500）。`make audit-run` からも呼ぶ |
| `deny.toml` の設定の値 | `make deny-settings` | 自己試験が通り、licenses の `allow`・`exceptions` を除く設定が認めた値のままで、`ignore` が空、`skip`・`skip-tree` と未知のキーが無い（終了コード 0。1 = 違反か自己試験の失敗、2 = 検査不能）。`make lint`・`make audit-run` からも呼ぶ。人のレビュー（TASK-83）の代わりにならない（DPOL-20・#7500。名前は暫定） |
| 暗号の基本処理の自作 | `make crypto-scan` | `crates/` の本番メンバーで C1〜C5 が 0 件（終了コード 0）。発見的な走査で、人のレビュー（TASK-83）の代わりにならない。`make check` にも入る（LIB-21・DPOL-4・DPOL-47・TASK-715。名前は暫定） |
| `ci.yml` のジョブの追加・`ci-complete` の変更 | `make ci-needs` | `ci-complete` の本文と `check` の `outputs:`・`id: changes` のステップが script の正規形と一致し（不一致は 2）、`needs` が全ジョブと一致し、skipped の許容の対が保たれている（終了コード 0）。`ci-complete` の本文・`check` の `outputs:`・`id: changes` のステップを変えるときは同じ PR で `scripts/check-ci-complete.sh` の正規形も直す。`ci.yml` にステップ単位の `continue-on-error`・`shell`・`defaults`・ジョブ単位・最上位の `defaults` が入ると 2、ステップの `if:` は script の許可リスト（`allow_if`）に無ければ 2、ステップの `env:` のキー名は許可リスト（`env_ok`）に無ければ 2、ステップ単位の `working-directory` も 2、ジョブ単位の `uses:`、許可リスト（`名前@sha` の完全一致）に無いステップの `uses:`、step のキー名の許可リスト（7 つ）・ジョブ単位のキー名の許可リスト（8 つ）に無いキー、`runs-on:` の（ジョブ ID・値。許可リストに無いジョブ ID は `ubuntu-latest` だけで、値は `^[a-z0-9-]+$` の 1 語。`secret-scan`・`ci-complete`・`pr-title` は単独の `gha-light-public` だけ（`check` は `ubuntu-latest`））と `permissions:` の値の不一致・最上位の `permissions:` が無い形、許可リストに無い（action 名:入力キー）の `with:`、steps の中のタブも 2（#6241）。`pr-title.yml`（`ci.yml` と同じディレクトリ）はファイル全体を script の正規形（`canon_p`）と照合し、不一致・無い・読めない・シンボリックリンクは 2、`ci.yml` がシンボリックリンクの形も 2、`ci.yml`・`pr-title.yml` が正しい UTF-8 でない形も 2（`pr-title.yml` を変えるときは同じ PR で `canon_p` も直す。#6241 の 3 番目）。同じディレクトリの別の workflow ファイル（`*.yml`・`*.yaml`）のジョブの check 名（`name` の値、無ければジョブ ID。大文字小文字・空白の連なりを畳む）が `ci-complete`・`pr-title.yml` の check 名と同じ形（ジョブ ID が `ci-complete` なら `name` の値によらず。`ci.yml` 内の `pr-title.yml` と同名のジョブを含む）と、照合できない形（名前の式・`~`／`null` の `name`・閉じない引用符やフロー形式（深い行を含む）・`strategy`・読めない構造・他のファイルのシンボリックリンク・不正な UTF-8）も 2（#6241 の 4 番目。他のファイルのジョブ単位の `uses:` は 2 にしない）。`make check` にも入る。required の登録との照合は含まない（`docs/records/task-6-required-checks.md`。TASK-6 10/10。名前は暫定） |
| HTML の出力の SafeHtml への限定 | `make html-scan` | `crates/` の本番メンバーで H0〜H11 が 0 件（終了コード 0）。発見的な走査で、人のレビュー（TASK-83）の代わりにならない。`make check` への結線は #5802（UISF-2・UISF-18・TASK-771。名前は暫定） |
| 秘密値の型の実装の数 | `make secret-impl` | S1 がちょうど 1 件（`crates/secret`）・S2 が 0 件（終了コード 0）。発見的な走査で、人のレビュー（TASK-83）の代わりにならず、SECR-31 を確定にしない。`make check` にも入る（TASK-511 8/8。SECR-15・TASK-511。名前は暫定） |
| 試験の後処理の走査 | `make scan-report` | 対照合格（生 1/1・変種 3/3・陰性 2/2）で `exit: 0` の要約の区画が 1 つ（終了コード 0）。発見的な走査で、人のレビュー（TASK-83）の代わりにならず、AAUD-30・AAUD-31 を確定にしない。CI の `build-test` にも入る（TASK-500 5/6。名前は暫定） |
| 契約テストの本体の語・契約 trait の crate の SQL／ロック／誤りコード・DB 契約の trait の形（`crates/db-tests/`・`crates/core/src/`） | `make db-contract` | W1・W2・G1〜G3 が 0 件で検査不能も無い（終了コード 0）。発見的な走査で、人のレビュー（TASK-83）の代わりにならず、AUDB-1・AUDB-3・DPOL-37 を確定にしない。`make check` にも入る（TASK-584 8/8。名前は暫定） |
| 監査の記録が持つ内部 ID の外への出口（`crates/*/src/`） | `make audit-ids` | R1〜R3 が 0 件で検査不能も無い（終了コード 0。1 = 違反か自己試験の失敗、2 = 検査不能）。発見的な走査で、人のレビュー（TASK-83）の代わりにならず、AAUD-42 を確定にしない。`make check` にも入る（TASK-785 4/4。名前は暫定） |
| 試験用の経路・検証を無効にできる入力の経路 | `make test-paths` | 自己試験が通り、本番メンバーの F1〜F5・E1〜E6 が 0 件で、検査不能も無い（終了コード 0。1 = 違反か自己試験の失敗、2 = 検査不能）。`list I4`〜`I7` は一覧で合否に入れない（`list I5` が環境変数の読み取りの一覧）。発見的な走査で、人のレビュー（TASK-83）の代わりにならず、DPOL-28・DPOL-30・DPOL-32 を確定にしない。`make check` にも入る（TASK-676 8/8。名前は暫定） |
| Plugin の引数の範囲 | `make plugin-args` | 自己試験が通り、`crates/` の P1〜P3 が 0 件（終了コード 0。1 = 違反か自己試験の失敗、2 = 検査不能。trait が無い間は 2 で、合格として扱わない）。発見的な走査で、人のレビュー（TASK-83）の代わりにならない。`make check` には入れない（PLG-20・TASK-737 2/6。名前は暫定） |
| cargo-audit が読む設定 | `make audit-cfg`（取得の前）・`make audit-cfg-nofetch`（`--no-fetch` の前） | 承認していない `audit.toml` が無いことの検査。後者は advisory-db の状態も確かめる（DPOL-33・DPOL-34・TASK-679。名前は暫定） |
| advisory DB の取得（`scripts/fetch-advisory-db.sh`） | `make audit-fetch`（通信する） | 取得がちょうど 1 回で、2 つの道具の DB の HEAD が一致し変更 0 件（終了コード 0）。回帰は `make test-hooks` の part 25（通信しない）。DPOL-33 を確定にしない（TASK-679 1/4。名前は暫定） |
| 取得なしの依存の監査の実行（`scripts/run-dependency-audit.sh`） | `make audit-run`（前に `make audit-fetch`） | 10 回の実行（cargo-deny 4 検査 × 2 lockfile と cargo-audit × 2）がどれも合格で終了コード 0、1 は検出あり、2 は検査不能。回帰は `make test-hooks` の part 25。DPOL-33 を確定にしない（TASK-679 2/4。名前は暫定）。2 つの lockfile の結果は参考結果。#7500 から、設定の値・例外の前提の確認も含み、crates.io の index を読めない実行は 2 |
| `lefthook.yml`・`scripts/hooks/` の時間予算 | `time lefthook run pre-commit --all-files` | `.claude/rules/git-hooks.md` の時間予算の確認 |
| 秘密情報の検査規則（`scripts/hooks/secret-scan.sh`） | `make secret-scan` と `make test-hooks` | 追跡ファイル全体で合計 0 件（終了コード 0）。規則の追加は `scripts/hooks/test-hooks-N.sh` の該当する part にも足す。規則を足す・変えるときは、前段が持つ規則の写し（`gate_rule_ids`・`gate_rule_pats`・`gate_nocase_from`）・前段の条件（`gate_prog`）・自己テストの例も一緒に直す |
| `Makefile`・`scripts/*.sh` | `make help` と `scripts/help.sh` の一致 | `.claude/rules/makefile.md` の手順 5 |
| `.github/workflows/` | `actionlint`・PR 上での実際の CI の実行 | `.claude/rules/github-actions.md` |

Cargo の導入後（TASK-3 の雛形で make ターゲット化し、build・test・lint は CI に搭載済み、依存の検査の枠は `deps-audit`〔TASK-6 6/10〕で置き、検査（`make audit-fetch`・`make audit-run`）は TASK-680 2/6 で結線済み。make ターゲットは TASK-679 で足した。名前は暫定）:

- fmt・clippy は `make lint` に入った（上の表）
- `cargo test` は `make test` に入った（上の表）
- `cargo deny check`・`cargo audit`（`--locked` での実行・許可リスト・例外の扱いは `.claude/rules/dependency-policy.md`）

make ターゲットができた後は、上の個別コマンドではなく make ターゲットを正とする（ローカル・CI・hooks で
同じ契約を使う。`.claude/rules/makefile.md`）。DB を使う結合試験・契約テストの実行方法は TASK-5・TASK-6 で決まるまで未定。
