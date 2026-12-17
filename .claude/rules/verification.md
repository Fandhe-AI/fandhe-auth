---
description: >
  完了ゲート規約。コマンドの新規実行の出力・終了コードなどの証拠なしに「完了した」「動作する」と宣言しない。
  この repo の検証コマンド（make check・make test-hooks、Cargo 導入後の fmt・clippy・test・deny）と、
  ゲートの通過は判断材料であって spec の「確定」ではないこと（ACPT-7）を定める。
---

# 完了ゲート規約

コマンドの出力・終了コード等の証拠なしに「完了した」「動作する」と宣言しない。完了の主張は
5 段階のゲートをすべて通過した後にだけ行う。

## 適用対象

実装・修正・生成など副作用を伴う作業をする全ての Agent とスキル（implement-issue・implement-issue-tree・
implement-review・implement-review-pr・create-pr 等）。サブエージェントの報告を受けて報告する main も含む。

## 5 段階の完了ゲート

| # | フェーズ | 内容 |
| --- | --- | --- |
| 1 | **特定** | 主張を証明するコマンドを決める（下の「この repo のコマンド」から選ぶ） |
| 2 | **実行** | そのコマンドを新規に実行する（前回のログ・キャッシュの結果を流用しない） |
| 3 | **読取** | 出力全体・終了コード・失敗数・警告を確認する（一部だけ読まない） |
| 4 | **検証** | 出力が主張を実際に裏付けているかを判断する（失敗 0・警告の扱い等） |
| 5 | **宣言** | 証拠を引用して完了を報告する |

## この repo のコマンド

現時点で存在するもの:

| 変更の対象 | コマンド | 内容 |
| --- | --- | --- |
| 全般（文書・ルール・scripts を含む） | `make check` | editorconfig-checker + shellcheck + 暗号の自作の走査 + 秘密値の型の実装の数の走査 + 監査の記録の内部 ID の走査（CI の `check` ジョブと同一） |
| `scripts/hooks/`・`lefthook.yml` | `make test-hooks` | フックスクリプト自体の回帰テスト（CI の `test-hooks` ジョブと同一） |
| Rust のソース・`Cargo.toml` | `make lint` | `cargo fmt --check`・clippy `-D warnings`・crate 間の依存の向き・vendored の検査・本体の禁止の依存の検査（`lib-deps`。CI の `lint` ジョブと同一。TASK-6・#5164） |
| Rust のソース・crate の構成 | `make build`・`make test` | `cargo build`・`cargo test`（`--workspace --locked`。CI の `build-test` ジョブと同一。TASK-6。名前は暫定） |
| crate 間の依存 | `make crate-deps` | 許可表との照合（`scripts/check-crate-deps.sh`） |
| 本体の crate の依存 | `make lib-deps` | 禁止の crate が 0 件の検査（`scripts/check-lib-deps.sh`。LIB-2・TASK-714。`make lint` の末尾からも呼ぶ〔#5164〕。名前は暫定） |
| `openssl-sys` の `vendored` | `make no-vendored` | `cargo tree -e features` の 0 件の検査と、静的リンクを強いる設定が無いことの検査（`make lint` にも入る。DPOL-13・TASK-667。名前は暫定） |
| 公開 API の差分（本体の 4 crate） | `API_BASELINE_REV=<rev> make api-diff` | 基準の rev を明示する（既定値なし）。0 破壊的変更も未判定の署名の変化も無い / 1 破壊的 / 2 検査不能 / 3 署名の変化を人が確認。道具（cargo-semver-checks・cargo-public-api・nightly）が要る。CI の `api-diff` ジョブは `API_DIFF_SEMVER_ONLY=1` で cargo-semver-checks だけを流す（cargo-public-api の補完と終了コード 3 はローカルのみ）（LIB-8・TASK-717。名前は暫定）。合格は「この範囲で通った」証拠で、LIB-8 を確定にしない |
| 暗号の基本処理の自作 | `make crypto-scan` | `crates/` の本番メンバーで C1〜C5 が 0 件（終了コード 0）。発見的な走査で、人のレビュー（TASK-83）の代わりにならない。`make check` にも入る（LIB-21・DPOL-4・DPOL-47・TASK-715。名前は暫定） |
| `ci.yml` のジョブの追加・`ci-complete` の変更 | `make ci-needs` | `ci-complete` の本文と `check` の `outputs:`・`id: changes` のステップが script の正規形と一致し（不一致は 2）、`needs` が全ジョブと一致し、skipped の許容の対が保たれている（終了コード 0）。`ci-complete` の本文・`check` の `outputs:`・`id: changes` のステップを変えるときは同じ PR で `scripts/check-ci-complete.sh` の正規形も直す。`ci.yml` にステップ単位の `continue-on-error`・`shell`・`defaults`・ジョブ単位・最上位の `defaults` が入ると 2、ステップの `if:` は script の許可リスト（`allow_if`）に無ければ 2、ステップの `env:` のキー名は許可リスト（`env_ok`）に無ければ 2、ステップ単位の `working-directory` も 2、ジョブ単位の `uses:`、許可リスト（`名前@sha` の完全一致）に無いステップの `uses:`、step のキー名の許可リスト（7 つ）・ジョブ単位のキー名の許可リスト（8 つ）に無いキー、`runs-on:` の（ジョブ ID・値。許可リストに無いジョブ ID は `ubuntu-latest` だけで、値は `^[a-z0-9-]+$` の 1 語。`secret-scan`・`ci-complete`・`pr-title` は単独の `gha-light-public` だけ（`check` は `ubuntu-latest`））と `permissions:` の値の不一致・最上位の `permissions:` が無い形、許可リストに無い（action 名:入力キー）の `with:`、steps の中のタブも 2（#6241）。`pr-title.yml`（`ci.yml` と同じディレクトリ）はファイル全体を script の正規形（`canon_p`）と照合し、不一致・無い・読めない・シンボリックリンクは 2、`ci.yml` がシンボリックリンクの形も 2、`ci.yml`・`pr-title.yml` が正しい UTF-8 でない形も 2（`pr-title.yml` を変えるときは同じ PR で `canon_p` も直す。#6241 の 3 番目）。同じディレクトリの別の workflow ファイル（`*.yml`・`*.yaml`）のジョブの check 名（`name` の値、無ければジョブ ID。大文字小文字・空白の連なりを畳む）が `ci-complete`・`pr-title.yml` の check 名と同じ形（ジョブ ID が `ci-complete` なら `name` の値によらず。`ci.yml` 内の `pr-title.yml` と同名のジョブを含む）と、照合できない形（名前の式・`~`／`null` の `name`・閉じない引用符やフロー形式（深い行を含む）・`strategy`・読めない構造・他のファイルのシンボリックリンク・不正な UTF-8）も 2（#6241 の 4 番目。他のファイルのジョブ単位の `uses:` は 2 にしない）。`make check` にも入る。required の登録との照合は含まない（`docs/records/task-6-required-checks.md`。TASK-6 10/10。名前は暫定） |
| HTML の出力の SafeHtml への限定 | `make html-scan` | `crates/` の本番メンバーで H0〜H3 が 0 件（終了コード 0）。発見的な走査で、人のレビュー（TASK-83）の代わりにならない。`make check` への結線は #5802（UISF-2・UISF-18・TASK-771。名前は暫定） |
| 秘密値の型の実装の数 | `make secret-impl` | S1 がちょうど 1 件（`crates/secret`）・S2 が 0 件（終了コード 0）。発見的な走査で、人のレビュー（TASK-83）の代わりにならず、SECR-31 を確定にしない。`make check` にも入る（TASK-511 8/8。SECR-15・TASK-511。名前は暫定） |
| 契約テストの本体の語・DB 契約の trait の形（`crates/db-tests/`・`crates/core/src/db_contract*`） | `make db-contract` | W1・G1〜G3 が 0 件で検査不能も無い（終了コード 0）。発見的な走査で、人のレビュー（TASK-83）の代わりにならず、AUDB-1・AUDB-3 を確定にしない。`make check` にも入る（TASK-584 8/8。名前は暫定） |
| 監査の記録が持つ内部 ID の外への出口（`crates/*/src/`） | `make audit-ids` | R1〜R3 が 0 件で検査不能も無い（終了コード 0。1 = 違反か自己試験の失敗、2 = 検査不能）。発見的な走査で、人のレビュー（TASK-83）の代わりにならず、AAUD-42 を確定にしない。`make check` にも入る（TASK-785 4/4。名前は暫定） |
| Plugin の引数の範囲 | `make plugin-args` | 自己試験が通り、`crates/` の P1〜P3 が 0 件（終了コード 0。1 = 違反か自己試験の失敗、2 = 検査不能。trait が無い間は 2 で、合格として扱わない）。発見的な走査で、人のレビュー（TASK-83）の代わりにならない。`make check` には入れない（PLG-20・TASK-737 2/6。名前は暫定） |
| cargo-audit が読む設定 | `make audit-cfg`（取得の前）・`make audit-cfg-nofetch`（`--no-fetch` の前） | 承認していない `audit.toml` が無いことの検査。後者は advisory-db の状態も確かめる（DPOL-33・DPOL-34・TASK-679。名前は暫定） |
| `lefthook.yml`・`scripts/hooks/` の時間予算 | `time lefthook run pre-commit --all-files` | `./git-hooks.md` の時間予算の確認 |
| 秘密情報の検査規則（`scripts/hooks/secret-scan.sh`） | `make secret-scan` と `make test-hooks` | 追跡ファイル全体で合計 0 件（終了コード 0）。規則の追加は `scripts/hooks/test-hooks-N.sh` の該当する part にも足す |
| `Makefile`・`scripts/*.sh` | `make help` と `scripts/help.sh` の一致 | `./makefile.md` の手順 5 |
| `.github/workflows/` | `actionlint`・PR 上での実際の CI の実行 | `./github-actions.md` |

Cargo の導入後（TASK-3 の雛形で make ターゲット化し、build・test・lint は CI に搭載済み、依存の検査の枠は `deps-audit`〔道具の導入だけ。TASK-6 6/10〕で置き、検査の結線は TASK-680、make ターゲットは TASK-679 の入口と一緒に足す。ターゲット名は未定）:

- fmt・clippy は `make lint` に入った（上の表）
- `cargo test` は `make test` に入った（上の表）
- `cargo deny check`・`cargo audit`（`--locked` での実行・許可リスト・例外の扱いは `./dependency-policy.md`）

make ターゲットができた後は、上の個別コマンドではなく make ターゲットを正とする（ローカル・CI・hooks で
同じ契約を使う。`./makefile.md`）。DB を使う結合試験・契約テストの実行方法は TASK-5・TASK-6 で決まるまで未定。

## ゲートの通過と spec の「確定」

- ゲートの通過は「このコマンドがこの範囲で通った」という証拠であり、spec の振る舞いを「確定」にするものではない
- 「確定」への変更は人が記録する。AI・自動処理が「確定」にした件数は 0 でなければならない（ACPT-7）
- 〔仮想〕〔モック〕の合格で〔実機〕〔人の操作〕の項目を確定扱いしない（ACPT-7）。stub は実物ではない
- AI レビューの合格だけで安全と確定しない（CG-2）。人のセキュリティレビューは TASK-83
- 「標準準拠済み」と書けるのは `ACPT-34` の確定の範囲だけ（根拠は `ACPT-33`・`ACPT-34`）。範囲を広げるのは、新しい適合性テストの結果に基づいて、人が `ACPT-34` と `04-behavior/README.md` の「標準準拠の範囲」を更新した後に限る

## 禁止事項

- 「〜のはず」「たぶん」「おそらく」等の推測語での完了の主張
- 新規に実行していない結果（前回のログ・他 worktree の結果）を根拠にすること
- サブエージェントの報告だけを根拠にした完了の宣言（報告が出力の引用を含む場合を除く）
- 終了コードを確認せずに成功と判断すること
- 試験が存在しないまま「試験が通る」と主張すること
- 失敗を通すために検査・試験の期待を緩めること（AUDB-6。同趣旨の AUDB-69 は移管済み）、フックを迂回すること（`./git-hooks.md`）

## 完了の書き方

```
検証結果: `make check` を実行。editorconfig-checker・shellcheck とも指摘 0 件（終了コード 0）。
```

```
検証結果: `make test-hooks` を実行。`# passed: N, failed: 0`（終了コード 0）。
```

証拠が足りない場合は「未検証」と明記し、実行が必要なコマンドを列挙する。判定は利用者に委ねる。

## 関連ルール

- `./delegation-impl.md` — 実装後の流れ（試験 → 依存監査 → セキュリティ監査 → 完了ゲート）
- `./security.md` — セキュリティ観点の完了条件
- `./conventional-commits.md` — コミット前の確認
