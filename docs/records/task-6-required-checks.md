# TASK-6 必須チェックの集約と実機での確認の記録

`TASK-6`（10/10。Issue #57）の成果物。`ci.yml` の集約ジョブ `ci-complete` が全ジョブを束ねていることの機械の検査と、
実際の PR で全ジョブの結果が見えたことの観察を残す。

この文書は実行したコマンドと出力の事実だけを書く。判定は人が行う（`ACPT-7`）。AI の確認は安全の確定ではない（`CG-2`）。
spec の本文は写さない。ワークフロー（`.github/workflows/`）・ruleset・必須チェックの登録は変えていない。
読み取りは 2026-11-29（AI による。人の判定ではない）。

## 1. 集約の構成

`ci.yml` のジョブ ID と、`ci-complete` の `needs`（集約の位置づけは `D-2026-11-21-18`）。

| ジョブ ID | check 名 | `ci-complete` の `needs` | skipped の許容 |
| --- | --- | --- | --- |
| `check` | `make check (editorconfig-checker + shellcheck)` | 入っている | なし |
| `test-hooks` | `hook script tests (ubuntu-latest)` | 入っている | なし |
| `test-hooks-macos` | `hook script tests (macos-latest)` | 入っている | pull_request・base が main・`check` の outputs の `macos` が `false` のときだけ許容（ジョブ単位の `if:` と対） |
| `test-hooks-bash32` | `hook script tests (macOS bash 3.2)` | 入っている | `test-hooks-macos` と同じ条件のときだけ許容（ジョブ単位の `if:` と対） |
| `build-test` | `make build + make test` | 入っている | なし |
| `lint` | `make lint (rustfmt + clippy + crate-deps)` | 入っている | なし |
| `it-db-ci` | `make it-db-ci (DB integration frame)` | 入っている | なし |
| `secret-scan` | `secret scan (tracked files)` | 入っている | なし |
| `deps-audit` | `deps audit frame (tool install only; checks wired in TASK-680)` | 入っている | なし |
| `pr-title` | `PR title (Conventional Commits)` | 入っている | push のときだけ許容（ジョブ単位の `if:` と対） |

これまで `needs` の網羅は規約で人が見張っていた。`scripts/check-ci-complete.sh`（`make ci-needs`。`make check` からも呼ばれる）で、
`needs` と全ジョブの一致・`if: always()`・skipped の許容と `if:` の対を機械で検査する。回帰テストは `scripts/hooks/test-hooks-15.sh`（part 15）。

- `scripts/check-ci-complete.sh` を実行: `ci-complete needs: 9 jobs, all covered`（終了コード 0。2026-11-29 の読み取り時点）

2026-11-30 の追記: 上の表は同日の `ci.yml` と `scripts/check-ci-complete.sh` の正規形に合わせた（`test-hooks-macos` の行を足し、
`test-hooks` の check 名を ubuntu のみに、2 つの macOS ジョブの skipped の許容を「なし」から上の条件に直した）。
同日の `make ci-needs` の出力は `ci-complete needs: 10 jobs, all covered`（終了コード 0）。上の 9 jobs は 2026-11-29 時点の記録で、書き換えない。

2026-11-30 の追記（main の取り込み後）: `pr-title` のジョブは `pr-title.yml` へ移った（#6237）。`pr-title` は `ci-complete` の `needs` から外れ、
この検査（`scripts/check-ci-complete.sh`）の対象外になった（`pr-title.yml` を対象にするかは未決）。上の表の `pr-title` の行は移る前の記録で、書き換えない。
`ci-complete` の `needs` は 9 jobs になり、skipped の許容は 2 つの macOS ジョブだけになった（`ci-complete needs: 9 jobs, all covered`）。
回帰テストは part 16（`scripts/hooks/test-hooks-16.sh`）に移った（part 15 は #6237 の `pr-base-check`）。上の「10 jobs」「part 15」は取り込み前の記録。

2026-11-30 の追記（#6241）: `scripts/check-ci-complete.sh` に、`check` ジョブの `outputs:` のブロックと `id: changes` のステップ（name・id・env・run）の正規形との照合を足した。
`ci-complete` の skipped の許容は `needs.check.outputs.macos` の値に依るため、定義をリテラルの `"false"` にすると macOS の 2 ジョブの skipped が常に許容されたが、これを一致しなければ 2（検査不能）で止める。
`id: changes` のステップがちょうど 1 つであることも確かめる（行の走査で見える範囲に限る。steps の項目とステップのキーの列は素の `key:` の形だけを認める許可リスト方式で、外れる形〔`-` の後のコメント〔単独のコメント行は通る〕・`-` だけ・引用符付きのキー・フロー形式・別名・`<<` 等〕と、id の値が素のトークンでない形は 2。`outputs`・`steps` の引用符付き・大文字小文字違いのキーも 2。大文字小文字違いの id も数える）。回帰テストは part 16。残る限界: `scripts/ci-changes.sh` の中身は PR の版が走ること、`check` のジョブの他のキー・他のステップは照合しないこと（ジョブ単位の `defaults` は #6241 の 2 番目、ジョブ単位の `env`・`container` と前のステップからの `GITHUB_ENV`・`GITHUB_PATH` は #6247）。上の記録は書き換えない。

2026-11-30 の追記（#6241 の 2 番目）: `scripts/check-ci-complete.sh` が `ci-complete` 以外の全ジョブのステップを読むようにした。
ステップ単位の `continue-on-error`・`shell`・`defaults`、ジョブ単位の `defaults`（最上位の `defaults` は従来から 2）は、値・キーの形（引用符付き・大文字小文字違い・フロー形式・アンカー）によらず 2（検査不能。ジョブ単位の `continue-on-error` と同じ分け方）にする。
ステップの `if:` は、（ジョブ ID・step の name・式）の完全一致の許可リストだけを認める。許可したのは `build-test`・`lint`・`it-db-ci` の cache の保存の 2 step（`Remove target/tmp before cache save`・`Save cargo cache`）の 6 組で、他は 2。
`steps` のキーは素の `steps:` だけを認める（引用符付き・大文字小文字違い・フロー形式・別名は steps ごと走査から隠れるため 2）。`run:` の中の `|| true` は見ない（規約とレビューで持つ）。`pr-title.yml` と別の workflow ファイルの同名ジョブは #6241 の 3・4 番目。回帰テストは part 16。上の記録は書き換えない。

2026-11-30 の追記（#6241 の 2 番目の続き。監査の指摘への対応）: ステップ単位の `env:` のキー名を許可リスト（script の `env_ok`）で照合し、無い名前・`^[A-Z_][A-Z0-9_]*$` に合わない名前・引用符・フロー形式・アンカー・`<<`・重複・値の後に深い行が続く形は 2 にした（`BASH_ENV`・`MAKEFLAGS` で `run:` と `shell:` に触れずに失敗した step を 0 で終わらせる形を防ぐ。名前の拒否リストにしない）。値は照合しない（値の書き換えは `run:` の中身の書き換えと同じ類で、レビュー〔#5985〕が見る）。
ジョブ単位の `uses:`（reusable workflow）は 2。ステップの `uses:` は、許可リスト（script の `uses_ok`）の `名前@40 桁の sha` の完全一致だけを認める（今の `ci.yml` にある `actions/checkout`・`actions/cache/restore`・`actions/cache/save` の 3 組。形だけを見ると、fork に push した commit の sha や許可した action の過去版が通るため）。path 付きの action（どの repo でも）・タグ・ブランチ・短い sha・大文字の sha・別の sha・許可リストに無い名前・`./…`・`docker://…`・引用符付きは 2 にした。運用: sha を上げるときは、同じ PR で `uses_ok` も直す（`ci-complete` の canon と同じ。直さないと 2 で止まる）。
step のキー名は `env`・`id`・`if`・`name`・`run`・`uses`・`with` の 7 つだけ（`step_ok`）。それ以外（`timeout-minutes`・未知のキー）は 2。`run` の中身は見ない（#5985 のレビューが見る）。`id` の中身は `check` の `changes` の canon で固定している。`allow_if` の式が参照する `id`（`cache`）は固定していない（影響は push 時の cache の保存の可否だけ）。
ジョブ単位のキー名は `name`・`needs`・`if`・`runs-on`・`timeout-minutes`・`permissions`・`outputs`（`check` だけ）・`steps` の 8 つだけ（`job_ok`。`services`・`container`・`strategy`・`env`・未知のキーは 2。今の `ci.yml` の `ci-complete` 以外のジョブに、これ以外のキーは 0 件）。`runs-on` の値は（ジョブ ID|値）の完全一致（`runs_ok`。値は `^[a-z0-9-]+$` の 1 語。許可リストに無いジョブ ID は `ubuntu-latest` だけ。`ci-complete` の `needs` は canon で `@NEEDS@` に畳まれて固定されないため、この規則は足したジョブ・ID を変えたジョブにも掛かる）。`permissions` は、最上位が必須で `contents: read` の 1 行、ジョブ単位が `{}` だけ。ジョブ単位の `env`・`container` は `job_ok` で 2、前のステップからの `GITHUB_ENV`・`GITHUB_PATH` は #6247。`needs` の値・`timeout-minutes` の値・`name` の値（`ci-complete` との衝突を除く）は照合しない。版を固定したラベル（`.` を含む。例: `ubuntu-24.04`）へ移すときは、`runs-on` の値の形の検査（`^[a-z0-9-]+$`）も見直す（今は 2 になる）。steps の中のタブも 2。
ステップの `with:` は、（action 名:入力キー）の組の許可リスト（script の `with_ok`。今の `ci.yml` にある組: checkout の `persist-credentials`・`fetch-depth`、cache/restore の `path`・`key`・`restore-keys`、cache/save の `path`・`key`）で照合する。無い組・`uses` の無い `with`・引用符・フロー形式・アンカー・`<<`・重複・値の後の深い行（ブロックスカラーの本文を除く）は 2。値は照合しない（値の書き換えは `run:` の中身の書き換えと同じ類で、レビュー〔#5985〕が見る）。cache の `path` は許可済みで値は見ない。規約が求める checkout の `persist-credentials: false` も値は見ない（限界。値の照合は足していない）。
`if:` を許す step は、name・式に加えて step の中身（署名）も正規形と完全一致で照合する（codex の指摘: name と `if` だけでは、`make test` の step の name を `Save cargo cache` に変えて許可済みの `if` を付け、PR で試験を走らせないまま success にできた）。正規形は今の `ci.yml` の 2 種類だけ。`Remove target/tmp before cache save` は `run: rm -rf target/tmp` だけ、`Save cargo cache` は `uses: actions/cache/save@<sha>` と `with` の `path`（ブロックスカラーの 4 行）・`key` の値まで。`env`・`id`・追加のキー・ブロックスカラーの `run`・値の 1 文字の違いは 2。署名に入らないもの（限界）: 空行・ブロックスカラーの本文の各行の字下げ・行末の空白・コメントだけの行（読み飛ばすか正規化で落とす）。署名と照合の区切りの `;` と `^` が値に入る形は 2。署名に使う `with` の入力キーの列（script の `gflush` の中）は、`with_ok` と一緒に直す。
素の `run`・`uses`・`id` の値の後に、step のキーの列より深い行（継続行）が続く形は 2（YAML は継続行を値に畳むため、`run: rm -rf target/tmp` に `; make test` を継ぎ足しても署名が変わらない形を防ぐ。ブロックスカラーの見出し・空値は除く）。`id` の重複も 2。
ステップ単位の `working-directory:` は 2（ディレクトリの Makefile 等で `run:` に触れずに step を 0 で終わらせられるため）。`env:` の許可リストは `ci-complete` 以外の step の env にある 9 個の名前。限界: `run: |` の本文のタブと、`uses:` の行末のコメントの引用符は、安全側の誤検出で 2 になる。許可した `if:` の式（`allow_if`）は `always()`・`failure()`・`cancelled()` などの状態の関数を含まない。足すときはこれを確かめる。上の記録は書き換えない。

2026-11-30 の追記（#6241 の低 5 件への対応）: `allow_if` の 2 step は署名で中身まで完全一致で照合する。署名と照合の区切りの `;` と `^` が値に入る形は 2 で、経路は 4 つに分かれる。step の素の値（`gsv`。`run`・`name` 等）は `;`・`^` の両方を拒否する。`with` の値（`gwv`）は `;` だけを拒否する。`with` のブロックの本文の行の `^` は、ブロックの読みで 2 になる。`with` の素の値の `^` は、署名の不一致で 2 になる。範囲: 署名の不一致で 2 になる経路が掛かるのは、許可した `if:` を持つ step だけで、ブロック本文の `^` の検査は全 step に掛かる。

## 2. required の登録との照合

`gh api repos/Fandhe-AI/fandhe-auth/rules/branches/main`（GET のみ）で読んだ required status checks は 15 件。

- `ci.yml` 由来の 11 件（`ci-complete` と `hook script tests` 3 件を含む）は、上の表の check 名と一致した
  （`ci-complete` を含む。`ci.yml` の check 名で required に無いもの・required にあって `ci.yml` に無いもの〔`codex / *`・別の App の check を除く〕は 0 件）
- `ci.yml` の外: `codex / preflight`・`codex / review`・`codex / post_feedback`（`ai-review.yml`）と別の App の check 1 件の 4 件
- `workflows` 規則の `trust-root-secret-scan.yml`（`trusted secret scan (tracked files)`）は status checks の一覧には出ず、
  `ci-complete` の外の例外（`.claude/rules/github-actions.md` の「必須チェックと集約ジョブ」の節）
- ruleset の ID・App の数値 ID はここに書かない

## 3. 実機の観察

`gh pr checks 6191`（マージ済みの PR）で、PR 上に次の 16 件が出て、すべて `SUCCESS` だった:
`ci.yml` の 11 チェック（`ci-complete` を含む。`hook script tests` が 3 件）・`codex / preflight`・`codex / review`・`codex / post_feedback`・別の App の check 1 件・`trusted secret scan (tracked files)`。
required の 15 件はこの 16 件に含まれる。

fail-closed の観察: 失敗した `CI` の実行（run 45935592726。`pull_request`）の jobs API の結果は、
`hook script tests (macos-latest)` が `failure`、他の 8 ジョブは `success`、`ci-complete` が `failure` だった。
個別のジョブの失敗に伴って集約が失敗したことが実機で見えている（故意に失敗させた PR は作っていない）。

本 PR 自身の結果は、この文書を書いた後に CI が走るため入れない。PR 本文の Test plan に書く。

## 4. actionlint

`actionlint --version`: `1.7.12`。worktree のルートで `actionlint` を実行し、指摘 0 件・終了コード 0。
`actionlint` は CI のジョブには入っていない。

## 5. 残り（判定しないこと）

- required の登録（`ruleset`）と `ci.yml` の check 名の機械照合は CI に入れていない（`gh` の認証とネットワークが要る）
- `actionlint` を CI のジョブにすることは、ジョブの追加と required の登録を伴うため、利用者の指示を待つ
- `ci.yml` の冒頭コメントへの検査の参照の追記は、ワークフローの編集になるため行っていない
- `trust-root-secret-scan.yml` の固定の状態の確認は、組織の権限が要るため行っていない
- 判定: （空欄。人が記入する）

2026-11-30 の追記（#6241 の 3 番目）: `scripts/check-ci-complete.sh` が、検査する `ci.yml` と同じディレクトリの `pr-title.yml` をファイル全体で正規形（script の `canon_p`）と完全一致で照合するようにした。
`pr-title.yml` は `ci-complete` の `needs` に入らず required の個別の登録だけで効くため、ジョブ単位の `if:`（skipped は required を満たす）・check 名の変更・`continue-on-error`・step の `if:`・検査の step の削除・`run` の本文や action の版の移し替え・ジョブの追加は、不一致として 2（検査不能）で止まる。
正規化は末尾の空白・空行・コメントだけの行（ブロックスカラーの中を除く）を落とすだけで、`pr-title.yml` が無い・読めない・シンボリックリンク・タブを除く制御文字を含む場合も 2。`run: |` の本文の中でも、空行と行末の空白は落ちる。本文に行末の `\` の継続や heredoc を入れるときは、この正規化を見直す。ブロックスカラーの見出しはキーによらずブロックとして読み、ブロックの中の浅い `#` 行（見出しと同じかそれより浅い）の後に見出しより深い行が続く形は 2 にした。ci.yml と同じ検査で、`ci.yml`・`pr-title.yml` が正しい UTF-8 でない場合も 2（`ci.yml` がシンボリックリンクの場合も 2）（`od -An -v -tu1` でバイトを 10 進の数にして、awk が数値として UTF-8 の形を確かめる。od が無い・失敗するときも 2）。理由は、作業ツリーの変換（`.gitattributes` の `working-tree-encoding` 等）があると、blob の UTF-8 の NEL（`C2 85`）が作業ツリーでは単独の `0x85` になりうることである。単独の `0x85` は NEL の走査に当たらず、正規化がコメント行の後ろに隠した行を落とすため、読む中身がずれうる。blob と作業ツリーを比べてはいない（不正な UTF-8 になる形を 2 にするだけで、変換が起きた全部を防ぐものではない）。GitHub が NEL を改行として扱うかは確かめていない。最初は `iconv -f UTF-8 -t UTF-16LE` で見ていたが、CI の macOS のジョブで、正しい UTF-8（日本語のコメントを含む `ci.yml`）を失敗にした（原因は未調査）ため、`iconv` をやめて `od` と `awk` にした。拒否する形は、単独の継続バイト・`C0`・`C1`・切れた列（ファイルの末尾を含む）・overlong・サロゲート・`U+10FFFF` を超えるもの。`ci.yml` の許可リスト方式は使わず、`ci-complete` と同じ全体の照合にした（`pr-title.yml` は 1 ジョブの小さなファイルで、ジョブ・`needs` の集合と結び付かないため）。2026-11-30 の追記（利用者が限界として受け入れた）: PR で `.gitattributes` に `working-tree-encoding` 等を足すと、作業ツリーの読みと blob がずれ得る。不正な UTF-8 の検査では、変換の結果が正しい UTF-8 になる形（例: Latin-1 の指定で、blob の `C3 83 C2 85` が作業ツリーでは `C3 85` になる）は防げない。これは `.gitattributes` の追加が要る、わざとの迂回の類で、レビュー（#5985）に任せる。
`pr-title.yml` を変えるときは同じ変更で `canon_p` も直す。PR の版が走るため、両方を同時に書き換える迂回は防げない（レビューと #5985）。required に `PR title (Conventional Commits)` が登録されているかとの照合は、ネットワークと認証が要るためしない。
上の「`pr-title.yml` を対象にするかは未決」「`pr-title.yml` と別の workflow ファイルの同名ジョブは #6241 の 3・4 番目」は取り込み時点の記録で、書き換えない。別の workflow ファイルの同名ジョブは 4 番目。回帰テストは part 16。

2026-11-30 の追記（#6241 の 4 番目）: `scripts/check-ci-complete.sh` に (f) を足し、required に効く check 名（`ci-complete` と、`pr-title.yml`（`canon_p`）のジョブの `name:` の値）と同じ check 名を、持ち主でないジョブが出す形を 2（検査不能）で止めるようにした。
同名の check run が 2 つあると、required がどちらで判定するか分からず、skipped や常に成功するジョブで required を満たされうる。GitHub の数え方は確かめていないため、予防として入れた。1（違反）でなく 2 にしたのは、`ci-complete` の `name` の同名衝突と同じ分け方（1 は `needs`・skipped の許容の集合の不一致だけ）。
check 名は、ジョブの `name:` の値（引用符を外す）、無ければジョブ ID。比べるときは大文字小文字と空白の連なりを畳む（同じとみなす側に倒す）。対象は、検査する `ci.yml` と同じディレクトリの `*.yml`・`*.yaml`（大文字の拡張子・ドットで始まる名前を含む。`ci.yml` 自身と、全体を照合済みの `pr-title.yml` を除く。サブディレクトリは読まない）と、`ci.yml` の中の別のジョブ（`pr-title.yml` の check 名と同名の形。`ci-complete` と同名の形は従来から 2）。
別のファイルは、シンボリックリンク・読めない・制御文字・正しい UTF-8 でない形も 2。照合できない形も 2: `name` の値の式（`${{`）・空・次の行へ回る・ブロックスカラー・アンカー・別名・フロー形式・`name` の重複、ジョブ単位の `strategy`、jobs が無い・フロー形式・最後の最上位のキーでない・jobs の中の行頭のタブ・素でないジョブ ID・素でないプロパティのキー。
2 にしなかった形: ジョブ単位の `uses:`（reusable workflow。今の `ai-review.yml`・`update-external.yml` にある）。check 名は「呼び出し側 / 呼ばれ側」の形になると読み、守る名前（` / ` を含まない）と一致しえないためで、根拠は §2・§3 の観察（`ai-review.yml` の `codex` ジョブが `codex / preflight` 等の名前で出ていた）だけである。呼び出し側に `name:` がある形での名前の付き方は確かめていない（未確認）。
限界: Unicode の見た目が同じ文字と、空白の連なり以外の空白の違いは畳まない。GitHub が大文字の拡張子・ドットで始まる名前・`.yaml` を読むかは確かめていない（読むものとして照合する）。PR の版のファイルを照合するため、別のファイルと本スクリプトを同時に書き換える迂回は防げない（レビューと #5985）。required の登録との照合はしない。
同じ PR の見直しで、次を締めた（検査と試験の期待は緩めていない）。別のファイルの読み（`other_awk`）が、`ci.yml` の読みより緩く、`name` 以外のキーの値で引用符やフロー形式を閉じずに開き、次の行以降に偽の `name`・ジョブ ID を置いて本物のジョブを隠せたため、`ci.yml` の読みと同じ値の検査（共有部 `yaml_fn`）を全行（プロパティの列より深い行を含む）に掛け、閉じない引用符・閉じないフロー形式・閉じた後に余計な文字が続く形を 2 にした（ブロックスカラーの中身は除く）。
引用符なしの `~` と `null`（大文字小文字を問わない）の `name` は 2（`ci.yml` の中のジョブにも同じ検査を掛けた。今の `ci.yml` は 0 のまま）。ジョブ ID が守る名前なら、`name` の値によらず 2 にした（以前は `name` が別の値なら 0 としていたが、この記述は上で取り下げた）。`SHELLOPTS=noglob` で glob が展開されず全ファイルを飛ばす形に備え、先に `set +f` とし、別のファイルの一覧が `ci.yml` 自身を 1 回も見なかったら 2 にする自己確認も入れた。
`strategy` を 2 にする理由: `name: PR title` に matrix の値 `Conventional Commits` が付くと、check 名が守る名前と完全に一致しうるため（matrix の値で check 名が組み立てられる形は追えない）。
守る名前は 2 つ（`ci-complete` と `PR title (Conventional Commits)`）で、§2 にある `codex / preflight`・`codex / review`・`codex / post_feedback` は入れていない。`ai-review.yml` は PR の版が走るので、名前だけを守っても防げないため。`ci.yml` の他の check 名は `ci-complete` の `needs` で守られている。
workflow を足すときに 2 で止まりうる正当な形（誤検出の側）: ジョブ単位の `strategy`、先頭の `---`、jobs の後の最上位のキー、CRLF・BOM、`name` の値の式（`${{`）・アンカー・フロー形式、`name: ~`・`null`。直すときは、別の名前にする・`ci-needs` の読みを広げる（利用者の判断）のどちらかになる。
今の `.github/workflows/` の 7 ファイルは終了コード 0 のまま。回帰テストは part 16（試験は fixture ごとの専用ディレクトリで流す形に直した。兄弟の fixture が同名ジョブに見えるため）。
同じ変更で、`dirname` が無いときに終了コード 1 でなく 2 で止まるよう直した（`lib.sh` を読む前の DIR の計算より前に確かめる）。UTF-8 の検査は、判定は script の中の `awk` が持ち、`od` は数を出すだけで、PATH に偽の `od` を置く形は範囲外。BSD の `od` の出力の形は PR #6251 の CI（macos-latest・macOS の bash 3.2）で通った。

2026-12-01 の追記（PR #6252 の監査の見直し）: 上の 2026-11-30 の追記（#6241 の 4 番目）の訂正と補足。既存の文は書き換えない。
- 訂正: 同追記の「この記述は上で取り下げた」は、PR #6252 の途中の版（`61f89e2`）にあった記述（ジョブ ID が守る名前でも `name` が別の値なら 0 とする）を指す。マージ後のこの記録には、その記述の文が無い。
- 「2 で止まりうる正当な形（誤検出の側）」の一覧への補足: 閉じていても中に引用符を含むフロー値（`branches: ["main"]`）、値のアンカー・タグ（`env: &e`）、引用符や括弧で始まる継続行のうち、閉じない形（素の値の続きとして YAML では正しいが、引用符・括弧の始まりと読んで 2 にする）と閉じた後に文字が続く形も 2 で止まる（閉じた継続行 `"def"`・`[def]` は、値を照合しない位置〔例: 別のファイル、`ci.yml` のジョブ単位の `needs`・`if`・`timeout-minutes`、最上位の `run-name`・`on`〔`types`・`branches`〕・`concurrency` の下〕の後では 0 になる。値を見ないので通るという意味で、安全の意味ではない。steps の中の `run`・`uses`・`id`・`name`・`if` の値の後〔引用符付きの値の後を含む〕と、`runs-on`・`permissions`・ジョブの `name` の後は 2。2026-12-01 に複製で実測。今の挙動。`scripts/check-ci-complete.sh` の冒頭の一覧と `.claude/rules/makefile.md` にも同じ補足を足した）。
- 補足: ブロックスカラーの中で、見出しのキーの列以下の `#` 行の後に、その列より深い行が続く形は 2（以前は `#` 行の後もブロックの中と読み、深い行が値の検査から外れた）。`pr-title.yml` の正規化（`canon_p`）と向きを揃えた（境の列は違う。`canon_p` は見出しの行の字下げ、こちらはキーの列）。残る限界: キーの列より深く本文の字下げより浅い `#` 行（例: キー 8 桁目・本文 10 桁目・`#` 9 桁目）の後の深い行は値の検査から外れる。PyYAML ではこの形も構文エラーだったが、GitHub のパーサーでは確かめていない。
- 補足: `BASHOPTS=failglob`・`nullglob` と `GLOBIGNORE` が環境にあっても、別のファイルの一覧の展開を変えないよう、`shopt -u failglob nullglob` と `unset GLOBIGNORE` を足した。bash 3.2 には `BASHOPTS` の経路が無い（bash の NEWS では 4.1 で追加）。`BASH_ENV` の経路は残る（`BASH_ENV` で `shopt -s failglob` を入れる形を bash 5.3 で実測。環境を制御される形は範囲外で、冒頭の `shopt -u` は多層防御）。この経路の試験は part 16 の eg1・eg2・eg4。eg1・eg2 は bash 3.2 のジョブ（`test-hooks-bash32`）では直しの有無によらず通り、何も確かめない。eg4 の `GLOBIGNORE` の側を bash 3.2 で確かめられるか（3.2 が環境から `GLOBIGNORE` を取り込むか）は未確認。`BASHOPTS` の経路を確かめるのは bash 4.1 以上で流すジョブで、`ubuntu-latest` の `test-hooks` と、`ci.yml` のコメントでは Homebrew の bash で流す `test-hooks-macos`（試験は実行した bash を `HOOK_BASH` として使う。後者は実機のログでは未確認）。どちらの bash の版も `runs-on` からは言えない。
- 今の `.github/workflows/` は終了コード 0 のまま。回帰テストは part 16。

## 2026-12-01 追記: #6247 の形は検査に入れない

- 利用者の決定: #6247 の形のうち、今の検査で止まらない 2 つ（前の step の `run:` から `GITHUB_ENV`・`GITHUB_PATH` へ書く形と、`run:` で `scripts/ci-changes.sh` を上書きする形）は `scripts/check-ci-complete.sh` に入れない。他の形は前から 2 で止まるため、判定は変えない。追跡: #6247。
- 実測（基点は origin/main `7e269c0`）: `check` ジョブのジョブ単位の `env` は 2、ジョブ単位の `container` は 2、step 単位の `env` の `BASH_ENV` は 2、最上位の `env` の `BASH_ENV` は 2。`GITHUB_ENV` へ書く形は 0、`scripts/ci-changes.sh` を上書きする形は 0。止まらない 2 つは `run:` の中身を見ない限界で、`ci-changes.sh` が PR の版で走るのと同じ類に当たる。
- 扱い: 2026-11-30 の「`run:` の中の `|| true` は入れない。規約とレビュー（#5985）で持つ」と同じ。上の記録は書き換えない。

## 2026-12-02 追記: 組織の ruleset と `trust-root-secret-scan.yml` の廃止

- 利用者の決定（spec の `D-2026-12-02-1`）で、組織の ruleset と `trust-root-secret-scan.yml` を廃止した。上の §2・§3・§5 の `trust-root-secret-scan.yml`（`trusted secret scan (tracked files)`）の記述は、記録時点の文として残し、書き換えない。
- 2026-12-02 に、利用者の承認のもとで main が、組織の ruleset を削除し、この repo の ruleset の required から `trusted secret scan (tracked files)` を外した。削除後の状態の読み返しは main が行った AI の確認で、人の判定ではない。以後の状態は保証しない。マージ結果の走査は `ci.yml` の `secret scan (tracked files)` に移した（#6298）。受け入れた危険は `.claude/rules/github-actions.md` の「秘密情報の検査ジョブ」の節の受容の記録（#6301）。

## 2026-12-28 追記: build-test の保存の前に workspace の生成物を消す

- 利用者の決定（2026-12-28 の一括の答え「推奨で」）で、`build-test` に `Clean workspace build outputs before cache save`（`run: cargo clean --workspace --locked --target-dir target`）を足した。`allow_if` は 7 組、署名の正規形は 3 種類になる（足した組は `build-test` だけ）。回帰テストは part 16。上の記録は書き換えない。
