#!/usr/bin/env bash
# CI の集約ジョブ（ci-complete）の静的検査（TASK-6 10/10・#57。集約の位置づけは D-2026-11-21-18）。読み取りのみで、何も変更しない。
#
# なぜ要るか: ci-complete は必須チェックを 1 件にまとめる集約で、needs に入っていないジョブは
# 失敗しても required に現れないまま PR がマージできてしまう（.claude/rules/github-actions.md）。
# 今までは規約で人が見張っていたため、ここで機械の検査にする。呼び出し元: scripts/check.sh（make check・CI の check ジョブ）・
# make ci-needs（名前は暫定）。回帰テストは scripts/hooks/test-hooks-16.sh。
#
# 構造（許可リスト方式。fail-closed）: 集約の処理（jq の呼び出し・入力・終了コードの扱い）は、指摘の形ごとに拒否を足す方式では
# 同種の迂回（run 全体の制御・変数の再代入・フィルタを実行しない jq のオプション・env の重複等）が尽きないため、
# ci-complete のジョブ全体を下の canon（正規形）と照合し、一致しないものはすべて検査不能（2）にする。
#   - 正規形と比べるのは ci-complete のジョブの本文全体（name・if・permissions・runs-on・timeout-minutes・needs・steps。
#     steps は 1 ステップ・env の 2 つのキーと値・run の本文を含む）。needs の項目だけは任意の ID の並びで、下の (a) で別に照合する。
#   - 正規化は、各行の末尾の空白・共通のインデント（ジョブ ID の行を基準にした相対幅は保つ）・YAML のコメント行（run のブロックスカラーの外だけ）
#     ・空行を除くことだけ。改行や行内の空白は畳まない。run は `run: |` のブロックスカラーだけを認め、その中のコメント行も本文として比べる
#     （jq のコメントは行末の \ で次の行へ続くため）。
#   - ワークフローの最上位のキーは name・run-name・on・permissions・concurrency・env・jobs だけ（defaults は run のシェルを変えるため 2。run-name は表示名だけで、シェルにも判定にも関わらない）。jobs は最後のキー。
#     最上位の env のキーは `*_VERSION`・`*_SHA256` の形だけ（BASH_ENV・PATH 等を足せない）。
#   - ci-complete を変更するときは、同じ変更で本スクリプトの canon も直す（直さないと check が 2 で止まる）。
#
# 検査:
#   (0) ci-complete のジョブの本文が canon と一致する（しなければ 2）
#   (a) ci-complete 以外の全ジョブの集合 == ci-complete の needs の集合（漏れ・余り・重複）
#   (b) skipped の許容の対: canon の判定式に現れるジョブ ID の集合 == ジョブ単位の if を持つジョブの集合
#       （条件付きジョブの許容の書き忘れ＝常に赤、条件の無いジョブの許容＝skipped の素通し、の両方を検出する）
#   (c) check ジョブの `outputs:` のブロックと `id: changes` のステップ（name・id・env・run）が下の正規形（canon_o・canon_s）と一致する
#       （一致しなければ 2）。`id: changes` のステップがちょうど 1 つであることも確かめる（0 個・2 個以上は 2）。
#       steps の項目（`- ` の直後）とステップのキーの列の行は許可リスト方式で読む。認めるのは素の `key:`（`[A-Za-z0-9_-]+:` の後ろが空白か行末）の形だけで、
#       `-` の後のコメント・`-` だけ・引用符付きのキー・フロー形式・別名・アンカー・タグ・複合キー・`<<` 等、行の走査で id が見えない形は 2 にする（単独のコメント行は通る）。
#       id のキー（大文字小文字を区別しない）の値は、同じ行の素のトークンだけを認める（値が次の行・別名・引用符付きは 2。`Changes` 等の別表記の id も数える）。
#       outputs・steps の引用符付き・大文字小文字違いのキーも 2 にする。
#       2026-12-08 から ci-complete の skipped の許容と macOS の 2 ジョブの起動の条件は `needs.check.outputs.macos` を使わない
#       （PR では macOS を起動しない。規約の例外 1）。判定の仕組みは残すため、照合も残す。ci-complete の本文と同じく、これらを変えるときは正規形も同じ変更で直す。
#   (d) ci-complete 以外の全ジョブの steps を読み、ステップ単位の continue-on-error・shell・defaults は値によらず検査不能（2）にする。
#       ジョブ単位の defaults も 2（最上位の defaults は最上位のキーの許可リストで 2）。ステップの `if:` は（ジョブ ID・step の name・式）の組の完全一致の
#       許可リスト（allow_if。今は cache の保存の 2 step と、build-test の保存前の workspace の掃除の 1 step だけ）にあるものだけを認め、他は 2。許可リストの組は 1 回ずつしか使えない。
#       if を許す step は、name・式に加えて step の中身（run・uses・with の入力と値〔path のブロックスカラーの本文を含む〕）も正規形（署名）と完全一致で照合する
#       （Remove は `run: rm -rf target/tmp` だけ、Save は uses と with の path・key だけ、build-test の Clean は `run: cargo clean --workspace --locked --target-dir target` だけ。env・id・追加のキー・ブロックスカラーの run・値の 1 文字の違いは 2。name と if だけを合わせて中身を差し替える形を防ぐ）。
#       steps のキーは素の `steps:`（値なし）だけを認め、引用符付き・大文字小文字違い・フロー形式・別名・コロン前の空白は 2（steps ごと走査から隠れるため）。
#       steps の項目とステップのキーの列は、check と同じく素の `key:` の形だけを認める許可リスト方式（引用符付きのキー・フロー形式・別名・アンカー・`<<` 等は 2）。
#       キーは大文字小文字を区別しない。name・if の値の後の深い行（継続行・ブロックスカラー）と、素の run・uses・id の値の後の継続行は、式や中身を継ぎ足せるため 2。
#       ジョブ単位の `uses:`（reusable workflow）と、ステップの `uses:` のうち許可リスト（uses_ok。今の ci.yml にある `名前@40 桁の sha` の 3 つの完全一致）に無いもの（path 付きの action〔どの repo でも〕・タグ・ブランチ・別の sha・`./…`・`docker://…`・引用符付き等）も 2。
#       sha を上げるときは、同じ PR で uses_ok も直す（canon と同じ）。
#       ジョブ単位のキー名は name・needs・if・runs-on・timeout-minutes・permissions・outputs（check だけ）・steps の 8 つだけ（job_ok。services・container・strategy・env・未知のキーは 2）。
#       runs-on の値は（ジョブ ID|値）の完全一致（runs_ok。許可リストに無いジョブ ID〔足したジョブ・ID を変えたジョブ。needs は canon で固定されないのでここにも掛かる〕は ubuntu-latest だけ。値は ^[a-z0-9-]+$ の 1 語。フロー形式・式・引用符・次の行へ回る値・深い行は 2）。
#       軽量の job（secret-scan と、正規形で固定する ci-complete・pr-title。check は shellcheck が軽量ランナーのメモリ上限で落ちるため ubuntu-latest のまま。Fandhe-AI/actions の docs/runner-policy.md §3、.claude/rules/github-actions.md の例外 3。承認済み 2026-12-10）は単独の gha-light-public だけを認め、ubuntu-latest・self-hosted・配列・他のラベルは 2。許可リストに無いジョブ ID が gha-light-public を使うのも 2。
#       permissions は、最上位が必須で `contents: read` の 1 行との完全一致（無ければ 2）、ジョブ単位が `{}` だけ（ブロック形式・他の値は 2。例外は scheduled-liveness の `{ actions: read, contents: read }` の 1 行と、そのジョブの step の env の GH_TOKEN だけ。#7724）。step のキー名は env・id・if・name・run・uses・with の 7 つだけ（step_ok。それ以外の timeout-minutes・未知のキー等は 2）。
#       ステップの `with:` は（action 名:入力キー）の許可リスト（with_ok。今の ci.yml にある組）で照合し、無い組・`uses` の無い with・env と同じ形の外れたキー・値の後の深い行（ブロックスカラーの本文を除く）は 2。値は照合しない（値の書き換えは `run:` の中身と同じ類で、レビュー〔#5985〕が見る）。
#       ステップ単位の `env:` は、キー名を許可リスト（awk の env_ok。ci-complete 以外の step の env にある名前）で照合し、無い名前・`^[A-Z_][A-Z0-9_]*$` に合わない名前・
#       引用符・フロー形式・アンカー・`<<`・重複・値の後に深い行が続く形は 2（BASH_ENV・MAKEFLAGS 等で run と shell に触れずに失敗を 0 にできるため、名前の拒否リストにしない）。
#       値は照合しない（値の書き換えは `run:` の中身の書き換えと同じ類で、レビュー〔#5985〕が見る）。例外は build-test の step の CARGO_PROFILE_DEV_DEBUG・CARGO_PROFILE_TEST_DEBUG・CARGO_INCREMENTAL で、このジョブに限り、行が awk の bt_env と完全一致するときだけ認める（D-2026-12-30-4 の (3)(a)）。ジョブ単位の `env`・`container`、step 単位の `env` の `BASH_ENV`、最上位の `env` の `BASH_ENV` は今の検査で 2。前のステップの `run:` から `GITHUB_ENV`・`GITHUB_PATH` へ書く形と、`run:` で `scripts/ci-changes.sh` を上書きする形は入れない（2026-12-01 の利用者の決定。#6247。`run:` の中身を見ない限界で、レビュー〔#5985〕が見る）。
#       steps の中のタブも 2（check のジョブと同じ）。ステップ単位の `working-directory:` も 2（ディレクトリの Makefile 等で `run:` に触れずに失敗を 0 にできるため）。
#       違反（1）にはせず検査不能（2）に統一する（ジョブ単位の continue-on-error と同じ。1 は needs・skipped の許容の集合の不一致だけ）。
#   (e) `pr-title.yml`（検査する ci.yml と同じディレクトリのもの。#6241 の 3 番目）のファイル全体が正規形（canon_p）と一致する（しなければ 2）。
#       ci-complete の needs に入らず required の個別の登録だけで効くため、ジョブ単位の if:（skipped は required を満たす）・check 名の変更・
#       continue-on-error・step の if:・shell・検査の step の削除・run の本文の変更・action の版の移し替え・ジョブ・最上位のキーの追加を、ci-complete と同じ完全一致の方式（許可リストでなく全体の照合）で止める。
#       正規化は末尾の空白・空行・コメントだけの行（ブロックスカラーの中を除く）を落とすだけ。`run: |` の本文の中でも、空行と行末の空白は落ちる（比べるのは落とした後の形）。
#       本文に行末の `\` の継続や heredoc を入れるときは、この正規化（空行を落とす・行末の空白を落とす）を見直す（canon の run の注記も同じ）。
#       ブロックスカラーの見出し（`key: |`・`key: >` と `-`・`+`・桁の指示）はキーによらずブロックとして読む。ブロックの中の、見出しと同じかそれより浅い `#` 行の後に
#       見出しより深い行が続く形は、読みのずれとして一致しない印の行を出して 2 にする。pr-title.yml が無い・読めない・シンボリックリンク・タブを除く制御文字を含む・正しい UTF-8 でないときも 2。
#       pr-title.yml を変えるときは、同じ変更で canon_p も直す（直さないと 2 で止まる）。ジョブの追加・check 名の変更は ruleset の変更を伴うため利用者の指示を待つ。
#   (f) 別の workflow ファイルの同名ジョブ（#6241 の 4 番目。GitHub の数え方は確かめていないため予防）。required に効く check 名（`ci-complete` と、canon_p のジョブの `name:` の値）と同じ check 名を、
#       持ち主でないジョブが出す形を検査不能（2）にする。同名の check run が 2 つあると、required がどちらで判定するか分からず、skipped や常に成功するジョブで required を満たされうるため。
#       check 名は、ジョブの `name:` の値（引用符は外す）、無ければジョブ ID。比べるときは大文字小文字と空白の連なりを畳む（同じとみなす側に倒す。GitHub の数え方が未確認のため）。
#       対象: 検査する ci.yml と同じディレクトリの *.yml・*.yaml（大文字の拡張子・ドットで始まる名前を含む。ci.yml 自身と pr-title.yml〔(e) で全体を照合済み〕を除く。サブディレクトリは GitHub が読まないため飛ばす）と、ci.yml の中の別のジョブ
#       （ci-complete と同名の形は上の awk が 2 にし、pr-title.yml の check 名と同名のジョブは (f) が 2 にする）。ほかのファイルには (e) と同じ読み（シンボリックリンク・読めない・制御文字・不正な UTF-8 は 2）を掛ける。
#       1（違反）でなく 2 にするのは、ci-complete の name の同名衝突と同じ分け方（1 は needs・skipped の許容の集合の不一致だけ）。
#       照合が確かにできない形も 2: name の値に `${{`（式で名前が変わる）・空・コメントだけ・次の行へ回る・ブロックスカラー・アンカー・別名・フロー形式・二重引用符内の `\`・引用符の後の余計な文字・name の重複、
#       値が閉じない引用符・フロー形式・閉じた後に余計な文字が続く形（全行。深い行を含む）・name が ~ / null・ジョブ ID が守る名前（name の値によらず）、
#       ジョブ単位の `strategy`（matrix で名前に値が付く。name: PR title に値 Conventional Commits が付くと守る名前と一致しうる）、jobs が無い・フロー形式・最後の最上位のキーでない（jobs の後に列 0 の行）・jobs の中の行頭のタブ・素でないジョブ ID・素でないプロパティのキー・プロパティの列より浅い行。
#   （ci-complete のジョブ単位の if: always() と、集約の jq が success 以外を拒否することは canon に含まれるため (0) で保たれる）
# required の登録（ruleset）との照合はネットワークと認証が要るためしない（記録: docs/records/task-6-required-checks.md）。
#
# 終了コード: 0 = 一致、1 = 違反、2 = 使い方の誤り・読めない・必要なコマンドが無い・構造を解釈できない（解釈できないものは合格にしない）。
# 発見的な行の走査で、YAML の完全な解釈ではない。解釈できない形は 2 で止まるが、すべてではない。
# 見ない形（0 で通りうる）: 別名（*）、フロー形式の中のアンカー、キーの位置のアンカー（`&k key:`）。
# 2 にする形: 値の位置とジョブのプロパティの位置にあるアンカー・タグ・`<<`、複数行のフロー形式（下の引用符・フロー形式の段）。
# 引用符・フロー形式の値: 値が `"`・`\047`・`[`・`{` で始まる行は、同じ行で閉じなければ 2 にする（最上位・jobs の中の両方。ブロックの中身を除く）。
# 閉じ方は二重引用符の \ と単一引用符の 2 連続のエスケープを見て、閉じた後に # 以外が続く形も 2 にする。フロー形式は括弧の対応で見て、
# 中に引用符・空白の後の # があれば 2（安全側）。複数行の文字列だと、継続行が偽のジョブ ID・キー・コメント（`#"` は閉じ引用符）に見えて
# awk と YAML の読みがずれるため。値のアンカー（&）・タグ（!）・複合キー（?）・解釈できないブロックスカラーの見出しも 2 にする。
# ブロックスカラー（`|`・`>` の見出し。`|2`・`>-`・見出しの後のコメントを含む）の中身は、キーの列より深い行として追跡して本検査から外す
# （ブロックの終わりはキーの列以下に戻った行）。中身の行をキーとして読む規則は、中身より浅いインデントの行にしか当たらない。
# 列の項目の見出し（`- |`・`- >`）は追跡しない。その中身の行も本検査にかかるため、2 に倒れることがある（安全側の誤検出）。
# ジョブ ID と ci-complete の needs の重複は大文字小文字を区別しない。
# jobs は最後の最上位のキーに限り、jobs の後の列 0 の行（コメント以外）は 2 にする（jobs の中で開いた複数行のスカラー・フロー形式を
# 列 0 の継続行で閉じると、後ろのジョブが本スクリプトから隠れるため）。
# 改行の読みのずれ: awk は LF だけで行を分けるが、YAML は CR も改行と読み、libyaml 系は NEL・LS・PS（U+0085・U+2028・U+2029）も改行と読む。
# コメントの中にこれらを入れると、本スクリプトの読みと YAML の読みが食い違う（ci-complete へ `continue-on-error: true` を差し込める）。
# このため awk の前にファイル全体をバイト単位（LC_ALL=C）で走査し、LF と TAB 以外の C0 制御文字（CR・NUL を含む）・DEL・BOM・NEL・LS・PS が
# 1 つでもあれば検査不能（2）にする。
# 作業ツリーのバイトと GitHub が読む中身のずれ: 作業ツリーの変換（.gitattributes の working-tree-encoding 等）があると、blob の UTF-8 の NEL（C2 85）が、作業ツリーでは
# 単独の 0x85 になりうる。単独の 0x85 は上のバイト列の走査に当たらず、正規化がコメント行の後ろに隠した行を落とすため、ファイル全体が正しい UTF-8 でなければ 2 にする
# （od -An -v -tu1 でバイトを 10 進の数にして、awk が数値として UTF-8 の形を確かめる。od が無い・失敗するときも 2。iconv は使わない:
# macOS の iconv が正しい UTF-8 の ci.yml を失敗にしたため、CI の macOS のジョブで落ちた。awk は文字・バイトの正規表現を使わず、ロケールと awk の実装の差を避ける）。
# 拒否する形: 単独の継続バイト（80-BF）・C0・C1・先行バイトの後の継続バイトの不足（ファイルの末尾で切れた列を含む）・overlong（E0 の後の 80-9F・F0 の後の 80-8F）・
# サロゲート（ED の後の A0-BF）・U+10FFFF を超えるもの（F4 の後の 90-BF・F5-FF）。GitHub が NEL を改行として扱うかは確かめていない。blob と作業ツリーを比べてはいない
# （検査する中身が正しい UTF-8 でない形を 2 にするだけで、変換が起きた全部を防ぐものではない）。ci.yml と pr-title.yml の両方にかける。
# 限界（ci-complete 以外のジョブの name）: name がリテラルで ci-complete（引用符付き・大文字小文字違いを含む）のジョブは 2 にする
# （同名の check run で required を迂回されないため）。解けない形（二重引用符内の \・ブロックスカラー・空値・アンカー・タグ・別名）も 2 にする。
# 値が空・コメントだけ・式（${{ }}。matrix で作った名前を含む）を含む name と、name の行の後に深いインデントの継続行が続く形も 2 にする。
# ジョブ ID・プロパティのキーの大文字小文字違い（`CI-Complete:`・`Name:`）も ci-complete と取り違えない形として扱う（ID は 2、キーは小文字にして name と見る）。
# ジョブ単位の continue-on-error（値・式を問わない）は、ci-complete 以外のジョブでも 2 にする（失敗が required に現れなくなるため）。
# 見逃す形: `run:` の中の `|| true` 等（行の走査では誤検出と見逃しが避けられないため、規約とレビューで持つ）。別の workflow ファイルの同名ジョブは下の (f) で見る（見逃す形は (f) の限界）。
# 残る限界（check の `outputs.macos`）: `outputs:` のブロックと `id: changes` のステップは正規形と照合する（下の (c)）が、
# `scripts/ci-changes.sh` そのものは PR の版が走る（PR で中身を書き換えると出力を変えられる。2026-12-08 から出力は起動の条件・skipped の許容に使っていない）。
# check のジョブの他のキー・他のステップ（checkout 等）の中身は照合しない（continue-on-error・shell・defaults・working-directory・if の有無、env のキー名、uses の許可リスト、with の（action 名:入力キー）、step のキー名の許可リスト、タブは上の (d) で見る）。
# ブロックスカラーの中で、見出しのキーの列以下の `#` 行の後に、その列より深い行が続く形は 2（ブロックは `#` 行で閉じるが、YAML では構文エラーの読み。canon_p の shallow-comment と向きは同じだが、境の列は違う（canon_p は見出しの行の字下げ、こちらはキーの列）。値の検査から外れる行を作らない）。
# 残る限界: キーの列より深く、本文の字下げより浅い `#` 行（例: キー 8 桁目・本文 10 桁目・`#` 9 桁目）はブロックの中の行と読むため、その後の深い行は値の検査から外れる。PyYAML ではこの形も構文エラーだったが、GitHub のパーサーでは確かめていない。
# 署名に入らないもの: 空行・ブロックスカラーの本文の各行の字下げ・行末の空白・コメントだけの行（正規化で落とすか、読み飛ばす）。署名に使う with の入力キーの列（gflush の wk2）は、with_ok と一緒に直す。
# 見ない中身: `run` の中身は、allow_if の 3 種類の step（Remove・Save・build-test の Clean。署名で完全一致）を除いて見ない（#5985 のレビューが見る）。`id` の中身は、check の `changes` の canon で固定している。allow_if の式が参照する `id`（`cache`）は固定していない（影響は push 時の cache の保存の可否だけ）。
# `with` の値と、checkout の `persist-credentials: false`（規約が求める値）も照合しない（キー名と組だけを見る。値の書き換えは run の中身と同じ類）。
# 版を固定したラベル（`.` を含む。例: ubuntu-24.04）へ移すときは、runs-on の値の形の検査（^[a-z0-9-]+$）も見直す（今は 2 になる）。
# 安全側の誤検出（steps の読みは 2 に倒れる）: (a) `run: |` の本文にタブがあっても 2 になる（steps の中のタブはブロックスカラーの中身も区別しない）。
# (b) `uses:` の行末のコメントに引用符があると、行末のコメントを落とさないため値が形に合わず 2 になる。
# ジョブ単位の `env`・`container`、`BASH_ENV`（step 単位・最上位）は 2 にする。前のステップの `run:` から `GITHUB_ENV`・`GITHUB_PATH` へ書く形と `scripts/ci-changes.sh` の上書きは入れない（2026-12-01 の利用者の決定。#6247。`run:` の中身を見ない限界で、レビュー〔#5985〕が見る）。
# ジョブ ID のインデント幅は jobs 直下の最初の行で決め、プロパティの幅はジョブごとの最初のプロパティで決める。
# 作業ツリーの変換の限界（ci.yml・pr-title.yml 共通）: PR で `.gitattributes` に `working-tree-encoding` 等を足すと、作業ツリーの読みと blob がずれ得る。不正な UTF-8 の検査では、変換の結果が正しい UTF-8 になる形（例: Latin-1 の指定で、blob の `C3 83 C2 85` が作業ツリーでは `C3 85` になる）は防げない。
# これは `.gitattributes` の追加が要る、わざとの迂回の類で、レビュー（#5985）に任せる。GitHub が NEL を改行と読むかは確かめていない。2026-11-30 に利用者が限界として受け入れた。
# (f) の限界（別の workflow ファイルの同名ジョブ）: ジョブ単位の `uses:`（reusable workflow）は 2 にしない（今の ai-review.yml・update-external.yml にある）。check 名は「呼び出し側 / 呼ばれ側」の形になると読み、
# 守る名前（` / ` を含まない）と一致しえないためで、この形は確かめていない（根拠は記録の観察だけ）。呼び出し側の name は他のジョブと同じ規則で照合し、呼ばれ側の workflow のジョブ名は追わない。
# ジョブ ID が守る名前（ci-complete）なら、name が別の値でも 2 にする（name の値によらず。GitHub の数え方が未確認のため安全側。ci.yml の中のジョブも ID の衝突は 2。上の awk）。
# name が引用符なしの ~ と null（大文字小文字を問わない）の形も 2（check 名がジョブ ID に落ちる読みがありうるため、解けない形として扱う。ci.yml の中のジョブにも同じ検査を掛ける）。
# 守る名前は 2 つ（ci-complete と canon_p の name の値）だけで、記録の §2 の `codex / preflight`・`codex / review`・`codex / post_feedback`（multi 化前の ai-review.yml の check 名。今は `ai-review / ai-review-gate` 等）は入れていない。
# ai-review.yml は PR の版が走るので、名前だけを守っても防げないため。ci.yml の他の check 名は ci-complete の needs で守られている。
# reusable（ジョブ単位の uses:）の check 名が「呼び出し側 / 呼ばれ側」の形になるという読みは、記録の §2・§3 の観察（multi 化前の ai-review.yml の codex ジョブが codex / preflight 等で出ていた。今はジョブ ID `ai-review` が `ai-review / ai-review-gate` 等で出る）だけが根拠で、
# 呼び出し側に name: がある形は未確認。
# strategy を 2 にする理由: name: PR title に matrix の値 Conventional Commits が付くと、check 名が守る名前と完全に一致しうるため（matrix で組み立てる名前は追えない）。
# workflow を足すときに 2 で止まりうる正当な形（誤検出の側）: strategy・先頭の ---・jobs の後の最上位のキー・CRLF・BOM・name の値の式・アンカー・フロー形式・name: ~ / null・
# 閉じていても中に引用符を含むフロー値（branches: ["main"]）・値のアンカー・タグ（env: &e）・引用符や括弧で始まる継続行のうち、閉じない形（素の値の続きとして YAML では正しいが、引用符・括弧の始まりと読んで 2 にする）と閉じた後に文字が続く形（閉じた継続行は、値を照合しない位置〔例: 別のファイル、ci.yml のジョブ単位の needs・if・timeout-minutes、最上位の run-name・on・concurrency の下〕の後では 0 になる。値を見ないので通るという意味で、安全の意味ではない。steps の中の値の後と runs-on・permissions・ジョブの name の後は 2）。
# GitHub が .github/workflows の直下の大文字の拡張子・ドットで始まる名前・.yaml のファイルを読むかは確かめていない（読むものとして安全側に倒して照合する）。
# name の中の Unicode の見た目が同じ文字（全角・ゼロ幅等）と、空白の連なり以外の空白の違いは畳まない（GitHub の数え方が未確認のため、見逃す）。matrix 以外で check 名に値が付く形（reusable の呼ばれ側）も追わない。
# 別のファイルの読みは行の走査（other_awk）で、ci.yml の awk より小さい。値の検査（閉じない引用符・フロー形式・閉じた後の余計な文字）は ci.yml の awk と同じ共有部（yaml_fn）を全行に掛ける
# （深い行も。ブロックスカラーの本文は除く）。ブロックスカラーの本文・プロパティの列より深い行は check 名の読みからは外す（キーに見えても check 名ではない）。
# 照合するのは PR の版のファイルである点は pr-title.yml と同じ（PR で別のファイルと本スクリプトを同時に書き換えれば通る。わざとの迂回はレビューと #5985）。required の登録との照合はしない。
# pr-title.yml の限界: 照合するのは PR の版のファイルで、PR で pr-title.yml と canon_p を同時に書き換えれば通る（わざとの迂回はレビューと #5985）。
# pr-title.yml が呼ぶ scripts/pr-base-check.sh・scripts/hooks/commit-msg-check.sh の中身も PR の版が走り、ここでは見ない。
# ruleset の required に `PR title (Conventional Commits)` が登録されているか・workflow が GitHub 上で有効かは、ネットワークと認証が要るため見ない（docs/records/task-6-required-checks.md）。
# 検査を外す引数・環境変数は無い。引数は試験のための workflow ファイルのパス 1 個だけ（pr-title.yml と (f) が読む別のファイルの場所は、そのファイルと同じディレクトリに固定）。出力へ出す名前は ID の文字集合で検査したものだけ。
# bash 3.2・BSD awk で動く書き方にする（連想配列の bash 版・mapfile を使わない。awk の配列は POSIX の範囲）。
set -euo pipefail
# SHELLOPTS=noglob 等で glob が無効だと、別のファイルの一覧（下の for）が展開されず全ファイルを飛ばして通る。先に有効へ戻し、下で ci.yml 自身を 1 回見たことも確かめる。
set +f
# BASHOPTS=failglob（一致しない glob がエラーで止まる）・nullglob（一致しない glob が消える）・GLOBIGNORE（一致から外す）が環境から入っても、一覧の展開を変えさせない。
shopt -u failglob nullglob 2> /dev/null || true
unset GLOBIGNORE
unset CDPATH
# バイト単位で読む（ロケールによる文字の解釈の違いを無くす）。
export LC_ALL=C
# dirname は lib.sh を読む前の DIR の計算で使うため、require_cmd（lib.sh）の前に自分で確かめる。無いと検査不能（2）にならず終了コード 1 で落ちる。
# 文言は lib.sh の require_cmd と同じ形（試験は "required command not found" を見る）。
if ! command -v dirname > /dev/null 2>&1; then
  echo "error: required command not found on PATH: dirname (run \`make doctor\` for details)" >&2
  exit 2
fi
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./lib.sh
source "${DIR}/lib.sh"

if [ "$#" -gt 1 ]; then
  echo "usage: $(basename "$0") [workflow-file]" >&2
  exit 2
fi
case "${1:-}" in
  -*)
    echo "usage: $(basename "$0") [workflow-file]" >&2
    exit 2
    ;;
esac
# 必要なコマンドが無いのは「検査できない」（2）。違反（1）にしない。
for cmd in awk sort comm uniq grep cut head tr wc od dirname basename; do
  require_cmd "${cmd}" || exit 2
done

wf="${1:-${ROOT_DIR}/.github/workflows/ci.yml}"
# シンボリックリンクは、リンク先が別の中身に差し替わる（検査した中身と GitHub が読む中身がずれる）ため 2（ファイルでない判定より前。pr-title.yml と同じ）。
# -L はパスの最後の要素だけを見る。親ディレクトリのリンクは見ない。
if [ -L "${wf}" ]; then
  echo "error: workflow file is a symbolic link" >&2
  exit 2
fi
if [ ! -f "${wf}" ] || [ ! -r "${wf}" ]; then
  echo "error: workflow file is not readable" >&2
  exit 2
fi
# awk は `name=value` 形の operand を変数の代入と読むため、相対パスには ./ を前置する（`fail=0` という名前のファイルを標準入力と取り違えない）。
case "${wf}" in
  /*) ;;
  *) wf="./${wf}" ;;
esac

# UTF-8 の検査の awk（od -An -v -tu1 の出力を読む。BSD の od は行頭に空白を置き、数の間も複数の空白で、awk の既定の空白区切りで読める。
# この形は PR #6251 の CI〔macos-latest・macOS の bash 3.2〕で通った。判定はこの awk が持ち、od は数を出すだけ。PATH に偽の od を置く形は範囲外）。
# 数値の比較だけで判定する（文字・バイトの正規表現を使わない）。need=あと何個の継続バイトが要るか、lo・hi=次の継続バイトの範囲。
# 不正な形が 1 つでもあれば ng=1 にして、END で OK を出さない（OK を出すのは正しいときだけ。バイトが 1 つも読めない出力は od が何も出さずに終わった形として不正。出力が OK でなければ呼び出し側が 2 にする）。
# shellcheck disable=SC2016 # awk のプログラムを単一引用符に入れる（シェルは展開しない）
utf8_awk='
  function bad() { ng = 1 }
  {
    for (i = 1; i <= NF; i++) {
      if ($i !~ /^[0-9]+$/) { bad(); continue }
      cnt++
      n = $i + 0
      # 冗長な防御（先頭の位置では下の else の bad()、継続の位置では n > hi で落ちる。od が 255 を超える数を出す形は od の故障として明示的に弾く）
      if (n > 255) { bad(); continue }
      if (need > 0) {
        if (n < lo || n > hi) { bad(); need = 0; continue }
        need--; lo = 128; hi = 191
        continue
      }
      if (n < 128) continue
      if (n < 194) { bad(); continue }
      lo = 128; hi = 191
      if (n < 224) need = 1
      else if (n == 224) { need = 2; lo = 160 }
      else if (n == 237) { need = 2; hi = 159 }
      else if (n < 240) need = 2
      else if (n == 240) { need = 3; lo = 144 }
      else if (n == 244) { need = 3; hi = 143 }
      else if (n < 244) need = 3
      else bad()
    }
  }
  END { if (need > 0 || cnt == 0) ng = 1; if (!ng) print "OK" }
'
# 改行の読みのずれの走査（上の「改行の読みのずれ」）。パイプで件数だけを取る（NUL は変数に入れると落ちるため、$(...) に中身を取らない）。
# 終了コードを確かめ、読めない・走査できないものは合格にしない。ci.yml と pr-title.yml の両方にかける。
scan_file() {
  local f="$1" n rc=0
  n="$(tr -d '\11\12\40-\176\200-\377' < "${f}" | wc -c)" || n="x"
  grep -q -F -e $'\302\205' -e $'\342\200\250' -e $'\342\200\251' -e $'\357\273\277' -- "${f}" || rc=$?
  if [ "${rc}" -ne 1 ] || [ "${n//[[:space:]]/}" != "0" ]; then
    echo "error: cannot interpret the workflow file (control character or line separator)" >&2
    exit 2
  fi
  # 正しい UTF-8 でなければ 2。作業ツリーの変換（.gitattributes の working-tree-encoding 等）で、blob の UTF-8 の NEL（C2 85）が単独の 0x85 になると、
  # 上のバイト列の走査に当たらないまま、正規化がコメント行の後ろの行を落とす。od でバイトを 10 進の数にし、awk が数値の範囲で UTF-8 の形を確かめる。
  # od が無い・失敗する（パイプの途中の失敗を含む。pipefail と、awk が最後に出す OK の行の有無の両方で見る）ときも 2。
  local u8
  u8="$(od -An -v -tu1 < "${f}" 2> /dev/null | awk "${utf8_awk}" 2> /dev/null)" || u8="x"
  if [ "${u8}" != "OK" ]; then
    echo "error: cannot interpret the workflow file (invalid UTF-8)" >&2
    exit 2
  fi
}
scan_file "${wf}"

# 値の検査の共有部（ci.yml の awk と other_awk の両方の先頭に付ける。1 か所だけに置き、別のファイルの読みが ci.yml の読みより緩くならないようにする）。
# 引用符・フロー形式を閉じない値、閉じた後に余計な文字が続く値、アンカー・タグ・複合キー・解釈できないブロックスカラーの見出しを bad() で止める。
# 呼び出し側は BEGIN で SENT="\001"・blk=0・blkcol=0・shblk=0 を初期化し、ブロックの外の行ごとに chkline を呼ぶ。
# shellcheck disable=SC2016 # awk のプログラムを単一引用符に入れる（シェルは展開しない）
yaml_fn='
  function trim(s) { sub(/^[ \t]+/, "", s); sub(/[ \t]+$/, "", s); return s }
  function indent(s) { match(s, /^ */); return RLENGTH }
  function bad(msg) { print "E " msg; fail = 1; exit }
  # 引用符・フロー形式の値が同じ行で閉じるかを調べる（閉じなければ SENT。閉じたら閉じた後の残りを返す）。
  # 二重引用符は \ のエスケープ、単一引用符は 2 つ続きのエスケープを見る。フロー形式は括弧の対応で見て、中に引用符・空白の後の # があれば閉じない扱い（安全側）。
  function skipq(v,   c, i, n, ch) {
    c = substr(v, 1, 1); n = length(v)
    for (i = 2; i <= n; i++) {
      ch = substr(v, i, 1)
      if (c == "\"") {
        if (ch == "\\") { i++; continue }
        if (ch == "\"") return substr(v, i + 1)
      } else if (ch == "\047") {
        if (substr(v, i + 1, 1) == "\047") { i++; continue }
        return substr(v, i + 1)
      }
    }
    return SENT
  }
  function skipflow(v,   i, n, ch, d) {
    d = 0; n = length(v)
    for (i = 1; i <= n; i++) {
      ch = substr(v, i, 1)
      if (ch == "\"" || ch == "\047") return SENT
      if (ch == "#" && i > 1 && substr(v, i - 1, 1) ~ /[ \t]/) return SENT
      if (ch == "[" || ch == "{") d++
      else if (ch == "]" || ch == "}") { d--; if (d == 0) return substr(v, i + 1); if (d < 0) return SENT }
    }
    return SENT
  }
  # 値の位置の検査。閉じない引用符・フロー形式、閉じた後に # 以外が続く形、アンカー・タグ、解釈できないブロックスカラーの見出しは検査不能にする
  # （awk の読みと YAML の読みがずれて、引用符の文字列の継続行がジョブ ID・キー・コメントに見える形を作れるため）。
  # ブロックスカラー（| と > の見出し）を開く行は blk を立て、blkcol（キーの列）より深い行は中身として本検査から外す。
  function chkvalue(v, kcol,   r) {
    v = trim(v)
    if (v == "" || v ~ /^#/) return
    if (v ~ /^[&!]/) bad("unsupported anchor or tag")
    if (v ~ /^[|>]/) {
      if (v !~ /^[|>]([-+][1-9]?|[1-9][-+]?)?[ \t]*(#.*)?$/) bad("unsupported block scalar header")
      blk = 1; blkcol = kcol
      return
    }
    if (v ~ /^["\047]/) {
      r = skipq(v)
      if (r == SENT) bad("unclosed quoted scalar")
      if (r !~ /^[ \t]*(#.*)?$/) bad("unsupported text after quoted scalar")
      return
    }
    if (v ~ /^[\[{]/) {
      r = skipflow(v)
      if (r == SENT) bad("unclosed or unsupported flow value")
      if (r !~ /^[ \t]*(#.*)?$/) bad("unsupported text after flow value")
    }
  }
  function chkline(line,   s, col, kcol, n, r) {
    s = line; sub(/^[ \t]+/, "", s); col = indent(line); kcol = col
    while (s ~ /^-([ \t]|$)/) {
      kcol = col
      match(s, /^-[ \t]*/); col += RLENGTH; s = substr(s, RLENGTH + 1)
    }
    if (s == "") return
    if (s ~ /^\?([ \t]|$)/) bad("unsupported complex key")
    if (s ~ /^["\047]/) {
      r = skipq(s)
      if (r == SENT) bad("unclosed quoted scalar")
      if (r ~ /^[ \t]*(#.*)?$/) return
      if (r !~ /^[ \t]*:([ \t]|$)/) bad("unsupported text after quoted scalar")
      sub(/^[ \t]*:/, "", r)
      chkvalue(r, col)
      return
    }
    if (s ~ /^[\[{]/) {
      r = skipflow(s)
      if (r == SENT) bad("unclosed or unsupported flow value")
      if (r !~ /^[ \t]*(#.*)?$/) bad("unsupported text after flow value")
      return
    }
    n = match(s, /:([ \t]|$)/)
    if (n == 0) {
      if (s ~ /^[&!]/) bad("unsupported anchor or tag")
      return
    }
    chkvalue(substr(s, RSTART + RLENGTH), col)
  }
'

# 行の走査。出力は 1 行 1 事実（J=ジョブ・C=条件付きジョブ・N=ci-complete の needs・B=ci-complete の本文の 1 行・O=check の outputs・S=id: changes のステップ・X=その数・M=集約ジョブ無し・E=解釈不能）。
parsed="$(awk "${yaml_fn}"'
  function id_ok(s) { return s ~ /^[A-Za-z0-9_-]+$/ }
  function rtrim(s) { sub(/[ \t]+$/, "", s); return s }
  function spaces(n,    r) { r = ""; while (n-- > 0) r = r " "; return r }
  # ci-complete の本文の 1 行を出す（ジョブ ID の行を基準にした相対のインデントを保つ）。
  function emit(ind, text) { print "B " spaces(ind - ji) text }
  # check ジョブの steps の 1 ステップ分の緩衝を出す。`id: changes` を持つステップだけを S の行にする（数は X の行で数える）。
  function flushstep(   i) {
    if (nbuf > 0 && idc > 0) {
      idtotal += idc; cantotal += canid
      for (i = 1; i <= nbuf; i++) print "S " buf[i]
    }
    nbuf = 0; idc = 0; canid = 0
  }
  # ci-complete 以外の全ジョブの step の `if:` を 1 事実（ジョブ ID・step の name・式。TAB 区切り）として出す（照合はシェル側の許可リスト）。
  # `if` の重複・`name` の無い step の `if` は検査不能。値の文字列は出力に出さず、シェル側もジョブ ID だけを誤り文に出す。
  function gflush() {
    if (gifn > 0) {
      if (gifn > 1) bad("duplicate step-level if")
      if (gnamen != 1 || gname == "" || gif == "") bad("step-level if without a plain name or value")
      # step の中身の署名: キーを固定の順に並べた「キー=値」と、with の入力を固定の順に並べた「w.キー=値」（値はブロックスカラーの本文を含む）。
      # 許可リストはこの署名まで完全一致で照合する（name と if だけを許可済みの組に合わせて中身を差し替える形を 2 にするため）。
      sg = ""
      # 署名の区切りの `;` と、本文の行の区切りの `^` が値に入る形は、別の署名と衝突しうるため 2（許可リストの値には含まれない）。
      for (sk2 in gsv) if (index(gsv[sk2], ";") > 0 || index(gsv[sk2], "^") > 0) bad("unsupported step value with a separator")
      for (sk2 in gwv) if (index(gwv[sk2], ";") > 0) bad("unsupported step value with a separator")
      kn = split("name if run uses with env id", ka, " ")
      for (ki = 1; ki <= kn; ki++) if (ka[ki] in gsv) sg = sg ka[ki] "=" gsv[ka[ki]] ";"
      wn2 = split("path key restore-keys fetch-depth persist-credentials", wk2, " ")
      for (wi2 = 1; wi2 <= wn2; wi2++) if (wk2[wi2] in gwv) sg = sg "w." wk2[wi2] "=" gwv[wk2[wi2]] ";"
      print "F " cur "\t" gname "\t" gif "\t" sg
    }
    split("", gsv); split("", gwv); gwlast = ""
    if (gwkeys != "") {
      wn = split(gwkeys, wa, " ")
      for (wi = 1; wi <= wn; wi++) if (wa[wi] != "" && index(with_ok, " " guses ":" wa[wi] " ") == 0) bad("step with input is not in the accepted list")
    }
    gname = ""; gnamen = 0; gif = ""; gifn = 0; gpend = 0; guses = ""; gusen = 0; gwkeys = ""; gwithn = 0
  }
  BEGIN {
    # ステップ単位の env: のキー名の許可リスト（ci-complete 以外の step の env にある名前。ジョブを問わず同じ集合。値は照合しない）。
    # 足すときは、失敗した step を 0 で終わらせる名前（BASH_ENV・MAKEFLAGS・PATH 等）でないことを確かめる。
    env_ok = " EVENT_NAME BASE_REF PR_HEAD_SHA WORKSPACE SERVER_URL REPOSITORY TRUSTED_REF HEAD_SHA GIT_TERMINAL_PROMPT "
    # build-test の step だけに認める env:（キー → 認める行の全体。値も固定する。D-2026-12-30-4 の (3)(a)）。env_ok には足さない。
    bt_env["CARGO_PROFILE_DEV_DEBUG"] = "CARGO_PROFILE_DEV_DEBUG: line-tables-only"
    bt_env["CARGO_PROFILE_TEST_DEBUG"] = "CARGO_PROFILE_TEST_DEBUG: line-tables-only"
    bt_env["CARGO_INCREMENTAL"] = "CARGO_INCREMENTAL: \"0\""
    # ステップ単位の uses: の許可リスト（今の ci.yml の step にある `名前@40 桁の sha` の 3 つの完全一致。形だけでは、fork に push した commit の sha
    # や許可した action の過去版が通るため）。sha を上げるときは、同じ PR でこの許可リストも直す（canon と同じ。直さないと 2 で止まる）。
    # with: の（action 名:入力キー）の許可リスト（今の ci.yml にある組。値は照合しない。cache の path は許可済みで値は見ない。checkout の
    # persist-credentials も値は見ない）。足すときは、検査・取得の対象を変える入力（ref・repository・token 等）でないことを確かめる。
    # step のキー名の許可リスト（今の ci.yml にある 7 つ。これ以外のキーは 2）。
    uses_ok = " actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 "
    step_ok = " env id if name run uses with "
    # ジョブ単位のキー名と runs-on の許可リスト（今の ci.yml の ci-complete 以外のジョブ。runs_known のジョブ ID は値を完全一致で固定する）。
    job_ok = " name needs if runs-on timeout-minutes permissions outputs steps "
    # ci.yml の軽量の job は secret-scan だけが gha-light-public（org の軽量ランナーの public 用。単独のラベル）。check は shellcheck が軽量ランナーのメモリ上限で落ちるため ubuntu-latest。
    # ci-complete は canon で、pr-title.yml の pr-title は canon_p で固定する（ci.yml の許可リストには入れない。ci.yml に pr-title の ID の job を足しても gha-light-public は通らない）。
    runs_known = " check| test-hooks| test-hooks-macos| test-hooks-bash32| build-test| lint| secret-scan| it-db-ci| deps-audit| "
    runs_ok = " check|ubuntu-latest test-hooks|ubuntu-latest test-hooks-macos|macos-latest test-hooks-bash32|macos-latest build-test|ubuntu-latest lint|ubuntu-latest secret-scan|gha-light-public it-db-ci|ubuntu-latest deps-audit|ubuntu-latest "
    topperm = 0
    with_ok = " actions/checkout:persist-credentials actions/checkout:fetch-depth actions/cache/restore:path actions/cache/restore:key actions/cache/restore:restore-keys actions/cache/save:path actions/cache/save:key "
    genv = 0; genvind = 0; genvseen = ""
    gwith = 0; gwind = 0; gwseen = ""; gwblk = 0; gwkeys = ""; gwithn = 0; guses = ""; gusen = 0; gwlast = ""
    gin = 0; gsind = 0; gkcol = 0; gname = ""; gnamen = 0; gif = ""; gifn = 0; gpend = 0
    SENT = "\001"; blk = 0; blkcol = 0; shblk = 0
    shallow = 0; injobs = 0; seen_jobs = 0; ji = 0; pi = 0; cur = ""; incc = 0; inneeds = 0; inrun = 0; rind = 0; ncount = 0
    inout = 0; instep = 0; sind = 0; kcol = 0; nbuf = 0; idc = 0; canid = 0; idtotal = 0; cantotal = 0
    top_ok = " name run-name on permissions concurrency env jobs "
  }
  /^[ \t]*$/ { next }
  # コメント行。ci-complete の run のブロックスカラーの中では本文（jq のコメントは行末の \ で次の行へ続くため落とさない）。
  /^[ \t]*#/ {
    if (blk && indent($0) <= blkcol) { blk = 0; shblk = 1 }
    if (incc && inrun && indent($0) > rind) {
      if ($0 ~ /\t/) bad("tab in ci-complete")
      t = $0; sub(/^ +/, "", t); emit(indent($0), rtrim(t))
    } else if (incc && inrun) shallow = 1
    next
  }
  # 値の検査（全行。ブロックスカラーの中身は本検査から外し、ブロックの終わりはキーの列以下に戻った行で判定する）。
  # 中身の行も以降の規則を通る（キーとして読む規則は、中身より浅いインデントの行にしか当たらない）。
  {
    if (blk && indent($0) <= blkcol) blk = 0
    # ci-complete の run の中の浅い # 行は、下の既存の規則（comment line inside the run block scalar）が先に 2 にする。
    if (shblk && !shallow && indent($0) > blkcol) bad("line deeper than the block key after a shallow comment")
    shblk = 0
    if (!blk) chkline($0)
  }
  # 最上位のキー。許可したキーだけ（defaults 等は run のシェルを変える）。重複・解釈できない行は検査不能。
  # jobs の後に列 0 の行（コメント以外）が来る形は検査不能にする。jobs の中で開いた複数行のスカラー・フロー形式を列 0 の継続行で閉じると、
  # 本スクリプトはそれを最上位のキーと読んで jobs の読みを止めるが、YAML は後ろのジョブを jobs に残すため（隠れたジョブ）。jobs は最後の最上位のキーに限る。
  /^[^ \t]/ {
    if (seen_jobs) bad("top-level line after jobs")
    if (!match($0, /^[A-Za-z0-9_-]+:/)) bad("unsupported top-level line")
    key = substr($0, 1, RLENGTH - 1); rest = substr($0, RLENGTH + 1)
    if (index(top_ok, " " key " ") == 0) bad("unsupported top-level key")
    if (key in topseen) bad("duplicate top-level key")
    topseen[key] = 1
    if ((key == "jobs" || key == "env" || key == "permissions") && rest !~ /^[ \t]*(#.*)?$/) bad("unsupported top-level value")
    top = key; injobs = (key == "jobs"); cur = ""; incc = 0; inrun = 0; shallow = 0; inneeds = 0; name_pending = 0; vpend = 0
    if (key == "jobs") { seen_jobs = 1; ji = 0 }
    next
  }
  # 最上位の env: キーは *_VERSION・*_SHA256 の形だけ（BASH_ENV・PATH 等で ci-complete の run を変えられないようにする）。
  injobs == 0 {
    # 最上位の permissions: は今の値（`contents: read` の 1 行）との完全一致だけを認める（`write-all`・`checks: write` 等を足せない）。
    if (top == "permissions") {
      if ($0 !~ /^[ ]+contents:[ ]+read[ ]*$/) bad("unsupported top-level permissions entry")
      topperm++
      if (topperm > 1) bad("unsupported top-level permissions entry")
    }
    if (top == "env" && $0 !~ /^[ \t]+[A-Z][A-Z0-9_]*_(VERSION|SHA256):[ \t]+"[A-Za-z0-9._-]*"[ \t]*$/) bad("unsupported top-level env entry")
    next
  }
  # jobs 配下のタブは、ジョブを数え漏らすため検査不能にする。
  /^\t/ || /^ *\t/ { bad("unsupported job key line") }
  {
    ind = indent($0); t = trim($0)
    if (ji == 0) ji = ind
    if (ind < ji) bad("unsupported job key line")
    if (ind == ji) {
      # ジョブ ID の行（インデント幅は jobs 直下の最初の行で決める）。引用符付き・アンカー付き等は検査不能にする。
      if (t !~ /^[A-Za-z0-9_-]+:[ \t]*(#.*)?$/) bad("unsupported job key line")
      if (cur == "check") { flushstep(); inout = 0; instep = 0 }
      gflush(); gin = 0; gsind = 0; gkcol = 0; genv = 0; genvind = 0; genvseen = ""; gwith = 0; gwind = 0; gwseen = ""; gwblk = 0
      cur = t; sub(/:.*$/, "", cur); pi = 0; inrun = 0; shallow = 0; inneeds = 0; incc = 0; name_pending = 0; vpend = 0
      # 大文字小文字だけが違う ID は、同名の check run に見える形として解けない。
      if (tolower(cur) == "ci-complete" && cur != "ci-complete") bad("job id collides with ci-complete")
      if (tolower(cur) in jobs) bad("duplicate job id")
      jobs[tolower(cur)] = 1; print "J " cur
      if (cur == "ci-complete") { incc = 1; print "B ci-complete:" }
      next
    }
    if (pi == 0) pi = ind
    # name の行の後、次のプロパティまでの継続行（複数行の値・値が次の行へ回る形）は解けない。
    if (!incc && name_pending) {
      if (ind > pi) bad("unsupported job name")
      name_pending = 0
    }
    # runs-on・permissions の値の後に深い行（複数行の値・値が次の行へ回る形）が続く形は解けない。
    if (!incc && vpend) {
      if (ind > pi) bad("unsupported job property value")
      vpend = 0
    }
  }
  # ci-complete の本文を正規化して出す（照合はシェル側。needs の項目だけ N に分ける）。
  incc {
    if ($0 ~ /\t/) bad("tab in ci-complete")
    if (inrun) {
      # run: より浅いコメント行の後に本文が続く形は YAML の構文エラー（本文の後の浅いコメントは正しいので、続きがあるときだけ弾く）。
      if (ind > rind && shallow) bad("comment line inside the run block scalar")
      if (ind > rind) { raw = $0; sub(/^ +/, "", raw); emit(ind, rtrim(raw)); next }
      inrun = 0; shallow = 0
    }
    if (inneeds) {
      if (ind > needs_ind && t ~ /^-[ \t]/) {
        v = t; sub(/^-[ \t]+/, "", v); sub(/[ \t]+#.*$/, "", v); v = trim(v)
        if (!id_ok(v)) bad("bad needs entry")
        if (ncount == 0) { nind = ind; emit(ind, "- @NEEDS@") } else if (ind != nind) bad("bad needs entry")
        ncount++; print "N " v; next
      }
      inneeds = 0
    }
    # 引用符を含まない行だけ、行末のコメントを落とす（引用符を含む行は一致しなければ検査不能になる）。
    if (t !~ /["\047]/) sub(/[ \t]+#.*$/, "", t)
    if (t == "needs:") { inneeds = 1; needs_ind = ind; ncount = 0 }
    if (t == "run: |") { inrun = 1; rind = ind }
    emit(ind, t)
    next
  }
  # check ジョブ: outputs: のブロック（O の行。pi を基準にした相対のインデント）と、`id: changes` を持つステップ（S の行。ステップの `-` の列を基準にした相対のインデント）を
  # 正規化して出す（照合はシェル側）。steps の中の項目はステップごとに緩衝し、`id` のキーはステップのキーの列（`- ` の直後の列）の行だけ数える
  # （ブロックスカラーの中身・入れ子の行を数えない）。解釈できない形は検査不能にする。
  cur == "check" {
    if ($0 ~ /\t/) bad("tab in check job")
    ctext = t
    if (ctext !~ /["\047]/) sub(/[ \t]+#.*$/, "", ctext)
    if (ind == pi && ctext !~ /^-/) {
      flushstep(); inout = 0; instep = 0
      # outputs・steps のキーは、引用符付き・大文字小文字違い・コロン前の空白の形を検査不能にする（別のキーに見えて読みがずれないように）。
      if (match(ctext, /^("[A-Za-z0-9_-]+"|\047[A-Za-z0-9_-]+\047|[A-Za-z0-9_-]+)[ \t]*:/)) {
        ck = substr(ctext, 1, RLENGTH); sub(/[ \t]*:$/, "", ck); gsub(/["\047]/, "", ck)
        if ((tolower(ck) == "outputs" || tolower(ck) == "steps") && ctext !~ /^(outputs|steps):/) bad("unsupported check job key form")
      }
      if (ctext ~ /^outputs:/) { inout = 1; print "O " ctext }
      else if (ctext ~ /^steps:/) {
        if (ctext != "steps:") bad("unsupported check steps")
        instep = 1; sind = 0
      }
    } else if (inout && ind > pi) print "O " spaces(ind - pi) ctext
    else if (instep && ind >= pi) {
      rest = ""; keyline = 0
      if (ctext ~ /^-([ \t]|$)/ && (sind == 0 || ind == sind)) {
        flushstep(); sind = ind
        match(ctext, /^-[ \t]*/); kcol = ind + RLENGTH; rest = substr(ctext, RLENGTH + 1); keyline = 1
      } else {
        if (sind == 0 || ind < sind) bad("unsupported check steps")
        if (ind == kcol) { rest = ctext; keyline = 1 }
        else if (ind < kcol) bad("unsupported check step item")
      }
      # 許可リスト方式: ステップの項目（`- ` の直後）とステップのキーの列の行は、素の `key:`（`[A-Za-z0-9_-]+:` の後ろが空白か行末）の形だけを認める。
      # `-` の後のコメント・`-` だけ・引用符付きのキー・フロー形式・別名・アンカー・タグ・複合キー・`<<` 等は、行の走査では id が見えないため検査不能にする（単独のコメント行は先に読み飛ばされ、通る）。
      # id のキー（大文字小文字を区別しない）の値は、同じ行の素のトークン（`[A-Za-z0-9_-]+`）だけを認める（値が次の行・別名・引用符付きは検査不能）。
      if (keyline) {
        if (rest !~ /^[A-Za-z0-9_-]+:([ \t]|$)/) bad("unsupported check step item")
        sk = rest; sub(/:.*$/, "", sk); sv = trim(substr(rest, length(sk) + 2))
        if (tolower(sk) == "id") {
          if (sv !~ /^[A-Za-z0-9_-]+$/) bad("unsupported check step id")
          if (tolower(sv) == "changes") idc++
          if (sk == "id" && sv == "changes") canid++
        }
      }
      nbuf++; buf[nbuf] = spaces(ind - sind) ctext
    }
  }
  # ci-complete 以外の全ジョブ（check を含む）の steps: ステップ単位の continue-on-error・shell・defaults は値によらず検査不能にし、
  # `if:` は step ごとに（ジョブ ID・name・式）を F の行として出す（照合はシェル側）。steps の項目とステップのキーの列は check ジョブと同じく
  # 素の `key:` の形だけを認める許可リスト方式（引用符付きのキー・フロー形式・別名・アンカー・`<<` 等は検査不能）。キーは大文字小文字を区別しない。
  # name・if・素の run・uses・id の値の後に深い行（複数行の値）が続く形は、式や中身を継ぎ足せるため検査不能にする。
  gin && !(ind == pi && t !~ /^-/) {
    if ($0 ~ /\t/) bad("tab in steps")
    if (ind < pi) bad("unsupported step item")
    stext = t
    if (stext !~ /["\047]/) sub(/[ \t]+#.*$/, "", stext)
    # ステップの env: の中の行。キーは `^[A-Z_][A-Z0-9_]*$` の素のキーで許可リストにある名前だけ（重複・入れ子・値の後の深い行は 2）。
    if (genv && ind > gkcol) {
      if (genvind == 0) genvind = ind
      if (ind != genvind) bad("unsupported step env")
      if (stext !~ /^[A-Z_][A-Z0-9_]*:([ \t]|$)/) bad("unsupported step env")
      ek = stext; sub(/:.*$/, "", ek)
      # GH_TOKEN は scheduled-liveness（読み取りの token で定期の実行の一覧を読む。#7724）の step だけに認める。
      if (cur == "build-test" && (ek in bt_env)) {
        if (stext != bt_env[ek]) bad("step env value is not in the accepted form")
      } else if (index(env_ok, " " ek " ") == 0 && !(ek == "GH_TOKEN" && cur == "scheduled-liveness")) bad("step env name is not in the accepted list")
      if (index(genvseen, " " ek " ") > 0) bad("duplicate step env name")
      genvseen = genvseen " " ek " "
      next
    }
    # ステップの with: の中の行。キーは素の `key:`（`[A-Za-z0-9_-]+`）で、重複・値の後の深い行（ブロックスカラーの本文を除く）は 2。
    # キーの（action 名:入力キー）の組は、step の終わり（gflush）で uses の許可リストと照合する（uses が with の後に来ても足りるように）。値は照合しない。
    if (gwith && ind > gkcol) {
      if (gwind == 0) gwind = ind
      if (ind < gwind) bad("unsupported step with")
      if (ind > gwind) {
        if (!gwblk) bad("unsupported step with")
        if (index($0, "^") > 0) bad("unsupported step with")
        gwv[gwlast] = gwv[gwlast] "^" t
        next
      }
      if (stext !~ /^[A-Za-z0-9_-]+:([ \t]|$)/) bad("unsupported step with")
      wk = stext; sub(/:.*$/, "", wk)
      if (index(gwseen, " " wk " ") > 0) bad("duplicate step with input")
      gwseen = gwseen " " wk " "; gwkeys = gwkeys " " wk
      wv = trim(substr(stext, length(wk) + 2)); gwblk = (wv ~ /^[|>]/) ? 1 : 0
      gwv[wk] = wv; gwlast = wk
      next
    }
    if (gpend && ind > gkcol) bad("continuation line after a plain step value")
    grest = ""; gkey = 0
    if (stext ~ /^-([ \t]|$)/ && (gsind == 0 || ind == gsind)) {
      gflush(); gsind = ind
      match(stext, /^-[ \t]*/); gkcol = ind + RLENGTH; grest = substr(stext, RLENGTH + 1); gkey = 1
    } else {
      if (gsind == 0 || ind < gsind) bad("unsupported step item")
      if (ind == gkcol) { grest = stext; gkey = 1 }
      else if (ind < gkcol) bad("unsupported step item")
    }
    if (gkey) {
      gpend = 0; genv = 0; genvind = 0; genvseen = ""; gwith = 0; gwind = 0; gwseen = ""; gwblk = 0
      if (grest !~ /^[A-Za-z0-9_-]+:([ \t]|$)/) bad("unsupported step item")
      gk = grest; sub(/:.*$/, "", gk); gv = trim(substr(grest, length(gk) + 2)); gk = tolower(gk)
      if (gk == "continue-on-error") bad("step-level continue-on-error")
      if (gk == "shell") bad("step-level shell")
      if (gk == "defaults") bad("step-level defaults")
      # working-directory は、ディレクトリの Makefile 等で run の中身に触れずに step を 0 で終わらせられる（`uses: ./…` と同じ類）ため 2。
      if (gk == "working-directory") bad("step-level working-directory")
      if (index(step_ok, " " gk " ") == 0) bad("unsupported step key")
      # if・uses・with の重複は下の個別の検査で 2 にする（文言を保つ）。他のキー（id を含む）の重複はここで 2。
      if ((gk in gsv) && gk != "if" && gk != "uses" && gk != "with") bad("duplicate step key")
      gsv[gk] = gv
      # 素の run・uses・id の値の後に、キーの列より深い行（継続行）が続く形は 2（YAML は継続行を値に畳むため、署名に入らずに値が変わる）。ブロックスカラーの見出し・空値は除く。
      if ((gk == "run" || gk == "uses" || gk == "id") && gv != "" && gv !~ /^[|>]/) gpend = 1
      if (gk == "env") {
        if (gv != "") bad("unsupported step env")
        genv = 1
      }
      # 他のファイルへ処理を移す uses（ローカルの action `./…`・`docker://…`・引用符付き・別名等）は辿れないため 2。認めるのは下の許可リストの形だけ。
      if (gk == "uses") {
        # 認めるのは、許可リスト（uses_ok）の `名前@sha` の完全一致だけ（path 付きの action・タグ・ブランチ・短い sha・別の sha は 2）。
        gusen++
        if (gusen > 1 || gv !~ /^[a-z0-9\/-]+@[0-9a-f]+$/) bad("unsupported step uses")
        guses = gv; sub(/@.*$/, "", guses)
        if (index(uses_ok, " " gv " ") == 0) bad("unsupported step uses")
      }
      if (gk == "with") {
        if (gv != "") bad("unsupported step with")
        gwithn++
        if (gwithn > 1) bad("duplicate step with")
        gwith = 1
      }
      if (gk == "name") {
        gnamen++; gpend = 1
        gname = (gv ~ /^["\047|>&*!]/) ? "\001" : gv
      }
      if (gk == "if") { gifn++; gpend = 1; gif = (gv ~ /^[|>&*!]/) ? "\001" : gv }
    }
  }
  # ci-complete 以外のジョブ: プロパティのキーを正規化し（引用符付き・コロン前の空白を許す）、解釈できない形は検査不能にする。
  ind == pi && t !~ /^-/ {
    if (match(t, /^("[A-Za-z0-9_-]+"|\047[A-Za-z0-9_-]+\047|[A-Za-z0-9_-]+)[ \t]*:/)) {
      pk = substr(t, 1, RLENGTH); prest = substr(t, RLENGTH + 1); praw = pk
      sub(/[ \t]*:$/, "", pk); gsub(/["\047]/, "", pk)
      t = pk ":" prest
    } else bad("unsupported job property line")
    if (tolower(pk) == "continue-on-error") bad("job-level continue-on-error")
    if (tolower(pk) == "defaults") bad("job-level defaults")
    if (tolower(pk) == "uses") bad("job-level uses")
    # ジョブ単位のキー名の許可リスト（今の ci.yml の ci-complete 以外のジョブが使うキーだけ。outputs は check のジョブだけ）。services・container・strategy・env・
    # 未知のキーは 2（キーは素の形だけ。大文字小文字は区別しない。ci-complete は canon で照合する）。
    lk = tolower(pk)
    if (index(job_ok, " " lk " ") == 0) bad("unsupported job key name")
    if (lk == "outputs" && cur != "check") bad("unsupported job key name")
    vpend = 0
    # runs-on の値は（ジョブ ID|値）の完全一致の許可リスト。許可リストに無いジョブ ID は ubuntu-latest だけを認める。
    if (lk == "runs-on") {
      rv = trim(prest)
      if (rv !~ /["\047]/) { sub(/[ \t]+#.*$/, "", rv); rv = trim(rv) }
      # 値は ^[a-z0-9-]+$ の 1 語だけ（空白を含む値が許可リストの隣の項目にまたがって一致しないように）。
      if (rv !~ /^[a-z0-9-]+$/) bad("unsupported runs-on")
      # 許可リストに無いジョブ ID（足したジョブ・ID を変えたジョブ。needs は canon で固定されないため、ここにも掛かる）が使えるのは ubuntu-latest だけ。
      if (index(runs_known, " " cur "|") > 0) { if (index(runs_ok, " " cur "|" rv " ") == 0) bad("unsupported runs-on") }
      else if (rv != "ubuntu-latest") bad("unsupported runs-on")
      vpend = 1
    }
    # ジョブ単位の permissions は `{}` だけ（今の値。ブロック形式・他の値は 2）。例外は scheduled-liveness の読み取り 2 つで、
    # このジョブ ID と 1 行の形の完全一致だけを認める（checkout の contents と、実行の一覧の actions。#7724）。
    if (lk == "permissions") {
      pv = trim(prest)
      if (pv !~ /["\047]/) { sub(/[ \t]+#.*$/, "", pv); pv = trim(pv) }
      if (pv != "{}" && !(cur == "scheduled-liveness" && pv == "{ actions: read, contents: read }")) bad("unsupported job permissions")
      vpend = 1
    }
    # steps のキーは素の `steps:`（値なし）だけを認める（引用符付き・大文字小文字違い・フロー形式・別名は steps ごと走査から隠れるため検査不能）。
    gflush(); gin = 0; genv = 0; genvind = 0; genvseen = ""; gwith = 0; gwind = 0; gwseen = ""; gwblk = 0
    if (tolower(pk) == "steps") {
      if (praw != "steps:" || prest !~ /^[ \t]*(#.*)?$/) bad("unsupported steps form")
      gin = 1; gsind = 0; gkcol = 0
    }
    if (tolower(pk) == "name") {
      # 他のジョブの name が ci-complete と同名だと、同名の check run で required を迂回できる。解けない形は検査不能にする。
      name_pending = 1
      if (index(prest, "${{") > 0) bad("unsupported job name")
      nv = trim(prest)
      if (nv == "" || nv ~ /^[|>&*!#]/) bad("unsupported job name")
      if (nv ~ /^"/) {
        if (!match(nv, /^"[^"\\]*"/)) bad("unsupported job name")
        nv = substr(nv, 2, RLENGTH - 2)
      } else if (nv ~ /^\047/) {
        if (!match(nv, /^\047[^\047]*\047/)) bad("unsupported job name")
        nv = substr(nv, 2, RLENGTH - 2)
      } else {
        sub(/[ \t]+#.*$/, "", nv)
        # 引用符なしの ~ と null（大文字小文字を問わない）は YAML の null で、check 名がジョブ ID に落ちる読みがありうるため解けない扱い。
        if (trim(nv) == "~" || tolower(trim(nv)) == "null") bad("unsupported job name")
      }
      if (trim(nv) == "") bad("unsupported job name")
      if (tolower(trim(nv)) == "ci-complete") bad("job name collides with ci-complete")
      # check 名（大文字小文字・空白の連なりを畳んだもの）を K の行で出す。pr-title.yml の check 名との照合はシェル側の (f)。
      kn = trim(nv); gsub(/[ \t]+/, " ", kn); print "K " tolower(kn)
    }
    if (tolower(pk) == "if") print "C " cur
  }
  END {
    if (fail) exit
    if (cur == "check") flushstep()
    gflush()
    if (!("permissions" in topseen) || topperm != 1) bad("unsupported top-level permissions entry")
    print "X " (idtotal + 0) " " (cantotal + 0)
    if (!seen_jobs) print "E no jobs section"
    else if (!("ci-complete" in jobs)) print "M"
  }
' "${wf}")" || {
  echo "error: cannot parse the workflow file" >&2
  exit 2
}

# pick <tag>: tag の行の値を重複を残したまま並べ替えて出す（失敗は呼び出し側が 2 にする）。
pick() { printf '%s\n' "${parsed}" | { grep "^$1 " || true; } | cut -c3- | sort; }
# setdiff <comm のオプション> <集合 a> <集合 b>: comm の失敗を 2 にするため、呼び出し側は `x="$(setdiff ...)" || exit 2` で受ける。
setdiff() { comm "$1" <(printf '%s\n' "$2") <(printf '%s\n' "$3"); }
cannot() {
  echo "error: cannot interpret the workflow file ($*)" >&2
  exit 2
}
bad() {
  echo "violation: $*" >&2
  rc=1
}
rc=0

# 有無の判定は case で行う（パイプで grep -q に流すと、書き手が Broken pipe になったとき一致を見落とす。#7537。here-string は一時ファイルに失敗すると見落とす側に倒れるため使わない）。
nl=$'\n'
if case "${nl}${parsed}" in *"${nl}E "*) true ;; *) false ;; esac; then
  cannot "$(printf '%s\n' "${parsed}" | awk '/^E / && !f { f = 1; print substr($0, 3) }')"
fi

if case "${nl}${parsed}${nl}" in *"${nl}M${nl}"*) true ;; *) false ;; esac; then
  bad "ci-complete job is missing"
  exit 1
fi

# canon: ci-complete のジョブの正規形（.github/workflows/ci.yml の ci-complete を (0) の正規化にかけたもの。needs の項目は @NEEDS@ の 1 行）。
# 変更するときは ci.yml と同じ変更で直す。ここに無い形（追加のキー・ステップ・env・run の行・shell の指定・continue-on-error 等）は検査不能（2）。
# 注: ここの run の本文は検査される側の正規形であって、本スクリプトが実行するものではない。
# 注: 行末の `\`・heredoc・複数のコマンドを run に入れるときは、空行を落とす正規化（空行は本文から除かれる）を見直す。
IFS= read -r -d '' canon << 'CANON_EOF' || true
ci-complete:
  name: ci-complete
  if: always()
  permissions: {}
  runs-on: gha-light-public
  timeout-minutes: 5
  needs:
    - @NEEDS@
  steps:
    - name: 全ジョブ結果の検証
      env:
        RESULTS: ${{ toJSON(needs) }}
        EVENT_NAME: ${{ github.event_name }}
      run: |
        echo "${RESULTS}" | jq -e --arg ev "${EVENT_NAME}" '
          to_entries
          | map(select((
              .value.result == "success"
              or ((.key == "test-hooks-macos" or .key == "test-hooks-bash32" or .key == "scheduled-liveness") and .value.result == "skipped"
                  and $ev == "pull_request")
            ) | not))
          | length == 0' > /dev/null
CANON_EOF
canon="${canon%$'\n'}"

got="$(printf '%s\n' "${parsed}" | { grep '^B ' || true; } | cut -c3-)" || exit 2
if [ "${got}" != "${canon}" ]; then
  cannot "ci-complete differs from the accepted form; if intended, change canon in scripts/check-ci-complete.sh in the same change"
fi

# (c) check ジョブの outputs: のブロックと `id: changes` のステップ。canon_o・canon_s は ci.yml の該当部分を (0) と同じ正規化にかけたもの
# （インデントは outputs: が pi、ステップは `-` の列を基準にした相対）。変更するときは ci.yml と同じ変更で直す。
IFS= read -r -d '' canon_o << 'CANON_EOF' || true
outputs:
  macos: ${{ steps.changes.outputs.macos }}
CANON_EOF
canon_o="${canon_o%$'\n'}"
IFS= read -r -d '' canon_s << 'CANON_EOF' || true
- name: Detect hook-related changes
  id: changes
  env:
    EVENT_NAME: ${{ github.event_name }}
    BASE_REF: ${{ github.base_ref }}
    PR_HEAD_SHA: ${{ github.event.pull_request.head.sha }}
  run: scripts/ci-changes.sh >> "${GITHUB_OUTPUT}"
CANON_EOF
canon_s="${canon_s%$'\n'}"

xcount="$(printf '%s\n' "${parsed}" | { grep '^X ' || true; } | cut -c3-)" || exit 2
if [ "${xcount}" != "1 1" ]; then
  cannot "check job must have exactly one step with 'id: changes'"
fi
got_o="$(printf '%s\n' "${parsed}" | { grep '^O ' || true; } | cut -c3-)" || exit 2
if [ "${got_o}" != "${canon_o}" ]; then
  cannot "check job outputs differ from the accepted form; if intended, change canon_o in scripts/check-ci-complete.sh in the same change"
fi
got_s="$(printf '%s\n' "${parsed}" | { grep '^S ' || true; } | cut -c3-)" || exit 2
if [ "${got_s}" != "${canon_s}" ]; then
  cannot "check job changes step differs from the accepted form; if intended, change canon_s in scripts/check-ci-complete.sh in the same change"
fi

# (d) ci-complete 以外の全ジョブの step の `if:` は、（ジョブ ID・step の name・式）の組の完全一致の許可リストだけを認める。
# 許可するのは、cache の保存の 2 step（main への push で、cache が当たらなかったときだけ保存する。#55）と、build-test の保存前に workspace の crate の
# 生成物を消す 1 step（同じ式。利用者の決定。2026-12-28 の一括の答え「推奨で」）だけ。式は ci.yml と同じ文字列。
# 許可リストの各行は 1 回だけ使える（同じ組を 2 回使う形は余りとして 2 になる）。追加は、理由を添えて人が判断する（本スクリプトを直す変更で足す）。
# 注: 許可した式は always()・failure()・cancelled() などの状態の関数を含まない（失敗した step の後でも走る形にならない）。足すときはこれを確かめる。
# 区切りは TAB（awk の出力と同じ）。ステップ単位の continue-on-error・shell・defaults は値によらず awk 側で 2 にしている。
cache_if="github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.cache.outputs.cache-hit != 'true'"
# step の中身も正規形（署名）と完全一致で照合する（awk の gflush の署名と同じ形）。Remove と Clean は run だけ、Save は uses と with（path・key の値まで）だけを持つ。
# run・uses・with のどれかが違う・足されている（env・id・shell・追加の with の入力等）・run がブロックスカラーの形は 2。
cache_path="|^~/.cargo/registry/index/^~/.cargo/registry/cache/^~/.cargo/git/db/^target/"
sig_rm="name=Remove target/tmp before cache save;if=${cache_if};run=rm -rf target/tmp;"
sig_clean="name=Clean workspace build outputs before cache save;if=${cache_if};run=cargo clean --workspace --locked --target-dir target;"
sig_save="name=Save cargo cache;if=${cache_if};uses=actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9;with=;w.path=${cache_path};w.key=\${{ steps.cache.outputs.cache-primary-key }};"
allow_if="$(
  for j in build-test lint it-db-ci; do
    printf '%s\t%s\t%s\t%s\n' "${j}" "Remove target/tmp before cache save" "${cache_if}" "${sig_rm}"
    printf '%s\t%s\t%s\t%s\n' "${j}" "Save cargo cache" "${cache_if}" "${sig_save}"
  done
  printf '%s\t%s\t%s\t%s\n' build-test "Clean workspace build outputs before cache save" "${cache_if}" "${sig_clean}"
)" || exit 2
allow_if="$(printf '%s\n' "${allow_if}" | sort)" || exit 2
got_if="$(pick F)" || exit 2
d="$(setdiff -23 "${got_if}" "${allow_if}")" || exit 2
if [ -n "${d}" ]; then
  cannot "a step-level if is not in the accepted list (job: $(printf '%s\n' "${d}" | cut -f1 | sort -u | tr '\n' ' '))"
fi

# (e) pr-title.yml
# pr-title.yml は ci.yml の外の workflow で、ci-complete の needs に入らず required の個別の登録だけで効く（.claude/rules/github-actions.md の
# 「PR タイトルの検査（pr-title.yml）」の節）。ジョブ単位の if: で skipped にする・check 名を変える・continue-on-error・step の if:・検査の step の削除は、
# required を満たしたまま検査が走らない（または名前が変わって永久に pending になる）ため、ファイル全体を正規形（canon_p）と照合し、
# 一致しなければ検査不能（2）にする（ci-complete の canon と同じ方式。ci.yml の許可リストは pr-title.yml のジョブ・needs と結び付かないため使わない）。
# 正規形は、末尾の空白・空行・コメントだけの行を落としたもの（ブロックスカラーの中でも、空行と行末の空白は落ちる。見出しは今の canon_p では `run: |` だけ）。インデントと行内のコメント（uses の版の注記）は保つ。
# 場所は検査する ci.yml と同じディレクトリの pr-title.yml 固定（引数・環境変数で外せない）。無い・読めない・シンボリックリンク・正しい UTF-8 でない・タブを除く制御文字を含む・浅い `#` 行の後に深い行が続くときも 2。
# 注: PR で `.gitattributes` に `working-tree-encoding` 等を足すと、作業ツリーの読みと blob がずれ得る。不正な UTF-8 の検査では、変換の結果が正しい UTF-8 になる形（例: Latin-1 の指定で、blob の `C3 83 C2 85` が作業ツリーでは `C3 85` になる）は防げない。わざとの迂回の類で、レビュー（#5985）に任せる（上の「作業ツリーの変換の限界」。2026-11-30 に利用者が限界として受け入れた）。
# 変更するときは、pr-title.yml と同じ変更で canon_p も直す（直さないと 2 で止まる）。
# 注: run の本文に行末の `\` の継続や heredoc を入れるときは、下の正規化（空行・行末の空白を落とす）を見直す。
pt="$(dirname "${wf}")/pr-title.yml"
# シンボリックリンクは、リンク先が別の中身に差し替わる（検査した中身と GitHub が読む中身がずれる）ため 2（ファイルでない判定より前）。
# -L はパスの最後の要素だけを見る。親ディレクトリのリンクは見ない。
if [ -L "${pt}" ]; then
  echo "error: pr-title.yml is a symbolic link" >&2
  exit 2
fi
if [ ! -f "${pt}" ] || [ ! -r "${pt}" ]; then
  echo "error: pr-title.yml is not readable next to the workflow file" >&2
  exit 2
fi
scan_file "${pt}"
IFS= read -r -d '' canon_p << 'CANON_EOF' || true
name: PR title
on:
  pull_request:
    types: [opened, synchronize, reopened, edited]
permissions: {}
concurrency:
  group: ci-${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: ${{ github.ref != 'refs/heads/main' }}
jobs:
  pr-title:
    name: "PR title (Conventional Commits)"
    runs-on: gha-light-public
    timeout-minutes: 5
    permissions:
      contents: read
      pull-requests: read
      actions: read
    steps:
      - name: Reject base change
        if: github.event.action == 'edited' && toJSON(github.event.changes.base) != 'null' && toJSON(github.event.changes.base) != '""'
        run: |
          echo "::error::The base branch of this PR was changed. CI does not rerun on edited; push a new commit (an empty commit is fine) or close and reopen the PR to rerun all checks."
          exit 1
      - name: Checkout
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - name: Check ci.yml ran after the latest base change
        env:
          GH_TOKEN: ${{ github.token }}
          REPO: ${{ github.repository }}
          PR_NUMBER: ${{ github.event.pull_request.number }}
          HEAD_SHA: ${{ github.event.pull_request.head.sha }}
          BASE_REF: ${{ github.event.pull_request.base.ref }}
          EVENT_ACTION: ${{ github.event.action }}
        run: scripts/pr-base-check.sh
      - name: Validate PR title
        env:
          PR_TITLE: ${{ github.event.pull_request.title }}
        run: |
          set -euo pipefail
          msg_file="${RUNNER_TEMP}/pr-title.txt"
          printf '%s\n' "${PR_TITLE}" > "${msg_file}"
          bash scripts/hooks/commit-msg-check.sh "${msg_file}"
CANON_EOF
canon_p="${canon_p%$'\n'}"
# ブロックスカラーの見出し（`key: |`・`key: >` と、`-`・`+`・桁の指示）は、キーによらず全部ブロックとして扱う（`run:` 以外の見出しの本文の中の `#` 行を落とさない）。
# 今の canon_p では効かない備え（見出しは `run: |` だけ。見出しを足す変異は見出しの行そのものが正規形と食い違い、この規則が無くても 2 になるため、規則を外すと落ちる試験は作れない）。
# ブロックの中の浅い `#` 行（見出しの行と同じかそれより浅い）の後に、見出しより深い行が続く形は、ブロックが閉じたのに本文が続く読みのずれのため、
# 一致しない印の行（@@shallow-comment@@）を出して 2 にする。浅い `#` 行の後に浅い行が続く形（run の後の通常のコメント）は今までどおり落とす。
# ブロックの中でも、空行と行末の空白は本文から落ちる（canon_p も同じ正規化をかけたもの）。
got_p="$(awk '
  { sub(/[ \t]+$/, "") }
  blk { if ($0 == "") next; match($0, /^ */); if (RLENGTH > blk_ind) { print; next } blk = 0; shal = 0 }
  $0 == "" { next }
  $0 ~ /^[ ]*#/ { if (wasblk) shal = 1; next }
  { match($0, /^ */); if (shal && RLENGTH > blk_ind) print "@@shallow-comment@@"; shal = 0; wasblk = 0; print }
  $0 ~ /^[ ]*(- )?[A-Za-z0-9_-]+:[ ]*[|>][-+0-9]*$/ { match($0, /^ */); blk = 1; wasblk = 1; blk_ind = RLENGTH }
' "${pt}")" || exit 2
if [ "${got_p}" != "${canon_p}" ]; then
  cannot "pr-title.yml differs from the accepted form; if intended, change canon_p in scripts/check-ci-complete.sh in the same change"
fi

# (f) 別の workflow ファイルの同名ジョブ（#6241 の 4 番目）
# required に効く check 名（`ci-complete` と、pr-title.yml のジョブの check 名）と同じ check 名を、持ち主でないジョブが出すと、同名の check run が 2 つになり、
# required がどちらで判定するか分からない（skipped や常に成功するジョブで required を満たされうる）。GitHub の数え方は確かめていないため、予防として止める。
# 守る名前: `ci-complete`（canon）と、canon_p のジョブ単位の `name:` の値（手書きの写しを持たず canon_p から取る）。比べるときは大文字小文字と空白の連なりを畳む。
# 守る名前は 2 つだけ。記録の §2 の `codex / preflight`・`codex / review`・`codex / post_feedback`（multi 化前の ai-review.yml の check 名。今は `ai-review / ai-review-gate` 等）は入れない（PR の版が走り、名前だけを守っても防げない）。ci.yml の他の check 名は ci-complete の needs で守られている。
# check 名の求め方: ジョブの `name:` の値（引用符は外す）、無ければジョブ ID。
#   - ci.yml の中の別のジョブ: ci-complete と同名は上の awk が 2 にする。pr-title.yml の check 名と同名のジョブは K の行をここで比べて 2 にする。
#   - ほかの workflow ファイル（検査する ci.yml と同じディレクトリの *.yml・*.yaml〔大文字の拡張子・ドットで始まる名前を含む〕。ci.yml と pr-title.yml を除く）:
#     下の other_awk で各ジョブの check 名を求め、守る名前と同じなら 2。値が式（`${{`）・空・次の行へ回る・ブロックスカラー・アンカー・別名・フロー形式のとき、
#     ジョブ単位の `strategy`（matrix で名前に値が付く）、読めない形（jobs が最後の最上位のキーでない・jobs の中のタブ・素でないジョブ ID・素でないプロパティのキー等）も 2。
#     シンボリックリンク・読めないファイル・制御文字・正しい UTF-8 でないものも 2（scan_file）。サブディレクトリは GitHub が読まないため飛ばす。
#     ジョブ単位の `uses:`（reusable workflow）は 2 にしない（今の ai-review.yml・update-external.yml にあり、check 名は「呼び出し側 / 呼ばれ側」の形になると読むため、
#     守る名前〔` / ` を含まない〕と一致しえない。この形は確かめていない。呼び出し側の name は他のジョブと同じ規則で照合し、呼ばれ側の workflow のジョブ名は追わない）。
# 出力へ出すのは固定の文言と、文字集合で検査したファイル名だけ（ジョブ名・値は出さない）。
guard_pt="$(printf '%s\n' "${canon_p}" | awk '
  /^    name: / { v = $0; sub(/^    name: "/, "", v); sub(/"[ \t]*$/, "", v); gsub(/[ \t]+/, " ", v); print tolower(v); n++ }
  END { if (n != 1) exit 1 }
')" || exit 2
if [ -z "${guard_pt}" ]; then
  echo "error: cannot derive the pr-title check name from canon_p" >&2
  exit 2
fi
k_hit="$(pick K | { grep -Fx -e "${guard_pt}" || true; })" || exit 2
if [ -n "${k_hit}" ]; then
  cannot "a job in this workflow file has the same check name as the PR title check"
fi

# shellcheck disable=SC2016 # awk のプログラムを単一引用符に入れる（シェルは展開しない）
other_awk='
  function norm(s) { gsub(/[ \t]+/, " ", s); return tolower(trim(s)) }
  # N=check 名（name の値、無ければジョブ ID）・I=ジョブ ID。ID が守る名前なら name の値によらず 2 にする（呼び出し側）。
  function endjob() { if (cur != "") { print "N " norm(hasname ? jname : cur); print "I " norm(cur); njobs++ } }
  BEGIN { seen = 0; ji = 0; pi = 0; cur = ""; hasname = 0; npend = 0; njobs = 0; SENT = "\001"; blk = 0; blkcol = 0; shblk = 0 }
  /^[ \t]*$/ { next }
  /^[ \t]*#/ { if (blk && indent($0) <= blkcol) { blk = 0; shblk = 1 } next }
  # 値の検査（ci.yml の awk と同じ共有部。全行に掛ける。深い行も読み飛ばさない）。ブロックスカラーの中身は外し、終わりはキーの列以下に戻った行。
  # 閉じない引用符・フロー形式・閉じた後に余計な文字が続く形は 2。これが無いと、name 以外のキーの値で開いた複数行の値の中に
  # 偽の name・ジョブ ID を置いて、本物のジョブの読みを隠せる。
  {
    if (blk && indent($0) <= blkcol) blk = 0
    if (shblk && indent($0) > blkcol) bad("line deeper than the block key after a shallow comment")
    shblk = 0
    if (!blk) chkline($0)
  }
  # 最上位の行。jobs は最後の最上位のキーに限る（jobs の中で開いた複数行のスカラー・フロー形式を列 0 の継続行で閉じると、後ろのジョブが隠れるため）。
  /^[^ \t]/ {
    if (seen) bad("top-level line after jobs")
    if (!match($0, /^[A-Za-z0-9_-]+:/)) bad("unsupported top-level line")
    key = tolower(substr($0, 1, RLENGTH - 1)); rest = substr($0, RLENGTH + 1)
    if (key == "jobs") {
      if (rest !~ /^[ \t]*(#.*)?$/) bad("unsupported jobs value")
      seen = 1
    }
    next
  }
  !seen { next }
  /^[ ]*\t/ { bad("tab in jobs") }
  {
    ind = indent($0); t = trim($0)
    if (ji == 0) ji = ind
    if (ind < ji) bad("unsupported job key line")
    if (ind == ji) {
      if (t !~ /^[A-Za-z0-9_-]+:[ \t]*(#.*)?$/) bad("unsupported job key line")
      endjob()
      cur = t; sub(/:.*$/, "", cur); pi = 0; hasname = 0; jname = ""; npend = 0
      next
    }
    if (pi == 0) pi = ind
    if (ind < pi) bad("unsupported job property line")
    # name の行の後、次のプロパティまでの継続行（複数行の値・値が次の行へ回る形）は解けない。
    if (npend) {
      if (ind > pi) bad("unsupported job name")
      npend = 0
    }
    if (ind > pi || t ~ /^-/) next
    if (!match(t, /^("[A-Za-z0-9_-]+"|\047[A-Za-z0-9_-]+\047|[A-Za-z0-9_-]+)[ \t]*:([ \t]|$)/)) bad("unsupported job property line")
    pk = substr(t, 1, RLENGTH); prest = substr(t, RLENGTH + 1)
    sub(/[ \t]*:[ \t]?$/, "", pk); gsub(/["\047]/, "", pk); lk = tolower(pk)
    if (lk == "strategy") bad("job-level strategy")
    if (lk == "name") {
      if (hasname) bad("duplicate job name")
      hasname = 1; npend = 1
      if (index(prest, "${{") > 0) bad("unsupported job name")
      nv = trim(prest)
      if (nv == "" || nv ~ /^[|>&*!#\[{]/) bad("unsupported job name")
      if (nv ~ /^"/) {
        if (!match(nv, /^"[^"\\]*"/)) bad("unsupported job name")
        len = RLENGTH; r = substr(nv, len + 1); nv = substr(nv, 2, len - 2)
        if (r !~ /^[ \t]*(#.*)?$/) bad("unsupported job name")
      } else if (nv ~ /^\047/) {
        if (!match(nv, /^\047[^\047]*\047/)) bad("unsupported job name")
        len = RLENGTH; r = substr(nv, len + 1); nv = substr(nv, 2, len - 2)
        if (r !~ /^[ \t]*(#.*)?$/) bad("unsupported job name")
      } else {
        sub(/[ \t]+#.*$/, "", nv)
        # 引用符なしの ~ と null（大文字小文字を問わない）は YAML の null で、check 名がジョブ ID に落ちる読みがありうるため解けない扱い。
        if (trim(nv) == "~" || tolower(trim(nv)) == "null") bad("unsupported job name")
      }
      if (trim(nv) == "") bad("unsupported job name")
      jname = nv
    }
  }
  END {
    if (fail) exit
    endjob()
    if (!seen) print "E no jobs section"
    else if (njobs == 0) print "E no jobs"
  }
'
wfdir="$(dirname "${wf}")"
wfbase="${wf##*/}"
self_seen=0
for f in "${wfdir}"/* "${wfdir}"/.[!.]* "${wfdir}"/..?*; do
  # 一致する名前が無いときの glob は、パターンの文字列がそのまま残る（nullglob は冒頭で外している。外した状態で、一致しない glob はパターンがそのまま残る前提）。
  if [ ! -e "${f}" ] && [ ! -L "${f}" ]; then continue; fi
  b="${f##*/}"
  if [ "${b}" = "${wfbase}" ]; then self_seen=$((self_seen + 1)); fi
  lb="$(printf '%s' "${b}" | tr '[:upper:]' '[:lower:]')" || exit 2
  case "${lb}" in
    *.yml | *.yaml) ;;
    *) continue ;;
  esac
  if [ "${b}" = "${wfbase}" ] || [ "${b}" = "pr-title.yml" ]; then continue; fi
  if [ -L "${f}" ]; then
    echo "error: another workflow file is a symbolic link" >&2
    exit 2
  fi
  # サブディレクトリは GitHub が読まない（.github/workflows の直下だけ）。ファイルでも ディレクトリでもないもの（FIFO 等）は 2。
  if [ -d "${f}" ]; then continue; fi
  if [ ! -f "${f}" ] || [ ! -r "${f}" ]; then
    echo "error: another workflow file is not readable" >&2
    exit 2
  fi
  scan_file "${f}"
  oparsed="$(awk "${yaml_fn}${other_awk}" < "${f}")" || cannot "cannot parse another workflow file"
  if case "${nl}${oparsed}" in *"${nl}E "*) true ;; *) false ;; esac; then
    cannot "$(printf '%s\n' "${oparsed}" | awk '/^E / && !f { f = 1; print substr($0, 3) }') in another workflow file"
  fi
  while IFS= read -r line; do
    case "${line}" in
      "N "* | "I "*) ;;
      *) continue ;;
    esac
    nm="${line#[NI] }"
    if [ "${nm}" = "ci-complete" ] || [ "${nm}" = "${guard_pt}" ]; then
      case "${b}" in
        *[!A-Za-z0-9._-]*) shown="(name not shown)" ;;
        *) shown="${b}" ;;
      esac
      cannot "a job in another workflow file has the same check name as a required check: ${shown}"
    fi
  # here-string（bash 5.1 未満、または入力がパイプの容量を超えるときは TMPDIR の一時ファイルを使う）: 中身は awk が workflow ファイルから取り出した job 名と job ID で、秘密値を含まない（Claude の読み）。秘密値には当たらない（2026-12-12 の利用者の答え。#6203）。
  done <<< "${oparsed}"
done
# 自己確認: 一覧が検査する ci.yml 自身を 1 回も見なかったなら、一覧が壊れている（glob が展開されなかった等）。全ファイルを飛ばして通さない。
if [ "${self_seen}" -lt 1 ]; then
  echo "error: could not list the workflow directory (the workflow file itself was not seen)" >&2
  exit 2
fi

jobs_all="$(pick J | { grep -vx 'ci-complete' || true; })" || exit 2
needs="$(pick N)" || exit 2
cond="$(pick C | sort -u)" || exit 2
# skipped の許容の対象は canon の判定式の `.key == "<id>"`（ID は固定。ジョブ単位の if を持つジョブの集合と一致しなければならない）。
allow="$(printf '%s\n' "${canon}" | { grep -o '[.]key == "[A-Za-z0-9_-]*"' || true; } | cut -d'"' -f2 | sort -u)" || exit 2
needs_u="$(printf '%s\n' "${needs}" | sort -u)" || exit 2

dup="$(printf '%s\n' "${needs}" | tr '[:upper:]' '[:lower:]' | sort | uniq -d)" || exit 2
for j in ${dup}; do bad "ci-complete needs lists '${j}' more than once"; done
d="$(setdiff -23 "${jobs_all}" "${needs_u}")" || exit 2
for j in ${d}; do bad "job '${j}' is not in ci-complete needs"; done
d="$(setdiff -13 "${jobs_all}" "${needs_u}")" || exit 2
for j in ${d}; do bad "ci-complete needs '${j}' but no such job exists"; done
d="$(setdiff -23 "${cond}" "${allow}")" || exit 2
for j in ${d}; do bad "conditional job '${j}' has no skipped allowance in ci-complete"; done
d="$(setdiff -13 "${cond}" "${allow}")" || exit 2
for j in ${d}; do bad "ci-complete allows skipped for '${j}' which has no job-level if"; done

if [ "${rc}" -eq 0 ]; then
  log "ci-complete needs: $(printf '%s\n' "${needs_u}" | grep -c .) jobs, all covered"
fi
exit "${rc}"
