---
paths:
  - "lefthook.yml"
  - "lefthook-local.yml"
  - "scripts/hooks/**"
description: >
  lefthook.yml・scripts/hooks/ を編集する際の方針。フックは staged 限定で一瞬で終わる検査と
  コミット単位でしか意味がない検査に限り、テスト・ビルド・全体 lint や CI と重複する検査は
  CI（.github/workflows/ci.yml）へ置く。時間予算・判断手順・計測方法を規定する。
---

# Git hooks（lefthook）編集ルール

## 目的

フックはコミットのたびに実行されるため、遅いフックはそのまま開発速度の低下になる。
フックはローカルでの早期検知専用であり、CI の代替ではない。**開発速度を落とさないことを最優先**し、
重い検査・網羅的な検査は CI（`.github/workflows/ci.yml`）に任せる。

## 時間予算

| フック | 予算 | 判定方法 |
| --- | --- | --- |
| pre-commit | 全ジョブ合計 1 秒未満 | `lefthook run pre-commit --all-files` の `summary: (done in N seconds)` |
| commit-msg | 即時（外部コマンド・ネットワーク不可） | 実コミット時に表示される commit-msg の summary（メッセージファイルを引数に取るため `--all-files` では計測しない） |
| pre-push・post-checkout・post-merge 等 | 原則追加しない | 追加する場合は理由と実測値を PR 本文に記載する |

`--all-files` は全追跡ファイルを対象にする最悪ケースであり、実際のコミット（staged のみ）はこれより速い。

## フックに置かないもの（→ `ci.yml` へ）

- テストスイート（unit / integration / e2e）・ビルド・型チェック
- リポジトリ全体を走査する lint / fmt チェック（`make check` 全体の呼び出しを含む）
- 依存パッケージのインストール・ネットワークアクセス
- `ci.yml` のジョブと同じコマンドを同じ範囲で実行するもの
- フックスクリプト（`scripts/hooks/*.sh`）自体のテスト — これも CI のジョブとして実行する
  （`ci.yml` の `test-hooks` ジョブ。実体は `scripts/hooks/test-hooks.sh`〔入口。本体は `test-hooks-N.sh`、共有部は `test-hooks-core.sh`・`test-hooks-lib.sh`・`test-hooks-sc-lib.sh` の 3 つ〕、ローカルでは `make test-hooks`）

## フックに置いてよいもの

- `{staged_files}` に限定し、`glob` / `exclude` で対象を絞った 1 秒未満の検査
- CI ではコミット単位で検知できない、または push 後では遅いもの
  - secret-scan（`scripts/hooks/secret-scan.sh`）: 秘密情報は push 前に止める必要がある。
    引数なしが staged 差分（フック用）で、`--tracked`（追跡ファイル全体）はフックから呼ばない（`make secret-scan`・CI 用）
  - commit-msg（`scripts/hooks/commit-msg-check.sh`）: CI の `pr-title` は PR タイトルしか検証しない

### 明示的な例外

- pre-commit の editorconfig-checker / shellcheck は CI の `check` ジョブ（`make check`）と重複するが、
  staged ファイル限定で合計 0.3 秒程度のため維持する（2026-10-11 計測・決定）
  - 2026-11-21 追記（実測。上の決定の文言は書き換えない）: 追跡している `*.sh` が 31 件・合計約 4.9 秒分の検査になり、
    `--all-files` では 0.3 秒に収まらない（staged のみの実コミットは数ファイルで 0.3 秒前後）。シェルスクリプトの検査は
    `scripts/hooks/shellcheck-staged.sh` で並列に流す（最大 `getconf _NPROCESSORS_ONLN` 個のバッチに分け、
    バッチごとに shellcheck を 1 回だけ呼ぶ。起動の回数はファイル数に比例しない。
    lefthook は glob が 2 つあると同じファイルを 2 回渡すため、重複は除く）。検査時間はほぼ行数に比例するので、
    最大だった `test-hooks.sh`（2818 行・単独で約 1.9 秒）は共有部と 7 つの part（各約 300〜440 行）に分けた（入口は変えない）。
    この実装の `--all-files` の summary は約 1.0〜1.35 秒（2026-11-21 に 10 コアの 1 台で測定。バッチ単位の実装は 5 回で 1.01〜1.11 秒だが、直後の load average が 5 前後で他の負荷が残っていた。
    それ以前の、ほかの負荷が無いときの 12 回は 1.1〜1.35 秒。ビルドと並走すると 2 秒前後）で、予算の 1 秒未満には届いていない
    （残りは shellcheck 自体の CPU 時間で、秘密情報の検査と editorconfig-checker の並走も効く）。予算の値は変えていない。残りは #6056（TASK-6）で追う
  - 2026-11-26 追記（#6056・TASK-6 の判断材料。実測で、上の決定の文言は書き換えない）: 10 コアの 1 台、load average 0〜8 で揺れる条件で測った。
    - `--all-files` の summary は 0.97〜1.09 秒（6 回）。最長のジョブは shellcheck で、editorconfig-checker は 0.74〜0.90 秒、secret-scan は 0.18〜0.33 秒
    - shellcheck の単独実行（31 件）は wall 0.86〜1.14 秒に対し user 5.95〜6.71 秒で、CPU で詰まっている（バッチの偏りは主因ではない）。
      1 ファイル内の解析は並列にしても縮まず、最長の `secret-scan.sh` が約 0.55 秒の下限になる
    - `test-hooks-N.sh` の各 part は `test-hooks-lib.sh`（さらに `../lib.sh`）を辿って解析し直す。part 1 つあたり約 0.2〜0.27 秒で、7 part の合計は約 1.75 秒分の CPU
    - 案ごとの実測の効果と失うもの。(1) 予算の値の見直し: 効果は値しだい。
      (2) hook では source を辿らない（`shellcheck --norc -e SC1091,SC2154,SC2034` の試し）: user 6.0〜6.3 秒 → 3.2〜3.4 秒、wall 1.03〜1.14 秒 → 0.71〜0.74 秒、指摘 0 件。
      失うのは hook での SC2154・SC2034（ファイルをまたぐ変数の検査）と SC1091 で、全ファイルに及ぶ（CI の `make check` は辿る設定のまま残る）。
      (3) 構成の見直し: `secret-scan.sh` の分割は下限を下げ得るが、CI が main から実行する信頼の根の検出器（`ci.yml`・`trust-root-secret-scan.yml`）に手を入れることになる。〔2026-12-02 注: `trust-root-secret-scan.yml` は廃止した（`D-2026-12-02-1`・#6302）。記録時点の文は変えない〕
      editorconfig-checker を 4 つに分けて並列にしても 0.41 秒で、効果は小さい（引数 255 件の直列は 0.46〜0.50 秒）
    - どれにするかは人が決める（#6056・TASK-6）。予算の値と hook の検査範囲は変えていない。
      open PR で part とファイルが増える（`test-hooks-8.sh`・`secret-scan.sh` の拡張）と、この数値は悪くなる見込み
  - 追記（構成の変更。上の計測値は 7 分割の構成のときのもので、書き換えない）: shellcheck-staged の試験を足したため、
    `test-hooks.sh` の分割は共有部 3 つ（`test-hooks-core.sh`・`test-hooks-lib.sh`・`test-hooks-sc-lib.sh`）と 12 の part（各約 90〜880 行。part 12 は check-lib-deps の試験で、cargo が要る。shellcheck-staged の試験は part 9〜11 と道具 `test-hooks-sc-lib.sh`。part 11 は中断の試験で、補助関数を共有部に置くと part ごとの解析が重なるため 1 つにまとめた。part 8 は secret-scan の試験）になった。
    （→ 2026-12-12: 今の実体は part 1〜16。各 part の中身は、下の「検査を追加するときの判断手順」の 4 の 2026-12-12 追記（#6172）に足した。上の「12 の part」は記録した時点の数で、書き換えない）
    - 9 分割のとき（20c83ca の前の構成）の `--all-files` の summary は 1.13〜1.82 秒（2026-11-26 に 10 コアの 1 台で 6 回測定。直前の load average は 1 未満。1 回目の 1.82 秒は初回で、2 回目以降は 1.13〜1.41 秒）。最長のジョブは shellcheck（1.13〜1.82 秒）で、editorconfig-checker は 0.79〜1.29 秒、secret-scan は 0.29〜0.44 秒
    - 2026-11-27 の測定（`lefthook run pre-commit --all-files` の summary。10 コアの 1 台で、PR と main を交互に 8 回ずつ流した。load average は 0.4〜3.1）: PR（29c33b1。main の取り込み後、11 part）は 1.27〜1.47 秒、main（410982b）は 1.38〜1.63 秒。どちらも予算の 1 秒未満を満たしていない。超過は #6148 で追う。この PR は main より遅くしないことを条件に進めると、利用者が決めた
    - 上の 7 分割の測定（0.97〜1.09 秒）より長く、予算の値と hook の検査範囲は変えていない。見直すかどうかは人が決める（#6056・TASK-6）
- `secret-scan.sh` 冒頭の正規表現自己テストは ms 単位の fail-closed ガードであり、
  上記「フックスクリプト自体のテスト」には当たらない。削除・CI への移動はしない

## 書き方の規約

- `pre-commit` の `parallel: true` を維持する（直列化しない）
- `{staged_files}` と `glob` / `exclude` で対象を絞り、外部取得物の `.agents/skills/**`・`.claude/skills/**` を除外する
- 実体が長くなる場合は `scripts/hooks/` へ切り出し、`lefthook.yml` は呼び出しのみにする
- 条件付き実行が必要な場合は lefthook の `skip` / `only` を使ってよい
  （`.claude/skills/lefthook/references/examples/skip.md`）

## フックスクリプトの書き方

この節（項目 (a)〜(f) と、その後の検出時の出力・bash 3.2・プロセス起動回数・here-string・例示値の項）は `./git-hooks-scripts.md` へ移した（`paths:` は `scripts/hooks/**`）。
`scripts/hooks/` を書く・変えるときは `./git-hooks-scripts.md` の「フックスクリプトの書き方」を読む。「`git-hooks.md` の (a)」〜「(f)」や「`./git-hooks.md` の「暫定 64 KiB」の文」のような参照も、同ファイルの該当箇所を指す。
このファイルに残す主題は、目的・時間予算・フックに置くもの／置かないもの（明示的な例外を含む）・書き方の規約（`lefthook.yml`）・検査を追加するときの判断手順・バイパス禁止である。

## 検査を追加するときの判断手順

1. その検査は `ci.yml` で既に実施されているか
    - 実施済みで、staged 限定にしても 1 秒以上かかる → フックに入れない
2. staged ファイルに限定できるか
    - できない → CI へ置く
3. CI へ置く場合は `ci.yml` にジョブを追加し、集約ジョブ `ci-complete` の `needs` にも必ず追加する
    - ツールの導入・バージョン固定は既存の `check` ジョブの方式（バージョン + SHA256 検証）に合わせる
4. `scripts/hooks/` を変更した場合は `scripts/hooks/test-hooks-N.sh` の該当する part に検出・許可（OK / NG）ケースを追加し、
    `make test-hooks` を通す（Linux の検証は CI の `test-hooks` ジョブが PR で行い、macOS の検証は `test-hooks-macos`・`test-hooks-bash32` が `main` への push でだけ行う。PR では macOS で流れないため、macOS で動かせるならローカルでも流す）
    - 共有部の役割: `test-hooks-core.sh` は最小の準備（作業領域・git の隔離・計数・finish）、`test-hooks-lib.sh` は core を source したうえで git シム・検出器の複製・例示値を持つ（secret-scan 等の検出器の試験用）、`test-hooks-sc-lib.sh` は shellcheck-staged の試験の道具
    - 足し先: 検出器の試験は `test-hooks-lib.sh` を source する part（1〜8）へ、shellcheck-staged の試験は `test-hooks-core.sh` と `test-hooks-sc-lib.sh` を source する part（9〜11）へ足す
    - 2026-12-12 追記（#6172。答えがあった事実は `D-2026-12-12-1` の (1)、範囲は同 (4)(a)（一括の答え「1. ok」で、範囲は示した表の推奨の欄と補足の文まで。項ごとの確認ではない）。中身は spec に無く、この規約の追記が記録する。上の「part（1〜8）」「part（9〜11）」と前の追記の「12 の part」は記録した時点の読みで、書き換えない）:
      今の実体は part 1〜16（`scripts/hooks/test-hooks.sh` の `parts`）。分けない（利用者の決定）。各 part の冒頭と節の見出しを読んで確かめた（行数は 2026-12-12 の origin/main `1ea3bda`）
      - part 1〜8（`test-hooks-lib.sh` を source。secret-scan が中心）: 1（269 行）は検出と許可。2〜4（402・428・409 行）は除外の一覧・HEAD と index の固定・外部コマンドの確認・診断の文言。
        5（826 行）は規則表・`--tracked`・`secret-scan-ci.sh`・canary・一覧の大きさ。6（878 行）は終了状態の丸めと CI 入口の堅牢化。
        7（844 行）は bash 3.2 互換・検査エラーのほか、`commit-msg-check.sh`・`doctor`・`check-crate-deps`・`check-openssl-vendored.sh`・`msrv.sh`・`install-msrv.sh`・`check-audit-config.sh`（DPOL-34・TASK-679）の試験と、`scripts/*.sh` の DIR の解決が `CDPATH` に左右されないこと（#6173）の試験も持つ（検出器だけの part ではない）。8（879 行）は index の 2 回目の確認・診断の大きさの境界など
      - part 9〜11（`test-hooks-core.sh` と `test-hooks-sc-lib.sh` を source）: `shellcheck-staged.sh`。9（225 行）は回帰、10（93 行）は並列数・同時実行の上限、11（837 行）は中断（TERM・HUP）
      - part 12〜16（`test-hooks-core.sh` を source）: 12（210 行）は `check-lib-deps.sh`（cargo が要る。表の試験を含む）、13（302 行）は `ci-timing.sh`（jq が要る）、14（149 行）は `ci-changes.sh`、
        15（289 行）は `pr-base-check.sh`（jq が要る）、16（2156 行）は `check-ci-complete.sh`。足すときは `parts` にも足す（`test-hooks.sh` が実体と照合する）
        （→ 2026-12-12: 本体の禁止の依存の検査（`check-lib-deps.sh`）を `lint.sh` の末尾に結線した変更（#5164）で、part 7 は client の依存の向きの試験（#5163）が増えて 893 行に、part 12 は表の期待・実行の試験・`lint.sh` の実行の試験と静的な試験が増えて 291 行になった。上の行数は記録した時点のもので、書き換えない）
        （→ 2026-12-12（#6175・#6207・#6203）: 検査の試験の直し（PR-B）で、part 3 は 428 行から 433 行に（root の skip を CI では失敗にした分）、part 7 は 893 行から 949 行に（分類表の一致の試験）、part 8 は 879 行から 894 行に（root の skip を CI では失敗にした分）、part 14 は 149 行から 150 行に（here-string の注記）なった。行数は 2026-12-12 に `wc -l` で数えた。上の行数は記録した時点のもので、書き換えない）
        （→ 2026-12-17（#5219）: part 21 を足した。`check-non-exhaustive.sh` を使い捨ての workspace で通しで流す負の試験で、cargo と clippy が要る（無ければ CI では失敗、ローカルでは SKIP）。part 17〜20 も実体にある。上の文は記録した時点のもので、書き換えない）
        （→ 2026-12-19（#296）: part 22 を足した。`check-db-writes.sh`（cargo 不要）と `check-db-deps.sh`（cargo が要る。無ければ CI では失敗、ローカルでは SKIP）を使い捨ての workspace で流し、足すと 1・検査不能は 2 になる対照と、`check.sh` の結線の試験を持つ。part 12 の `lint.sh` の試験にも `check-db-deps.sh` を足した。上の文は記録した時点のもので、書き換えない）
        （→ 2026-12-19（#309）: part 12 の `lint.sh` の試験に `check-openssl-roots.sh`・`check-openssl-direct.sh`・`check-jwt-backend.sh` を足した。上の文は記録した時点のもので、書き換えない）
        （→ 2026-12-19（#332）: part 12 に `check-jwt-features.sh` の結線・ci.yml の lint ジョブの step・`install-cargo-deny.sh` の負の試験を足した。上の文は記録した時点のもので、書き換えない）
        （→ 2026-12-19（#370。TASK-679 1/4）: part 25 を足した（part 24 は別の変更が使う）。`fetch-advisory-db.sh`（`make audit-fetch`）を、偽の git・cargo-deny・cargo-audit で通信せずに流す。リモートの取得がちょうど 1 回であること・2 つの DB の HEAD の一致・変更のある DB の停止（2）・取得の失敗（2）・設定の違反（1）を固定する）
      （→ 2026-12-23（#7519）: part 31 は、入口 `test-hooks.sh` の複写に偽の part を流す試験で、並列の順序・単独の part・計数の検証・中断・途中終了を見る。固定の眠りでの待ちと中断の信号があるため、part 10・11 と同じく `solo_parts`（単独で流す part）に入れた（Claude の案。決定ではない）。上の文は記録した時点のもので、書き換えない）
        （→ 2026-12-23（#5341）: part 36 を足した。`check-sign-deps.sh` を使い捨ての workspace で流し、HTTP の枠組みへの依存を足すと 1・検査不能は 2 になる対照と、`lint.sh` の結線の試験を持つ（cargo が要る。結線の試験を除き、無ければ CI では失敗、ローカルでは SKIP）。part 12 の `lint.sh` の試験にも `check-sign-deps.sh` を足した。上の文は記録した時点のもので、書き換えない）
        （→ 2026-12-24（#5718）: part 38（`check-plugin-sdk.sh` の対照と `lint.sh` の結線の試験）を足し、part 12 の `lint.sh` の試験にもスタブを足した。cargo の扱いは part 36 と同じ）
        （→ 2026-12-25（#5338。TASK-791 3/4）: part 39 を足した。`check-principal-exits.sh` を使い捨ての git の木で流す負の試験で、tomllib を持つ python3 が要る。無ければ CI では失敗、ローカルでは skip する）
        （→ 2026-12-25（#5339。TASK-791 4/4）: part 39 に `check.sh` への結線の試験を足した。この試験は python3 が無くても流れる）
5. 編集後に以下を実行し、summary の合計時間をユーザーへ報告する（1 秒以上なら構成を見直す）

```bash
time lefthook run pre-commit --all-files
```

## バイパス禁止

遅いからといって `--no-verify` や `LEFTHOOK=0` で回避しない。遅いフックはフック側を直す
（検査を CI へ移す・staged 限定にする・対象 glob を絞る）。
