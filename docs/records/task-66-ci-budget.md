# TASK-66 CI の時間の予算の記録

`TASK-66`（Issue #210。`ACPT-33`・`ACPT-37`・`ACPT-38`・`ACPT-39`・`ACPT-44`。担当は共同）の各段の記録の置き場。
後続の段（2/6 以降）はこのファイルへ節を足す。1〜4 節は 1/6（Issue #211）の成果物で、入力は `docs/records/task-6-ci-timing.md`（`TASK-6` 9/10）。

この文書は実行の記録の事実を並べ替えるだけで、予算の値・「1 回あたり」の読み方（壁時計とジョブ合計のどちらか）・周期・対象・契機は決めず、案も出さない。判定は人が行う（`ACPT-7`）。
spec の本文は写さない。数値は `task-6-ci-timing.md` の §4（初回）と §7（2 回目）の貼り付けからそのまま写し、この文書で新しく計算した値は無い。

2026-12-20 追記（Issue #212。上の文は記録した時点のもので、書き換えない）: 上の「案も出さない」と「新しく計算した値は無い」は 1〜4 節に限る。5 節は 2/6 の案で、決定ではない。5 節には、この節で計算した値（余裕・比）がある。決めるのは利用者（6/6、Issue #216）。

2026-12-20 追記（Issue #213。上の文は記録した時点のもので、書き換えない）: 6 節（本文は `task-66-acpt-33-37.md`）は 3/6 の案で、決定ではない。6 節には、この節で計算した値がある。決めるのは利用者（6/6、Issue #216）。

2026-12-20 追記（Issue #214。上の文は記録した時点のもので、書き換えない）: 7 節（本文は `task-66-acpt-38-39.md`）は 4/6 の案で、決定ではない。7 節には、この節で計算した値がある。決めるのは利用者（6/6、Issue #216）。

2026-12-20 追記（Issue #215。上の文は記録した時点のもので、書き換えない）: 8 節（本文は `task-66-acpt-44.md`）は 5/6 の案で、決定ではない。8 節には、この節で計算した値がある。決めるのは利用者（6/6、Issue #216）。

## 1. 位置づけ

- 1/6 の受け入れ条件は「`TASK-6` の記録の集計表がある」「PR ごとと定期の別が分かれている」の 2 点。2 節で系統を分け、3 節で集計表を置く。
- 初回（2026-11-28）の後にジョブの構成が変わったため、初回の記録を取り直した（2 回目。2026-12-20）。2 つを同じ表に並べる。初回の記録自身が「ジョブを足したら取り直す」と書いている。

## 2. 系統の分け方

3 群に分ける（2 群にはまとめない）。

| 群 | 系統 | 備考 |
| --- | --- | --- |
| PR ごと | `ci.yml` / `pull_request`、`pr-title.yml` / `pull_request`、`ai-review.yml` / `pull_request` | 初回の時点では PR タイトルの検査は `ci.yml` のジョブだった（2026-11-30 に `pr-title.yml` へ移動） |
| main への push | `ci.yml` / `push`（`main`） | `.claude/rules/github-actions.md` は PR ごとと定期の振り分けで main への push を PR の側に含め、`task-6-ci-timing.md` §1 は別の行に置く。どちらの群に数えるかはここでは決めない |
| 定期 | `scheduled.yml` / `workflow_dispatch`、`update-external.yml` / `schedule` | `scheduled.yml` は今は手動起動だけの枠で、検査は結線されていない（`TASK-681`）。2 回目の 1 run は手動起動のもので、検査を結線していない枠の時間である。`update-external.yml` は参考の系統（→ 2026-12-22: `scheduled.yml` は `schedule`・`workflow_dispatch` で依存の監査を流す形に結線した。GitHub の上の実行は未確認。`docs/records/task-681-scheduled-audit.md`）。定期の時間は未計測 |
| 集計の系統に無い | `main-red-notify.yml`（`workflow_run`） | 品質ゲートではなく、`scripts/ci-timing.sh report` の対象に入っていない。計測していない |

## 3. 集計表

`初回` は 2026-11-28 の記録（`task-6-ci-timing.md` §4）、`2 回目` は 2026-12-20 の記録（同 §7）。単位は秒。`-` は該当なし（その系統・ジョブがその時点の記録に無い）。

### 3.1 実行ごと（系統の群ごと）

分位は最近傍順位。壁時計は集計したジョブの `max(completed) - min(created)`、ジョブ合計はジョブの実行時間の合計。

#### PR ごと

| 系統 | 初回 runs | 初回 壁時計 中央値 / p90 / 最大 | 初回 ジョブ合計 中央値 / p90 / 最大 | 2 回目 runs | 2 回目 壁時計 中央値 / p90 / 最大 | 2 回目 ジョブ合計 中央値 / p90 / 最大 |
| --- | --- | --- | --- | --- | --- | --- |
| ci.yml / pull_request | 7 | 544 / 1229 / 1229 | 1200 / 1344 / 1344 | 30 | 376 / 423 / 535 | 1093 / 1262 / 1407 |
| pr-title.yml / pull_request | - | - | - | 30 | 19 / 31 / 37 | 16 / 29 / 35 |
| ai-review.yml / pull_request | 30 | 65 / 136 / 176 | 56 / 66 / 74 | 30 | 170 / 273 / 880 | 363 / 593 / 1219 |

#### main への push

| 系統 | 初回 runs | 初回 壁時計 中央値 / p90 / 最大 | 初回 ジョブ合計 中央値 / p90 / 最大 | 2 回目 runs | 2 回目 壁時計 中央値 / p90 / 最大 | 2 回目 ジョブ合計 中央値 / p90 / 最大 |
| --- | --- | --- | --- | --- | --- | --- |
| ci.yml / push | 14 | 1009 / 1970 / 2434 | 1043 / 1332 / 1340 | 17 | 884 / 925 / 1063 | 2450 / 2623 / 2637 |

#### 定期

| 系統 | 初回 runs | 初回 壁時計 中央値 / p90 / 最大 | 初回 ジョブ合計 中央値 / p90 / 最大 | 2 回目 runs | 2 回目 壁時計 中央値 / p90 / 最大 | 2 回目 ジョブ合計 中央値 / p90 / 最大 |
| --- | --- | --- | --- | --- | --- | --- |
| scheduled.yml / workflow_dispatch | 0 | - | - | 1 | 14 / 14 / 14 | 6 / 6 / 6 |
| update-external.yml / schedule | 9 | 152 / 185 / 185 | 161 / 190 / 190 | 30 | 186 / 277 / 306 | 192 / 287 / 309 |

### 3.2 ジョブごと（系統の群ごと）

実行 = `completed - started`、待ち = `started - created`。集計 / 除外は、集計に入れたジョブの数 / 除外したジョブの数（時間の欠け・取り消しなど。除外のジョブは時間を `-` とする）。

#### PR ごと

| 系統 | ジョブ | 初回 集計 / 除外 | 初回 実行 中央値 / p90 | 初回 待ち 中央値 / p90 | 2 回目 集計 / 除外 | 2 回目 実行 中央値 / p90 | 2 回目 待ち 中央値 / p90 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| ci.yml / pull_request | PR title (Conventional Commits) | 7 / 0 | 5 / 9 | 2 / 102 | - | - | - |
| ci.yml / pull_request | ci-complete | 7 / 0 | 3 / 4 | 2 / 3 | 30 / 0 | 10 / 18 | 2 / 3 |
| ci.yml / pull_request | deps audit frame (tool install only; checks wired in TASK-680) | 7 / 0 | 4 / 6 | 2 / 169 | 30 / 0 | 5 / 7 | 6 / 20 |
| ci.yml / pull_request | hook script tests (macOS bash 3.2) | 7 / 0 | 458 / 590 | 3 / 570 | 0 / 30 | - / - | - / - |
| ci.yml / pull_request | hook script tests (macos-latest) | 7 / 0 | 462 / 536 | 3 / 761 | 0 / 30 | - / - | - / - |
| ci.yml / pull_request | hook script tests (ubuntu-latest) | 7 / 0 | 166 / 202 | 2 / 14 | 30 / 0 | 299 / 348 | 6 / 12 |
| ci.yml / pull_request | make api-diff (cargo-semver-checks) | - | - | - | 30 / 0 | 42 / 46 | 7 / 16 |
| ci.yml / pull_request | make build + make test | 7 / 0 | 38 / 47 | 2 / 155 | 30 / 0 | 351 / 372 | 6 / 14 |
| ci.yml / pull_request | make check (editorconfig-checker + shellcheck) | 7 / 0 | 18 / 19 | 2 / 152 | 30 / 0 | 74 / 88 | 6 / 18 |
| ci.yml / pull_request | make it-db-ci (DB integration frame) | 7 / 0 | 32 / 38 | 2 / 177 | 30 / 0 | 38 / 41 | 6 / 14 |
| ci.yml / pull_request | make lint (rustfmt + clippy + crate-deps) | 7 / 0 | 21 / 24 | 2 / 185 | 30 / 0 | 56 / 67 | 6 / 18 |
| ci.yml / pull_request | secret scan (tracked files) | 7 / 0 | 16 / 19 | 2 / 14 | 30 / 0 | 217 / 357 | 2 / 3 |
| pr-title.yml / pull_request | PR title (Conventional Commits) | - | - | - | 30 / 0 | 16 / 29 | 2 / 3 |
| ai-review.yml / pull_request | ai-review / ai-review-gate | - | - | - | 30 / 0 | 19 / 137 | 2 / 3 |
| ai-review.yml / pull_request | ai-review / antigravity / post_feedback | - | - | - | 30 / 0 | 16 / 20 | 2 / 3 |
| ai-review.yml / pull_request | ai-review / antigravity / preflight | - | - | - | 30 / 0 | 14 / 20 | 2 / 3 |
| ai-review.yml / pull_request | ai-review / antigravity / review | - | - | - | 30 / 0 | 65 / 105 | 2 / 3 |
| ai-review.yml / pull_request | ai-review / codex / post_feedback | - | - | - | 30 / 0 | 15 / 28 | 2 / 3 |
| ai-review.yml / pull_request | ai-review / codex / preflight | - | - | - | 30 / 0 | 14 / 20 | 2 / 3 |
| ai-review.yml / pull_request | ai-review / codex / review | - | - | - | 30 / 0 | 45 / 65 | 2 / 3 |
| ai-review.yml / pull_request | ai-review / local-llm / post_feedback | - | - | - | 30 / 0 | 16 / 21 | 2 / 3 |
| ai-review.yml / pull_request | ai-review / local-llm / preflight | - | - | - | 30 / 0 | 14 / 16 | 2 / 3 |
| ai-review.yml / pull_request | ai-review / local-llm / review | - | - | - | 30 / 0 | 109 / 226 | 2 / 2 |
| ai-review.yml / pull_request | codex / post_feedback | 28 / 2 | 7 / 9 | 2 / 24 | - | - | - |
| ai-review.yml / pull_request | codex / preflight | 30 / 0 | 5 / 9 | 2 / 66 | - | - | - |
| ai-review.yml / pull_request | codex / review | 28 / 2 | 45 / 55 | 2 / 2 | - | - | - |

#### main への push

| 系統 | ジョブ | 初回 集計 / 除外 | 初回 実行 中央値 / p90 | 初回 待ち 中央値 / p90 | 2 回目 集計 / 除外 | 2 回目 実行 中央値 / p90 | 2 回目 待ち 中央値 / p90 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| ci.yml / push | PR title (Conventional Commits) | 0 / 14 | - / - | - / - | - | - | - |
| ci.yml / push | ci-complete | 14 / 0 | 3 / 4 | 2 / 2 | 17 / 0 | 8 / 11 | 2 / 3 |
| ci.yml / push | deps audit frame (tool install only; checks wired in TASK-680) | 14 / 0 | 4 / 5 | 2 / 2 | 17 / 0 | 5 / 6 | 6 / 7 |
| ci.yml / push | hook script tests (macOS bash 3.2) | 6 / 0 | 441 / 472 | 3 / 1168 | 17 / 0 | 770 / 811 | 2 / 3 |
| ci.yml / push | hook script tests (macos-latest) | 14 / 0 | 558 / 861 | 380 / 1350 | 17 / 0 | 765 / 826 | 2 / 3 |
| ci.yml / push | hook script tests (ubuntu-latest) | 14 / 0 | 157 / 189 | 2 / 2 | 17 / 0 | 265 / 339 | 6 / 17 |
| ci.yml / push | make api-diff (cargo-semver-checks) | - | - | - | 17 / 0 | 43 / 46 | 6 / 8 |
| ci.yml / push | make build + make test | 14 / 0 | 42 / 56 | 2 / 2 | 17 / 0 | 364 / 393 | 6 / 17 |
| ci.yml / push | make check (editorconfig-checker + shellcheck) | 14 / 0 | 17 / 19 | 2 / 3 | 17 / 0 | 68 / 88 | 6 / 7 |
| ci.yml / push | make it-db-ci (DB integration frame) | 14 / 0 | 37 / 41 | 2 / 2 | 17 / 0 | 36 / 42 | 7 / 16 |
| ci.yml / push | make lint (rustfmt + clippy + crate-deps) | 14 / 0 | 24 / 39 | 2 / 2 | 17 / 0 | 54 / 65 | 6 / 18 |
| ci.yml / push | secret scan (tracked files) | 14 / 0 | 15 / 17 | 2 / 2 | 17 / 0 | 78 / 160 | 2 / 2 |

#### 定期

| 系統 | ジョブ | 初回 集計 / 除外 | 初回 実行 中央値 / p90 | 初回 待ち 中央値 / p90 | 2 回目 集計 / 除外 | 2 回目 実行 中央値 / p90 | 2 回目 待ち 中央値 / p90 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| scheduled.yml / workflow_dispatch | scheduled frame (no checks wired; TASK-681) | - | - | - | 1 / 0 | 6 / 6 | 8 / 8 |
| update-external.yml / schedule | update-external / Update agent skills | 9 / 0 | 146 / 178 | 2 / 2 | 30 / 0 | 177 / 260 | 2 / 12 |
| update-external.yml / schedule | update-external / Update submodule references | 9 / 0 | 10 / 18 | 1 / 2 | 30 / 0 | 16 / 24 | 2 / 9 |
| update-external.yml / schedule | update-external / Validate inputs | 9 / 0 | 4 / 6 | 2 / 3 | 30 / 0 | 4 / 5 | 2 / 13 |

## 4. 構成の差と読み方の注意（事実だけ）

初回と 2 回目の間のジョブの構成の差:

- PR タイトルの検査は `ci.yml` の中のジョブから `pr-title.yml` の単独の workflow に移った（2026-11-30）。`ci.yml` の `pull_request` と `push` の初回の表にあった `PR title (Conventional Commits)` の行は、2 回目の `ci.yml` には無い。
- macOS の hook 試験の 2 ジョブ（`hook script tests (macos-latest)`・`(macOS bash 3.2)`）は PR では起動せず、`main` への `push` では必ず起動する（2026-12-08。`.github/workflows/ci.yml` の job 単位の `if:`）。2 回目の `ci.yml` の `pull_request` では 30 件とも除外で、集計に入っていない。そのため PR の系統の 2 つの値の差には、このジョブの有無が入る。
- `make api-diff (cargo-semver-checks)` のジョブが加わった。
- `ai-review.yml` のジョブの名前と数が変わった（初回は `codex / ...` の 3 ジョブ、2 回目は `ai-review / ...` の 10 ジョブ）。名前の違うジョブは別の行で、同じジョブの比較ではない。
- `main-red-notify.yml` は 2 回目の取得にも含まれていない（集計の系統に無い）。

標本と取得の事実:

- 取得は各系統の直近 30 件までの完了した実行。2 回目の `ci.yml` の `push` は 30 件のうち 13 件が success・failure 以外で除外され、17 runs になった。他の系統の除外は 0 件。
- 初回は PR の系統が 7 runs、`scheduled.yml` が 0 runs。2 回目は `scheduled.yml` が 1 run（手動起動の枠）。標本の件数が系統・時点で違う。
- 読み方の他の注意（待ちと実行を分ける・キャッシュの hit と miss を分けていない・runner の時間の揺れ・`cancelled` の除外・`pull_request` の系統が PR 側で書き換えた定義の実行を含みうる）は `task-6-ci-timing.md` §5 を参照する。

予算・周期・対象・契機・「1 回あたり」の読み方は、`TASK-66` の後続の段（Issue #212 以降）と利用者が決める。`task-6-ci-timing.md` §6 の判定欄は空のまま。

## 5. CI の時間の予算の案（2/6。Issue #212）

### 5.1 位置づけ

- 2/6 の受け入れ条件は「予算の案の表がある」「案の根拠が実行時間の記録にある」の 2 点。5.3 が表で、根拠の列は 3.1 の行を指す。
- この節の値は Claude の案で、決定でも承認でもない。決めるのは利用者で、6/6（Issue #216）で行う。`task-6-ci-timing.md` §6 の判定欄は空のまま。`ACPT-7`。
- 入力は 2 回目（2026-12-20）の記録。初回は構成が変わったため根拠に使わない（4 節）。
- 時間を理由に安全の検査を PR から外す案は出さない。上限を超えたときの手段は 5.6 に選択肢として並べるだけで、選ぶのは利用者。

### 5.2 「1 回あたり」の読み方の案

| 選択肢 | 量 | 利点 | 欠点 |
| --- | --- | --- | --- |
| (i) 壁時計 | 3.1 の壁時計（待ちを含む） | PR を出した人がマージを待つ時間に直結する | 並列を増やすと、runner の消費が増えても値が縮む |
| (ii) ジョブ合計 | 3.1 のジョブ合計 | runner の消費を見られる | 待つ時間と一致しない |
| (iii) 両方に別々の上限 | 両方 | 上の 2 つの欠点を打ち消す | 上限が 2 つになる |

- 案: (iii)。PR ごとと main への push は壁時計を主、ジョブ合計を副にする。定期は 1 ジョブの実行時間と 1 回のジョブ合計を主にする（定期は誰も待たないため）。
- 分位の使い方の案: 予算は p90 と比べ、最大は外れ値として記録に残す。3.1 の分位は最近傍順位で、標本は 30 件まで（1 つの系統で 17 件のものもある）ため、p90 は上から 2〜3 件目の値に近い。

### 5.3 予算の案の表

3.1 の値は 2 回目の列をそのまま写した。「余裕」と「上限 ÷ p90」は、この節で計算した値（案 − p90、案 ÷ p90。小数第 3 位を四捨五入して小数第 2 位まで表示）。単位は秒。

| 群 | 系統 | 量 | 実測 中央値 / p90 / 最大（3.1 の行） | 予算の案（推奨） | 代案 | 余裕（この節で計算） | 上限 ÷ p90（この節で計算） |
| --- | --- | --- | --- | --- | --- | --- | --- |
| PR ごと | ci.yml / pull_request | 壁時計 | 376 / 423 / 535（PR ごと） | 600（10 分） | 120（現行の目安。`.claude/rules/github-actions.md` のチェックリスト 11）、900（`make build + make test`・`make lint` の timeout の 15 分） | 177 | 1.42 |
| PR ごと | ci.yml / pull_request | ジョブ合計 | 1093 / 1262 / 1407（PR ごと） | 1800（30 分） | 1500（25 分） | 538 | 1.43 |
| PR ごと | pr-title.yml / pull_request | 壁時計 | 19 / 31 / 37（PR ごと） | 120（2 分） | 60 | 89 | 3.87 |
| PR ごと | ai-review.yml / pull_request | 壁時計 | 170 / 273 / 880（PR ごと） | 予算に数えない参考の行 | 600（10 分）を上限にする | - | - |
| main への push | ci.yml / push | 壁時計 | 884 / 925 / 1063（main への push） | 1200（20 分） | 1500（25 分） | 275 | 1.30 |
| main への push | ci.yml / push | ジョブ合計 | 2450 / 2623 / 2637（main への push） | 3600（60 分） | 3000（50 分） | 977 | 1.37 |
| 定期 | scheduled.yml / workflow_dispatch | 1 ジョブの実行、1 回のジョブ合計 | 実測は枠だけ（壁時計 14 秒、ジョブ合計 6 秒。定期）で、根拠にならない | 1 ジョブ 3600（60 分）、1 回のジョブ合計 18000（300 分）。記録に無い（見込み） | 取り直した後に決める | - | - |
| 定期 | update-external.yml / schedule | 壁時計 | 186 / 277 / 306（定期） | 予算に数えない参考の行 | 600（10 分） | - | - |

推奨の理由:

- PR の壁時計は 10 分。p90 の 1.42 倍で、最大 535 秒も収まる。先行の慣行（5.5）の 10 分の目安とも合う。現行の目安 120 秒は、実測の中央値 376 秒の 0.32 倍で、守れていない（5.6）。
- PR のジョブ合計は、p90 の約 1.4 倍。壁時計の上限と同じ倍率にして、2 つの上限の厳しさを揃える。
- main への push は、壁時計の中央値 884 秒が macOS の 2 ジョブ（実行 p90 は 811 秒と 826 秒）で決まるため、PR より長い上限にする。p90 の 1.30 倍で、最大 1063 秒に 137 秒の余裕。余裕が小さいので、macOS の runner の待ちが延びると超えうる。代案の 1500 秒は p90 の 1.62 倍。
- 定期は、検査が結線されていない（`TASK-681`）ため、時間の記録が根拠にならない。推奨の値は GitHub ホステッドの 1 ジョブの上限（5.5）に収めるための見込みで、結線の後に取り直す。
- 既存の `timeout-minutes`（`ci.yml`）との照合: `make build + make test` と `make lint` は 15 分、`make it-db-ci` は 20 分、`make api-diff` は 30 分。PR の壁時計 600 秒は、`make build + make test`・`make lint`（15 分）、`make it-db-ci`（20 分）と `make api-diff`（30 分）の timeout より短い（10 分のジョブは 600 秒と同値で、`ci-complete` の 5 分は 300 秒）。そのため、ジョブが timeout 近くまで走る前に予算の超過として見える。実測の最長ジョブは 3.2 の `make build + make test`（実行 p90 372）と `secret scan`（同 357）。

### 5.4 枠に入る予定の試験の見込み

周期と対象は 3/6〜5/6 の範囲で、ここでは決めない。5.3 の定期の枠が入れ物として足りるかを見るだけ。spec の本文は写さない。数値は spec の PoC のパラメータで、要件の値ではない。`docs/spec` はこの作業の環境に無く、数値は確かめていない。

| 行 | 内容 | 1 回あたりの時間の見込み |
| --- | --- | --- |
| `ACPT-33` | 適合性テストの回帰 | 未測定（この repo の CI での実行時間は記録に無い） |
| `ACPT-37` | 不変条件の試験 | 未測定 |
| `ACPT-38` | fuzz の周期と実行時間 | 未測定 |
| `ACPT-39` | fuzz の追加の対象と方式 | 未測定 |
| `ACPT-44` | 変異と故障の流し直し | 未測定 |

- 測っていない値を推測で置かない。3/6〜5/6 の案の作成時に、spec の該当行を読んで数値を ID 付きで拾い、PoC の環境と CI の runner は機材が違うことを注記して、この表に足す。
- 2026-12-20 追記（Issue #213）: `ACPT-33`・`ACPT-37` の見込みは `task-66-acpt-33-37.md` の 6.2 に置いた。上の表の行は書き換えない。
- 2026-12-20 追記（Issue #214）: `ACPT-38`・`ACPT-39` の見込みは `task-66-acpt-38-39.md` の 7.2 に置いた。上の表の行は書き換えない。
- 2026-12-20 追記（Issue #215）: `ACPT-44` の見込みは `task-66-acpt-44.md` の 8.2 に置いた。上の表の行は書き換えない。
- 入れ物として足りるかの確かめは、数値が揃った後に 5.3 の定期の行（1 ジョブ 60 分、1 回の合計 300 分）と照らして行う。

### 5.5 先行の慣行

- PR の検査を 10 分程度に保つ目安: XP の「ten-minute build」と、Martin Fowler の Continuous Integration の記事（Keep the Build Fast）。
- GitHub ホステッドの runner の 1 ジョブの実行時間には上限がある（GitHub の文書の usage limits）。値は 6 時間と読んでいるが、この作業では公式の文書で確かめていない。確かめるまで、5.3 の定期の値の根拠に数えない。
- PR 時の短い fuzz と定期の長い fuzz の分け方（OSS-Fuzz の CIFuzz・ClusterFuzzLite）は、3/6〜5/6 の案の作成時に公式の文書で確かめる。この節には既定の秒数を書かない。
- 2026-12-20 追記（Issue #214）: CIFuzz・ClusterFuzzLite の確かめた結果は `task-66-acpt-38-39.md` の 7.6 に置いた。上の文は書き換えない。

### 5.6 6/6 で利用者が決める論点

- 5.3 の各行の予算の値（推奨か代案のどれか）
- 「1 回あたり」の読み方（5.2 の (i)〜(iii)）
- main への push を、PR ごとの群に数えるか別の群にするか（2 節の未決）
- `ai-review.yml`・`update-external.yml` を予算に数えるか
- `.claude/rules/github-actions.md` のチェックリスト 11（PR の壁時計 2 分以内の目安）と実測の食い違いの扱い。規約を直すなら別の PR
- 上限を超えたときの手段（並列化・キャッシュ・定期への振り分けなど）の優先。安全の検査を PR から外すかは利用者の判断
- 定期の予算を、検査の結線（`TASK-681`）の後に取り直すか

## 6. ACPT-33・ACPT-37 の周期と対象の案（3/6。Issue #213）

本文は 30 KB の予算のため `docs/records/task-66-acpt-33-37.md` に置いた（原文のまま。後続の段もこの索引から分ける）。

## 7. ACPT-38・ACPT-39 の周期と対象の案（4/6。Issue #214）

本文は 30 KB の予算のため `docs/records/task-66-acpt-38-39.md` に置いた（原文のまま）。

## 8. ACPT-44 の流し直しの契機と追加の対象の案（5/6。Issue #215）

本文は 30 KB の予算のため `docs/records/task-66-acpt-44.md` に置いた（原文のまま）。

## 9. 利用者の決定（6/6。2026-12-22。Issue #216）

選択肢への回答で、伺ったのは Claude、問いと説明の文も Claude が書いた。選ばれたのは「案どおり・定期は仮」。上の節の文は記録した時点のもので、書き換えない。

- **予算**: 5.3 の推奨の値。

| 群（`ci.yml`） | 壁時計 | ジョブ合計 |
| --- | --- | --- |
| PR ごと | 600 秒 | 1800 秒 |
| main への push | 1200 秒 | 3600 秒 |
| 定期（仮の値） | 1 ジョブの実行時間 3600 秒 | 1 回 18000 秒 |

- **定期の値は仮**で、検査を結線した後（`TASK-681`）に測り直す。
- **5 項目の周期**: `ACPT-33` は日次とリリースの前（6.3 の (c)）、`ACPT-37` は日次（6.4.1 の (b)）、`ACPT-38` は日次で 6 対象 × 30 分（7.3 の (b)）、`ACPT-39` は週次の別の起動（7.4.2 の (b)）、`ACPT-44` は軽いものを PR ごと。別のビルドが要る形の置き場は、案の 8.3 の (c) のとおりと読む（Claude の読み）。
- Claude の読み（決定ではない）: 次の 3 点は、伺いで名指ししなかったが推奨の側で読む。「1 回あたり」は 5.2 の (iii)（壁時計とジョブ合計の両方）、`pr-title.yml` は 120 秒、`ai-review.yml`・`update-external.yml` は予算に数えない。
- **決めていないこと**: 5.6 と、6〜8 節の本文の 6.6・7.7・8.7 の論点のうち、上の予算と周期で答えていないものは全て未決。主なもの:
  - fuzz に使う nightly を CI でどう扱うか（7.7）。日次の fuzz を結線する前に伺う。
  - 定期の「1 回」を 1 回の起動と読むか、1 日の合計と読むか（7.5・7.7）。週次が日次と重なる日は、1 日の合計なら 18000 秒を超える。
  - 上限を超えたときの手段の順、`.claude/rules/github-actions.md` のチェックリスト 11（2 分以内の目安）の直し。
  - 足す試験の順と採否、`ACPT-39` の 5 番目の入口の担当、「検査に関わるコード」の範囲。
- 行のステータスと要求値は変えない（`ACPT-7`）。workflow はこの決定だけでは変えない。
