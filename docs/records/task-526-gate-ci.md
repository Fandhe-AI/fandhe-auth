# TASK-526 Gate の試験を CI で流す記録

`TASK-526` の記録の置き場。振る舞いは `CSRF-8`（試験の中身は `CSRF-1`・`CSRF-4`・`CSRF-5`・`CSRF-7`・`CSRF-20`・`CSRF-22`）。
1/4（Issue #634）の節を埋め、2/4（#635）以降は各 Issue で追記する。

この文書は時点の記録で、規則の正本ではない。実行したコマンドと出力の事実だけを書き、判定・「確定」への変更・例外の承認は人が行う（`ACPT-7`）。
spec の本文は転記せず ID で引く。

## 1/4 Gate の単体試験の CI での実行（#634）

### 1. 目的と範囲

- `TASK-523` で作った Gate の拒否・通過の試験が CI で実行されること、期待を崩すと失敗することを確かめて記録する。
- `.github/`・`Makefile`・`scripts/`・`crates/` は変えていない。専用のジョブは足していない（同じ試験の二重実行になるため）。

### 2. 基準

- base: `origin/main` の `7783405c`。`docs/spec` の pin: `503b0ee7826cea8a3341ec5391b6b693cd381ced`。
- `cargo 1.100.0`・`rustc 1.100.0`。

### 3. 結線の経路

- `ci.yml` の `build-test` ジョブ（`make build + make test`）→ `make test` → `cargo test --workspace --locked`。
- `build-test` にジョブ単位の `if:` は無い。

### 4. CI での実行

`pull_request` の run `51143413455`（head `6dd2ee7b`、結果は success）の `build-test` ジョブのログで数えた。

| module・試験 | ok の件数 |
| --- | --- |
| `csrf_gate::tests` | 16 |
| `csrf_gate::decide_tests` | 10 |
| `csrf_gate::exclusion_tests` | 14 |
| `csrf_gate::get_route_tests` | 4 |
| `csrf_gate::origin_reject_tests` | 7 |
| 単体試験の合計 | 51 |
| `crates/core/tests/csrf_gate_switch_scan/`（走査） | 17 |

- 上の base で手元で流した件数（`--lib csrf_gate::` と `--test csrf_gate_switch_scan`）も同じで、`ignored` は 0 件。
- この記録を含む PR 自身の CI は未検証。

### 5. 陽性対照（〔仮想〕）

使い捨ての worktree（上の base）で、手元で流した。CI の run で失敗を観測したものではない。各ケースの後に変更を戻し、コミットしていない。
コンパイルエラーで終わったケースは無い。(i)〜(iii) の対象は `crates/core/src/csrf_gate.rs`。

| ケース | 一時の変更 | コマンド | 終了コード | 結果 |
| --- | --- | --- | --- | --- |
| (i) 拒否が緩む | `decide` の `Sec-Fetch-Site` の許可に `same-site` を足す | `--lib csrf_gate::` | 101 | 45 成功・6 失敗 |
| (i) 同上 | 同上 | `make test` | 2 | `core` の lib の試験で同じ 6 件が失敗して止まった |
| (ii) 通過が止まる | 同じ許可から `same-origin` を外す | `--lib csrf_gate::` | 101 | 41 成功・10 失敗 |
| (iii) 試験の module が外れる | `decide_tests` の `#[cfg(test)]` と `mod` を消し、ファイルは残す | `--test csrf_gate_switch_scan` | 101 | `k5_receiver_only_on_test_side` が失敗（K5 は `decide_tests.rs` の 1 件） |
| (iii) 同上 | 同上 | `--lib csrf_gate::` | 0 | 41 成功（10 件が流れない） |

(i) で失敗した試験（`csrf_gate::` の下）:

- `decide_tests::wrong_implementations_are_detected`
- `origin_reject_tests::cross_and_same_site_with_bad_or_missing_origin_is_403`
- `tests::decide_matches_table`・`tests::fourteen_cases_pass_with_decide`・`tests::rejection_status_follows_table`・`tests::runner_detects_checking_only_site_and_origin_on_excluded_path`

(ii) で失敗した試験（`csrf_gate::` の下）:

- `decide_tests::mode_and_dest_do_not_affect_non_excluded_paths`・`decide_tests::same_origin_is_decided_without_origin`
- `exclusion_tests::browser_headers_on_non_excluded_path_follow_csrf_1`・`exclusion_tests::non_excluded_path_still_uses_sec_fetch_site_and_origin`
- `get_route_tests::post_same_origin_changes_store_on_every_route`・`get_route_tests::receiver_splits_target_and_headers`
- `tests::decide_matches_table`・`tests::fourteen_cases_pass_with_decide`・`tests::rejection_status_follows_table`・`tests::runner_detects_checking_only_site_and_origin_on_excluded_path`

### 6. 検知されない形（〔仮想〕）

同じ条件で流した。次はどれも、走査と `--lib csrf_gate::` の両方が終了コード 0 だった。

| 一時の変更 | 走査 | `--lib csrf_gate::` |
| --- | --- | --- |
| `decide_tests` の宣言とファイルを両方消す | 17 成功 | 41 成功 |
| 試験の 1 件に `#[ignore]` を付ける | 17 成功 | 50 成功・1 ignored |
| `#[test]` の関数を 1 件消す | 17 成功 | 50 成功 |

### 7. 受け入れ条件との対応（事実だけ）

- Gate の拒否・通過の試験は、CI の `build-test` ジョブで実行されている（4 節）。
- 拒否・通過の期待を崩す変更では、CI と同じコマンドの `make test` が手元で 0 以外の終了コードになった（5 節の (i)）。(ii) は絞ったコマンドだけで確かめた。

### 8. 限界と未決（人が決める）

- 結果は〔仮想〕。組込み先の本番の経路・Gate の登録・DB の確認は残る。発見的な走査は人のレビュー（`TASK-83`）の代わりにならない（`CG-2`）。
- 6 節の形を検知する検査を足すかは #636 か人の判断。
- Gate なしの対照は #635、対照が成立しないときに失敗させる仕組みは #636、契機・周期・実行時間は #637。
- 専用のジョブ・`make` の入口を足すか、必須チェックの登録を変えるか。
- 判定: （人が記入）

## 2/4 Gate 無しの対照の CI での実行（#635）

### 1. 目的と範囲

- `TASK-524`（#629）で作った Gate 無しの対照が CI で流れていることを確かめて記録する（`CSRF-8`。関連: `CSRF-1`・`CSRF-2`・`CSRF-7`）。
- `.github/`・`Makefile`・`scripts/`・`crates/` は変えていない。専用のジョブは足していない（同じ試験の二重実行になるため。`docs/records/task-66-acpt-44.md` 8.3 の (c) の案とも食い違わないと読んだ。(c) は案で、決定ではない）。

### 2. 基準

- base: `origin/main` の `d3fcc47b`。`docs/spec` の pin: `503b0ee7826cea8a3341ec5391b6b693cd381ced`。
- `cargo 1.100.0`・`rustc 1.100.0`。

### 3. 対照の置き場と結線

- 試験は `crates/e2e-harness/tests/csrf_attack_env.rs`（Unix だけ。ファイル冒頭が `#![cfg(unix)]`）。3 件に `#[ignore]` は無い。

| 試験 | 照合する条件 |
| --- | --- |
| `same_request_is_rejected_when_gated_and_changes_state_when_ungated` | 3 form で同じ要求が、`Gated` は 403・状態不変、`Ungated` は 200・状態が変わる |
| `ungated_three_attacks_in_order_all_change_state` | `Ungated` で 3 form を順に送り、全て状態が変わる |
| `ungated_still_needs_a_matching_cookie_and_post` | `Ungated` でも Cookie の不一致・無しは 401、`GET` は 405、状態不変 |

- 結線は `ci.yml` の `build-test` ジョブ → `make test` → `cargo test --workspace --locked`。`build-test` にジョブ単位の `if:` は無い。
- `Ungated` は `tests/` の中だけにあり、環境の構築時に固定する。feature・環境変数・実行時の切り替えは無い（`CSRF-7`）。

### 4. 実行の結果

- CI: `main` への `push` の run `51151424886`（head `665cf639`、結果は success）の `build-test` ジョブ（`make build + make test`）のログ。
- 上の head と base の差は `docs/` の 4 ファイルだけである。

| 実行 | 上の 3 件 | この試験ファイル全体 |
| --- | --- | --- |
| CI（run `51151424886`） | 全て ok | 25 passed・0 failed・0 ignored |
| 手元（`cargo test -p fandhe-auth-e2e-harness --locked --test csrf_attack_env`。終了コード 0） | 全て ok | 25 passed・0 failed・0 ignored |

- CI のログでは出力の順が入れ替わり、`Running tests/csrf_attack_env.rs` の直後の `test result:` は別の試験のものになる。上の件数は、3 件の名前を含むまとまりから数えた。
- この記録を含む PR 自身の CI は未検証。

### 5. 対照の種類

- CI で流れるのは、ブラウザを使わない対照である。ログインで得た Cookie と、手で付けた `Sec-Fetch-Site: same-site`・`Origin: null` を攻撃対象へ直接送る。別 origin のページからブラウザが送ったものではない。
- 実ブラウザの対照（`csrf_same_site_attack_succeeds_ungated_ten_runs_chrome`・`_firefox`）は、上の CI の run では `ignored` で、`make e2e-chrome`・`make e2e-firefox` で流す。
- ブラウザの結果は `docs/records/task-524-csrf-e2e.md` の 5/8・8/8 にある（Chrome は通過の記録があり、Firefox は未検証）。今回は流していない。

### 6. 受け入れ条件との対応（事実だけ）

- Gate 無しの構成で状態が変わる対照は、CI の `build-test` ジョブで実行されている（4 節）。

### 7. 限界と未決（人が決める）

- 結果は〔仮想〕。実機・組込み先の本番の経路・Gate の登録の確認に数えない。
- ブラウザを使わない対照で足りるとするか、ブラウザの対照を CI に載せるか。
- 対照は `crates/e2e-harness/tests/` にある。core の試験専用の受付（`crates/core/src/csrf_gate/test_receiver.rs`）には Gate 無しの受付が無い。core 側にも置くか。
- 対照が成立しないときに失敗させる仕組みと、黙って流れなくなる形（`#[ignore]`・試験の削除・`#![cfg(unix)]`）の検知は #636。
- 契機・周期・実行時間は #637。専用のジョブ・`make` の入口・必須チェックの登録を足すか。
- 判定: （人が記入）

## 3/4 対照が成立しないときの失敗（#636）

### 1. 目的と範囲

- Gate 無しの対照の攻撃が成功しなければ試験が失敗すること、対照が黙って流れなくなる形を検知することを試験にする（`CSRF-8`。関連: `CSRF-7`）。
- 変えたのは `crates/e2e-harness/tests/` と `crates/core/tests/csrf_gate_switch_scan/` だけ。`.github/`・`Makefile`・`scripts/`・`Cargo.toml`・`Cargo.lock`・`crates/*/src/` は変えていない。`GateMode`・feature・環境変数は足していない。

### 2. 基準

- base: `origin/main` の `1ad6caa7`。`docs/spec` の pin: `503b0ee7826cea8a3341ec5391b6b693cd381ced`。

### 3. 仕組み

- 対照の照合を関数にし（応答 200・状態の変化・`Ungated` の記録の 1 件）、3 種の form で成功することと、攻撃が成功しない形（`Gated`・`Observe`・偽の Cookie・想定と違う `Sec-Fetch-Site` で記録が一致しない形）で失敗を返すことを常設の試験にした。
- ブラウザの対照の集計を純粋な関数に切り出し、`runs = 0` と件数の欠けを失敗にした。ブラウザ無しの試験で確かめる。
- 走査 K6（`control.rs`）: 必須の試験 6 件が `#[test]` だけの属性で最上位に 1 件ずつあり、`assert` を持ち `return` を持たないこと、内側の属性が `cfg(unix)` だけであること、ハーネスが workspace と試験の対象から外れないことを固定する。読めないときは失敗する。K6 の名前は提案で、人の確認待ち。

### 4. 実行の結果（手元）

| コマンド | 終了コード | 結果 |
| --- | --- | --- |
| `cargo test -p fandhe-auth-e2e-harness --locked --test csrf_attack_env` | 0 | 28 passed・0 failed・0 ignored（base は 25） |
| `cargo test -p fandhe-auth-core --locked --test csrf_gate_switch_scan` | 0 | 20 passed・0 failed・0 ignored（base は 17） |
| `make lint`・`make build`・`make check` | 0 | — |
| `make test` | 0 | 5079 passed・0 failed・246 ignored |
| `cargo test -p fandhe-auth-e2e-harness --locked --test chrome_csrf_attack_env -- --ignored --test-threads=1 csrf_same_site_attack_succeeds_ungated` | 0 | 1 passed（Chrome の Gate 無しの対照 10 回） |

- ブラウザの試験はほかを流していない。Firefox は未検証。
- この記録を含む PR 自身の CI は未検証。

### 5. 陽性対照（〔仮想〕）

手元の一時の変更で流し、各ケースの後に戻した。コミットしていない。

| 一時の変更 | 流した試験 | 終了コード | 結果 |
| --- | --- | --- | --- |
| `Ungated` で状態を変える処理を呼ばない | `csrf_attack_env` | 101 | `same_request_is_rejected_when_gated_and_changes_state_when_ungated`・`ungated_control_succeeds_for_every_form`・`ungated_three_attacks_in_order_all_change_state` が失敗 |
| 照合の関数が常に成功を返す | `csrf_attack_env` | 101 | `control_check_reports_failure_when_the_attack_does_not_succeed` が失敗 |
| 照合の関数の記録の照合を外す | `csrf_attack_env` | 101 | `control_check_reports_failure_when_the_attack_does_not_succeed` が失敗 |
| 対照の 1 件に `#[ignore]` | 走査 | 101 | K6 が失敗 |
| 同上 | `csrf_attack_env` | 0 | 27 成功・1 ignored |
| 対照の 1 件を消す | 走査 | 101 | K6 が失敗 |
| `#![cfg(unix)]` を `#![cfg(windows)]` にする | 走査 | 101 | K6 が失敗 |
| 同上 | `csrf_attack_env` | 0 | 0 件で成功 |
| `csrf_attack_env.rs` を消す | 走査 | 101 | K6 が読めないとして失敗 |

### 6. 受け入れ条件との対応（事実だけ）

- Gate 無しの構成への攻撃が成功しない変更では、試験が失敗した（5 節の 1 行目）。
- 対照が流れない形のうち、`#[ignore]`・削除・`cfg` の変更・ファイルの削除は走査が失敗した（5 節）。

### 7. 限界と未決（人が決める）

- 結果は〔仮想〕。組込み先の本番の経路・実機の確認に数えず、走査は人のレビュー（`TASK-83`）の代わりにならない（`CG-2`）。
- 走査で捕まらない形: `Makefile`・`ci.yml` で試験を絞る変更（`--exclude`・`--skip` など）、走査自身の削除、名前と `assert` を残した中身の骨抜き、Unix 以外の環境。
- 1/4 の 6 節の 3 形（core の Gate の単体試験の削除・`#[ignore]`・`#[test]` の欠け）は今回の範囲に入れていない。足すかは人が決める。
- ブラウザの対照を CI に載せるか、契機・周期・実行時間は #637。専用のジョブ・必須チェックの登録を足すか。
- 判定: （人が記入）

## 4/4 流す契機・周期・実行時間（#637）

### 1. 目的と範囲

- Gate の単体試験・Gate 無しの対照の契機・周期・実行時間を、`TASK-66` の決定と並べて記録する（`CSRF-8`。関連: `ACPT-44`）。
- 変えたのはこの記録だけ。`.github/`・`Makefile`・`scripts/`・`crates/` は変えていない。

### 2. 基準

- base: `origin/main` の `46aeb0f1`。`docs/spec` の pin: `503b0ee7826cea8a3341ec5391b6b693cd381ced`。
- 決定は `docs/records/task-66-ci-budget.md` の 9 節から引く。
- 9 節の決定（CI の時間の予算と周期）を spec に記録したのが `D-2026-12-22-7` の (3)(a) で、残る論点は同 (5)(g) にある。
- `D-2026-12-22-7` は上の pin に無い。spec の main の `01-brainstorm.md` で確かめた。

### 3. 決定と今の設定の対応

| 項目 | 決定 | 今の設定 |
| --- | --- | --- |
| 契機 | `ACPT-44` は軽いものを PR ごと | `pull_request` と main への `push` で `build-test` が流す |
| 周期 | 軽いものに定期の指定は無い | 定期の系統（`scheduled.yml`）には置いていない |
| 実行時間 | PR ごと: 壁時計 600 秒・ジョブ合計 1800 秒。main への push: 1200 秒・3600 秒（`ci.yml` 全体の予算） | Gate 専用のジョブは無く、`make test` の中。`build-test` の `timeout-minutes` は 15 |

- 「Gate の試験と対照は軽いものに当たる」は Claude の読みで、決定ではない。根拠は、追加のビルドの形が要らず `make test` の中で流れることと、4 節の時間。`task-66-acpt-44.md` の 8.3 の (c) の (3) も同じ置き方（案で、決定ではない）。
- 「検査に関わるコードを書き換えた後に流し直す」は、PR の契機に `paths` の絞りが無いため、PR ごとの実行で当たると読む（Claude の読み）。
- main への push の run は、後続に置き換わって `cancelled` になることがある（確かめた 2 件 `51152986382`・`51148644626` はジョブが 0 件）。PR の側の実行が先にある。

### 4. 実行時間の記録

CI の run のログ（`make build + make test` ジョブ）で数えた。`finished in` は試験の実行だけで、ビルドとリンクを含まない。

| 対象 | PR の run `51176910809`（#636 の head `ae4af09b`） | main への push の run `51178973158`（`46aeb0f1`） |
| --- | --- | --- |
| `csrf_gate::` の単体試験 | 51 件 ok | 51 件 ok |
| `csrf_gate_switch_scan`（K6 を含む） | 20 passed・0 ignored・0.41 秒 | 20 passed・0 ignored・0.53 秒 |
| `csrf_attack_env` | 28 passed・0 ignored・0.02 秒 | 28 passed・0 ignored・0.03 秒 |
| ブラウザの対照 2 件（Chrome・Firefox） | `ignored` | `ignored` |

- どちらの run も結果は success。`csrf_gate::` の単体試験は core の lib の試験の一部で、所要時間は個別には測っていない。

`ci.yml` 全体の時間（Gate の試験だけの時間ではなく、増減の原因も分けていない）。取得は 2026-12-22T22:47Z、`gh` 2.107.0・`jq` 1.8.1。単位は秒。実行したコマンドは系統ごとに次のとおり。

```bash
scripts/ci-timing.sh fetch --workflow ci.yml --event pull_request --limit 30 | scripts/ci-timing.sh summary
scripts/ci-timing.sh fetch --workflow ci.yml --event push --branch main --limit 30 | scripts/ci-timing.sh summary
```

| 系統 | 件数 | 量 | 中央値 / p90 / 最大 | 予算 |
| --- | --- | --- | --- | --- |
| `pull_request` | 30（除外 0） | 壁時計 | 505 / 546 / 597 | 600 |
| `pull_request` | 同上 | ジョブ合計 | 1175 / 1307 / 1538 | 1800 |
| `push`（main） | 21（30 件中 9 件を除外） | 壁時計 | 659 / 1093 / 1215 | 1200 |
| `push`（main） | 同上 | ジョブ合計 | 2039 / 3202 / 3304 | 3600 |

- `make build + make test` ジョブの実行時間（中央値 / p90 / 最大）は、`pull_request` が 485 / 530 / 572、`push` が 492 / 513 / 591。
- この標本には、3/4 の試験を含まない run が多い。

### 5. 検討中の点（人が決める）

- `CSRF-8`・`ACPT-44` は検討中のまま。決定が出ていても「確定」にはしない（`ACPT-7`）。
- ブラウザの対照（Chrome・Firefox）を CI に載せるか、載せるなら契機と周期。
- 別のビルドが要る形の契機、変異・故障の追加、「検査に関わるコード」の範囲（`TASK-124`。契機は #4302）。
- 予算を超えたときの手段の順。定期の予算は仮の値（`TASK-681` の後に測り直す）。
- 専用のジョブ・`make` の入口・必須チェックの登録を足すか。
- `CSRF-8` の CI への組み込みは、置き場が組込み先へ動く予定。受け先を人が確かめて記録するまで、今の行の要求を守る（`D-2026-12-03-20` の (4)(c)(i)）。

### 6. 決定が変わったとき・残りが決まったときに設定を合わせる手順

1. 決定の記録（`D-` の ID と `task-66-ci-budget.md` の該当の節）を確かめる。記録が無い間は設定を変えず、検討中の注記を残す。
2. 今の設定との差を、契機・周期・実行時間の 3 点で出す。
3. 差に応じて直す場所を選ぶ。

    | 決定の内容 | 直す場所 |
    | --- | --- |
    | PR ごとのまま | 変えない。この節に日付付きで追記する |
    | PR で流す別のジョブを足す | `Makefile`・`scripts/` に入口を置き、`ci.yml` にジョブを足して `ci-complete` の `needs` に加える。`make ci-needs` の許可リストで止まるキー・`if:`・`uses:`・`runs-on` を使うときは `scripts/check-ci-complete.sh` も同じ PR で直す |
    | 定期に足す | `scheduled.yml`。2026-12-22 の例外の承認は依存の監査に限るため、先に利用者の承認が要る。PR ごとの実行の代わりにしない |
    | 時間の上限を変える | `timeout-minutes`。予算の超過を理由に Gate の試験・対照を PR から外すかは利用者の判断 |

4. `.claude/rules/github-actions.md` のチェックリストに従う。必須チェックの登録（ruleset）は人が行う。
5. `make check`（`ci-needs` を含む）・`actionlint`・`make test`・PR 上の実際の CI で確かめ、変更の前後で `make ci-timing` を取る。
6. CI のログで、4 節の 1 つ目の表の試験が実際に流れ、件数が減っていないことを確かめる。走査 K6 は `Makefile`・`ci.yml` の絞り込み（`--skip`・`--exclude` など）を捕まえないため、省かない。
7. この記録に、決定の ID・変更・実測を日付付きで追記する。前の文は書き換えない。

### 7. 受け入れ条件との対応と限界（事実だけ）

- 決定が出ていない点は 5 節に「検討中」・未決として書いた。
- 決定の後に設定を合わせる手順は 6 節にある。
- 結果は〔仮想〕で、組込み先の本番の経路の確認に数えない。人のレビュー（`TASK-83`）の代わりにならない（`CG-2`）。
- この記録を含む PR 自身の CI は未検証。
- 判定: （人が記入）
