# 依存の検査の拡張点（`deps-audit`。TASK-6 6/10・TASK-680 2/6）

`.claude/rules/github-actions.md` の同名の節を移した（元は原文。冒頭と契約 6・10 の結線の記述だけ 2/6 で直した）。文中の `./<rule>.md` は `.claude/rules/<rule>.md`。

`ci.yml` の `deps-audit` は、cargo-deny・cargo-audit を版固定 + SHA256 検証で導入して版を照合し、監査の対象の commit を取得したうえで、TASK-679 の入口 `make audit-fetch`・`make audit-run` により 5 つの検査を 2 つの lockfile で流す（TASK-680 2/6。#1040）。（→ 2026-12-23: 導入は `scripts/install-audit-tools.sh` を呼ぶ形に替え、定期の監査と共通にした。版と SHA256 は、取得した commit の `ci.yml` の `env` から読む。#7550）
緑は 5 つの実行の成功を表すだけで、DPOL-34 の確定ではない（ACPT-7）。ジョブ名の「frame」は利用者の指示待ちで残している。結線の前提は TASK-668・TASK-679 で、定期の系統の枠は `scheduled.yml`（#54）で、定期の監査の結線は TASK-681（#1046）。（→ 2026-12-22: `scheduled.yml` は `schedule`・`workflow_dispatch` で依存の監査を流す形に結線した。GitHub の上の実行は未確認。`docs/records/task-681-scheduled-audit.md`）
結線の契約は次のとおり。値は spec の ID で引き、本文は写さない。

1. ジョブ ID `deps-audit` を変えず、`ci-complete` の `needs` から外さない。`if:` による skip・`continue-on-error`・`paths` フィルタを付けない（DPOL-34）。
2. 処理は TASK-679 の監査の入口（`scripts/` と make ターゲット。名前は未定）を呼ぶ。`ci.yml` に検査のロジックを書かない。
3. DPOL-33 を満たす。advisory DB は実行の前に 1 回だけ取得し、以後の実行に取得なしの指定（cargo deny は `--disable-fetch`、cargo audit は `--no-fetch`）を付ける。
    使った DB の commit と取得日を記録し、`Cargo.lock` を書き換えない。具体の手順は TASK-679 で決める（未定。cargo-audit の取得の方法、記録の様式、
    `--locked` を持たない cargo-audit 0.22.2 での lock の不変の確かめ方を含む）。`./dependency-policy.md` の手元の手順はこの契約の実装ではない。
4. 対象はルートの `Cargo.lock` と、別 workspace の `crates/trial-deps/fuzz/Cargo.lock` の両方で、合否に両方を含める（`crates/trial-deps/README.md` の「依存の監査」。DPOL-33・DPOL-34）。
5. cargo-deny の設定は TASK-668 の厳格版 `deny.toml` だけを使う。例外（`ignore`・`skip`・許可の追加）を足すかは人が決め、足すときは理由・期限・範囲を同じ場所に書く（DPOL-20・DPOL-35）。
    cargo-audit が読む設定は `deny.toml` では制御できないため、承認済みは「無し」（暫定。足すかは人が決める）に固定する（DPOL-34）。
    cargo-audit を起動する前に毎回 `scripts/check-audit-config.sh`（2 段。DPOL-33・DPOL-34）を同じ環境・同じ cwd で通し、非 0 なら失敗にする（検査不能の 2 も失敗）。
    - 取得を兼ねる cargo-audit の前は `scripts/check-audit-config.sh fetch`（`make audit-cfg`）。`CARGO_HOME` が未設定か空（既定の置き場）であることを確かめ、設定されていれば 2（両方の段で同じ）。
    - `--no-fetch` の cargo-audit の前は `scripts/check-audit-config.sh no-fetch`（`make audit-cfg-nofetch`）。`CARGO_HOME` が設定されていれば 2。`$HOME/.cargo/advisory-db` が git の作業ツリーの最上位で、`crates/` に advisory があり（空でないことの確認）、変更（未追跡・無視されたファイルを含む）が無いことを確かめ、満たさなければ 2。cargo-audit 0.22.2 は DB の置き場を `$CARGO_HOME/advisory-db` から決め、空の DB でも `--no-fetch` が検出 0 で進むため。
    - 限界: HOME の差し替えと偽の git リポジトリ（作業ツリー・advisory 1 件以上・変更なしを満たす偽の DB）は防げない。DB の git の設定・index の細工（skip-worktree・assume-unchanged・sparse-checkout 等）も偽の git リポジトリと同じ種類で防げない（git status は `core.fsmonitor` を空にし、未追跡・無視されたファイルも出し、`--no-optional-locks` で流す）。限界として TASK-679 で追う（DPOL-33・DPOL-34）。
    - `cargo audit` ではなく `cargo-audit audit` を直接起動する（`.cargo/config.toml` の alias による差し替えを避ける。DPOL-34）。
    - argv は固定し、`--ignore`・`--stale`・`--target-arch`・`--target-os`・`--no-yanked`・`--db`・`--url`・`-D` を外から渡し込まない（DPOL-34）。
    - cwd は lockfile ごとに固定する（`-f` で渡す lockfile のディレクトリの設定は読まれない。DPOL-34）。
    - ガードの出力の行を監査の記録に含める（様式は TASK-679 で決める。DPOL-33・DPOL-34）。
6. 4 検査と cargo-audit の 5 つがすべて成功したときだけ緑にする（DPOL-34）。緑は DPOL-34 の合格を意味しない（判定は人。ACPT-7）。
    結線したらジョブ名から「frame」を外す見込みである（TASK-680 で名前が変わりうる）。ただし、このジョブの context は 2026-11-28 に ruleset の required へ個別に登録した（「必須チェックと集約ジョブ」の節）。名前を変えると、登録済みの古い context の削除と新しい context の追加になり、利用者の承認の範囲（同節）の外である。名前を変える PR を作る前に利用者の指示を待つ。
7. 同じ入口を定期の実行（`scheduled.yml`・TASK-681）からも呼べる形に保つ（DPOL-35）。
8. 道具の版は `env` の版と SHA256 を同時に更新する。現在の版は暫定で、人が確定する。（→ 2026-12-23: 導入の手順を `ci.yml`・`scheduled.yml` に書かない。2 つとも `scripts/install-audit-tools.sh` を呼ぶことを `scripts/hooks/test-hooks-33.sh` が確かめる。#7550）
9. 公開ログには版・件数・advisory ID 程度だけを出し、秘密値は出さない（SECR-23）。
10. 監査の対象の commit は、PR では `github.event.pull_request.head.sha`、push では `github.sha` とし、merge commit を監査しない（`crates/trial-deps/README.md` の「依存の監査」。DPOL-34。#6032）。
    - 取得は `actions/checkout` の `ref` を使わず、secret-scan と同じ匿名の `git fetch --depth=1` で行う（secret-scan が作業ツリーを展開するのは trusted の main の先端だけで、PR の head は `update-ref` でオブジェクトだけを取る。deps-audit は PR の head の作業ツリーを展開する点が違う。`scripts/check-ci-complete.sh` の `with_ok` が `ref` を許さず、`permissions: {}` を保つため。取得の前にはリポジトリが無いので `scripts/` には置けない）。
    - 取得した commit の sha を固定の書式（`deps-audit target: <sha> (event: ...)`）でログに出し、入力の sha と一致しなければ失敗にする。契約の 4 の両方の lockfile は、この同じ commit から読む（取得の step が存在を確かめる）。
    - 監査の入口と `deny.toml` は PR の head の版が走り、PR が書き換えられる（secret-scan の trusted の方式とは違う）。2/6（#1040）は PR の head の版のまま結線した。2026-12-22 の利用者の決定（`D-2026-12-22-1` の (3)(b)）で、監査の入口と `deny.toml` は PR の head の版で動かし、ジョブの `permissions: {}` を保つ。PR が設定を緩める変更のうち、検査で止まるのは一部だけで、残りはレビューで見つける（検査を足すのは #7500）。範囲・期限（過ぎたら失効して伺い直す）・残る危険の正は `docs/records/deps-audit-trust-shape.md`。（→ 2026-12-22: `TASK-681` の結線の後も続け、期限は 2027-06-12 だけ。同記録の追記。弱まる防御: PR が監査の入口と `deny.toml` を自分の版に書き換えられる形が、結線の後も 2027-06-12 まで続き、結線のときの再判断は無くなった〔利用者の決定〕）
    - 定期の系統（TASK-681）の対象の commit は未定（TASK-681 で決める）。（→ 2026-12-22: 利用者の決定で `main` の版を監査する。#1045 の issuecomment-7962235124）

## 2/6 結線時点の未決と、その後の決定（#1040）

- fuzz の licenses の `libfuzzer-sys` の NCSA は、2026-12-22 の利用者の決定（`D-2026-12-22-1` の (3)(a)）で crate と版を限った例外にした（`deny.toml`。期限 2027-06-12）。承認の行はこの決定を指す。
- licenses の例外 2 件（`r-efi`・`libfuzzer-sys`）を持つ `deny.toml` のまま監査してよい（利用者の決定 2026-12-22。条件付き。#1040 の issuecomment-7946554927。spec の `D-2026-12-22-4` の (3)(c)）。条件は、本番の依存で例外が 1 件も効いていないことを CI の検査で確かめ続けること（`libfuzzer-sys` が fuzz の workspace の外に現れたら落ち、`r-efi` の式が変わったら落ちる）。条件の検査は `make lint` の中の `license-exceptions` で、CI の `lint` ジョブで走る。検査が見るのは出所・版・式・置き場で、例外を抜いた監査を流し直すものではない。結果を `DPOL-34` の確かめに使えるのは、条件の 2 つの検査が CI で動き、両方に合格している間に限る（同 (4)(c)。記録者の読み）。`DPOL-35`（定期の実行）と `DPOL-19` に及ぶかは未決（同 (5)(b)）。（→ 2026-12-22: 毎日の監査も、同じ条件で例外を持つ `deny.toml` のまま流してよい〔利用者の決定。#1045 の issuecomment-7963135604。spec の `D-2026-12-22-10` の (3)(m)。`D-2026-12-22-4` の (5)(b) の `DPOL-35` の分への答えとするのは `D-2026-12-22-10` の (4)(l)（記録者の読み）〕。`advisories.ignore` は認めない。`DPOL-19` は未決のまま）これは `DPOL-34` を満たした・確定したという記録ではない（ACPT-7）。
- 信頼の形は 2026-12-22 に決まった（上の契約 10）。
- `CARGO_HOME` が runner で設定されていると入口は 2 で止まる。止まったときは理由をコメントに書いたうえで直す。

2026-12-23 の追記（上の文は記録した時点のもので、書き換えない。#7500）: `make audit-run` は `deny.toml` の設定の値と例外の前提の検査も流し（定期の実行にも届く）、crates.io の index を読めない実行は 2 にする。workflow は変えていない。内容は `docs/records/task-680-deps-audit-ci.md`。
