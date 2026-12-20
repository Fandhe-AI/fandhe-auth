# advisory DB の取得と失敗の記録（Step 2）

`.claude/agents/quality/dependency-auditor.md` から原文のまま移した部分（Step 2 の本文全体（47〜60 行目））。「上の」「下の」などの位置の表現は元の本文の順序で読む。 文中の `../../rules/<rule>.md` は `.claude/rules/<rule>.md`。


```bash
cargo deny fetch
```

```bash
scripts/check-audit-config.sh fetch   # 取得を兼ねる先行実行の前の段（CARGO_HOME は未設定か空。非 0 なら流さない）
cargo-audit audit --file Cargo.lock   # cargo の alias で覆われないよう直接起動する
```

2 つ目は cargo-audit の DB の取得を兼ねる（QP-2 の手順）ため、DPOL-33 の取得と監査の分離を満たさない暫定の手順である（正式な手順と記録の様式は TASK-679。`../../rules/dependency-policy.md` の「依存を足す・更新するときの確認手順」と同じ）。
取得はこの 1 回だけで、以後の実行は全て取得なしで流す。報告には「暫定の手順で、DPOL-34 の合格ではない」と書く。
取得の失敗を記録する（DPOL-33）。`cargo deny fetch` は、非 0 で終わったとき、または出力に DB の取得の誤りがあるときに取得の失敗とする（終了コード 0 でも失敗し得るため、出力も読む）。報告の「実行の条件」に cargo-deny の DB の取得の失敗と書き、`advisories` の行は「実行失敗」と書く（手元に残った DB で流した結果を「検出なし」に集計しない）。`cargo-audit audit --file Cargo.lock` は取得と監査を兼ね、advisory の検出でも非 0 で終わるため、終了コードだけで取得の失敗と読まない。出力に DB の取得の誤りがあるとき、または取得の誤りか検出かを出力から読み分けられないときに取得の失敗とし、報告の「実行の条件」に cargo-audit の DB の取得の失敗と書き、`cargo-audit` の行を「実行失敗」と書く。非 0 の終了は、cargo-deny では取得の失敗の記録に使い、cargo-audit では出力と合わせて読む。どちらの道具でも、終了コード 0 や失敗の表示が無いことは取得の成功や DB の版の根拠にしない（次の段落）。
DPOL-33 は Should で、使った DB の commit と取得日の両方の記録を求めるが、今は記録していない。取得日も DB の版も「未記録（TASK-679 で決める）」と書く。取得の開始ログ（`Fetching advisory database from` 等）・終了コード・DB の HEAD・取得元との照合（`ls-remote` 等）は、どれも取得や DB の版の根拠にしない。記録の手順は TASK-679 で決める。

2026-12-19 の追記（#370。TASK-679 1/4。上の文は記録した時点のもので、書き換えない）: 取得を 1 回に固定する入口 `scripts/fetch-advisory-db.sh`（`make audit-fetch`。名前は暫定）を足した。
git で 1 回だけ取得し、もう 1 つの道具の DB はそのローカルの写しから埋める。正式な手順の置き換えは、取得なし・`--locked` の入口ができる 2/4（#371）で行い、今の手順・「参考結果」「未評価」「未記録」の扱いは変えない。
実測（cargo-deny 0.19.8）: 古い DB への通信を塞いだ `cargo-deny fetch` は終了コード 0 で HEAD が古いまま残る（失敗が見えない）。詳細は `docs/records/task-679-audit-run.md`。

2026-12-20 の追記（#371。TASK-679 2/4。上の文は記録した時点のもので、書き換えない）: 取得なし・`--locked` の実行の入口 `scripts/run-dependency-audit.sh`（`make audit-run`。名前は暫定）を足した。取得は `make audit-fetch`、その後の実行は `make audit-run`。`cargo deny fetch` と、取得を兼ねる `cargo-audit audit` の手順は、この 2 つで置き換えられる（規約側の暫定の手順の書き換えは未実施）。cargo-audit には `--locked` が無い。「参考結果」「未評価」「未記録」の扱いは変えない。詳細は `docs/records/task-679-audit-run.md`。

2026-12-20 の追記（#372。TASK-679 3/4。上の文は記録した時点のもので、書き換えない）: 記録の様式を `docs/dependency-audit/record-form.md` に置いた。`make audit-fetch` と `make audit-run` で流したときは、この様式で commit と取得日を記録できる。暫定の手順（`cargo deny fetch` と、取得を兼ねる `cargo-audit`）で流した報告は、今までどおり「未記録」とする。「参考結果」「未評価」の扱いは変えない。

2026-12-20 の追記（#373。TASK-679 4/4。上の文は記録した時点のもので、書き換えない）: `make audit-run` は実行の前後で 2 つの DB と各 `Cargo.lock` が変わらないことを確かめ、変われば終了コード 2 と `audit-run: invariant: changed (...)` の行を出す。記録の様式の不変の欄はこの行から写す。途中で戻った変化は見えない。「参考結果」「未評価」「未記録」の扱いは変えない。詳細は `docs/records/task-679-audit-run.md`。
