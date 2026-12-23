# 依存の監査を PR の head の版で動かす形: 受け入れの記録

CI の `deps-audit` ジョブが、監査の入口のスクリプトと `deny.toml` を PR の head の版で動かす形を、利用者が 2026-12-22 に範囲を限って認めた記録である。人が安全を確認した記録ではなく（`CG-2`・`ACPT-7`）、`DPOL-34` を満たした・確定したという記録でもない。spec の行の要求値とステータスは変えない。結線する PR は #7455（`TASK-680` 2/6、#1040）で、この記録の時点で main に無い。

## 根拠

- 利用者の回答の記録: #1040 のコメント issuecomment-7931516054（最初の回答。選ばれた選択肢の題「PR の版で動かす (推奨)」は補足の issuecomment-7946027659 による）と issuecomment-7947872524 の 1（範囲と見直しの時への回答）、issuecomment-7949323178（説明を訂正した確かめ直しと、見直しの時を過ぎた後の扱いへの回答）。
- spec の決定 ID: `D-2026-12-22-1` の (3)(b) は最初の回答の記録である。範囲と期限（過ぎた後の扱いを含む）と確かめ直しの答えは、記録者が読んだ spec の main（`7bf6de4`）の時点で spec に無い。
- 当たる規則: この記録の時点の main の `.claude/rules/github-actions.md` の「依存の検査の拡張点」の契約 10 は、監査の入口と `deny.toml` は PR の head の版が走り PR が書き換えられるとし、結線（#1040）のときに人が扱いを決めるとしている。
- #7455 の AI レビューの複数の指摘（P1）をまとめると、観点 1 の「CI の検査を緩める」「検証の迂回」と `DPOL-20`・`DPOL-33`・`DPOL-34` を挙げ、信頼の形を認めた記録が base 側に無いとしている。
- `AGENTS.md` の観点 1 では、「フックや CI の検査を黙って外す・緩める」（P0）の行と、例外の理由・期限・範囲の行（P1。`DPOL-20`・`34`・`35`）に関わると読む（記録者の読みで、利用者の決定ではない）。
- crate を限ったライセンスの例外を持つ `deny.toml` のまま監査を流すことは、別の回答（`D-2026-12-22-4` の (3)(c)。条件つき）で、この記録の範囲ではない。

## 理由（main が書いた説明。利用者の主張ではない）

2 回目の伺い（issuecomment-7947872524 に答えを記録）の問いと選択肢の説明の抜粋は次のとおりである（main〔Claude〕が伺いの文から写した。回答のコメントには残っていない）。

- 問いの文: 「監査のスクリプトと deny.toml を PR 側の版で動かします」。
- 推奨の選択肢の説明: 「権限も秘密値も渡さない pull_request のジョブで PR 側のコードを動かすのは、GitHub が案内する安全側の形で、lint や試験と同じ。残る危険は、PR が監査を緩める変更をレビューが見落とすこと」。
- 退けた選択肢「main の版で動かす」の説明: 「PR が監査を緩められなくなる。入口の作り直しが要り、deny.toml を直す PR はマージするまで効果を確かめられない」。
- 退けた選択肢「#7500 を先に入れる」の説明: 「ignore や skip の追加を止める検査を足してから #7455 をマージする。見落としの危険は減るが、MS-3 と MS-2 の次のランの起動がその分遅れる」。

前の伺い（issuecomment-7947872524）では、検査のスクリプト自体を PR が書き換えられることは、「スクリプトを PR 側の版で動かす」と示しただけで、書き換えの危険としては明示していない。確かめ直しの伺い（issuecomment-7949323178）では、訂正の (3) として明示した。

出典: GitHub Security Lab「Preventing pwn requests」（https://securitylab.github.com/resources/github-actions-preventing-pwn-requests/ ）は、未信頼のコードは `pull_request` で扱い、権限の無い環境に隔離するとしている（2026-12-22 に main が本文を確かめた）。この案内は権限と秘密値の話で、PR が検査を緩めることは扱っていない、と読む（記録者の読み）。

## 範囲（利用者の決定）

回答のコメントが記す範囲は次のとおりである。文は main（Claude）が書いた。

- 対象は `ci.yml` の `deps-audit` ジョブだけ。ジョブに権限と秘密値を渡さず、`pull_request_target` は使わない。

認めた形は、監査の入口のスクリプトと `deny.toml` を PR の head の版で動かすことである（`D-2026-12-22-1` の (3)(b)）。PR がこれらを書き換えて監査を緩める変更そのものを認めたものではない（記録者の読み。main は同じ旨を issuecomment-7949323178 にも書いた）。

「監査の入口のスクリプト」に含むと読むのは次のものである（記録者の読み）。

- `Makefile` の `audit-fetch`・`audit-run` のターゲット。
- `scripts/install-msrv.sh`。
- 呼ばれる下のスクリプト: `scripts/lib.sh`・`msrv.sh`・`fetch-advisory-db.sh`・`run-dependency-audit.sh`・`check-audit-config.sh`・`check-deny-expiry.sh`。

main（Claude）は #7455 の `4655dbf2` の `ci.yml` の `deps-audit`、`Makefile` の `audit-fetch`・`audit-run`、上の 7 本の中の `.sh`・`.py` の参照を読み、一覧の外のスクリプトを呼んでいないことを確かめた（実行はしていない）。

## 期限と見直し（利用者の決定）

期限は、2027-06-12 か、定期の監査（`TASK-681`）を結線する時の早い方。過ぎたら失効し、この受け入れを根拠にせず、続けるかを改めて伺う（「失効して伺い直す (推奨)」）。

説明文のとおり、CI のジョブは期限で自動では止まらない。`TASK-681` の追跡先は #1046（`TASK-681` 1/4）。

2026-12-22 の追記（上の文と、この記録のほかの節の期限の記述は記録した時点のもので、書き換えない）: 利用者は、この形を `TASK-681` の結線の後も同じ範囲で 2027-06-12 まで続けると決めた（#1040 の issuecomment-7962236402。伺ったのは Claude で、問いと説明の文も Claude が書いた。spec の `D-2026-12-22-10` の (3)(j)）。期限は 2027-06-12 だけになり、結線では失効しない。範囲は変えない（`deps-audit` ジョブだけ。権限と秘密値を渡さず、`pull_request_target` を使わない）。期限を過ぎたら失効し、改めて伺う。弱まる防御: PR が監査の入口と `deny.toml` を自分の版に書き換えられる形が、結線の後も 2027-06-12 まで続き、結線のときの再判断は無くなった。これは利用者の決定による受け入れで、AI やランの判断ではない。残る危険の正は下の「残る危険」の節で、防御の喪失の報告は `AGENTS.md` の項の手順（Claude の案）のまま表の区分で続ける。毎日の監査は `main` の版で流れるので、マージされた緩和はその監査でもそのまま使われ、PR の段階の代わりにならない（Claude の読み）。

記録者の補足: 2027-06-12 は、#7455 の head の `deny.toml` にあるライセンスの例外 2 件の期限と同じ日である。

## main（Claude）がコードを読んで確かめた事実（2026-12-22。人の確認ではない）

PR #7455 の `4655dbf2` を読んだ。監査と検査はこの記録のために実行していない。

| 項目 | 事実 | 箇所 |
| --- | --- | --- |
| 権限・runner | ジョブは `permissions: {}`、`runs-on: ubuntu-latest` | `.github/workflows/ci.yml` の `deps-audit` |
| 起動の条件 | `pull_request`（`opened`・`synchronize`・`reopened`）と main への `push`。ジョブに `if:` は無い。`ci-complete` の `needs` にある | `ci.yml` の `on:`・`deps-audit`・`ci-complete` |
| 秘密値・特権トリガー | `secrets.`・`pull_request_target`・`GITHUB_TOKEN`・`github.token` を検索して、当たるのは `ci.yml` のトークンを使わないと述べるコメント 1 行だけ | `ci.yml`、`Makefile`、`scripts/` の `lib.sh`・`msrv.sh`・`install-msrv.sh`・`fetch-advisory-db.sh`・`run-dependency-audit.sh`・`check-audit-config.sh`・`check-deny-expiry.sh` |
| 対象の取得 | `actions/checkout` を使わず匿名の `git fetch` で、PR では head の sha、push では push の sha を作業ツリーに展開し、sha の一致を確かめる | 取得の step |
| 入口の版 | 展開した版の `scripts/install-msrv.sh`・`make audit-fetch`・`make audit-run` を流す。`Makefile`、呼ばれる下のスクリプト、`deny.toml` も同じ版になる | 同ジョブの step、`Makefile` |
| ジョブの定義の版（この記録の範囲ではない） | `ci.yml` のジョブの定義は PR の merge commit の版で走ると読める（main の読み。未試験）。PR はこれを書き換えられ、別の既知の限界である（`D-2026-11-21-18`。#5985） | `.claude/rules/github-actions.md` の「PR タイトルの検査（pr-title.yml）」と「秘密情報の検査ジョブ」の節 |
| ライセンスの節の検査 | 例外の追加・形の変化と、`[licenses] allow` への追加を止める。`confidence-threshold` の値と `allow` の削除は見ない。呼ぶのは `deps-audit` ではなく `lint` ジョブで、`actions/checkout`（`ref` の指定なし）で取る PR の変更を含む版が動く | `scripts/check-license-exceptions.sh`、`scripts/lint.sh`、`ci.yml` の `lint` |
| `ignore`・`skip`・`skip-tree` の追加 | 期限と承認の根拠の行が無いか形が崩れていれば `audit-run` が検出あり（1）にする。形の合う行を付けると、この検査は通る。期限切れは 1、例外の形を読めないときは 2 | `scripts/check-deny-expiry.sh`、`scripts/run-dependency-audit.sh` |
| `rsa` の検査 | `check-rsa-absent.sh` の C1 が、`[bans] deny` の `rsa` の要素の形と `[graph]`（`all-features = true` だけ）を固定する。呼ぶのは `lint` ジョブの `make rsa-absent` | `scripts/check-rsa-absent.sh`、`ci.yml` の `lint` |
| その他の `deny.toml` の検査 | `advisories` の `db-path`・`db-urls` があれば検査不能（2）。`yanked` などの値の緩和を固定する検査は、読んだ範囲に無い（追跡は #7500） | `scripts/run-dependency-audit.sh` |
| 定期の系統 | `scheduled.yml` の起動は `workflow_dispatch` だけで、定期の監査（`TASK-681`）は結線していない | `.github/workflows/scheduled.yml` |

→ 2026-12-22: `scheduled.yml` は `schedule`・`workflow_dispatch` で依存の監査を流す形に結線した。GitHub の上の実行は未確認。`docs/records/task-681-scheduled-audit.md`。上の表は記録した時点のもの。

## 停止条件

利用者の決定に由来する項（止めて伺う扱いは Claude の案）:

- `deps-audit` 以外のジョブに、この受け入れを広げる変更。
- `deps-audit` に権限か秘密値を渡す変更、`pull_request_target` を使う変更。
- `deny.toml` の緩和（`ignore`・`skip`・許可の追加、値の緩和）や検査を弱める変更は、この記録を根拠に通さず、従来どおりの区分で扱う。範囲の外であることは「範囲」の節の読みによる。
- 期限を過ぎた後に、この記録を根拠にする変更（失効して伺い直すことは利用者の決定で、Claude の案ではない）。

Claude が足した案（利用者には示していない）:

- `deps-audit` に書き込みのキャッシュか成果物の受け渡しを足す変更と、runner を `ubuntu-latest` 以外にする変更は止める。

## 承認欄（利用者の答えを main が転記した）

- 承認者: 利用者
- 日付: 2026-12-22
- 判定: 承認（確かめ直し: 「訂正を踏まえて認める (推奨)」。その前の答え: 「PR の版で動かす (推奨)」「この範囲で認める (推奨)」）
- 期限を過ぎた後の扱い: 「失効して伺い直す (推奨)」

## 利用者の判断

伺ったのは main（Claude）で、問いと説明文も main が書いた。利用者の発言の逐語ではない。3 回伺った。1 回目と 2 回目の説明には誤りがあった。

1. 最初の伺いへの答えは「PR の版で動かす (推奨)」だった。説明は「`deny.toml` の緩和は許可リストの検査とレビューで見つける」としていたが、誤りがあった。
2. main は、検査で止まるのはライセンスの節の変更だけで、`ignore` や `skip` などの追加はレビューでしか見つけられない（検査を足すのは #7500）と伝えて伺い直し、利用者は「この範囲で認める (推奨)」と答えた。この説明も、コードと違っていた。
3. main は説明を訂正して確かめ直した（issuecomment-7949323178）。示した訂正は次の 3 点で、通ってしまう緩和を見つける手段は今はレビューだけであることも示した。利用者は「訂正を踏まえて認める (推奨)」と答えた。認めた範囲は前と同じである。
    - (1) `ignore`・`skip` の追加は、期限と承認の行が無ければ検査で止まる。行の形を整えれば通る。
    - (2) `confidence-threshold` を下げる変更は、検査で止まらない。
    - (3) PR は検査のスクリプト自体も書き換えられる。

(1) と (2) を塞ぐ検査は #7500 で足す。(3) は #7500 の後も残る。同じコメントのとおり、見直しの時を過ぎた後の扱いも伺い、「失効して伺い直す (推奨)」との答えを得た。

記録者の補足: `allow` の削除も検査は見ないが、許可を減らす変更で、緩和ではない。

## 残る危険

- PR は検査のスクリプトや `deny.toml` を書き換えて監査を緩められる。検査そのものも PR の版で動くので、required の `deps-audit` が緑でも緩めていないことは示さない。
- 検査で止まらない緩和を見つける手段は、今はレビューだけで、そのレビューが人とは限らない。AI のレビューの合格は安全の確定ではない（`CG-2`）。人のレビューを必須にすることは、この決定に含まれないと読む（`D-2026-12-22-1` の (4)(c)。spec の記録者の読みで、利用者の決定ではない）。
- ジョブに権限と秘密値を渡さなくても、PR の版のコードが runner の上で動くことは変わらない（記録者の読み）。
- 期限を過ぎても CI のジョブは自動では止まらない。失効は、この記録と `AGENTS.md` の項を読む側が守る（記録者の読み）。
- main の ruleset は required status checks の strict が false である（main が確かめた）。head が古い PR は、base を取り込まずに、古い `deny.toml` と検査で監査した結果のままマージできる。

## この記録がしないこと

- spec の行の要求値とステータスを変えない。`DPOL-34` の「1 つでも失敗した変更はマージされない」の期待は変えない。
- `deny.toml` の例外や緩和を承認しない。
- `secret-scan` など、ほかの検査の信頼の形を変えない。
- 定期の系統（`TASK-681`）の形を決めない。
- 人のセキュリティレビュー（`TASK-83`）の代わりにならない。

## 追記（#7500）

2026-12-23 の追記（上の文は記録した時点のもので、書き換えない）: 上の「#7500 で足す」の検査を足した（内容と限界は `docs/records/task-680-deps-audit-ci.md` の「監査の検査の抜けを塞ぐ」）。

- 監査の入口が呼ぶスクリプトは `check-deny-settings.sh`・`check-license-exceptions.sh` の 2 本が増えた。どちらも PR の head の版が走る。
- 検査と期待値を一緒に書き換える形は残る。信頼の形の範囲と期限（2027-06-12）は変えない。
