# TASK-680 5 つの検査の CI 実行の記録

`DPOL-34` の 5 つの検査（cargo-deny の advisories・bans・licenses・sources と cargo-audit）を例外なしの厳格な設定で CI に載せる作業（TASK-680）の記録。2/6〜6/6 は 2 章以降へ追記する。
この記録は `DPOL-34` を満たした・確定したと述べない。判定は人が行う（ACPT-7）。パスは `<cargo-home>`・`<tmp>` と書く。

## 1/6 5 つの検査の設定を整える（#1039）

### 設定の所在と例外の棚卸し

| 検査 | 設定の所在 | 例外 |
| --- | --- | --- |
| advisories | `deny.toml` の `[advisories]` | `ignore = []` |
| bans | `deny.toml` の `[bans]` | `skip`・`skip-tree`・`allow-wildcard-paths` なし。`multiple-versions` は warn |
| licenses | `deny.toml` の `[licenses]` | `r-efi@=6.0.0` の 1 件（利用者の決定 `D-2026-12-19-12` の (3)(a)。期限 2027-06-12） |
| sources | `deny.toml` の `[sources]` | `allow-git = []`・`allow-org` なし |
| cargo-audit | (i) `scripts/check-audit-config.sh` が承認済みの設定ファイルは無しを検査 (ii) `scripts/run-dependency-audit.sh` の固定の argv (iii) `--ignore`・`--stale`・`--no-yanked`・`--db`・`-D` を外から渡す口が無い | `audit.toml` なし |

「例外を含まない」と `r-efi` の 1 件の関係は人が判定する（未判定）。（→ 2026-12-22: 利用者が条件付きで認めた。下の「2026-12-22 の決定」の節。上の文は記録した時点のもので、書き換えない）

### 変えたこと

- version の無い path 依存 21 行（10 の Cargo.toml。`crates/trial-deps/fuzz` を含む）に `version = "=0.0.1"`（workspace の version）を書き、bans の `wildcard` を解消した。`Cargo.lock` は変わらない。
- `deny.toml` はコメントだけ直した（キー・値は不変）。

### 残り（人が決める）

- (a) fuzz の licenses に `libfuzzer-sys` の NCSA が 1 件ある。許可に足すか crate 限定の例外にするか未決（TASK-668・`D-2026-11-20-9`）。`deps-audit` への結線（2/6）で全 PR が赤になりうるので、結線の前に決める。
- (b) `r-efi` の例外と「例外を含まない」の関係。
- (c) cargo-audit に `-D warnings` を付けるか。付けると `summarize()` と `test-hooks-25.sh` の argv の試験も直す。cargo-audit は lockfile 全体、cargo-deny は metadata の木を見る。
- (d) `multiple-versions` を deny に上げるか（上げると skip の例外が要る。Claude の案は warn のまま）。
- (e) `.claude/rules/dependency-policy.md` に NCSA が許可リストにあるという古い文が残る。予算超過のファイルなので縮める作業と一緒に直す。
- (f) 例外が空であることの機械の検査を足すか。
- (g) workspace の version を上げるときは `=0.0.1` の全箇所を直す。

## 2/6 CI への結線（#1040）

### 結線の形

- `ci.yml` の `deps-audit` に、`scripts/install-msrv.sh`・`make audit-fetch`・`make audit-run` の 3 step を既存の 3 step の後ろへ足した。ジョブ ID・名前（required の context）・`needs`・`permissions: {}` は変えず、`if:`・`continue-on-error` は付けない。
- `check-ci-complete.sh` の許可リスト（step のキー・env・uses）は広げていない。
- 契約の記述は `docs/rules/github-actions/deps-audit.md` へ移した（元は `.claude/rules/github-actions.md`）。

### 実測（2026-12-21、main の写し、`--disable-fetch`）

- root の bans・licenses・sources は rc=0。fuzz の bans・sources は rc=0。fuzz の licenses は rc=4（`libfuzzer-sys` の NCSA）。
- advisories と cargo-audit は PR の実際の run の行を正とする（ローカルでは未検証）。

### 人の判断が要る点（マージを止める）

- (a) NCSA の許可の範囲。決まるまで `deps-audit` は赤になり、`ci-complete` も赤になる。許可・例外は足していない（DPOL-20）。
- (b) 信頼の形。入口と `deny.toml` は PR の head の版で走り、PR が書き換えられる。trusted にするには入口の改修が要る。
- (c) 名前の「frame」と required の context の差し替え（利用者の指示待ち。ruleset は触らない）。
- (d) `CARGO_HOME` が runner で設定されていると入口は 2 で止まる。実際の run で確かめる。

### 範囲外

3/6 以降（成功の条件の確認・失敗する変更の作成・マージ拒否の確認・定期の実行との境界）。この記録は `DPOL-34` を満たした・確定したとは述べない。

### 2026-12-22 の決定（NCSA・信頼の形・`DPOL-34` との関係）

上の「人の判断が要る点」の (a)・(b) への答え。決めた人は利用者で、伺ったのは Claude（選択肢への回答。記録は #1040 のコメント issuecomment-7931516054。spec の `D-2026-12-22-1` の (3)(a)(b)）。信頼の形の範囲と期限は、伺い直しへの回答（issuecomment-7947872524 の 1 と、説明を訂正した確かめ直しの issuecomment-7949323178）による（spec には未記録）。上の文は記録した時点のもの。

| 項目 | 決定 | 範囲 | 期限 |
| --- | --- | --- | --- |
| NCSA（(a)） | crate を限った例外にする | `deny.toml` の `[[licenses.exceptions]]` に `libfuzzer-sys@=0.4.13` の `NCSA` だけ。`[licenses] allow` には足さない | 2027-06-12（`r-efi` の例外と同じ） |
| 信頼の形（(b)） | 監査の入口と `deny.toml` は PR の head の版で動かす。main（Claude）の説明: 緩める変更のうち検査で止まるのは一部だけで、残りはレビューで見つける（検査を足すのは #7500） | 対象は `deps-audit` ジョブだけ。ジョブの `permissions: {}` を保ち、秘密値を渡さず、`pull_request_target` を使わない | 2027-06-12 か定期の監査（`TASK-681`）を結線する時の早い方。過ぎたら失効し、改めて伺う。範囲・期限・残る危険の正は `docs/records/deps-audit-trust-shape.md` |

ジョブの名前の変更と required の context の差し替え（(c)）は、この決定に含まれない。

2026-12-22 の追記（上の表は記録した時点のもので、書き換えない）: 信頼の形の期限は 2027-06-12 だけになり、`TASK-681` の結線では失効しない（`docs/records/deps-audit-trust-shape.md` の追記）。弱まる防御: PR が監査の入口と `deny.toml` を自分の版に書き換えられる形が、結線の後も 2027-06-12 まで続き、結線のときの再判断は無くなった（利用者の決定。残る危険は同記録）。

反映（Claude の案で、決定ではない）:

- `scripts/check-license-exceptions.sh` は、例外がこの 2 件だけであること、`libfuzzer-sys` の出所・版・式の一致、`crates/trial-deps/fuzz` の外に現れないこと（M1）を確かめる。
- 例外の追加で、1 章の「例外の棚卸し」の licenses は 2 件になる。
- main の取り込みで入った `crates/e2e-harness` の version の無い path 依存 1 行が bans の `wildcard` になったため、1/6 と同じく `version = "=0.0.1"` を書いた（`Cargo.lock` は変わらない）。

決定は spec の `D-2026-12-22-1` に記録され、`deny.toml` の libfuzzer-sys の `# 承認の根拠:` の行は同 (3)(a) を指す形に直した。

`DPOL-34` の「例外を含まない厳格版の設定」と、crate を限った licenses の例外（`r-efi`・`libfuzzer-sys`）の関係（`D-2026-12-22-1` の (5)(c)）は、利用者が 2026-12-22 に「条件付きで認める」と答えた（#1040 の issuecomment-7946554927。spec の `D-2026-12-22-4` の (3)(c)）。例外 2 件を持つ `deny.toml` のまま監査してよい。条件は、本番の依存で例外が 1 件も効いていないことを CI の検査で確かめ続けること（`libfuzzer-sys` が fuzz の workspace の外に現れたら落ち、`r-efi` の式が変わったら落ちる）。

条件の検査は `make lint` の中の `license-exceptions` で、CI の `lint` ジョブで走る。検査が見るのは出所・版・式・置き場で、例外を抜いた監査を流し直すものではない。結果を `DPOL-34` の確かめに使えるのは、条件の 2 つの検査が CI で動き、両方に合格している間に限る（同 (4)(c)。記録者の読み）。`DPOL-35`（定期の実行）と `DPOL-19` に及ぶかは未決（同 (5)(b)）。（→ 2026-12-22: 定期の実行は、利用者が同じ条件で認めた。#1045 の issuecomment-7963135604。spec の `D-2026-12-22-10` の (3)(m)。`D-2026-12-22-4` の (5)(b) の `DPOL-35` の分への答えとするのは `D-2026-12-22-10` の (4)(l)（記録者の読み）。`DPOL-19` は未決のまま）これは `DPOL-34` を満たした・確定したという記録ではない（ACPT-7）。

#### 例外の追加と承認の行の書き写し（2026-12-22 の決定）

`docs/dependency-audit/exception-form.md` は、Claude Code が `deny.toml` に例外を足すことと、`# 承認の根拠:` の行を埋めることを禁じていた。この扱いを、次の範囲で変える。

| 項目 | 内容 |
| --- | --- |
| 決めた人・日付 | 利用者、2026-12-22。どちらも選択肢への回答で、伺ったのは Claude、問いと説明の文も Claude が書いた。spec には未記録 |
| 行の書き写し | 「書き写しは認める (推奨)」（#1040 の issuecomment-7947872524 の 2） |
| 例外を足す作業 | 「条件付きで認める (推奨)」（#1040 の issuecomment-7950376446 の 1） |
| 条件（両方に共通） | 利用者の明示の決定が spec に決定 ID つきで記録されていること。行には、その ID と項を書き写す。例外は、決定の対象と期限のとおりに足す |
| 承認する人と書き手 | 承認するのは利用者、変更を出して行を書くのは Claude と分ける |
| 期限 | 2027-06-12（同 issuecomment-7950376446 の 2）。過ぎたら失効し、続けるかを利用者に伺う |
| 認めないもの | implement-issue-tree のランのエージェントが行うこと、決定の無い例外を足すこと、Claude が承認者になること |
| 回答に明示が無い点 | 空の表の承認の欄は対象に含めず、ほかの自動処理（workflow・依存の自動更新）の禁止も変わらず、ランのエージェントに認めないことは行の書き写しだけの場合にも及ぶと読む（Claude の読み） |

この PR で当たるのは `libfuzzer-sys` の例外の 1 件と、その承認の行の 1 行だけである。順序は次のとおりで、作業を認める回答は、作業の後に得た。

1. 利用者が例外を決めた（#1040 の issuecomment-7931516054。選ばれた選択肢の題「この crate だけ例外 (推奨)」は `D-2026-12-22-1` の (3)(a) による）。
2. 決定を spec に記録した（`D-2026-12-22-1` の (3)(a)。2026-12-22 09:53 UTC）。
3. Claude が例外と承認の行を PR #7455 に足した（同日 10:39 UTC のコミット）。この時点では、様式の禁止に反していた。
4. 利用者が行の書き写しを認めた（同日 10:51 UTC に記録）。伺いの文は、既に書き写していることを述べていた（main が会話の伺いの文と照らした。コメントには残っていない）。
5. 利用者が例外を足す作業を認めた（issuecomment-7950376446。同日 12:12 UTC に記録）。既に足した 1 件を含む。

main（Claude）は、`deny.toml` の行の日付・決定 ID・項と、対象・期限を、spec の main（`7bf6de4`）の `D-2026-12-22-1` の (3)(a) と照合し、一致していた。人の確認ではない。spec は private なので、public の側からは決定 ID の実在を確かめられない（`exception-form.md` の限界と同じ）。これで `DPOL-20`・`ACPT-41` を満たした・確定したとは言えない（ACPT-7）。

## 監査の検査の抜けを塞ぐ（#7500）

2026-12-23 の記録。名前・規則・固定する値は〔提案〕・暫定で、決めるのは人。`DPOL-*` を満たした・確定したと述べない（ACPT-7・CG-2）。

足したもの:

- `scripts/check-deny-settings.sh`（`make deny-settings`。規則 V1〜V4）。`deny.toml` の licenses の例外以外の設定を固定する。
- `scripts/run-dependency-audit.sh`。crates.io の index の失敗（cargo-deny の `index-failure`・`index-cache-load-failure`、cargo-audit の stderr の `error:` の行と `crates.io index` を含む行）を 2 にする。設定の値と例外の前提の検査も呼ぶ。
- `scripts/check-license-exceptions.sh` の規則 G1。追跡された `Cargo.toml`（`.agents/` の見本を除く）が検査する workspace の外にあれば違反。

直す前は通ることの確かめ（使い捨ての写し。直す前のスクリプトは `6f978104` のもの）:

| 見本 | 直す前 | 直した後 |
| --- | --- | --- |
| 期限と承認の行の形が合う `ignore` 1 件と、`yanked` などの緩和 | `check-deny-expiry.sh`・`check-license-exceptions.sh` は 0 | `check-deny-settings.sh` は 1 |
| `exclude` に足した `Cargo.lock` の無い crate | `check-license-exceptions.sh`・`check-crate-deps.sh`・`check-lib-deps.sh` は 0 | `check-license-exceptions.sh` は 1（G1） |
| cargo-deny の `index-failure`（偽の道具） | `run-dependency-audit.sh` は 0 | 2 |

残る限界:

- 監査の入口と `deny.toml` は PR の head の版で動く。検査と期待値を一緒に書き換える PR は止まらず、レビューで見つける（`deps-audit-trust-shape.md`）。
- cargo-audit は index を開けないとき、`--json` では何も出さずに yanked の確認を飛ばす（ソースの読み。再現はしていない）。直前の cargo-deny が同じ index を読むが、lockfile にだけある crate は見えない。
- 手元の index の cache が古いと、後から yanked になった版は見えない。
- `.agents/` の見本と、追跡されていない `Cargo.toml` は照合の対象外。
- runner の上で cargo-audit の stderr が正常時に空かは、PR の `deps-audit` のログで確かめる（未確認）。
