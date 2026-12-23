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

## 3/6 成功の条件の確認（#1041）

`DPOL-34` の条件ごとの 0 件を測った参考結果で、満たした・確定したとは述べない。判定は人が行う。

### 基準

- 対象: commit `6f978104`。blob: `Cargo.lock` `4baba620`、`crates/trial-deps/fuzz/Cargo.lock` `91248f83`、`deny.toml` `29c61c53`。
- advisory DB: `29d9e4e8`（取得 2026-12-23T01:12:53Z）。cargo 1.100.0、cargo-deny 0.19.8、cargo-audit 0.22.2。
- `HOME` を `<tmp>` に分け、`CARGO_HOME` は未設定で `make audit-fetch`・`make audit-run` を流した（どちらも終了コード 0、`invariant: unchanged`、`exception expiry: ok`）。
- 条件ごとの内訳は、同じ `HOME` で lockfile ごとに `run-dependency-audit.sh` と同じ argv を直接流して取った。

### 結果

| lockfile | 検査 | 終了コード | error・vulnerability | warning（code） |
| --- | --- | --- | --- | --- |
| ルート | advisories | 0 | 0 | 0 |
| ルート | bans | 0 | 0 | 4（`duplicate`） |
| ルート | licenses | 0 | 0 | 3（`license-not-encountered` 2、`license-exception-not-encountered` 1） |
| ルート | sources | 0 | 0 | 0 |
| ルート | cargo-audit | 0 | 0 | 0 |
| fuzz | advisories | 0 | 0 | 0 |
| fuzz | bans | 0 | 0 | 0 |
| fuzz | licenses | 0 | 0 | 8（`license-not-encountered`） |
| fuzz | sources | 0 | 0 | 0 |
| fuzz | cargo-audit | 0 | 0 | 0 |

### 条件ごと

「見たものと件数」の列のうち監査と検査の件数は、`deps-audit`（`audit-run` の 10 行が上の表と同じ件数）と `lint`（`license-exceptions`・`rsa-absent` が合格）が成功した次の run で確かめた。lockfile の `rsa`・`source =` の数は手元で数えた。

- run 51214666927（main への push、`6f978104`。job 158191991552・158191991600。記録の時点で run 全体は実行中）
- run 51211984010（`pull_request`、PR の head `23d92e57`。job 158180912631・158180912960）
  - `deps-audit` は head を、`lint` は `90a35bd0` との merge commit `fd2e55e` を checkout した。
  - 2 つの lockfile、`deny.toml`、`run-dependency-audit.sh`・`fetch-advisory-db.sh`・`check-audit-config.sh`・`check-deny-expiry.sh`・`check-license-exceptions.sh`・`check-rsa-absent.sh` は、head と `6f978104` で差がない。
  - `lint` が `make rsa-absent` の前に呼ぶ `scripts/install-cargo-deny.sh` には差がある（`6f978104` の側は #7542 で checksum の照合の失敗を明示して止める）。

どちらの run の advisory DB も `29d9e4e8`。

| 条件 | 見たものと件数（2 つの lockfile） | 手元で流した補助 | 判定 |
| --- | --- | --- | --- |
| 未対応の advisory 0 件 | advisories の error 0、`cargo-audit` の `vulnerabilities.count` 0 | `ignore = []`、`settings.ignore` は空 | |
| unmaintained・unsound 0 件 | `"all"` の設定で advisories の診断 0、`cargo-audit` の `warnings` は空 | — | |
| yanked 0 件 | `yanked = "deny"` で診断 0（`yanked`・`index-failure` とも無し） | `cargo-audit` の stderr は 0 行 | |
| `rsa` 0 件 | bans の `banned` 0、lockfile の `rsa` 0 | `make rsa-absent` 終了コード 0（B1 0、T1 NONE） | |
| 許可リスト外 0 件 | licenses の `rejected` 0（例外 2 件を持つ `deny.toml`） | `make license-exceptions` 終了コード 0 | |
| crates.io のみ | sources の診断 0、crates.io の registry 以外の `source =` 0（全 194 行・13 行） | — | |

### 対照（repo の外の使い捨て）

- `deny.toml` の写しから `[[licenses.exceptions]]` 2 件だけを除いた（差分で確認）。licenses はルートが終了コード 0・error 0、fuzz が終了コード 4・`rejected` 1（`libfuzzer-sys@0.4.13`）。
- crates.io の索引を退避した `cargo-audit` は、両 lockfile とも終了コード 0・vulnerability 0・warning 0 のまま、stderr に `couldn't check if the package is yanked` を 194 行・13 行出した。

### 読みと限界（書き手の読み）

- fuzz の licenses は `libfuzzer-sys` の例外で通る（`D-2026-12-22-1` の (3)(a)、`D-2026-12-22-4` の (3)(c)）。ルートが例外なしで通ったことは同 (3)(c) の条件の材料で、この時点の使い捨ての対照である。
- `cargo-audit` は yanked を確かめられなくても終了コードと件数が変わらない。`audit-run` は stderr を出さないので、CI の行だけでは `cargo-audit` の yanked の確認の成否は分からない（#7500）。手元の 0 行は CI の run には及ばない。
- `cargo-audit` が crates.io の索引そのものを開けないときは、`--json` だと終了コード 0・stderr 0 行・vulnerability 0・warning 0 になる（`cargo --version` を失敗させて両 lockfile で確かめた。同じ条件の `--color=never` は `couldn't open crates.io index` の警告を出す）。`audit-run` は `--json` を使い、手元の 0 行だけでは索引を引けたことを示さない。
- `cargo-deny` が実行時に新しい索引を読んだことの直接の確認と、索引が無いときの `cargo-deny` の挙動は未検証。
- `cargo-deny` は `all-features` の依存の木を、`cargo-audit` は lockfile 全体を見る。
- sources の検査は path 依存、`[patch]` の path、source の置換を見ない。
- 0 件は検出力を示さない。失敗する変更での確認は 4/6（#1042）。
- DB と索引の 1 時点の結果で、別の日には変わりうる。

## 4/6 失敗する変更の確認（#1042）

違反する依存を検査が検出して非 0 で終わるかを見た参考結果で、`DPOL-34` を満たした・確定したとは述べない。判定は人が行う（ACPT-7）。
根拠は 2 種類で、A は GitHub の上の既にある run（わざと作った変更ではない）、B は repo の外の使い捨ての clone（GitHub の run ではない）。

### A. CI で実際に失敗した run

PR #7455（マージ済み）の途中の head の `pull_request` の run を、ジョブのログから読んだ。

| run | head | `deps-audit` の job | `ci-complete` の job |
| --- | --- | --- | --- |
| 50899904877 | `141601a3` | 157117424539（failure） | 157123165355（failure） |
| 50902210939 | `0d477ae5` | 157125290163（failure） | 157130140955（failure） |

- どちらも advisory DB は `068bac9e`、`exception expiry: ok`、`invariant: unchanged`。
- 落ちた行は 10 行のうち `<root>/crates/trial-deps/fuzz cargo-deny licenses: exit 4, errors 1, warnings 8` の 1 行だけで、ほかの 9 行は exit 0。`result: findings` の後、step は `exit code 2`。
- ほかのジョブは success（macOS の hook の 2 ジョブは skipped）。
- ログの行は crate 名を出さない。原因を `libfuzzer-sys` の `NCSA` とするのは、両 head の `deny.toml` にその例外が無いことと 1/6 の残り (a) からの読み。今は版を限った例外があり（`D-2026-12-22-1` の (3)(a)）、同じ形では落ちない。

### B. 使い捨ての構成

- 基準: commit `356a68a8`。blob: `Cargo.lock` `4baba620`、`crates/trial-deps/fuzz/Cargo.lock` `91248f83`、`deny.toml` `29c61c53`。
- advisory DB: `29d9e4e8`（取得 2026-12-23T02:48:49Z、取得は 1 回）。cargo 1.100.0、cargo-deny 0.19.8、cargo-audit 0.22.2。
- `<tmp>` の clone で、`HOME` を `<tmp>` に分け、`CARGO_HOME` は未設定。`deny.toml` と `scripts/` は変えていない。`cargo build`・`cargo test` は流していない。
- 違反は 1 種類ずつ足し、毎回戻した。manifest に足した先は `crates/client/Cargo.toml`。`cargo update -w`（yanked を除く）と `cargo fetch --locked` の後に `make audit-run` を流した。
- code と crate 名は、同じ `HOME` で `run-dependency-audit.sh` と同じ argv を直接流して取った。

表の終了コードは道具のもので、書いていないルートの行は exit 0。

| 構成 | 足したもの | 落ちた行（ルートの lockfile） | code・対象 | 判定 |
| --- | --- | --- | --- | --- |
| 陰性の対照 | なし | なし。`result: ok`、`make` 0 | — | |
| 脆弱性と `rsa` | `rsa = { version = "=0.9.10", default-features = false }` | advisories exit 1（error 1）、bans exit 2（error 1）、cargo-audit exit 1（vulnerability 1） | `RUSTSEC-2023-0071`、`banned`（`rsa` 0.9.10） | |
| 許可リスト外 | `libfuzzer-sys = "=0.4.12"`（例外は `=0.4.13` だけ） | licenses exit 4（error 1） | `rejected`（`libfuzzer-sys` 0.4.12） | |
| unmaintained・unsound | `atty = "=0.2.14"` | advisories exit 1（error 2）。cargo-audit は exit 0、warning 2 | `RUSTSEC-2024-0375`・`RUSTSEC-2021-0145` | |
| yanked | manifest は変えず、`Cargo.lock` の `cfg-if` を yank 済みの 1.0.2 と索引の checksum に書き換えた | advisories exit 1（error 1）。cargo-audit は exit 0、warning 1 | `yanked`（`cargo-audit` の対象は `cfg-if` 1.0.2） | |
| crates.io 外の取得元 | `<tmp>` の git の crate への `file://` の依存（`version` 付き） | sources exit 8（error 1） | `source-not-allowed` | |

違反を足した 5 構成はどれも `result: findings`・`invariant: unchanged`、`make` の終了コードは 2、fuzz の 5 行は全て exit 0 だった。

### 受け入れ条件との対応

| 条件 | 見たもの | 残り |
| --- | --- | --- |
| 違反する依存の変更を作り、CI が失敗する | GitHub の上の失敗は A の licenses だけ。B は 5 検査とも、CI と同じ入口（`make audit-fetch` で取得した後の `make audit-run`）が非 0 | わざと作った変更で GitHub の CI が落ちることと、advisories・bans・sources・cargo-audit の GitHub の上の失敗は未検証 |
| 確かめた出力が記録に残る | この節（ログの行の写しと件数） | — |

### 読みと限界（書き手の読み）

- `make` の終了コードは検出あり（入口の 1）でも検査不能（入口の 2）でも 2 になる。検出は `result: findings` と該当の行で読んだ。
- unmaintained・unsound・yanked は `cargo-audit` では warning に留まり、止めたのは cargo-deny の advisories だけである。`-D warnings` を付けるかは 1/6 の残り (c) のまま人の判断を待つ。
- B はルートの lockfile への違反だけを見た。fuzz の側の失敗は A の licenses だけである。
- B は依存の名指しが 1 件ずつの構成で、推移依存だけに違反が入る形などの全ての入り方は見ていない。
- 監査の入口と `deny.toml` は PR の head の版で動くので、PR がそれらを緩めた場合の検出は示さない（#7500、`docs/records/deps-audit-trust-shape.md`）。
- DB と索引の 1 時点の結果で、別の日には変わりうる。

### 残り

- 使い捨ての draft PR で GitHub の上の失敗を見るか（決める人は利用者。違反の lockfile が public の repo の履歴に残る）。この作業では作っていない。
- マージが拒否されることの確認は 5/6（#1043）。

## 5/6 失敗した変更のマージ拒否の確認（#1043）

参考結果で、判定は人が行う（ACPT-7）。2026-12-23 06:03〜06:06Z の読み取りで、設定は変えず、マージも試していない。**`deps-audit` の失敗を直接の理由とする拒否の実績は無い（未検証）**。

登録の状態: main の ruleset 1 本が active、bypass 0、strict は false。required は 12 件で、`ci-complete` と `deps-audit` の context（`deps audit frame …`）を含む。`api-diff` は個別に登録せず、`ci-complete` の `needs` 経由（`deps-audit` は個別の required との 2 経路）。

| 観察 | 結果 | 判定 |
| --- | --- | --- |
| open の #7564（head `761bbffb`） | required は `ai-review-gate` だけ failure（ほかは success か skipped）、未解決スレッド 0、`MERGEABLE`・`BLOCKED` | |
| `ci-complete`・`deps-audit` が失敗中の open PR | 該当なし | |
| main の更新の拒否（直近 1 か月の rule suite） | 12 件。`ai-review-gate` の失敗 5（うち 2 は未解決スレッドも）、未解決スレッドだけ 1、`PR title` の未完了 6。`deps-audit`・`ci-complete` を挙げるものは 0 | |
| bypass で通った main の更新（直近 1 か月の rule suite。上より後の読み取り） | 9 件（12-02〜12-18、結線より前）。失敗中の必須は `codex / review` 2・`ai-review-gate` 7。各件の直前に bypass actor を 1 件足し、直後に外したことが ruleset の履歴にある | |
| `deps-audit` が落ちた head `141601a3`・`0d477ae5`（4/6 の A） | `ci-complete` も failure（`ai-review-gate` も failure） | |
| 結線（#7455 のマージ）以後に main へマージした PR 68 件（#7455 を含む） | 最終 head の `deps-audit`・`ci-complete` は全て success | |

受け入れ条件との対応: 条件 1 は上の表が見たもので、直接の拒否は未検証。条件 2 は下の依頼。

読みと限界（書き手の読み）:

- ruleset を編集できる権限があれば必須チェックを外せる。#7455・#7532・#7542・#7556 は `ai-review-gate` が failure の head のままマージされ、各マージの時刻を含む約 10 秒、required から同 gate だけが外れた版があった（`deps-audit`・`ci-complete` は残る）。「失敗した検査が 1 つでもあれば必ず止まる」とは言えない。
- bypass actor を足せば、`deps-audit`・`ci-complete` を含む全ての必須チェックを飛ばせる（上の 9 件の経路。登録の状態の bypass 0 は読み取り時点の値）。
- strict が false なので、古い base での成功のままマージできる。マージ結果の違反や後の advisory はこのゲートで止まらない（main への push の run と定期の監査 `scheduled.yml` は後から見る）。
- 監査の入口と `deny.toml` は PR の head の版で動く（#7500）。以上は読み取りの時点の状態。

利用者への依頼（回答待ち。設定の変更は指示を待つ）:

| 確認してほしいこと | 回答 |
| --- | --- |
| (1) required の 12 件はこのままでよいか | |
| (2) `api-diff` を個別に登録するか | |
| (3) strict を false のままにするか | |
| (4) 名前の「frame (tool install only; …)」と context をいつ差し替えるか（2/6 から継続） | |
| (5) 必須チェックを一時的に外す運用で、`deps-audit`・`ci-complete` を対象外にするか。bypass actor の一時追加（検査ごとには除けない）を使うか | |
| (6) 使い捨ての draft PR を失敗させ、直接の拒否を見るか（4/6 の「残り」と同じ） | |

残り: 上の回答と、定期の実行との境界（6/6・#1044）。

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
