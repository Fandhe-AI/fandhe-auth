# TASK-101 例外を外した厳格版での依存の監査の流し直しの記録

`ACPT-23` を扱う `TASK-101`（親 #345）の記録の置き場。段ごとの節を各 issue が追記する。置き場とファイル名は〔提案〕で暫定（`docs/dependency-audit/record-form.md` で未決）。
事実だけを書く。結果の判定・値の決定・例外の承認・「確定」への変更は人が行う（`ACPT-7`）。`ACPT-23` を満たした・確定したとは述べない（`CG-2`）。
関連: `DPOL-15`・`DPOL-16`・`DPOL-18`・`DPOL-20`・`DPOL-21`・`TASK-668`・`TASK-670`・`TASK-672`・`TASK-679`。spec の本文は写さない。
道具の生の出力・絶対パス・ホスト名は書かない（パスは `<cargo-home>`・`<root>` と書く）。

## 1/4 例外を外した厳格版で cargo-deny を流す（#346）

### 1. 基準

| 項目 | 値 |
| --- | --- |
| 対象の repo の commit | `aa41655d92c424d5e55ef030d44a3d0b00f009a2` |
| `deny.toml` の blob | `b0055a81ca6b5e7ed65df0bb73551bb3d61d9922` |
| spec の pin | `503b0ee7826cea8a3341ec5391b6b693cd381ced` |
| cargo / cargo-deny / cargo-audit | 1.100.0 / 0.19.8 / 0.22.2 |
| 実行日（UTC） | 2026-12-21 |

### 2. 前提の確認

- #47（`TASK-6`）・#321（`TASK-668`）・#338（`TASK-672`）の issue は CLOSED。閉じていることは合格の判定ではない。
- `deny.toml` は `[graph]`・`[advisories]`・`[licenses]`・`[bans]`・`[sources]` を持ち、`advisories.ignore = []`、bans の `rsa` の deny が 1 件、`skip`・`skip-tree`・`allow-wildcard-paths` は無く、`allow-git` は空（`[]`）である。
- 例外の設定のファイル（`deny.toml` 以外の `deny*.toml`）は追跡されていない。`[[licenses.exceptions]]` は r-efi の 1 件だけ（承認の記録は `D-2026-12-19-12`）。今の r-efi は MIT で通るので使われない。
- `TASK-672` の限界: client の検証部の暗号 crate はまだ採用されておらず、採用したら流し直しが要る（`docs/records/task-672-thin-verifier.md`）。

### 3. 手順

`make audit-cfg`、`make audit-fetch`、`make audit-run` の順に前景で流した（通信は fetch の 1 回だけ。run は `--locked --disable-fetch`）。
`audit-run` の 1 行の要約は code 別の内訳を持たないので、同じ形の cargo-deny を検査ごとに直接流し、JSON の診断の `severity`・`code` を数えた（補足の実行）。
`make rsa-absent` も参考として流した。

### 4. 記録の欄（`docs/dependency-audit/record-form.md`）

| 欄 | 値 |
| --- | --- |
| 記入日（UTC） | 2026-12-21 |
| 対象の repo の commit | `aa41655d92c424d5e55ef030d44a3d0b00f009a2` |
| 取得の段の DB の commit | `6fe4086e32f60eab01f048dee05c271c9b681994` |
| 取得日時（UTC） | 2026-12-21T02:24:09Z |
| 取得日 | 2026-12-21 |
| 実行の段の DB の commit | `6fe4086e32f60eab01f048dee05c271c9b681994` |
| 2 つの commit の一致 | 一致 |
| 実行の段 | no-fetch |
| 道具の版 | cargo-deny 0.19.8・cargo-audit 0.22.2 |
| 実行の結果 | findings（`make audit-run` の終了コードは 1 で、make 経由の表示は 2） |
| 例外の期限の確認 | ok |
| 実行の前後で DB・Cargo.lock が不変か | unchanged |

`make audit-cfg` は result: ok（承認した設定は無し、`audit.toml` は 0 件）。

### 5. 結果（cargo-deny の 4 検査 × 2 つの lockfile）

error・warning は code 別の件数。補足の実行の合計は `audit-run` の各行と一致した。判定の列は人が書く。

| lockfile | 検査 | 終了コード | error | warning | advisory | 判定 |
| --- | --- | --- | --- | --- | --- | --- |
| root | advisories | 0 | 0 | 0 | なし | |
| root | bans | 2 | wildcard 9 | duplicate 4 | なし | |
| root | licenses | 0 | 0 | license-not-encountered 2 | なし | |
| root | sources | 0 | 0 | 0 | なし | |
| fuzz | advisories | 0 | 0 | 0 | なし | |
| fuzz | bans | 2 | wildcard 1 | 0 | なし | |
| fuzz | licenses | 4 | rejected 1 | license-not-encountered 9 | なし | |
| fuzz | sources | 0 | 0 | 0 | なし | |

参考: cargo-audit は 2 つの lockfile とも終了コード 0（vulnerabilities 0・warnings 0。2/4 #347 の範囲）。`make rsa-absent` は終了コード 0（bans の `banned` 0 件・本番の木に `rsa` 無し・Cargo.lock の `rsa` 0 件）。
`banned` の診断は 2 つの lockfile とも 0 件。

error の中身（出力の事実だけ）:

- wildcard: 版を持たない path 依存の宣言（root 9 件、fuzz は `fandhe-auth-secret` の path 依存 1 件）。
- fuzz の licenses の rejected: `libfuzzer-sys` 0.4.13 の `(MIT OR Apache-2.0) AND NCSA` の `NCSA` が許可リストに無い（`deny.toml` の注にある未決と同じもの）。

### 6. r-efi の例外を除いた参考の licenses

`[[licenses.exceptions]]` を除いた設定の写しを repo の外で作り、licenses だけを流した（repo の `deny.toml` は変えていない）。

| lockfile | 終了コード | error | warning |
| --- | --- | --- | --- |
| root | 0 | 0 | license-not-encountered 2 |
| fuzz | 4 | rejected 1 | license-not-encountered 9 |

例外を外しても件数は変わらない（r-efi は MIT で通るため）。

### 7. 書き手の読み（事実の言い換えに限る）

- advisories と sources は 2 つの lockfile とも error 0、`banned` の診断も 0 件だった。
- bans と fuzz の licenses には error が残る。いずれも直し方が未決の項目（`DPOL-20`）で、この段では設定・`Cargo.toml` を変えていない。

### 8. 残り

- `wildcard` と fuzz の `rejected` の error が残る間は、#347 の「違反 0 件」の条件と `DPOL-18` は満たされない。直し方（例外・path 依存への版の付与・`NCSA` の扱い）は人が決める。追跡先は利用者が決めるまで未起票。
- cargo-audit の照合と件数の突き合わせは 2/4（#347）、RP 向け crate と PoC の持ち込みの確認は 3/4（#348）、例外の下書きは 4/4（#349）。

### 9. 限界

- advisory DB の 1 時点、cargo-deny の 1 版での結果。`--all-features` の上位集合で見ている。
- path 依存・`[patch]` の path・source 置換は `[sources]` では見えない。
- AI の確認で、人のレビューではない（`CG-2`）。

### 10. 未決（人が決める）

- 記録の置き場とファイル名。
- r-efi の例外が「例外を外した」の対象に入るか（上の 6 は両方の結果を並べただけ）。
- `wildcard` と `NCSA` の直し方。

## 2/4 cargo-audit と件数の照合（#347）

### 1. 基準

| 項目 | 値 |
| --- | --- |
| 対象の repo の commit | `5fde558b6cbb0b6db3dc6856bb5a783d56120efc` |
| `deny.toml` の blob | `b0055a81ca6b5e7ed65df0bb73551bb3d61d9922`（1/4 と同じ） |
| spec の pin | `503b0ee7826cea8a3341ec5391b6b693cd381ced` |
| cargo / cargo-deny / cargo-audit | 1.100.0 / 0.19.8 / 0.22.2 |
| 実行日（UTC） | 2026-12-21 |
| 1/4 の基準からの入力の差 | 2 つの `Cargo.lock`・`deny.toml`・各 `Cargo.toml` とも差なし（`git diff --stat` が空） |

結果は 1/4 の流用ではなく、新しく流し直したもの。

### 2. 手順

`make audit-cfg`、`make audit-fetch`（通信はこの 1 回だけ）、`scripts/run-dependency-audit.sh`（終了コードを make を通さず取るため直接実行）の順に前景で流した。
`audit-run` の要約行は advisory の warning の kind 別の内訳を持たないので、補足として、2 つの lockfile それぞれで次を流した。

- `check-audit-config.sh no-fetch`（終了コード 0）に続けて `cargo-audit audit --no-fetch --file Cargo.lock --json`。JSON の `vulnerabilities` と `warnings` の kind 別の件数・ID を数えた。
- `cargo-deny --locked --format json check --disable-fetch` の 4 検査。診断の `severity`・`code`・advisory の ID を数えた。
- `make rsa-absent`、`cargo tree --locked --workspace -e normal,build --target all -i rsa`、2 つの `Cargo.lock` の `name = "rsa"` の件数。
- 流し終えた後の `git diff --exit-code`（2 つの `Cargo.lock`・`deny.toml`）。

### 3. 記録の欄（`docs/dependency-audit/record-form.md`）

| 欄 | 値 |
| --- | --- |
| 記入日（UTC） | 2026-12-21 |
| 対象の repo の commit | `5fde558b6cbb0b6db3dc6856bb5a783d56120efc` |
| 取得の段の DB の commit | `6fe4086e32f60eab01f048dee05c271c9b681994` |
| 取得日時（UTC） | 2026-12-21T02:44:53Z |
| 取得日 | 2026-12-21 |
| 実行の段の DB の commit | `6fe4086e32f60eab01f048dee05c271c9b681994` |
| 2 つの commit の一致 | 一致 |
| 実行の段 | no-fetch |
| 道具の版 | cargo-deny 0.19.8・cargo-audit 0.22.2 |
| 実行の結果 | findings |
| 例外の期限の確認 | ok |
| 実行の前後で DB・Cargo.lock が不変か | unchanged |

### 4. cargo-audit の結果

| lockfile | 終了コード | vulnerabilities | warnings（unmaintained・unsound・yanked・notice） | `audit-run` の行との一致 | 判定 |
| --- | --- | --- | --- | --- | --- |
| root | 0 | 0 件（ID なし） | 0 件 | 一致 | |
| fuzz | 0 | 0 件（ID なし） | 0 件 | 一致 | |

`audit.toml` は無く（`audit-cfg` が ok）、cargo-audit に渡した ignore は無い。

### 5. advisory の照合（cargo-deny と cargo-audit）

| lockfile | cargo-deny advisories（error / warning、ID） | cargo-audit（vulnerabilities / warnings、ID） | 集合の一致 |
| --- | --- | --- | --- |
| root | 0 / 0、ID なし | 0 / 0、ID なし | 一致（どちらも空） |
| fuzz | 0 / 0、ID なし | 0 / 0、ID なし | 一致（どちらも空） |

- 検出された advisory は 2 つの lockfile とも 0 件。`advisories.ignore = []` なので、無視・例外にされた advisory も無い。
- bans・licenses・sources の診断にも advisory の ID は無かった。

### 6. rsa の照合

| 見方 | 結果 |
| --- | --- |
| bans の `banned` の診断 | root・fuzz とも 0 件 |
| `cargo tree -i rsa`（本番の機能、`--all-features` なし） | `package ID specification rsa did not match any packages`（依存木に `rsa` が無い。実行の失敗ではない） |
| `Cargo.lock` の `name = "rsa"` | root 0 件・fuzz 0 件 |
| `RUSTSEC-2023-0071` | cargo-deny・cargo-audit とも検出なし |
| `make rsa-absent` | 終了コード 0（B1 0 件・T1 `NONE`。ほかの bans の error が残るので `DPOL-18` は満たされない旨も出力された） |

### 7. licenses・sources の照合

| lockfile | 検査 | 補足の実行（error / warning） | `audit-run` の行 | 1/4 との差 |
| --- | --- | --- | --- | --- |
| root | licenses | 0 / license-not-encountered 2 | 一致 | なし |
| root | sources | 0 / 0 | 一致 | なし |
| fuzz | licenses | rejected 1 / license-not-encountered 9 | 一致 | なし |
| fuzz | sources | 0 / 0 | 一致 | なし |

参考: bans は root が wildcard 9・duplicate 4、fuzz が wildcard 1 で、`audit-run` の行・1/4 と一致した。

### 8. 書き手の読み（事実の言い換えに限る）

- 「未対応の advisory」を「検出され、`deny.toml` に ignore・例外の記録が無い advisory」と読むと、2 つの lockfile とも 0 件だった（この読みは書き手のもの）。
- 本番の依存に `rsa` は無い（bans・依存木・`Cargo.lock`・advisory の 4 経路とも 0 件）。
- ライセンスは root が error 0。fuzz は `libfuzzer-sys` の `NCSA` の rejected が 1 件残る。sources は error 0。
- 実行の前後で DB・2 つの `Cargo.lock`・`deny.toml` は変わらなかった（`audit-run` の invariant と `git diff`）。

### 9. 残り

- fuzz の licenses の rejected 1 件が残る間は、「ライセンスの違反 0 件」の条件は成り立たない。bans の wildcard（root 9・fuzz 1）が残る間は `DPOL-18` も満たされない。直し方は人が決める（`DPOL-20`・`DPOL-22`）。この段では設定を変えていない。追跡先は利用者が決めるまで未起票。
- RP 向け crate と PoC の持ち込みの確認は 3/4（#348）、例外の下書きは 4/4（#349）。

### 10. 限界

- advisory DB の 1 時点、道具の 1 版での結果。`--all-features` の上位集合で見ている。path 依存・source 置換は sources では見えない。
- cargo-audit は `--locked` を持たないので、前後の比較（invariant と `git diff`）で代えた。
- AI の確認で、人のレビューではない（`CG-2`）。`ACPT-23` を満たした・確定したとは述べない。

### 11. 未決（人が決める）

- fuzz の lockfile（試験専用）を「本番の crate」の判定に含めるか（root と fuzz の結果を並べた）。
- fuzz の `NCSA` と wildcard の直し方。
- 各表の判定の欄。

## 3/4 RP 向け crate と PoC の持ち込みの確認（#348）

未記入（#348 で追記）。

## 4/4 例外の下書き（#349）

未記入（#349 で追記）。
