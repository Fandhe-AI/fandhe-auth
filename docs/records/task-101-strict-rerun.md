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

### 1. 基準

| 項目 | 値 |
| --- | --- |
| 対象の repo の commit | `409aff4571162da19423453c68d6f6d2b88be79b` |
| `deny.toml` の blob | `b0055a81ca6b5e7ed65df0bb73551bb3d61d9922`（1/4・2/4 と同じ） |
| spec の pin | `503b0ee7826cea8a3341ec5391b6b693cd381ced` |
| cargo / cargo-deny / cargo-audit | 1.100.0 / 0.19.8 / 0.22.2 |
| 実行日（UTC） | 2026-12-21 |
| 2/4 の基準（`5fde558b`）からの入力の差 | 2 つの `Cargo.lock`・`deny.toml`・各 `Cargo.toml` とも差なし（`git diff --stat` が空） |
| `TASK-672` 5/6 の基準（`c0fa67eb`）からの差 | `deny.toml` は差なし。`crates/client/Cargo.toml` は 1 行（secret への path 依存の版の固定が `=0.0.0` から `=0.0.1` になった。workspace の版を上げた結果）。`TASK-672` の記録は書き換えていない |

結果は 672 の 4/6・5/6 の数値の流用ではなく、新しく流し直したもの。RP 向け crate は `fandhe-auth-client`（`TASK-672`）。`fandhe-auth-rp-stub` は試験専用で RP 向け crate ではないので、この段では数えていない。

### 2. 手順

RP 向け crate の依存:

- `make audit-cfg`、`make audit-fetch`（通信はこの 1 回だけ）、`check-audit-config.sh no-fetch`（終了コード 0）の順に前景で流した。
- cargo-deny を `fandhe-auth-client` の manifest を根に、`--locked --disable-fetch --config deny.toml`（設定を明示）で 4 検査それぞれ、既定（dev の辺を含む）と `--exclude-dev` の 2 通りで流した。診断の `severity`・`code`・advisory の ID を JSON で数えた。
- `cargo tree --locked -p fandhe-auth-client` の本番の辺（`-e normal,build --target all`）と dev を含む辺を取り、package の集合を数えた。
- rsa は `cargo tree -i rsa`（本番の辺。`--all-features` あり・なし）と `make rsa-absent` で見た。
- cargo-audit は lockfile 単位の道具のため、root の `Cargo.lock` に `--no-fetch --file --json` で 1 回流した。
- 流した後に `git diff --exit-code`（2 つの `Cargo.lock`・`deny.toml`）で入力の不変を確かめた。

PoC の持ち込み（PoC のコードは実行・ビルドしていない。manifest と各ファイルのバイト列を読んだだけ）:

- 読んだ場所は spec の `03-poc/oidc-provider-sso/hub-copy`（PoC-4）・`03-poc/revocation-propagation/hub-copy`（PoC-7）・`03-poc/jwt-signing-alg/alt`（PoC-5）。`TASK-101` は `hub-copy` を限っていないので両方を別々に数えた。
- 見方は 4 つ。(a) PoC の package 名の完全一致（root・fuzz の `Cargo.lock` と repo の manifest の package 名）。(b) repo の追跡された全 manifest（23 件）の `path` の解決先。(c) PoC の全ファイルの git blob の SHA と repo の HEAD の全追跡ファイルの blob の SHA の突き合わせ（空ファイルは除く）。(d) PoC の package 名・lib 名・bin 名のうち一般的でない語の `git grep -w`（追跡ファイル全体）。
- repo 側は追跡ファイル全体を見ており、本番の crate だけを見る場合は部分集合になる。このため下の表の「repo 全体」が 0 なら「本番」も 0 になる。

### 3. 記録の欄（`docs/dependency-audit/record-form.md`）

| 欄 | 値 |
| --- | --- |
| 記入日（UTC） | 2026-12-21 |
| 対象の repo の commit | `409aff4571162da19423453c68d6f6d2b88be79b` |
| 取得の段の DB の commit | `6fe4086e32f60eab01f048dee05c271c9b681994` |
| 取得日時（UTC） | 2026-12-21T03:16:32Z |
| 取得日 | 2026-12-21 |
| 実行の段 | no-fetch |
| 道具の版 | cargo-deny 0.19.8・cargo-audit 0.22.2 |
| 実行の結果 | RP 向け crate の範囲は findings なし（下の 4）。PoC の持ち込みは 0 件（下の 6。ただし読んだ spec の commit に限りがある） |
| 例外の期限の確認 | ok（例外は `[[licenses.exceptions]]` の 1 件だけで、1/4 の記録のとおり） |
| 実行の前後で DB・Cargo.lock が不変か | unchanged（`git diff --exit-code` の終了コード 0） |

### 4. RP 向け crate（`fandhe-auth-client`）の結果

cargo-deny（client を根にした範囲）。判定の列は人が書く。

| 辺の範囲 | 検査 | 終了コード | error | warning | advisory | 判定 |
| --- | --- | --- | --- | --- | --- | --- |
| 既定（dev を含む） | advisories | 0 | 0 | 0 | なし | |
| 既定（dev を含む） | bans | 0 | 0 | 0 | なし | |
| 既定（dev を含む） | licenses | 0 | 0 | license-exception-not-encountered 1・license-not-encountered 9 | なし | |
| 既定（dev を含む） | sources | 0 | 0 | 0 | なし | |
| `--exclude-dev` | advisories | 0 | 0 | 0 | なし | |
| `--exclude-dev` | bans | 0 | 0 | 0 | なし | |
| `--exclude-dev` | licenses | 0 | 0 | license-exception-not-encountered 1・license-not-encountered 9 | なし | |
| `--exclude-dev` | sources | 0 | 0 | 0 | なし | |

- 読めない診断の行は 0 件。warning の licenses は、許可リスト・例外のうち今の依存木で使われないものの件数。
- 依存の集合: 本番の辺（`normal`・`build`、全 target）は 2 package（`fandhe-auth-client` 0.0.1・`fandhe-auth-secret` 0.0.1。どちらもこの repo の crate）。dev を含めても 2 package で、crates.io の crate は 0 件。client の検証部が使う暗号 crate はまだ無い（`TASK-672` の限界）。
- cargo-audit（root の `Cargo.lock`）: 終了コード 0、vulnerabilities 0 件、warnings 0 件。client の 2 package は root の `Cargo.lock` に `name`・`version` とも現れ、client の依存の集合はこの lockfile の部分集合。
- root 全体の bans の wildcard 9・duplicate 4（1/4・2/4）は workspace の他の crate のもので、client を根にすると 0 件だった。

### 5. rsa の照合

| 見方 | 結果 |
| --- | --- |
| `cargo tree -p fandhe-auth-client -e normal,build --target all -i rsa` | `package ID specification rsa did not match any packages`（依存木に `rsa` が無い。実行の失敗ではない） |
| 同じ形に `--all-features` | 同じメッセージ |
| bans の `banned`（client を根に） | 既定・`--exclude-dev` とも 0 件 |
| `make rsa-absent` | 終了コード 0（B1 0 件・T1 `NONE`。ほかの bans の error が残るので `DPOL-18` は満たされない旨も出力された） |

- 「rsa の混入を bans が止める」ことの陽性の対照（`rsa` を足すと bans が落ちる）は、この段では流し直していない。`TASK-672` の 5/6 の記録を引く。deny.toml の blob は 5/6 のときと同じで、client の差は上の 1 の 1 行だけ。
- この段の実行は陰性（`rsa` が無いとき bans が通る）だけを示す。

### 6. PoC の `hub-copy`・`alt` の持ち込み

件数は「repo の追跡ファイル全体 / うち本番の crate」の順。本番の crate は repo 全体の部分集合なので、全体が 0 なら本番も 0。判定の列は人が書く。

| PoC | ファイル数 | package 数 | (a) package 名の一致 | (b) path の解決先が PoC | (c) バイト単位の同一のファイル | (d) 識別子の一致 | 判定 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `hub-copy`（PoC-4） | 16 | 4 | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 | |
| `hub-copy`（PoC-7） | 8 | 2 | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 | |
| `alt`（PoC-5） | 12 | 5 | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 | |

- (b) 追跡された manifest は 23 件で、`path` の指定は 24 件。22 件は `crates/` の中を指し、2 件は `.agents/skills/` の下の外部取得スキルの見本（見本の中を指す）。`docs/spec`・`03-poc`・repo の外を指す件数は 0 件。追跡された `.cargo/config*` は外部取得スキルの見本の 1 件だけ（repo のビルドには使われない）。追跡された manifest の `[patch]`・`[replace]` の指定は 0 件を確かめていない（`path` の読み取りだけ）ので、未検証。
- (d) 一般的な語（`common` など）は誤検出が多いので grep から除き、(a) の完全一致に任せた。当たりが 0 件のため、PoC 由来かの切り分けは要らなかった。
- 3 つとも、`crates/` の中のファイルと同じ blob は 0 件。

### 7. 書き手の読み（事実の言い換えに限る）

- この段の範囲（client の依存の 4 検査 2 通り・rsa の 3 経路・PoC の 3 つの作業領域 × 4 つの見方）では、検出・持ち込みは 0 件だった（この読みは書き手のもの）。
- client の依存は repo 内の 2 crate だけで、外部の crate が入っていないため、4 検査が空になるのは構成上のことでもある。

### 8. 残り

- 例外の下書きは 4/4（#349）。wildcard（root 9・fuzz 1）と `NCSA` の rejected は 1/4・2/4 のまま未決で、この段では設定を変えていない（`DPOL-20`）。
- 規則 1 の確認の記録・`LIB-15` の判定には当たらない。

### 9. 限界

- 読んだ spec の作業ツリーは pin（`503b0ee`）ではなく、別の commit だった（この環境では pin の commit を git で直接読めなかった）。PoC の 3 つの作業領域を作業ツリーから読んだので、pin 時点の中身と同じかは未検証。pin で流し直すと変わる場合がある。
- バイト単位の一致は、手を入れたコピー・部分的なコピーを見つけない。識別子の grep は発見的。
- `thin_verifier` は PoC-5 の主の検証部の形に沿う設計で、`alt`（比較用）ではない（`TASK-672`）。形が沿うことは持ち込みとは数えていない。この読みは書き手のもの。
- client の検証部の暗号 crate は未採用で、採用したら流し直しが要る。
- advisory DB の 1 時点、道具の 1 版での結果。path 依存・source 置換は sources では見えないので、(b) で補ったのは `path` 依存と `.cargo/config*` の確認に限る（manifest の `[patch]`・`[replace]` は節 6 のとおり未検証のまま）。
- AI の確認で、人のレビューではない（`CG-2`）。`ACPT-23` を満たした・確定したとは述べない。

### 10. 未決（人が決める）

- 各表の判定の欄。
- `hub-copy` を PoC-4・PoC-7 の両方で数えた読みでよいか。
- 試験専用の crate・fuzz の lockfile を「本番」に含めるか（2/4 から引き継ぎ）。
- spec の pin の commit で PoC を読み直すか。

## 4/4 例外の下書き（#349）

AI の下書きで、承認ではない。承認・採否・合否の判定は人が行い、下の「人が記入」の欄は全て空のままにする（`ACPT-23`・`ACPT-7`・`CG-2`）。様式は `docs/dependency-audit/exception-form.md`。`deny.toml`・各 `Cargo.toml`・様式は変えていない。

### 1. 基準

| 項目 | 値 |
| --- | --- |
| 対象の repo の commit | `f1877703522887297b2de434bfb5b1ebefd1e326` |
| `deny.toml` の blob | `b0055a81ca6b5e7ed65df0bb73551bb3d61d9922`（1/4〜3/4 と同じ） |
| 3/4 の基準（`409aff45`）からの入力の差 | `deny.toml`・2 つの `Cargo.lock`・各 `Cargo.toml` とも差なし（`git diff --stat` が空） |
| 下書きの元 | 上の 1/4〜3/4 の結果。wildcard の内訳だけ cargo-deny の bans（`--locked --format json --disable-fetch`）で取り直した |

### 2. advisory（`advisories.ignore`）

検出は 2 つの lockfile とも 0 件（1/4・2/4）で、下書きの対象の advisory は無い。事実の記録で、例外の要否の判定ではない。

### 3. licenses の `NCSA`（fuzz の lockfile の `libfuzzer-sys` 0.4.13）

道を 2 つ並べる。どちらも選ばない。どちらも、fuzz の lockfile を本番の範囲に含めるか（2/4 の未決）の答えによる。

道 A（例外）。下書き（markdown の中だけ。`deny.toml` には置かない）:

```toml
# 例外: licenses.exceptions の libfuzzer-sys
# 理由: fuzz の道具の crate の式が AND NCSA を含み、DPOL-23 により全ての項が許可済みでないと通らない。本番の依存の木には入らない（D-2026-11-20-9）。版の更新・代替 crate への置き換えを採れない理由は、cargo-fuzz の実行基盤が `libfuzzer-sys` を使うためと読むが未確認で、人が確認して書き換える
# 対象: libfuzzer-sys@=0.4.13
# 期限: 2027-06-12 期限までに許可リストの扱いとあわせて見直す（案。r-efi の前例に揃えた。上限は人が決める）
# 承認の根拠: <人が記入>
[[licenses.exceptions]]
crate = "libfuzzer-sys@=0.4.13"
allow = ["NCSA"]
```

道 B（例外ではない）: `[licenses] allow` に `NCSA` を足す。足すなら同じ PR で `scripts/check-license-exceptions.sh` の `KNOWN_ALLOW` も直す（`deny.toml` の注）。`DPOL-22` の 2026-11-20 追記・`D-2026-11-20-9` はこちらの道と読めるが、`deny.toml` の注は全体許可か crate 限りかを `TASK-668` の未決としており、食い違う。

人の承認の記録（空の表。様式の 3/4）:

| 欄 | 案 | 人が記入 |
| --- | --- | --- |
| 区分 | `licenses.exceptions`（道 A のとき） | `<人が記入>` |
| 対象 | `libfuzzer-sys@=0.4.13`（`NCSA`） | `<人が記入>` |
| 承認した理由 | 上の `# 理由:` と同じ趣旨 | `<人が記入>` |
| 承認した期限 | `2027-06-12`（案） | `<人が記入>` |
| 承認した人の役割 | （案なし） | `<人が記入>` |
| 指名の根拠 | （案なし） | `<人が記入>` |
| 承認日（UTC） | （案なし） | `<人が記入>` |
| 決定 ID と項 | （案なし） | `<人が記入>` |
| 新規か延長か | 新規（案） | `<人が記入>` |
| AI・自動処理による承認 | 0 件（固定） | 0 件 |

### 4. bans の `wildcard`（root 9・fuzz 1）

様式の 4 区分の外にあり、無理に当てない。root の 9 件は、版を持たない path 依存を宣言する crate の数（`adapter-pg`・`core`・`db-tests`・`e2e-harness`・`it-harness`・`load-harness`・`plugin-oidc`・`rp-stub`・`trial-deps`）で、fuzz の 1 件は `trial-deps-fuzz`（`fandhe-auth-secret` への path 依存）。

- 選択肢 1（例外ではない）: path 依存に版を付ける。前例は PR #7307（client の secret への path 依存を `=` で固定。今は `=0.0.1`）。
- 選択肢 2: `allow-wildcard-paths` を置く。`deny.toml` の注は、例外になり期限つきの人の承認が無いので置かないとしている。様式の区分に無く、`make deny-expiry` の期限の検査の対象にならない。置くなら様式の区分の追加（`TASK-671` の改訂）が要る。振る舞い（publish の有無での効き方）は未検証。

### 5. warning（参考）

bans の `duplicate` 4 件は `multiple-versions = "warn"` のため今は error ではなく、例外を要しない。deny に上げるか（`TASK-680`）次第で `bans.skip` の検討が要りうる。下書きは作らない。

### 6. 書き手の読み（事実の言い換えに限る）

- error は wildcard 10 件と fuzz の `NCSA` 1 件。このうち例外の様式に当たるのは `NCSA` の道 A だけ。
- この段で `TASK-101` の 1/4〜4/4 が揃った。親 #345 の判定は人が行う。

### 7. 残り

wildcard と `NCSA` の直しの追跡先は、利用者が決めるまで未起票。

### 8. 限界

- AI の下書きで、承認ではない（`CG-2`）。`ACPT-23` を満たした・確定したとは述べない。
- spec は pin（`503b0ee`）ではない作業ツリーで読んだ。
- advisory DB・道具は 1 時点の結果。

### 9. 未決（人が決める）

- `NCSA` の道 A／B。
- fuzz の lockfile を本番の範囲に含めるか。
- wildcard の直し方と、`allow-wildcard-paths` を様式の区分に足すか。
- 期限の値と上限。
- 承認者の役割と決定 ID。
