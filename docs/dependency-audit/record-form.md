# advisory DB の commit と取得日の記録の様式

`TASK-679` の 3/4（#372）。対象は `DPOL-33`。監査で使った advisory DB の commit と取得日を書くための **空の様式** であり、記録そのものではない。
この様式は `DPOL-33` を満たした・確定したと述べない（ACPT-7）。commit・版は根拠の記録で、要件の値ではない。名前（ファイル名・ターゲット名）は暫定。

## 欄と値の出どころ

各欄の値は次の出力の行からそのまま写す。加工・推測をしない。

| 欄 | 出どころ |
| --- | --- |
| 記入日（UTC） | 記入した日 |
| 対象の repo の commit | 監査を流した checkout の HEAD（40 桁の 16 進） |
| 取得の段の DB の commit | `fetch-advisory-db: commit: ` の行（`make audit-fetch`） |
| 取得日時（UTC） | `fetch-advisory-db: fetched at (UTC): ` の行（値は取得を始める直前の時刻） |
| 取得日 | 上の日付の部分 |
| 実行の段の DB の commit | `audit-run: db commit: ` の行（`make audit-run`） |
| 2 つの commit の一致 | 一致／不一致 |
| 実行の段 | `audit-run: stage: no-fetch` の有無 |
| 道具の版 | `cargo-deny --version`・`cargo-audit audit --version` の出力 |
| 実行の結果 | `audit-run: result: ` の値。参考結果で、中身の判定は人が行う（`DPOL-35`） |
| 例外の期限の確認 | `audit-run: exception expiry: ` の行（`ok`／`findings (exit 1)`／`error (exit N)`）。行が無いときは「未確認」 |
| deny.toml の設定の確認 | `audit-run: deny settings: ` の行（`ok`／`findings (exit 1)`／`error (exit N)`）。行が無いときは「未確認」 |
| 例外の前提の確認 | `audit-run: exception basis: ` の行（同上）。行が無いときは「未確認」 |
| 実行の前後で DB・Cargo.lock が不変か | `audit-run: invariant: ` の行（`unchanged`／`changed (...)`／`unreadable`）。行が無いときは「未確認」 |

## 未記録の規則

次のどれかに当たれば、取得日と commit の欄に「未記録」と書き、理由を 1 行添える。

- 同じ記録に属する `make audit-fetch` の出力が無い
- 2 つの commit が一致しない
- 値が 40 桁の 16 進でない
- 必要な行が無い

`audit-run: invariant: unchanged` の行が無いときは、不変の欄を「未確認」とする（`changed`・`unreadable` はその値のまま写し、実行の結果は error になる）。

取得日は、DB の commit の日時・ファイルの mtime・reflog・記入日・`ls-remote`・道具の取得のログのどれでも代えない。

## 書かないもの

絶対パス・ホスト名・道具の生の出力・秘密値（SECR-23。置き場は `<cargo-home>` と書く）。private の spec の実測の値も写さない。

## 記入済みの記録の置き場

未決（人が決める）。CI での記録は `TASK-680`、定期の実行ごとの取得日は `TASK-681`（`DPOL-35`）。

2026-12-22 の追記（上の文は記録した時点のもので、書き換えない）: 定期の実行（`scheduled.yml`）は、上の欄を実行のログと job summary に自動で残す（Claude の案で、決定ではない）。残る期間と限界は `docs/records/task-681-scheduled-audit.md` の「記録の置き場」。

2026-12-24 の追記（上の文は記録した時点のもので、書き換えない）: 定期の実行の記録の置き場と残る期間は `D-2026-12-24-1` の (3)(l) で決まった。PR と push の側の記入済みの記録の置き場は未決のまま。定期の job summary には、上の欄のほかに「実行の種類」「起動した ref」「合格しなかった検査」が付く。記録から実行を引く形は、`docs/records/` にある `TASK-120` の継続監査の記録の 2/6 を見る（Claude の案）。

## 空の表

| 欄 | 値 |
| --- | --- |
| 記入日（UTC） | `<YYYY-MM-DD>` |
| 対象の repo の commit | `<40 桁の 16 進>` |
| 取得の段の DB の commit | `<40 桁の 16 進>` |
| 取得日時（UTC） | `<YYYY-MM-DDThh:mm:ssZ>` |
| 取得日 | `<YYYY-MM-DD>` |
| 実行の段の DB の commit | `<40 桁の 16 進>` |
| 2 つの commit の一致 | `<一致／不一致>` |
| 実行の段 | `<no-fetch／無し>` |
| 道具の版 | `<cargo-deny の版>`・`<cargo-audit の版>` |
| 実行の結果 | `<ok／findings／error>` |
| 例外の期限の確認 | `<ok／findings (exit 1)／error (exit N)／未確認>` |
| deny.toml の設定の確認 | `<ok／findings (exit 1)／error (exit N)／未確認>` |
| 例外の前提の確認 | `<ok／findings (exit 1)／error (exit N)／未確認>` |
| 実行の前後で DB・Cargo.lock が不変か | `<unchanged／changed (...)／unreadable／未確認>` |

## 例外を外した厳格版での流し直しの記録（TASK-670 1/2・#351）

2026-12-21 の追記（上の文は記録した時点のもので、書き換えない）。対象は `DPOL-19`。親は #350、流し直しの実行は `TASK-101`、`ACPT-23` の根拠欄の更新案は 2/2（#352）。
これも **空の様式** で、記録そのものではない。`DPOL-19`・`ACPT-23` を満たした・確定したと述べない（ACPT-7・CG-2）。名前・見出しは暫定で〔提案〕。
上の「欄と値の出どころ」「未記録の規則」「書かないもの」はそのまま使い、この節は欄を足すだけである。値は出力からそのまま写し、推測しない。

### 使った設定

流し直しの対象ごとに 1 行を書く。

| 欄 | 書く値 |
| --- | --- |
| 対象 | repo の lockfile／PoC のワークスペース |
| 設定のファイル | repo からの相対パス（spec のものは `docs/spec/` からの相対パス） |
| 設定の blob | `git rev-parse <commit>:<path>` の 40 桁の 16 進 |
| 設定を読んだ commit | 40 桁の 16 進 |
| `advisories.ignore` の件数 | `<件数>` |
| `[[licenses.exceptions]]` の件数 | `<件数>` |
| bans の `rsa` の `wrappers` の有無 | `<有／無>` |
| 例外版（`deny-d21-exception.toml`）を使ったか | `<使っていない>`。使ったなら「使った（厳格版の記録としては未記録扱い）」、不明なら「不明（未記録）」と分けて書く |
| `cargo-audit` に渡した `--ignore` と `audit.toml` | `audit.toml` は `make audit-cfg` の結果（無ければ「未確認」）。`--ignore` は実行コマンドに渡した有無を別に「なし」か「指定値」で書く（`audit-cfg` は `--ignore` を検査しない。`DPOL-34`）。分からなければ「未確認」 |
| `cargo-deny` に渡した `--config` | `<パス>` |

### 道具の版と advisory DB

上の「空の表」（記入日〜不変の確認）を、流し直し 1 回につき 1 つ使う。足すのは cargo・rustc の版の行だけ。出力の行の文字列は新しく足さない。

### 4 検査と cargo-audit の結果

判定の列は人が書き、空のまま渡す（ACPT-7）。

cargo-deny:

| 対象 | 検査（advisories／bans／licenses／sources） | 終了コード | error（code 別） | warning（code 別） | advisory の ID | 判定（人） |
| --- | --- | --- | --- | --- | --- | --- |
| `<対象>` | `<検査>` | `<N>` | `<code: 件数>` | `<code: 件数>` | `<ID>` |  |

cargo-audit:

| 対象 | 終了コード | vulnerabilities（ID） | warnings（kind 別） | 判定（人） |
| --- | --- | --- | --- | --- |
| `<対象>` | `<N>` | `<ID>` | `<kind: 件数>` |  |

### PoC の試験用ワークスペースの rsa の検出

| ワークスペース（`docs/spec/` からの相対パス） | PoC | cargo-deny の advisories の `RUSTSEC-2023-0071` | bans の `banned`（`rsa`）の件数 | cargo-audit の `RUSTSEC-2023-0071` | 足した例外 | 判定（人） |
| --- | --- | --- | --- | --- | --- | --- |
| `<パス>` | `<PoC の識別>` | `<有／無／未実施>` | `<件数／未実施>` | `<有／無／未実施>` | なし |  |

規則:

- 検出はそのまま書く。検出があった行を省かない。
- 例外を足して消さない。例外版に切り替えて流し直さない。`--ignore` を付けない。
- 「足した例外」の列は「なし」だけを書く。それ以外を書く必要が出たら、この表は検出のまま残し、`exception-form.md` の手順と人の承認に回す（`DPOL-20`）。
- 流していないワークスペースは「未実施」と書き、0 件と書かない。
- 表の下に、ワークスペースの数と検出があった数、読んだ spec の commit（40 桁の 16 進。pin か作業ツリーかを添える）を書く。QP-2 の基準線との並べ方は `DPOL-19`・`ACPT-23` で引き、数は写さない。

### この節が書かないもの

上の「書かないもの」に加えて、`DPOL-19`・`ACPT-23` を満たした・確定したという文、判定の列の値、QP-2 の実測値の写しを書かない。

### 未決（人が決める）

- 「厳格版」の設定が、repo の `deny.toml` と spec の PoC 用の設定のどちらか、または両方か。
- PoC のワークスペースを流し直す担い手と時期（`TASK-101` の記録には該当が無い）。
- 記入済みの記録の置き場（上の「記入済みの記録の置き場」と同じ）。
