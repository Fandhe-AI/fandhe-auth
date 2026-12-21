# TASK-670 流し直しの記録の様式（1/2・#351）

対象は `DPOL-19`。親は #350。AI の作業で、人のレビューではない（CG-2）。`DPOL-19`・`ACPT-23` を満たした・確定したとは書かない（ACPT-7）。

## 1/2 でしたこと

- 様式は `docs/dependency-audit/record-form.md` の末尾の節に追記した（新しいファイルは作らない。`exception-form.md` の前例にならう）。既存の行は変えていない。
- 足した欄: 使った設定（blob・例外版の不使用）、道具の版、4 検査と cargo-audit の表、PoC のワークスペース別の `rsa` の検出（例外を足さない規則つき）。

## `TASK-101` の記録との対応

| 様式の欄 | `docs/records/task-101-strict-rerun.md` |
| --- | --- |
| 使った設定 | 1/4 の記録の欄に部分的に対応 |
| 4 検査の表・cargo-audit の表 | 1/4 の「5. 結果」・2/4 の「4. cargo-audit の結果」 |
| PoC のワークスペース別の `rsa` | 該当なし（未実施。記録にあるのは repo の lockfile 等で、PoC のワークスペースの流し直しは見当たらない） |

## 残り

- 2/2（#352）: `ACPT-23` の根拠欄の更新案の下書き。このファイルに追記する。
- 未決は様式の節の「未決（人が決める）」に同じ。

## 限界

- 読んだ spec は作業ツリーのもので、pin との差は未検証。
- spec の本文・QP-2 の実測値は写していない。様式は空で、記入済みの記録ではない。

## 2/2 `ACPT-23` の根拠欄に足す更新案（下書き・#352）

2026-12-21 の追記（上の文は記録した時点のもので、書き換えない）。対象は `DPOL-19`・`ACPT-23`、親は #350。AI の下書きで、人のレビュー・承認ではない（`CG-2`）。
`ACPT-23`・`DPOL-19` を満たした・確定したとは述べず、ステータスを変える案も出さない（`ACPT-7`）。

### 1. 位置づけ

- 受け入れ条件の下書きは、下の 3 節。流し直しの実行は `TASK-101`（親 #345）が行い、この issue は何も流していない（記録の数値の引用だけ）。
- spec の `ACPT-23` の行への反映は spec repo への PR になり、利用者の明示の指示を待つ（`.claude/rules/spec-reference.md` の「spec を直したいとき」）。この issue では spec を編集しない。
- 読んだ spec の pin は `503b0ee7826cea8a3341ec5391b6b693cd381ced`。`ACPT-23`・`DPOL-19`・`TASK-670` の 3 項目は、pin と作業ツリーで差が無いことを計画の段で確かめた（この 3 項目に限る）。spec の本文・QP-2 の実測の数は写さない。

### 2. 入力の値（`docs/records/task-101-strict-rerun.md` から写したもの）

| 項目 | 値 | 出典 |
| --- | --- | --- |
| 対象の repo の commit | `aa41655d92c424d5e55ef030d44a3d0b00f009a2`（1/4）・`5fde558b6cbb0b6db3dc6856bb5a783d56120efc`（2/4）・`409aff4571162da19423453c68d6f6d2b88be79b`（3/4）・`f1877703522887297b2de434bfb5b1ebefd1e326`（4/4） | 各 N/4 の「1. 基準」 |
| `deny.toml` の blob | `b0055a81ca6b5e7ed65df0bb73551bb3d61d9922`（4 段とも同じ） | 同上 |
| spec の pin | `503b0ee7826cea8a3341ec5391b6b693cd381ced` | 同上 |
| 道具の版 | cargo 1.100.0・cargo-deny 0.19.8・cargo-audit 0.22.2 | 同上 |
| advisory DB の commit | `6fe4086e32f60eab01f048dee05c271c9b681994`（取得の段。1/4・2/4・3/4 に記載。1/4・2/4 は実行の段の一致と DB・`Cargo.lock` の不変を確認済み、3/4 は実行の段の DB commit が未記載） | 1/4 と 2/4 の「記録の欄」、3/4 の「記録の欄」 |
| 取得日時（UTC） | 2026-12-21T02:24:09Z（1/4）・02:44:53Z（2/4）・03:16:32Z（3/4） | 同上 |
| 例外の使用 | `advisories.ignore` は 0 件、`audit.toml` は無し、cargo-audit への ignore は無し、例外の設定のファイルは追跡されていない | 1/4 の「2. 前提の確認」、2/4 の「4. cargo-audit の結果」 |
| `[[licenses.exceptions]]` | 1 件（`r-efi`。今は MIT で通るので未使用。1/4 節 6 で除外しても件数が変わらないことを確認済み。承認の記録は `D-2026-12-19-12`） | 1/4 の「2. 前提の確認」・節 6 |

流した対象は repo の `deny.toml` と repo の 2 つの lockfile（root・fuzz）。spec の PoC 用の設定と、PoC の試験用ワークスペースへの cargo-deny・cargo-audit の流し直しは含まない。

### 3. 根拠欄に足す文の案（決定ではない。文面と採否は人が決める）

spec の既存の追記の書き方にならった案。

> （→ 2026-12-21: 実装 repo で `TASK-101` が例外を外した厳格版の流し直しを行い、記録を `docs/records/task-101-strict-rerun.md` に置いた（様式は `docs/dependency-audit/record-form.md` の TASK-670 の節。記録は repo の commit・`deny.toml` の blob・道具の版・advisory DB の commit を併記する）。範囲は repo の `deny.toml` と 2 つの lockfile、RP 向け crate（`fandhe-auth-client`）、PoC の 3 つの作業領域の持ち込みの確認で、PoC の試験用ワークスペースの `rsa` の検出の流し直しは未実施。）
>
> - 検出 0 件だった項目（いずれも 1 時点の結果）: advisories（2 つの lockfile）、sources、bans の `banned`、`rsa`（bans・依存木・`Cargo.lock`・advisory の 4 経路）、cargo-audit の vulnerabilities と warnings、RP 向け crate の 4 検査（dev の辺を含む・含まない）、PoC の持ち込みの 4 つの見方（PoC-4・PoC-5・PoC-7 の 3 領域）。
> - 残る error: bans の `wildcard`（root 9・fuzz 1）、fuzz の licenses の `rejected` 1（`libfuzzer-sys` の `NCSA`）。違反 0 件とは読めない。直し方は人が決める（`DPOL-20`・`DPOL-22`）。
> - 限界: RP 向け crate の依存は repo 内の 2 crate だけで、検証部の暗号 crate は未採用（採用後に流し直しが要る）。PoC は pin ではない作業ツリーから読んだ。advisory DB・道具は 1 時点。`rsa` の陽性の対照は `TASK-672` の記録を引いた。
> - この追記は結果の事実の記録で、判定は人が行う。

この案が変えないもの:

- `ACPT-23` のステータス（検討中のまま）。既存の「検討中の理由」の文は削らず言い換えない。操作・期待・対応 ID の欄も変えない。
- 流し直しが未実施である部分（PoC の試験用ワークスペース）は「未実施」と書き、0 件と書かない。

### 4. 様式との対応

| 様式の欄 | 記入できたか | 備考 |
| --- | --- | --- |
| 使った設定（blob・例外版の不使用） | 記入できた | 2 の表 |
| 道具の版・DB の commit | 記入できた | 2 の表 |
| 4 検査の表・cargo-audit の表 | 記入できた | 1/4・2/4・3/4 の表。判定の列は空（人が書く） |
| PoC のワークスペース別の `rsa` の検出 | 未実施 | 判定の列は全行空 |

### 5. 先行の慣行

- 依存の監査の記録に道具の版と advisory DB の時点（commit）を残す書き方は、cargo-deny・RustSec の運用で DB を時点で固定して結果を読む慣行に沿う（案。断定しない）。

### 6. 利用者が決める論点（未決）

- 「厳格版」を repo の `deny.toml` と読むか、spec の PoC 用の設定か、両方か（様式の節の未決と同じ）。
- PoC の試験用ワークスペースの `rsa` の流し直しの担い手と時期。未実施のまま根拠欄に足すか、流してから足すか。
- 「検討中の理由」の文を改めるか。改めるなら文は人が決める。
- `wildcard`・`NCSA` の直し方と追跡先（未起票）、fuzz の lockfile・試験専用 crate を本番の範囲に含めるか（`TASK-101` から引き継ぎ）。
- `r-efi` の例外が「例外を外した」の対象に入るか（1/4 節 10 の論点の引き継ぎ。1/4 節 6 は両方の結果を並べただけ）。
- spec への反映の時期と PR（利用者の指示待ち）。

### 7. 限界

- AI の下書き。数値は `TASK-101` の記録からの引用で、この issue では新たに流していない。
- spec は pin で読んだ上記 3 項目以外は未照合。
