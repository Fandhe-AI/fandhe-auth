# 道具の使い方（TASK-74 6/6）

`TASK-74` の道具 2 本（`scripts/spec-status-count.sh`・`scripts/spec-status-check.sh`）の使い方・出力・終了コード・区分を書く。
根拠は `ACPT-7`・`D-2026-11-21-6`。この文書は道具の今の振る舞いの記述で、規範を足さない。規則・原則・未決表は [README.md](README.md) が持つ。

## 原則

- 道具は spec を読むだけで、書き込まない。
- 結果は材料で、判定ではない。0 件は通過の証明ではなく、段 3(c) の人の確かめに代わらない。
- AI・自動処理は「確定」にしない。確定への変更の判定は人が記録する（`ACPT-7`）。試験の実行と記録の収集は自動でよい。
- 詳細は README の「原則」・「道具の限界」を引く（ここでは写さない）。

## 前提

- spec を取得しておく（手順は `.claude/rules/spec-reference.md`）。未取得で入力を省くと終了コード 2 になる。
- `make check`・CI には入れない（CI は spec を取得できない。U-10）。
- 道具は bash・awk・sort・find・cmp・diff などを使う。BSD awk（macOS）は未検証。

## spec-status-count.sh（`make spec-count`）

- 使い方: `scripts/spec-status-count.sh [<04-behavior のディレクトリ>]`。省くと `docs/spec/04-behavior`。
- 振る舞いの表の行（ID・優先度・状態の 3 セル）を数え、README のステータスサマリーと照合する。移管・一部移管・置き換えの行は数えず、skipped として件数だけ出す。
- 出力: stdout に表と優先度の内訳、stderr に不一致の箇所と `result:`。行の本文は出さない。
- 終了コード: 0 = 一致、1 = 不一致、2 = 検査不能（解釈できない行・重複 ID・前提の欠け・引数の誤り）。2 は 1 より優先する（R1）。

## spec-status-check.sh（`make spec-check`）

使い方は 2 つある。

- 全行の検査: `scripts/spec-status-check.sh [<04-behavior のディレクトリ>]`。
- 変更の検査: `scripts/spec-status-check.sh --base <base のディレクトリ> <head のディレクトリ>`。入力はディレクトリだけで git に依存しない。各ディレクトリの 1 つ上の `01-brainstorm.md`・`02-poc-plan.md`・`03-poc/` も読む。base と head は別の親に置く。

base と head は、`docs/spec` の HEAD を動かさずに外部の一時ディレクトリへ展開して作る。

```bash
# <rev> は比べる版。使い終えたら自分で作ったものだけ消す
tmp="$(mktemp -d)"
mkdir -p "${tmp}/base" "${tmp}/head"
git -C docs/spec archive <base の rev> | tar -x -C "${tmp}/base"
git -C docs/spec archive <head の rev> | tar -x -C "${tmp}/head"
scripts/spec-status-check.sh --base "${tmp}/base/04-behavior" "${tmp}/head/04-behavior"
rm -r -- "${tmp}"
```

### 出力

- stdout: `count: <区分>=<n>` の行と `result:`。
- stderr: `finding: <区分>: <file>:<line>: <ID>` と誤り。行の本文は出さない。

架空の例（実データではない）:

```
finding: no-evidence: a.md:12: XMPL-1
```

### 区分（全行の検査）

| 区分 | 止める理由 |
| --- | --- |
| `no-evidence` | 確定の行に根拠欄（印とラベル）が無い |
| `virtual-for-real` | 実機・人の操作の集合の行が、仮想の根拠だけで確定している |
| `virtual-no-scope` | 〔仮想〕の根拠に、仮想の範囲の語が無い |
| `bad-confirm-record` | `**確定の記録**` が R4 の形（必須の欄・合格・件数・ラベル・記入者と判定者）を満たさない |
| `confirm-record-on-pending` | 検討中の行に確定の記録がある |
| `summary` | `count: summary=match` か `mismatch`。サマリーの一致は `spec-status-count.sh` を呼んで確かめる |

### 区分（変更の検査）

| 区分 | 止める理由 |
| --- | --- |
| `confirm-without-record` | 記録なし（または不備のある記録）で確定にする変更 |
| `stage3-target` | 段 3 の対象。人の判定が要るので止めて渡す |
| `bad-confirm-record` | 今回の差分で足された記録が R4 の形を満たさない |
| `confirm-record-on-pending` | 検討中の行に足された確定の記録 |

`stage3-target` の位置は、行の ID のほか次の 6 種。

| 位置 | 意味 |
| --- | --- |
| `README.md` | 入力の README の違い |
| `01-brainstorm.md` | 1 つ上のファイルの違い |
| `02-poc-plan.md` | 1 つ上のファイルの違い |
| `03-poc` | 1 つ上のディレクトリの違い |
| `non-row-lines` | 表の行以外の本文の違い |
| `doc-ref` | 確定の行が引く `*.md` の違い |

### 終了コード

- 0 = 該当 0、1 = 該当あり、2 = 検査不能。2 は 1 より優先する（R1）。
- 2 になる条件: 読めない・解釈できない行・重複 ID・symlink・起点の欠け・1 つ上の 3 つの欠け・両側とも空・入力ディレクトリ自体が symlink・別の入力が同じ親を共有する形・比較の I/O の誤り・照合できない参照・引数の誤り。

## 区分の決め方の暫定

実機・人の操作の集合は起点 `ACPT-8`〜`ACPT-11` の対応 ID から作る。U-4・U-11 は未決で、道具は厳しい側の暫定で動く。決めるのは利用者で、README の U 表を引く（ここでは決めない）。

## 道具で照合しないもの（人が段 3(c) で確かめる）

- 判定票との照合（R2・R3・R5）。未実装で、足すかは未決（決める人は利用者）。
- 対象の版の一致・trailer（U-5）・PR の実在。
- `05-tasks.md`・`migration/` など、道具が見ない引く先。
- 判定者・記入者が実際に人であること。

## U-9 の R1〜R7 との対応

R1（検出して止めるだけ・fail-closed・2 が優先）は実装済み。R4・R6・R7 は、上の区分が見る範囲だけを道具が持つ。R2・R3・R5 は未実装。細目は利用者の判定待ちで、ここでは定めない。

## 試験

`make test-hooks` の part 27・28 が道具の試験で、入力を書き換えないことと、この文書の区分・終了コードの記載が道具と一致することも part 27 が確かめる。期待は緩めず、陽性の fixture を減らさない（AUDB-6）。
