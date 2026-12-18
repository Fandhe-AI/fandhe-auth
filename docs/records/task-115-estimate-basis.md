# TASK-115 PoC-4 の行数を根拠にした見積もり箇所の走査の記録

`TASK-115`（`ACPT-36`）の 1/2 段目（Issue #4533）。Provider 層の規模の見積もりに PoC-4 の Provider の行数
（約 1,600 行）を根拠として使う箇所の一覧と、「最小の範囲で、認証と一度だけの消費・回転・失効の部品を含まない」
旨の注意が書かれているかの確認結果を残す。
2/2 段目（Issue #4534）が担う確認（最小の範囲を超える部分で PoC-4 の行数だけを使った件数の確認と、実装の後の
実測との差の記録）は 9 節に追記する。1/2 段目の事実（1〜7 節）は書き換えない。

この文書は走査の事実と、Claude Code の読み（参考であり判定ではない）だけを書く。判定・「確定」への変更・
例外の承認は人が行う（`ACPT-7`）。件数による合否の結論は書かず、判定の欄（8 節）は空けてある。

## 1. 目的と範囲

- 対象のビヘイビア: `ACPT-36`（Could・検討中）。本記録の範囲は (i) 該当箇所の一覧と (ii) 注意の有無の確認まで。
- 最小の範囲を超える部分の見積もりに行数だけを使った件数は、この記録では数えない（2/2 段目）。
  そのために 5 節で、各箇所が何の範囲を見積もるのに使われているかを事実として列に残した。
- spec の本文は転記しない。path:line・ID・件数・数語の照合語だけを書く。
- `ACPT-36` の行には 2026-12-03 の置き場の追記（`D-2026-12-03-20`）があり、受け先の確認が記録されるまで今の行が
  有効と読める。この作業の範囲は変わらない。

## 2. 走査の対象

- spec: `Fandhe-AI/fandhe-auth-spec` のコミット `fbc28b71fff94cf78244afc2923ce7a82c915c00`
  （走査時点の `origin/main`〔`ee6879d5`〕で `docs/spec` が pin している値。固定して再現できるようにした）。
- 範囲: 上記コミットの全 `*.md`（76 ファイル。`03-poc/**/results/` 以下は除く）。
- 本 repo: `docs/spec`・`.claude/skills`・`.agents` を除く追跡ファイル全体。

## 3. 手順

spec を worktree の外の一時ディレクトリへ clone して pin のコミットを checkout し、読むだけにした
（clone 内のコードは実行していない）。`<clone>` は一時ディレクトリを指す。

```bash
git clone <spec-remote> <clone> && git -C <clone> checkout fbc28b71fff94cf78244afc2923ce7a82c915c00
cd <clone> && find . -name '*.md' -not -path './.git/*' -not -path '*/results/*' > <files>
xargs grep -nE '<pattern>' < <files>
# 本 repo
git grep -nE '1,?600 ?行|PoC-4.{0,30}行数|Provider ?層の規模|ACPT-36' origin/main -- . ':!docs/spec' ':!.claude/skills' ':!.agents'
```

## 4. 走査の件数

| パターン | spec の当たり行数 | 読んだ範囲 |
| --- | --- | --- |
| (a) `1,?600` | 12 | 全て |
| (b) `PoC-4.{0,40}(行\|規模)` | 124 | 「行」が表の行の意味で当たる行が大半。行数の用途の絞り込みは (e) で行い、(b) は件数のみ |
| (c1) `Provider ?層の規模` | 9 | 全て |
| (c2) `規模.{0,20}見積\|見積.{0,20}規模` | 12 | 全て |
| (d) `Q-2026-10-15-14` | 24 | 規模・根拠に関わる行（`01-brainstorm.md:3101`・`:4928`・`02-poc-plan.md:67`・両 README の 2 行）を読み、他は方針の参照として読んだ |
| (e) `約 ?[0-9,]+ ?行` | 23 | 全て（行数の数値が出る行。`1,600` の 5 行を含む） |
| (f) `ACPT-36` | 10 | 全て（別に `library-boundary-map.md`・`01-brainstorm.md` 等の間接の行を 5 節に含む） |

本 repo（`docs/spec` を除く）は `1,?600 ?行|PoC-4.{0,30}行数|Provider ?層の規模|ACPT-36` で 1 行
（`.claude/rules/library-boundary.md:263`。`ACPT-36` を移す予定の行として引くだけで、行数・見積もりの根拠は無い）。

## 5. 該当箇所の一覧

分類は Claude Code の読み。(A) 数値の出所、(B) 規模の見積もりの根拠としての使用、(C) 規則・要求・参照の文、
(D) 無関係。「見積もる範囲」は 2/2 段目が数えるための事実の列で、件数は結論しない。

| path:line | 分類 | 見積もる範囲 | 理由 |
| --- | --- | --- | --- |
| `03-poc/oidc-provider-sso/README.md:250` | A | 最小の範囲（PoC-4 の本体の内訳と範囲外の一覧） | 約 1,600 行の出所。内訳・未実装の機能を持つ |
| `03-poc/agent-device-grant/README.md:254` | B | PoC-4 の上に足した部分（Device Authorization・DPoP・個別の失効）の量を示す | PoC-4 の 1,600 行を土台として引き、足した行数を並べる |
| `05-tasks.md:23` | C | — | 見積もりに使うなら根拠欄に書く、という規則の文 |
| `05-tasks.md:1131-1132` | C | — | `TASK-115` 本体。調べる対象の定義 |
| `04-behavior/acceptance-retest.md:186` | C | — | `ACPT-36` の行 |
| `spec.md:3298-3301` | C | — | `ACPT-36` の複製（`spec.md` 側の行） |
| `spec.md:1386`・`04-behavior/api-oidc-provider.md:20` | C | — | 数値を持たず、注意は `acceptance-retest.md` が扱うと引く |
| `04-behavior/acceptance-retest.md:30`・`spec.md:2964` | C | — | 扱う内容の一覧に「規模見積もりの注意」を挙げる |
| `04-behavior/acceptance-retest.md:518`・`spec.md:3670` | C | — | PoC-4 の再試験の索引 |
| `06-roadmap.md:1106` | C | — | MS の完了条件に「見積もりと実測の差の記録」を挙げる |
| `migration/library-boundary-map.md:97`・`:1759` | C | — | `ACPT-36` の対応表の行（置き場の分類） |
| `01-brainstorm.md:553`・`06-roadmap.md:2565` | C | — | `ACPT-36` を置き場の予定で引く記録 |
| `01-brainstorm.md:480`・`02-poc-plan.md:1715`・`03-poc/library-boundary-remediation/README.md:307`・`:703` | D | — | 1,600 は誤りの注入の試行の回数で、行数ではない |
| `02-poc-plan.md:467`・`03-poc/oidc-provider-sso/README.md:264` | D | — | PoC-4 のログイン画面の JS 約 90 行。Provider 層の見積もりの根拠としては引かれていない |
| `01-brainstorm.md:3101`・`:4928`・`02-poc-plan.md:67` ほか `Q-2026-10-15-14` の参照 | D | — | 自作の方針の参照。行数を使っていない（読んだのは規模・根拠に関わる行のみ） |

(e) の他の行（`spec.md:353`・`:977`、`screen-*.md`、`passkey-vertical`・`delegation-revocation-race` の README
等）は他の PoC の画面・部品の行数で、Provider 層の規模の見積もりに使っていない（D）。

## 6. 注意の有無の確認

(B) と、(A) のうち注意を持つはずの出所について、3 要素を同じ箇所（同じ項）に書いているかを示す。
○ = 書いている、× = 書いていない（その語がその項に無い）。

| 箇所 | 最小の範囲 | 認証を含まない | 一度だけの消費・回転・失効の部品を含まない |
| --- | --- | --- | --- |
| `oidc-provider-sso/README.md:250` | ○（「本 PoC の範囲（最小）」） | ○（認証は PoC-1・PoC-3 の部品） | ○（同じ文） |
| `agent-device-grant/README.md:254` | ×（「最小」の語は無い。足した部分の量を述べる文脈） | ○（認証は他の PoC の部品を使った上での量） | ○（同じ文） |

- `05-tasks.md` は、`TASK` ごとの推定工数の行にだけ工数を持つ。Provider 層の見積もりの根拠欄として PoC-4 の行数を
  引く箇所は、`05-tasks.md:23` の規則の文と `:1132` の定義だけだった。見積もりの根拠欄そのものが
  無いので、注意の書かれた根拠欄は 0 件、根拠欄が存在しない、が事実である
  （`ACPT-36` の検討中の理由は見積もりが未作成であること）。
- `agent-device-grant/README.md:254` は「最小の範囲」の語を持たない。同じ文書の近傍や PoC-4 側（`oidc-provider-sso/README.md:250`）に
  最小の範囲の注意はあるが、同じ項には無い。同項に要素が揃うことを要するかの判断は人が行う。

## 7. 観察した事実

- 約 1,600 行の内訳の出所は `oidc-provider-sso/README.md:250` の 1 箇所（`app.rs`・`http.rs`・`config.rs`・
  `util.rs`・`keys.rs`・`fixture.rs`）。同項は、範囲を超えて見積もりの根拠にするには PoC-6 の適合性テストの結果と
  合わせる必要がある、とリスクを書いている。
- `agent-device-grant/README.md:254` が、PoC-4 の約 1,600 行に PoC-5 で足した部分（`core.rs`・`http.rs`・`dpop` 等）の
  行数を並べている。見積もりの資料ではなく PoC の結果の記録。
- spec の欠け・食い違いの候補: なし（見つけていない）。

## 8. 判定と記録の欄

人が記入する（`ACPT-7`）。

| 判定者 | 日付 | 判定 | 備考 |
| --- | --- | --- | --- |
|  |  |  |  |

## 9. 2/2 段目（Issue #4534）への引き継ぎ

2/2 段目は、最小の範囲を超える部分の見積もりの根拠に PoC-4 の行数だけを使った件数の確認と、実装の後の
実測と見積もりの差の記録を、この節に追記する。5 節の「見積もる範囲」の列と 6 節の確認結果を入力にできる。
