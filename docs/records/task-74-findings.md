# TASK-74: 確定の行の検査で出た要確認の分類の案

## 1. 位置づけ

この文書は材料で、判定ではない（`ACPT-7`・`TASK-74`・`D-2026-11-21-6`。#217・#7514）。
どの行が正しいか、確定のままでよいかは判定していない。分類は「検出が何で消えるか」を文字の有無で分けた案で、決定ではない。
spec の行（ステータス・範囲・期待）・道具・fixture は変えていない。行ごとの判定は人が行う。
U-4・U-11 は未決で、今の暫定（[README](../status-change/README.md) の「暫定（利用者の判定待ち）」）のまま読む。

## 2. 対象の版と結果

対象は spec の `7bf6de4` の `04-behavior/`。展開先を指定して次を流した。

```bash
scripts/spec-status-check.sh <展開先>/04-behavior
```

終了コードは 1。出力は `no-evidence=32`・`virtual-for-real=3`・`virtual-no-scope=134`・`bad-confirm-record=0`・`confirm-record-on-pending=0`・`summary=match`。

- 検出は 169 件で、行は 166。`OPRV-19`・`OPRV-25` は `no-evidence` と `virtual-for-real`、`PKEY-16` は `virtual-no-scope` と `virtual-for-real` の 2 種類に出る。
- この repo が指す `503b0ee7` と、確かめた時点の spec の `origin/main`（`43ea087`）でも、検出の（種類, ID）の集合と 5 章の区分は同じだった。

## 3. 分類の条件

照合は文字の有無だけで行い、根拠の中身の正しさは見ない。迷うものは C に倒す。

用語:

- 根拠本文: 道具の `evid()` と同じ。根拠の印（`**根拠**`・`根拠:`・`根拠：`）から「確定の記録」「試験の記録」の語の手前まで。
- ラベル: 〔実機〕〔仮想〕〔モック〕〔資料〕〔人の操作〕。
- 範囲の欄: 行の `**確定の範囲**` から次の `<br>` まで。
- 仮想の語: 「仮想 authenticator」か「Virtual Authenticator」（大文字小文字・空白の有無は問わない）。
- 冒頭の宣言: ファイルの最初の振る舞いの行（ID の行）より前の行のうち、表の行と日付つきの追記を除き、仮想の語を含む行。

| 区分 | 条件（上から順に当てる） |
| --- | --- |
| C 人が見る | `virtual-for-real` の全件 |
| A 書き方だけの違い | 行の中に情報はあるが、道具が見る場所・語と違う。A1: `no-evidence` で、ラベルが範囲の欄にある。A2: `no-evidence` で、ラベルはあるが根拠の印が無い。A3: `virtual-no-scope` で、範囲の欄に〔仮想〕か仮想の語がある。A4: `virtual-no-scope` で、範囲の欄が無く、行の別の欄に仮想の語がある |
| B 道具の数え方の違い | `virtual-no-scope` で A に当たらず、冒頭の宣言がある。道具は表の行以外からラベルや範囲の語を読まない |
| C 人が見る | 残り全部。C1: `no-evidence` で、ラベルが冒頭（最初の ID の行より前）にしか無い。冒頭のラベルがその行の根拠の確かめ方を指すかは、文字から決められない。`LIFE` の 16 件の冒頭は 2 種類のラベルを挙げる。`OPRV-19` の冒頭のラベルは〔仮想〕の 1 種類だが、ログインの範囲を述べる文の中にある。C2: `no-evidence` で、ラベルが行にも冒頭にも無い。C3: `virtual-no-scope` で、範囲の記載が A にも B にも当たらない |

注記:

- A・B は検出が何で消えるかの分け方の案で、行が正しいという意味ではない。
- 冒頭の宣言を「最初の表の行より前」に限ると、`api-device-grant.md` の宣言は別の表より後にあるので当たらず、`DGRT` の 10 件は B でなく C3 になる。
- `CSRF-29` の仮想の語は、根拠本文の日付つきの追記の中にもある。範囲の宣言ではない。
- `AGCR-46` は行の別の欄にも仮想の語があるが、範囲の欄があるので A4 に当てず B にした。
- 道具が範囲の語として読むのは「仮想 authenticator の範囲」の完全一致だけである。上の仮想の語はそれより広い。`virtual-no-scope` の 134 件で、完全一致の語は範囲の欄・行の全体・冒頭のどこにも 0 件だった。読む場所を広げるだけでは検出は消えない。
- `04-behavior/README.md` の ID 規約 (a) は、〔仮想〕で確定にする行の根拠欄に範囲の語を書くよう求めている。B を道具の側で吸収するか、spec の側で語を足すかは利用者が決める。
- `csrf-ssr.md` の冒頭は、仮想 authenticator によるログインと別の入手方法を並べて述べている。B に置いたが、行ごとにどちらかは文字から決まらない。
- `api-device-grant.md` の冒頭は仮想 authenticator を範囲に挙げるが、同じ行に Safari・実機を除く記載は無い。
- `acceptance-retest.md` で当たる語は追記か一般の読み方の説明だけなので、`ACPT-34`・`ACPT-35` は C3 とした。

## 4. 件数

| 種類 | A | B | C | 計 |
| --- | --- | --- | --- | --- |
| `no-evidence` | 13 | 0 | 19 | 32 |
| `virtual-no-scope` | 36 | 80 | 18 | 134 |
| `virtual-for-real` | 0 | 0 | 3 | 3 |
| 計 | 49 | 80 | 40 | 169 |

## 5. ID の一覧

行ごとの判定は人が記入する（この文書には書かない）。

### no-evidence

A1（12 件）:

- OPRV-25 LIFE-1 LIFE-4 LIFE-10 LIFE-13 LIFE-21 LIFE-26 LIFE-29 LIFE-32 LIFE-35 LIFE-41 LIFE-57

A2（1 件）:

- SIGN-4

C1（17 件）:

- OPRV-19 LIFE-2 LIFE-6 LIFE-7 LIFE-8 LIFE-9 LIFE-11 LIFE-18 LIFE-19 LIFE-24 LIFE-25 LIFE-40 LIFE-42 LIFE-43 LIFE-45 LIFE-47 LIFE-48

C2（2 件）:

- SECR-10 SECR-12

### virtual-no-scope

A3（35 件）:

- AGCR-1
- OPRV-1 OPRV-2
- PKEY-1 PKEY-2 PKEY-6 PKEY-16 PKEY-22 PKEY-24 PKEY-25 PKEY-26 PKEY-27 PKEY-36
- SESS-1 SESS-3 SESS-5 SESS-10 SESS-14 SESS-27 SESS-28 SESS-36 SESS-38
- LIFE-23
- OCL-47
- DVUI-10
- LGUI-5 LGUI-6 LGUI-18 LGUI-19 LGUI-30
- CLM-18
- UISF-11 UISF-21 UISF-24 UISF-25

A4（1 件）:

- CSRF-29

B（80 件）:

- AGCR-33 AGCR-45 AGCR-46
- DGRT-6 DGRT-7 DGRT-8 DGRT-10 DGRT-14 DGRT-15 DGRT-16 DGRT-33 DGRT-34 DGRT-36
- OPRV-5 OPRV-6 OPRV-7 OPRV-9 OPRV-11 OPRV-12 OPRV-13 OPRV-15 OPRV-17 OPRV-18 OPRV-20 OPRV-21 OPRV-27 OPRV-31 OPRV-32 OPRV-34 OPRV-37 OPRV-38 OPRV-39 OPRV-48 OPRV-51 OPRV-61 OPRV-64 OPRV-65
- PKEY-3 PKEY-4 PKEY-9 PKEY-10 PKEY-11 PKEY-17 PKEY-18 PKEY-20 PKEY-23 PKEY-33
- SESS-11 SESS-30 SESS-32 SESS-45
- CSRF-2 CSRF-3 CSRF-14 CSRF-15 CSRF-16 CSRF-20 CSRF-22 CSRF-26 CSRF-28 CSRF-35
- OCL-1 OCL-6 OCL-11 OCL-14 OCL-17 OCL-18 OCL-51
- DVUI-11 DVUI-22
- CLM-1 CLM-2 CLM-3 CLM-4 CLM-6 CLM-7 CLM-12 CLM-13 CLM-16 CLM-24

C3（18 件）:

- ACPT-34 ACPT-35 AAUD-1 AAUD-5 AAUD-14 AAUD-30 DPOL-10 DPOL-30 ORST-11 THRT-1 THRT-2 THRT-3 THRT-4 THRT-25 RVPG-7 SECR-2 UISF-8 UISF-19

### virtual-for-real

C（3 件）:

- OPRV-19 OPRV-25 PKEY-16

付記（区分は動かさない。U-4 の材料）: `virtual-no-scope` のうち、根拠本文に〔実機〕も〔人の操作〕も無いのは 13 件。
PKEY-10 PKEY-11 PKEY-16 PKEY-17 PKEY-18 PKEY-20 PKEY-22 PKEY-23 PKEY-25 PKEY-26 LIFE-23 LGUI-30 UISF-25

`virtual-for-real` の 3 件: `OPRV-19`・`OPRV-25` は根拠本文にラベルが無く、道具が〔仮想〕も〔実機〕も読めずに出ている。`PKEY-16` は根拠本文のラベルが〔仮想〕だけで、範囲の語が無い。集合の作り方は U-4 の暫定による。

## 6. B に当たるファイル

冒頭の宣言を先に見れば、B はファイルごとにまとめて確かめられる（`04-behavior/` 配下）。

`agent-credential.md`・`api-device-grant.md`・`api-oidc-provider.md`・`api-passkey.md`・`api-session.md`・`csrf-ssr.md`・`oidc-clients.md`・`screen-device.md`・`token-claims.md`

## 7. 直し方の案（決定ではない）

| 区分 | 案 | 誰が何をするか |
| --- | --- | --- |
| A1・A3・A4 | (ア) 範囲の欄などにある印・語を根拠欄にも書く（範囲の語は道具の完全一致の形）。(イ) 道具が範囲の欄も読む（語の扱いも決める） | (ア) は spec の確定の行の変更で段 3 の対象。commit は人が作る。(イ) は U-11 の答えの後の別 issue |
| A2 | 根拠の印を足す | 同じく段 3 の対象 |
| B | (ア) 各行に範囲の語を足す。(イ) 冒頭の宣言があるファイルでは行ごとの語を求めない（語の扱いも決める） | (ア) は段 3 の対象。(イ) は検査を緩める向きなので利用者の答えが要る |
| C1・C2 | 人が PoC の記録を見て、どのラベルかを決める | 人 |
| C3 | 人が〔仮想〕の指す中身（authenticator か、別の仮想か）を見て、範囲を書くかを決める | 人 |
| `virtual-for-real` | 人が根拠と範囲を見る。U-4 の答えも要る | 人 |

どの案もこの文書の追加では行っていない。件数を減らすために期待を緩めることはしない（`AUDB-6`）。

## 8. U-11 を伺う材料

確定の 384 行に、「根拠あり」の数え方の案を当てた（`7bf6de4`）。冒頭は最初の ID の行より前（表の行と日付つきの追記を除く）。

| 案 | 「根拠あり」とする条件 | `no-evidence` に残る数 | 残る ID | 見落としの向き |
| --- | --- | --- | --- | --- |
| 1（今の暫定） | 根拠の印と、根拠本文のラベル | 32 | 5 章のとおり | 書く場所が違うだけの行も止める（多く止める側） |
| 2 | 根拠の印と、根拠本文か範囲の欄のラベル | 20 | C1・C2 の 19 件と SIGN-4 | 範囲の欄のラベルが根拠の確かめ方を指すかは見ない |
| 3 | 案 2 に加え、冒頭のラベルも認める | 3 | SIGN-4 SECR-10 SECR-12 | 確かめ方が行ごとに分からない行も通る |
| 4 | 根拠の印だけ | 1 | SIGN-4 | 同上。ラベルの欠けを検出しない |
| 5 | 根拠の印か、行のどこかのラベル | 0 | なし | 同上。根拠でない欄のラベルでも通る |
| 6 | `**確定の記録**` がある | 384 | 全ての確定の行 | 既存の行が全て残る。新しい変更の検査（R4）と役割が重なる |

案 5 の 0 件は、#217 の 2026-12-22 のコメントの「根拠の記載も印も無い行は 0 件」と同じ事実である。

関連する問い（`virtual-no-scope` の範囲の語をどこまで読むか）: 3 章の条件（範囲の欄の〔仮想〕か仮想の語、冒頭の宣言）を当てると、残る数は次のとおり。

| 読む場所 | 根拠本文の仮想の語を数えない | 根拠本文の仮想の語も数える |
| --- | --- | --- |
| 根拠本文だけ（広げない） | 134 | 133 |
| 範囲の欄まで | 99（B の 80 件、C3 の 18 件、`CSRF-29`） | 98 |
| 冒頭の宣言まで | 18（C3 の 18 件） | 18 |

左右で数が違う段の差の 1 件は `CSRF-29` である。当たる語は根拠本文の日付つきの追記の中にあり、範囲の宣言ではない。根拠本文に仮想の語を当てると、この行の検出は消える（通る側に倒れる）。道具の今の語（完全一致）のままでは、読む場所を広げても 134 のままである。

問いの文の案:

> 全行の不変条件の「根拠あり」は、上の表のどの案で数えるか。`virtual-no-scope` の範囲の語をどの場所まで、どの語で読むかは、この問いに含めるか、別の問いにするか。

答え（人が記入）:

答えが出るまで、今の暫定（案 1）のままとする。

## 9. 限界

- 文字の有無だけを見た。根拠の中身（PoC の記録との対応）は見ていない。
- 対象の集合は道具の出力で、`virtual-for-real` の集合は U-4 の暫定による。
- spec の版が進むと件数と一覧は変わる。確定への変更の前に流し直す。
