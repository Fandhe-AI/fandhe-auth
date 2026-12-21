# TASK-353 8/8: 検証部の間の一致の確認（#508）

対象: `SIGN-5`・`SIGN-6`・`SIGN-17`。spec の本文は写さず ID で引く。合格しても `SIGN-17` は検討中のままで、確定にしない（`ACPT-7`）。
人のセキュリティレビュー（`TASK-83`）の代わりにならない（`CG-2`）。

## 比べた検証部

| 検証部 | 場所 | 入力の形 | 署名 |
| --- | --- | --- | --- |
| 本体 | `fandhe-auth-core` の `jws_verify` | compact の実トークン・ミリ秒の `now` | ES256 は試験専用 `ring` の実署名〔仮想〕、RS256 は合成の署名と既知の組の口〔モック〕 |
| RP 向け | `fandhe-auth-client` の `thin_verifier`（`TASK-672`） | `DecodedJws::for_test`・秒の `now` | 偽の口〔モック〕。解析部と本番の口は無い（`TODO(TASK-685)`） |

## 「異なる組」の定義（Claude の読み。人の確認待ち）

- 組は、同じケース記述子 (種別, 方式, ケース) に対する (本体の判定, RP 向けの判定) の対。判定は `accept` か拒否の理由の綴り。
- 範囲は `SIGN-5` の 10 区分、正常系、`exp` の境界 2 件（`exp == now` と 1 秒前）の 13 ケース × 種別 3 × 方式 2 = 78 組。
- 時刻の写し方: 本体は `exp == now` を同じ秒の両端（`exp*1000`・`exp*1000+999`）で流し、client は秒の `now == exp`。1 秒前は本体が `(exp-1)*1000+999`、client が `exp-1`。

## 一致の論理

1. 対照表は 2 つの crate に同一の内容で置く（`crates/core/src/jws_verify/cross_verifier_cases.txt`・`crates/client/src/thin_verifier/tests/cross_verifier_cases.txt`）。
2. 本体の単体試験（`cross_verifier_agreement_tests`）が 78 組の全てで表と一致することを確かめる。
3. client の単体試験（`cross_verifier_agreement`）が同じく 78 組で表と一致することを確かめる。
4. 結合試験（`crates/core/tests/cross_verifier_table_sync.rs`）が 2 つの表のバイト単位の同一・形・重複なし・13 行を確かめる。
5. 1〜4 から、同じ記述子での両方の判定は表を介して等しく、異なる組は 0 件になる。

## 範囲外の既知の差（この PR では直さない）

- `kid` が無い・空: 本体は `unknown_kid`、client は `missing_kid`（綴りの統一は人の確認待ち。`TASK-354`・`TASK-355`）。
- 必須クレームの欠け: 本体は `malformed`（`TODO(TASK-352)`）、client は `missing_claim`（`SIGN-11`）。
- `typ` の照合・トークン長の上限・種別ごとの禁止クレーム: client だけが持つ（`SIGN-10`・`TASK-351`・`TASK-355`）。
- 許可リストの要素数: 本体は 1 つ固定、client は複数を受ける。表の試験では client も 1 つだけを許可する。

## 未検証

- 下流（`plugin-jwt`・`REQ-16` を使う側）との照合は、この repo にその検証部が無いので未実施。`TASK-371`・`SIGN-48`・`ACPT-45` で流す（受け入れ条件 (b) は残り）。
- client に解析部と本番の署名の口が無いので、同じバイト列を両方に流した照合ではない。
