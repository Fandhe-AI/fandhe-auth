# TASK-524 ブラウザ攻撃の E2E の記録

後続の段（攻撃用の form・攻撃の試行・Gate 無しサーバーと検出力・陽性対照・全体の実行）が追記する置き場。
spec・issue の本文は写さず ID で引く（`CSRF-2`・`CSRF-3`・`D-2026-12-19-11`）。

## 1/8 環境（#625）

- 置き場: `crates/e2e-harness/tests/support/csrf_attack_env.rs`（試験専用。crate の公開 API・本番のビルドに入れない）。
- 3 役（全て loopback にだけ bind。ポートは OS が割り当てる一時ポートで、値は記録しない）:
  - 攻撃対象: `localhost`。ログインの form と `POST /session`（`Origin` が自分の origin と 1 件で完全一致のときだけ発行）・`GET /probe`（観測だけ）。
  - 同一サイトの別 origin の攻撃元: `localhost` の別ポート。
  - 別サイトの攻撃元: `127.0.0.1`。
- セッションの Cookie: `__Host-sid`・`Secure`・`HttpOnly`・`SameSite=Lax`（明示）・`Path=/`・`Domain` なし。値は OS の乱数源から作る。
- `/probe` の観測は分類（`Sec-Fetch-Site`・Cookie の一致・`Origin`）だけで、生の値は持たない。
- 攻撃対象の応答だけ `Referrer-Policy: same-origin`（`no-referrer` の form POST は `Origin: null` になるため）。攻撃元は `no-referrer` のまま。
- 攻撃元の CSP は `form-action 'none'`。#626 で form を足すときは攻撃対象の origin に替える（替えないと送信が止まり、攻撃の不成立が素通りで合格に見える）。
- Gate の判定は当てていない。経路の振り分け（`route`）がその差し込み位置。

## 確かめた範囲・確かめていない範囲

- 確かめた: ブラウザ不要の試験 `crates/e2e-harness/tests/csrf_attack_env.rs`（`make test`）。
- ブラウザでの自己確認（Chrome・Firefox。`make e2e-chrome`・`make e2e-firefox`）は、このコミットの作業環境にブラウザが無く未検証。
  流す手順: chromedriver と Chrome、geckodriver と Firefox を入れて上の 2 コマンドを流し、ブラウザの版を併記する。
- 結果は〔仮想〕。実機・Safari・組込み先の本番の経路・Gate の登録の確認には数えない。`CSRF-2`・`CSRF-3` を満たしたとは書かない。
- `__Host-` と `Secure` を `http://localhost` で受けるかはブラウザの版に依る。受けない版が出たら属性を緩めず、記録して止める。

## 未決（決める人は利用者）

- core の判定を E2E の受付にどう当てるか（判定は core の内部で、e2e-harness からは呼べない。
  公開範囲・crate 間の辺・走査の扱いのどれに触れるか）。#627 の前に伺う。走査・許可表は緩めない。
