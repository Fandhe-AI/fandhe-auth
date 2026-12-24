# TASK-97 手元の構成 V での検証の記録（7/8）

`TASK-97`（#247。`ACPT-20`。MS-1）の 7/8（#254）の記録。2/8〜6/8 は [前段の記録](./task-97-front-proxy.md)、構成 V・P の形は [設計の記録](./task-97-proxy-design.md) にある。

- 手元の観測〔モック〕で、決定・確定・安全の確認の記録ではない（`ACPT-7`・`CG-2`）。`ACPT-20` を含むどの行のステータスも変えない。規則 1 の確認の記録（`D-2026-12-03-20` の (4)(c)(i)）に当たらない。判定は人が行う。
- 「試験用ホスト」は手元のサーバー（構成 V）と読んだ。根拠は `D-2026-12-22-10`。これは Claude の読みで、決定ではない。クラウドの資源は作っていない。
- この記録の `ACPT-20` の項目と spec の ID は、計画の段階で読んだ spec（commit `e28b49f`）から引いた。この段の作業では spec を読み直していない。
- V は本番の形（P）ではない。**本番と同じ構成での確認は未実施である。**

## 環境（2026-12-23）

Ubuntu 26.04.1 LTS、nginx 1.28.3-2ubuntu1.16 と `libnss3-tools` 3.120（`apt-get download` して展開。root なし、Docker なし）、curl 8.18.0、OpenSSL 3.5.5、Chromium 159.0.8154.58（headless。snap の中の実体を直接起動）、loopback。

## V と P の差

| 観点 | V（観測した形） | P（[設計の記録](./task-97-proxy-design.md) の 2 章。案） |
| --- | --- | --- |
| TLS の終端 | 手元の nginx | 負荷分散 |
| 証明書 | 実行のたびに作る試験用の CA | 本番の証明書（未決） |
| 上流までの段 | 前段 1 つ | 負荷分散（P-b はさらにプロキシ 1 つ） |
| `X-Forwarded-For` | 負荷分散の並びを定数で模す〔モック〕 | 負荷分散が足す |
| 健全性の判定・台数 | 無し・1 つ | 要る・2 台（`AVLB-6` は移管済みで、実行は組込み先） |
| HTTP/2 | 無効 | 本番の負荷分散との差になりうる |
| 上流 | 固定の応答を返す模擬の nginx | 実体は未決 |

## 流したものと結果

| コマンド | 終了コード | 結果 |
| --- | --- | --- |
| [check-connect.sh](../../dev/front-proxy/check-connect.sh) | 0 | `27 checks, 0 unexpected` |
| [check-browser.sh](../../dev/front-proxy/check-browser.sh) を 3 回続けて | 各 0 | 各回 `8 checks, 0 unexpected`。全ての確認が試行 1 回 |

前後で利用者の `~/.pki` は無いままだった。

| # | 操作 | 観測 |
| --- | --- | --- |
| B1 | 試験用の CA を入れた `HOME` で https | 上流の本文。`proto=[https]`、`client=127.0.0.1` |
| B2 | CA を入れない `HOME` で同じ URL | `ERR_CERT_AUTHORITY_INVALID`（対照） |
| B3 | 自 origin の form POST | `Origin` は自 origin、`same-origin`、`__Host-` の Cookie あり |
| B4 | `Domain` を付けた `__Host-` の Cookie | 届かない（対照） |
| B5 | 別サイト（`http://127.0.0.1:18090`）からの form POST | `Origin` は送信元、`cross-site`、`SameSite=Lax` の Cookie なし |
| B6 | 兄弟サブドメイン（`https://rp.example.test:18091`）からの form POST | `Origin` は送信元、`same-site`、Cookie **あり** |
| B7 | HSTS を覚える前の `http://…:18080` | 前段の 301 を経て https の本文 |
| B8 | https を開いた後の同じプロファイルで同じ http の URL | `ERR_SSL_PROTOCOL_ERROR`。前段に 301 の行は増えない |

B6 は `SameSite=Lax` が同一サイトの別 origin を止めないことによる仕様どおりの届き方である。模擬の上流は拒否をしない。前段が `Origin`・`Sec-Fetch-Site` を落とさず届けたという観測で、脆弱性にも合格にも数えない。拒否の判定は Gate の側にある。

対照（repo の外の写しだけを変えた）:

| 変えた点 | 終了コード |
| --- | --- |
| 前段で `Origin` を空にする | 1（B3〜B6） |
| 前段の HSTS を空にする | 1（B8 だけ） |
| `18090` を別のプロセスが待ち受ける | 2 |
| 無い実行ファイルのパスを渡す | 2 |
| 実行途中の `TERM` | 2 |

どの対照の後も、5 つのポート（`18080`・`18081`・`18090`・`18091`・`18443`。自分で塞いだものを除く）の待ち受けと作業ディレクトリは残らなかった。

## ログの走査（`SECR-23`）

意味の無い目印をクエリ・`Referer`・`Cookie`・`Authorization`・本文に入れ、前段の `access.log` と前段・模擬の上流の標準エラーを数えた。走査の操作は repo に置いていない。

| 操作 | `access.log` の状態コード | 目印 |
| --- | --- | --- |
| 生の要求と上流の停止・無応答 | 200・301・400・405・408・413・414・421・499・501・502・504・505 | `access.log`・標準エラーとも 0 件 |
| `check-browser.sh` の写し（目印つき。20 行） | B1〜B8 の操作 | `access.log`・標準エラーとも 0 件 |
| 対照: 写しで `error_log` を `error` にする（408・499・504 は除く） | — | 前段の標準エラーの 3 行に目印が出た |

- 大きすぎる要求ヘッダは `access.log` では 400 で、494 の行は出なかった。`Range` つきの要求は 200 で、416 は起こせていない。
- 408 はクライアントに応答が返らなかったため、ヘッダ（HSTS・`no-store`）は確かめていない。
- Chromium 自身の出力は走査の対象外である。

## 転送ヘッダ

- 許可リストの外（`127.0.0.1`・`127.0.0.3`）から、前段経由と直接で偽の `X-Forwarded-For`（1 行・2 行・IPv6・壊れた値）と `Forwarded`・`X-Real-IP`・`X-Forwarded-Host` を付けた 20 件で、**偽れた件数は 0 件**。
- 許可リスト内の接続元（`127.0.0.2`）からは値を偽れる。これは [前段の記録](./task-97-front-proxy.md) の 4/8 の既知の制約で、上の件数に含めない。
- 設計の記録の 5 章の例を模擬の上流へ直接流し直した。偽の値なし・左に偽の値は `192.0.2.10`、直接の接続は接続元、IPv6 は `2001:db8::10`、IPv4 射影は `192.0.2.10`、壊れた値と負荷分散のアドレスが許可リストに無い場合は `198.51.100.1`。
- 写しで前段を `[::1]:18443` でも待ち受けさせ、偽の値を付けて接続した。採られた値は `::1` だった。
- 1 回の curl で 2 件の要求を送ると、クライアントと前段の接続は 1 本だった。前段と上流の接続の数は測っていない。

## `ACPT-20` との対応

| 項目 | この段の扱い | 追跡先 |
| --- | --- | --- |
| `Secure`・`__Host-` の Cookie の保存と送信 | 観測した（V の範囲。B3・B4。ダミーの Cookie） | 実際の Cookie は `TASK-98` |
| form POST の `Origin` | 観測した（V の範囲。B3） | `TASK-98` |
| 前段が CSP・`no-store` を落とさない | 観測した（V の範囲。`check-connect.sh`） | `TASK-98` |
| 転送ヘッダで偽れた件数 | 一部だけ（模擬の上流で計数） | `TASK-98`（実装は組込み先） |
| 通知の宛先の TLS の検証 | 一部だけ（模擬の受け口。本番の受け手の証明書は未実施） | `TASK-98` |
| 別サイトからの POST | 一部だけ（ヘッダと Cookie の届き方。`POST /authorize` の拒否は未実施） | `TASK-98` |
| IPv6・keep-alive | 一部だけ（上の節の範囲） | `TASK-98`（運用の試験は組込み先） |
| ログイン・再認証・ログアウト・招待の登録・復旧・エージェントの承認 | 未実施（前段の後ろに置ける実体が無い） | `TASK-98` |
| 2 インスタンスで 1 つを落とす試験、不健全なインスタンスへの要求の件数 | 未実施（上流は 1 つで、健全性の判定が無い） | `TASK-98`・組込み先の運用試験 |
| Firefox・Safari・実機、クラウドの負荷分散 | 未実施 | `TASK-98`。クラウドは課金の承認の後 |

## 未確認

- 前段が作る 403・404・411・412・416・494・495・496・500・503。
- Linux 以外、bash 3.2 での `check-browser.sh` の実行。
- 観測が空のときのやり直し（今回の実行では起きていない）。

## 人が決める（今は Claude の案）

- スクリプトと設定の名前・置き場、ポート `18090`・`18091`、やり直しの上限 3 回と打ち切り 30 秒。
- 「試験用ホスト」の読み。

## 8/8（#255）への引き渡し

- 手順書には、道具（nginx・Chromium の実体・`certutil`）の入手と 2 つのスクリプトの流し方、V と P の差を含める。

## 2026-12-23 追記: 試験用の応答のスクリプトとヘッダの直し（PR #7662 のレビュー対応）

上の節は直す前の記録で、書き換えない。手元の観測〔モック〕で、安全の確認・決定・例外の承認の記録ではない（`ACPT-7`・`CG-2`）。

### 変えた点

- 自動送信のインラインスクリプトを、同一 origin の固定の JS（`/browser/submit.js`・`/submit.js`）に移した（`CSRF-30`）。
- 次の全ての `location` の応答に、CSP・`X-Frame-Options: DENY`・`nosniff`・`Referrer-Policy` を付けた（`CSRF-28`・`CSRF-31`・`CSRF-32`・`CSRF-51`）。CSP の `default-src`・`script-src`・`base-uri`・`frame-ancestors` は規定の値である。
  - 模擬の上流: `/connect`・`/`・`/browser/submit.js`・`/browser/form`・`/browser/form-bad-cookie`・`/browser/seed-same`・`/browser/seed-cross`
  - 送信元の模擬（`18090`・`18091` のそれぞれ）: `/send`・`/submit.js`・`/`（404）
- `/connect` の CSP を `default-src 'none'` から規定の値に変え、`check-connect.sh` の期待も同じ値にした（前段が値を変えないことの確かめは残る）。
- `check-browser.sh` に、上の各応答の 4 ヘッダがそれぞれ 1 行で値が一致することの確かめ（`curl`。13 件）を足した。
- 前段が自分で返す応答（`nginx.conf` の 301・421・502 など）と通知の受け口の模擬は変えていない。

### 規定の値と違う所（利用者の確認待ち。承認は無い）

| 対象 | 値 | 理由 | 先例（どれも人の承認の記録は見当たらない） |
| --- | --- | --- | --- |
| `/browser/form`・`/browser/form-bad-cookie` | `Referrer-Policy: same-origin` | `no-referrer` の form POST は `Origin: null` になる | [TASK-524 の記録](./task-524-csrf-e2e.md) の 1/8 の攻撃対象 |
| 送信元の模擬の `/send`（2 か所） | `Referrer-Policy: strict-origin` | 同上。前段が `Origin` をそのまま通すことを実際の値で見る | 同じ値の先例は確かめていない。TASK-524 の攻撃元は `no-referrer` のままである |
| 送信元の模擬の `/send`（2 か所） | `form-action https://auth.example.test:18443` | `'self'` では送信が止まる | 同 2/8 の攻撃元 |

- 上の 3 行のほかは、`form-action 'self'` と `Referrer-Policy: no-referrer` である。
- 送信元の模擬は認証専用ドメインの画面ではないため、`CSRF-28`・`CSRF-31`・`CSRF-32`・`CSRF-51` の対象外と読める。これは Claude の読みで、決定ではない。

### `ACPT-20` と `CSRF-32`（扱いは利用者が決める。`TASK-98` に渡す）

上の「`ACPT-20` との対応」の「B3」の観測は、この直しの前の応答（`Referrer-Policy` なし）と、直しの後の `same-origin` の下のものである。規定の `no-referrer` では `Origin` が `null` になる（下の比較。Chromium で観測）。このため、素の form では、`ACPT-20` の「素の form POST の `Origin` が自 origin と一致」と `CSRF-32` は両立しない。扱いは利用者が決め、`TASK-98` に渡す。

### `no-referrer` にした場合との比較

repo の外の写しで、上の 4 ページ（`/browser/form`・`/browser/form-bad-cookie`・`/send` 2 か所）を `no-referrer` にして流した。`Sec-Fetch-Site` と Cookie は同じで、`Origin` だけが `null` になり、B3〜B6 が期待に反した（終了コード 1）。

| # | `Origin`（今の値） | `Origin`（`no-referrer`） | `Sec-Fetch-Site` | Cookie |
| --- | --- | --- | --- | --- |
| B3 | `https://auth.example.test:18443` | `null` | `same-origin` | あり |
| B4 | `https://auth.example.test:18443` | `null` | `same-origin` | なし |
| B5 | `http://127.0.0.1:18090` | `null` | `cross-site` | なし |
| B6 | `https://rp.example.test:18091` | `null` | `same-site` | あり |

http の `18090` から https への送信でも、`strict-origin` で `Origin` の値が付いた。

### 流し直した結果（検証の期待は緩めていない）

- 最後の版で、`check-connect.sh` は終了コード 0（`27 checks, 0 unexpected`）。`check-browser.sh` は終了コード 0（`21 checks, 0 unexpected`。B1〜B8 は全て試行 1 回）。`shellcheck` は指摘なし。
- ヘッダの確かめの対照（写しだけを変えた）: 模擬の上流の `/connect` の `X-Frame-Options` を消すと 1、送信元の `/send` の `Referrer-Policy` を消すと 1（どちらも該当の 1 件だけが落ちる）。
- 次は、ヘッダの確かめを足す前の版で流した。
  - `check-browser.sh` を 3 回（各 0。`8 checks, 0 unexpected`）。
  - 対照: 前段で `Origin` を空にすると 1（B3〜B6）。HSTS を空にすると 1（B8）。`18090` の使用中・無い実行ファイルのパス・実行途中の `TERM` は 2。
  - 対照: 送り先の `submit.js` の `location` を無くす、送信元の `submit.js` の `location` を無くす、送信元の `form-action` を `'self'` にする、の 3 つは 2（観測なし。判定不能）。
  - README の許可リストと通知の宛先の手順を curl で流し、期待どおりだった。

## 2026-12-24 追記: 例外の範囲を利用者の決定に合わせた

上の節の文は変えない。上の 2026-12-23 の追記の「利用者の確認待ち」「扱いは利用者が決める」のうち、試験用のヘッダの扱いは、利用者の 2026-12-24 の決定で答えが出た（#254 のコメント issuecomment-8016818359。[例外の記録](./csrf-32-51-exception-front-proxy.md)）。手元の観測〔モック〕で、安全の確認の記録ではない（`ACPT-7`・`CG-2`）。

- 例外は 3 か所だけ: `/browser/form` の `Referrer-Policy: same-origin` と、送信元の模擬の `/send` 2 か所の `form-action`。`form-action` では `CSRF-28` も名指しすることが、同日に決まった（issuecomment-8017883106）。期限は #7714 で追う。
- `/browser/form-bad-cookie` と `/send` 2 か所の `Referrer-Policy` は `no-referrer` に戻した。B4〜B6 の `Origin` の期待は `null` にした（前段が消した場合の空と区別する）。上の比較の表の「今の値」の列は B3 だけが今の値である。
- 別 origin の実際の `Origin` を前段が通すことは、`check-connect.sh` に curl の確かめ 2 件（`same-site`・`cross-site`）を足して見る。
- 製品の画面で `ACPT-20` と `CSRF-32` をどう両立させるかは、2026-12-24 に答えが出た（#254 のコメント issuecomment-8017079723 の「問いの一覧の 12 番」）。`no-referrer` を保ち、`ACPT-20` は `Sec-Fetch-Site: same-origin` で通ることを見る。代わりに、この印を送らない古いブラウザでは拒否される。spec の記録は `D-2026-12-24-1` の (3)(k)。製品の画面での実装と確かめは `TASK-98` のままである。

### 流し直した結果

- `check-connect.sh` は終了コード 0（`29 checks, 0 unexpected`）。`check-browser.sh` は終了コード 0（`21 checks, 0 unexpected`。B1〜B8 は全て試行 1 回）。
- `shellcheck`・`editorconfig-checker`・`make secret-scan` は終了コード 0（検出 0 件）。
- 対照（repo の外の写しだけを変えた）:

| 変えた点 | 終了コード | 落ちた確かめ |
| --- | --- | --- |
| 前段で `Origin` を空にする（`check-connect.sh`） | 1 | 05 の `Origin` 3 件 |
| 同（`check-browser.sh`） | 1 | B3〜B6 |
| 前段の HSTS を空にする | 1 | B8 |
| `/browser/form` を `no-referrer` に戻す | 1 | ヘッダの 1 件と B3 |
| `18090` の `/send` の `form-action` を `'self'` に戻す | 2 | ヘッダの 1 件。その後は観測なし（判定不能） |
| `18091` の `/send` の同上 | 2 | 同上 |
