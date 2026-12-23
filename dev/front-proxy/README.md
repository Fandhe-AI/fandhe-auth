# 前段のリバースプロキシの下書き

`TASK-97` 2/8（#249）の [nginx.conf](./nginx.conf)。**検証用の構成の下書き**で、本番の製品・構成の決定ではない。本番の前段の製品・設置・運用は組込み先が担う（`LIB-1`・`D-2026-10-30-1`）。
本番で Docker を必須にしない（`TASK-97`）。この構成も Docker を使わず、nginx をそのまま動かす。
設計は [記録](../../docs/records/task-97-front-proxy.md) の 2 章・4 章。置き場（`dev/front-proxy/`）は Claude の案。

今は平文の http を `127.0.0.1` だけで待ち受ける。loopback の外に使わない。前段のポート `18080` と上流のポート `18081` は仮称で、上流の実体は持たない。

## 版と入手（案。決めるのは人）

| 案 | 入手 | 検証 | 2026-12-23 時点の版 |
| --- | --- | --- | --- |
| A | OS のパッケージ（Ubuntu 26.04） | apt の署名 | 1.28.3-2ubuntu1.16（`nginx -v` は `nginx/1.28.3 (Ubuntu)`） |
| B | [nginx.org の配布物](https://nginx.org/en/download.html) | 配布物の PGP の署名（`.asc`） | 安定版 1.30.9（この版は動かしていない） |

挙動を確かめたのは案 A だけである。

## インストールせずに試す（案 A）

repo の外の一時ディレクトリに展開する。root は要らない。各行は同じシェルで順に実行する。

```bash
repo=$(git rev-parse --show-toplevel)
pkg=$(mktemp -d)   # 展開先
work=$(mktemp -d)  # 作業ディレクトリ（ログ・pid・一時ファイル）
(cd "$pkg" && apt-get download nginx && dpkg-deb -x nginx_*.deb root)
ngx="$pkg/root/usr/sbin/nginx"

"$ngx" -v
"$ngx" -t -p "$work" -c "$repo/dev/front-proxy/nginx.conf"  # 構文の検査
"$ngx" -p "$work" -c "$repo/dev/front-proxy/nginx.conf"     # 起動（前面。Ctrl+C で停止）
```

実行に要る共有ライブラリ（PCRE2・OpenSSL・zlib など）は OS にあるものを使う。`error_log` の組み込みの出力先が `stderr` でないビルド（`nginx -V` の `--error-log-path`）では、`-e stderr` を付ける。終わったら、自分が作った 2 つのディレクトリを消す。

## 前段が変えないもの

記録の 4 章の表に対応する設定は次のとおり。

| 対象 | 設定 |
| --- | --- |
| `Host` | `proxy_set_header Host $http_host`（書かないと上流の名前に置き換わる） |
| `Origin`・`Sec-Fetch-Site`・`Cookie` | 指定しない（受けた値が渡る） |
| `Set-Cookie`・CSP・`Cache-Control`・`Vary` | 応答のヘッダを足さず、隠さない（`add_header` は前段が作る応答だけ） |
| `Location` | `proxy_redirect off` |
| 上流の誤りの応答 | `proxy_intercept_errors off` |
| キャッシュ | `proxy_cache off` |

- 前段が自分で返す誤りには `no-store` を付ける。名前が合う server は `@front_error`、それ以外（server の選択前の誤りを含む）は `default_server` の `add_header` で付ける。
- 許可していない `Host`（ホスト名の食い違い。要求行の絶対形式のホスト名との食い違いを含む）は 421 で、上流に渡さない。ポートは照合しないため、ポートだけが違う値は通り、`Host` は受けた値のまま上流に届く。
- 上流の応答ヘッダの大きさには上限がある。`proxy_buffer_size 16k`・`proxy_buffers 8 16k`（値は案）を超える応答ヘッダは、上流が成功を返しても前段の 502 になる。`error_log` が `emerg` なので理由はログに残らない。
- `X-Forwarded-For` は「受けた値、接続元、`198.51.100.1`」の順にする。3 つ目は負荷分散の並びを模した定数である〔モック〕。
- `Forwarded`・`X-Real-IP`・`X-Forwarded-Host` は偽の値のまま上流に届く。上流はこれらを判定に使わない前提で、4/8 で確かめる。
- nginx は上流の `Server`・`Date`・`X-Accel-*` を既定で自分のものに置き換えるか解釈して渡さない。

## ログ

- アクセスログ（`access.log`）に残すのは、時刻・接続元・server 名・メソッド・パス・状態コード・上流の状態と時間。
- パスはクライアントが決める値で、復号後に空白を含みうるため、引用符で囲む。値の中の `"`・`\`・制御文字は nginx の既定のエスケープで `\xXX` になる。欄を読むときは引用符を区切りにする。
- クエリ・`Referer`・`Cookie`・`Set-Cookie`・`Authorization`・本文は残さない（`SECR-23`）。パスは残るので、パスに秘密を載せる経路ができたら見直す。
- `error_log` は `emerg` にする。`error` にすると、本文の上限超過や上流の接続失敗の行にクエリと `Referer` が出る。
- 代わりに、上流の失敗の理由（接続拒否・切断・打ち切りの別）などの診断は残らない。`$upstream_status` と時間で追う。
- 大きい本文や応答は、作業ディレクトリの `tmp-*` に一時的に書かれうる（ログではないが、置き場の権限に注意する）。

## 後続の段への注意

- 3/8（#250）: `add_header` は内側の階層に 1 つでもあると外側の指定が引き継がれない。HSTS は `default_server`・`@front_error`・上流へ転送する応答の全部に付くように置く。
- 3/8: TLS で SNI を使うと、要求行の解釈前の誤りが名前つきの server で処理されうる。そこでは `@front_error` へ移れず 500 になりうるので、400・414・505 を流し直す（未確認）。
- 3/8: 今は平文の http なので、`Secure` の Cookie の保存と送信は確かめられない。
- 4/8（#251）: 上流が受ける `X-Forwarded-For` の区切りは `, `（コンマと空白）。loopback から試すと並びが全て許可リストに入りうる。
- 6/8（#253）: 上流のポートと実体を差し替える。
