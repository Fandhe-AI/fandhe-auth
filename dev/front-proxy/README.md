# 前段のリバースプロキシの下書き

`TASK-97` 2/8（#249）〜7/8（#254）の [nginx.conf](./nginx.conf)・模擬の上流の [upstream-stub.conf](./upstream-stub.conf)・失効の通知の受け口の模擬の [notice-receiver.conf](./notice-receiver.conf)・送り手の設定の模擬の [notice-sender.curlrc](./notice-sender.curlrc) と、試験用の証明書を作る [gen-test-certs.sh](./gen-test-certs.sh)、まとめて起動して確かめる [check-connect.sh](./check-connect.sh)、ブラウザで確かめる [check-browser.sh](./check-browser.sh) とその送信元の模擬の [cross-site-stub.conf](./cross-site-stub.conf)。**検証用の構成の下書き**で、本番の製品・構成の決定ではない。本番の前段の製品・設置・運用は組込み先が担う（`LIB-1`・`D-2026-10-30-1`）。
本番で Docker を必須にしない（`TASK-97`）。この構成も Docker を使わず、nginx をそのまま動かす。
設計は [設計の記録](../../docs/records/task-97-proxy-design.md) の 2 章・4 章・5 章・6 章、確かめの結果は [記録](../../docs/records/task-97-front-proxy.md) と [検証の記録](../../docs/records/task-97-verification.md)。置き場（`dev/front-proxy/`）は Claude の案。

`127.0.0.1` だけで、https（`18443`）と、https への転送だけの http（`18080`）を待ち受ける。loopback の外に使わない。ポートは上流の `18081`、ブラウザの確かめで使う送信元の模擬の `18090`（http）・`18091`（https）を含めて仮称で、上流の実体は持たない（あるのは許可リストと結合を確かめる模擬だけ）。
TLS は 1.2 と 1.3 で、前段から上流までは loopback の http のまま。HTTP/2 は無効、0-RTT（`ssl_early_data`）は既定の off のままである。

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
# 証明書の相対パスは設定ファイルのあるディレクトリが基準なので、作業ディレクトリにリンクを置く
ln -s "$repo/dev/front-proxy/nginx.conf" "$work/nginx.conf"
"$repo/dev/front-proxy/gen-test-certs.sh" "$work"  # 試験用の CA とサーバー証明書
"$ngx" -t -p "$work" -c nginx.conf                 # 構文の検査
"$ngx" -p "$work" -c nginx.conf                    # 起動（前面。Ctrl+C で停止）
```

実行に要る共有ライブラリ（PCRE2・OpenSSL・zlib など）は OS にあるものを使う。`error_log` の組み込みの出力先が `stderr` でないビルド（`nginx -V` の `--error-log-path`）では、`-e stderr` を付ける。終わったら、自分が作った 2 つのディレクトリを消す。

## 試験用の証明書と https の確かめ

`gen-test-certs.sh <出力先>` は、前段の `ca.crt`・`server.crt`・`server.key` と、通知の受け口の模擬の `notice-ca.crt`・`notice{,-untrusted,-wrong-name}.{crt,key}` を作る。要るのは OpenSSL 3 系以上。出力先は git の作業ツリーの外の既存のディレクトリに限り、同じ名前のファイルがあれば上書きせず失敗する。
CA の秘密鍵は署名の直後に消す。CA は `example.test` の下の名前に制約し、前段のサーバー証明書の名前は `auth.example.test`、有効日数は 30 日（いずれも開発用の設定で、要件の値ではない）。

別のシェルから、同じ `$work` を指して次を流す。

```bash
curl --cacert "$work/ca.crt" --resolve auth.example.test:18443:127.0.0.1 https://auth.example.test:18443/
```

- 上流が無ければ前段の 502 が返る。`-k`（検証を外す指定）は使わない。
- `curl -v`・`openssl s_client` の出力は証明書の内容を含むので、記録・PR に貼らない。
- 試験用の CA を OS やふだん使うブラウザの信頼ストアに入れない。終わったら `$work` ごと消す。

## 信頼するプロキシの許可リストの確かめ

[upstream-stub.conf](./upstream-stub.conf) は、許可リストを持つ模擬の上流である（nginx の `realip` モジュール。`nginx -V` に `--with-http_realip_module` が要る）。本番の構成でも `CSRF-40`・`CSRF-41` の実装でもない。
前段を起動したまま、別のシェルで同じ `$repo`・`$work`・`$ngx` を指して次を流す。

```bash
ln -s "$repo/dev/front-proxy/upstream-stub.conf" "$work/upstream-stub.conf"
"$ngx" -p "$work" -c upstream-stub.conf            # 起動（前面。Ctrl+C で停止）
```

さらに別のシェルから確かめる。応答は `peer=`（実の接続元）・`client=`（採った値）・`xff=`（受けた値）である。

```bash
# 偽の値を足した https。client=127.0.0.1 になる
curl --cacert "$work/ca.crt" --resolve auth.example.test:18443:127.0.0.1 \
  -H 'X-Forwarded-For: 203.0.113.9' https://auth.example.test:18443/
# 許可リスト外からの直接の接続。ヘッダを読まず client=127.0.0.1 になる
curl -H 'X-Forwarded-For: 203.0.113.9' http://127.0.0.1:18081/
# 前段と同じ接続元からの直接の接続。client=192.0.2.10 になる
curl --interface 127.0.0.2 -H 'X-Forwarded-For: 203.0.113.9,192.0.2.10,198.51.100.1' http://127.0.0.1:18081/
```

| 許可リスト | 役割 |
| --- | --- |
| `127.0.0.2` | 前段の上流への接続元 |
| `198.51.100.1`・`2001:db8::1` | 模擬の負荷分散（文書用の範囲） |

- 範囲ではなく単独のアドレスだけにする。`127.0.0.1` は手元の curl・ブラウザの接続元なので入れない（入れると偽の値が採られる）。
- 負荷分散のアドレス（`198.51.100.1`）が欠けると、全員が `client=198.51.100.1` になる。
- 接続元が許可リストに入ると値を偽れる。`realip` と設計の規則との差は [記録](../../docs/records/task-97-front-proxy.md) の 4/8。

## 失効の通知の宛先の信頼する CA

[notice-receiver.conf](./notice-receiver.conf) は通知の宛先の模擬（nginx）、[notice-sender.curlrc](./notice-sender.curlrc) は送り手の設定の模擬（curl）である。
送り手は、設定で渡した CA だけを信頼し、リダイレクトを追わず、打ち切り時間を持つ（`DPOL-46`・`HOST-7`）。本体の実装でも実クライアントの選定でもない。

| ポート（仮称） | 受け口の証明書 | 送り手の期待 |
| --- | --- | --- |
| `18444` | 渡す CA（`notice-ca.crt`）が発行、名前は `rp.example.test` | 204 |
| `18445` | 別の CA（前段の `ca.crt`）が発行 | 拒否（終了コード 60） |
| `18446` | 渡す CA が発行、名前違い | 拒否（終了コード 60） |

上の節と同じ `$repo`・`$work`・`$ngx` で、証明書を作った後に流す。

```bash
ln -s "$repo/dev/front-proxy/notice-receiver.conf" "$work/notice-receiver.conf"
mkdir "$work/notice-capath"                        # 空のまま使う
"$ngx" -p "$work" -c notice-receiver.conf          # 起動（前面。Ctrl+C で停止）
```

別のシェルから、`$work` をカレントディレクトリにして送る（設定の相対パスの基準）。

```bash
(cd "$work" && for port in 18444 18445 18446; do
  curl -q -K "$repo/dev/front-proxy/notice-sender.curlrc" -o /dev/null -w "$port %{http_code}\n" \
    --resolve "rp.example.test:$port:127.0.0.1" -d test=1 "https://rp.example.test:$port/notice"
  echo "exit=$?"
done)
```

リダイレクトを追わないことは、307 を返すパスへ送って確かめる。出力が `307` で、受け口のログに `/moved-target` の行が無い（`grep -c` は `0`）ことを見る。

```bash
(cd "$work" && curl -q -K "$repo/dev/front-proxy/notice-sender.curlrc" -o /dev/null -w "%{http_code}\n" \
  --resolve rp.example.test:18444:127.0.0.1 -d test=1 https://rp.example.test:18444/moved)
grep -c '/moved-target' "$work/notice-access.log"
```

打ち切りは、受け口の worker を止めて確かめた（方法と結果は [記録](../../docs/records/task-97-front-proxy.md) の 5/8）。

- `-q` は先頭に置く。`~/.curlrc` を読ませないためである。
- `cacert` と `capath` の行はどちらも消さない。`cacert` が無いと OS の CA の束に、`capath` が無いと OS の CA のディレクトリに戻り、どちらも curl は設定の誤りとして知らせない。
- 受け口のログ（`notice-access.log`）はポート・メソッド・パス・状態コードだけを残す。拒否した宛先の行は増えない。
- 本文は意味の無い固定値にする。トークンの形の値を送らない。`curl -v` の出力は証明書の内容を含むので、記録・PR に貼らない。

## 結合して疎通を確かめる

前段・模擬の上流・通知の受け口の 3 つをまとめて起動し、https 経由の到達、転送ヘッダ、応答ヘッダ、通知の宛先の検証を確かめて停止する。証明書は実行のたびに repo の外の作業ディレクトリに作り、終了時に消す。

```bash
dev/front-proxy/check-connect.sh "$ngx"   # 引数を省くと PATH の nginx
```

- nginx の入手は「インストールせずに試す（案 A）」の節。`curl`・`openssl` も要る。
- 終了コード: 0 = 全て期待どおり、1 = 期待に反する結果、2 = 誤用・環境や起動の失敗（判定不能。合格にしない）。
- ポート `18080`・`18081`・`18443`〜`18446` を使う。どれかが使用中なら 2 で止まる。
- 確かめるのは手元の loopback と模擬の上流の範囲だけで、ブラウザの結果でも安全の確認でもない。CI では流さない。
- 確認の一覧はスクリプトと [記録](../../docs/records/task-97-front-proxy.md) の 6/8。

## ブラウザで確かめる

前段・模擬の上流・送信元の模擬（[cross-site-stub.conf](./cross-site-stub.conf)）を起動し、headless の Chromium で Cookie・`Origin`・`Sec-Fetch-Site`・HSTS の振る舞いを確かめて停止する。各 `location` の応答の CSP・`X-Frame-Options`・`nosniff`・`Referrer-Policy` は `curl` で確かめる。

```bash
# nginx の入手は上の節。certutil は nginx と同じ形で展開できる
(cd "$pkg" && apt-get download libnss3-tools && dpkg-deb -x libnss3-tools_*.deb root)
dev/front-proxy/check-browser.sh "$ngx" <Chromium の実体の絶対パス> "$pkg/root/usr/bin/certutil"
```

- snap の Chromium は `/snap/bin/chromium` でなく実体（`/snap/chromium/current/usr/lib/chromium-browser/chrome`）を指定する。`curl`・`openssl`・`timeout` も要る。
- 試験用の CA は作業ディレクトリの中の `HOME` にだけ入れる。利用者の `HOME` と OS の信頼ストアには触れない。証明書の検証やサンドボックスを外す引数は使わない（`DPOL-30`）。
- 終了コード: 0 = 全て期待どおり、1 = 期待に反する結果、2 = 誤用・道具なし・起動の失敗・観測なし（判定不能。合格にしない）。観測が空のときだけ、上限まで新しいプロファイルでやり直す。
- ポート `18080`・`18081`・`18090`・`18091`・`18443` を使う。CI では流さない。
- 確認の一覧と結果は [検証の記録](../../docs/records/task-97-verification.md)。

## 前段が変えないもの

設計の記録の 4 章の表に対応する設定は次のとおり。

| 対象 | 設定 |
| --- | --- |
| `Host` | `proxy_set_header Host $http_host`（書かないと上流の名前に置き換わる） |
| `Origin`・`Sec-Fetch-Site`・`Cookie` | 指定しない（受けた値が渡る） |
| `Set-Cookie`・CSP・`Cache-Control`・`Vary` | 上流の値を足さず、隠さない（足すのは下の HSTS だけ） |
| `Location` | `proxy_redirect off` |
| 上流の誤りの応答 | `proxy_intercept_errors off` |
| キャッシュ | `proxy_cache off` |

- HSTS は例外で、前段が https の応答に 1 行だけ付け（版の無い要求を除く）、上流の値は `proxy_hide_header` で落とす。値は `CSRF-53` の下限（`max-age=63072000; includeSubDomains`）で、平文の http の応答には付けない。
- 前段が自分で返す応答には `no-store` を付ける。上流へ転送中の誤りは `@front_error`、それより前（`location` を選ぶ前の誤り）と http の転送は server の階層の `add_header` で付ける。
- 版の無い要求（HTTP/0.9）への応答は状態行もヘッダも持てないため、https でも HSTS と `no-store` が付かない（例外）。上の 2 項はこれを除く。
- http の要求は上流へ渡さず、`https://auth.example.test:18443` への 301 にする。ホストは固定し、パスとクエリは受けたまま引き継ぐ。
- SNI が無い・合わない TLS の接続は、ハンドシェイクで拒否する。
- 許可していない `Host`（ホスト名の食い違い。要求行の絶対形式のホスト名との食い違いを含む）は 421 で、上流に渡さない。ポートは照合しないため、ポートだけが違う値は通り、`Host` は受けた値のまま上流に届く。
- 上流の応答ヘッダの大きさには上限がある。`proxy_buffer_size 16k`・`proxy_buffers 8 16k`（値は案）を超える応答ヘッダは、上流が成功を返しても前段の 502 になる。`error_log` が `emerg` なので理由はログに残らない。
- `X-Forwarded-For` は「受けた値、接続元、`198.51.100.1`」の順にする。3 つ目は負荷分散の並びを模した定数である〔モック〕。
- `Forwarded`・`X-Real-IP`・`X-Forwarded-Host` は偽の値のまま上流に届く。上流はこれらを判定に使わない前提で、確かめたのは模擬の上流だけである。
- 上流への接続元は `127.0.0.2`（`proxy_bind`）にする。Linux の loopback を前提にする（ほかの OS は未確認）。
- nginx は上流の `Server`・`Date`・`X-Accel-*` を既定で自分のものに置き換えるか解釈して渡さない。

## ログ

- アクセスログ（`access.log`）に残すのは、時刻・接続元・server 名・メソッド・パス・状態コード・上流の状態と時間。
- パスはクライアントが決める値で、復号後に空白を含みうるため、引用符で囲む。値の中の `"`・`\`・制御文字は nginx の既定のエスケープで `\xXX` になる。欄を読むときは引用符を区切りにする。
- クエリ・`Referer`・`Cookie`・`Set-Cookie`・`Authorization`・本文は残さない（`SECR-23`）。パスは残るので、パスに秘密を載せる経路ができたら見直す。
- `error_log` は `emerg` にする。`error` にすると、本文の上限超過や上流の接続失敗の行にクエリと `Referer` が出る。
- 代わりに、上流の失敗の理由（接続拒否・切断・打ち切りの別）などの診断は残らない。`$upstream_status` と時間で追う。
- 大きい本文や応答は、作業ディレクトリの `tmp-*` に一時的に書かれうる（ログではないが、置き場の権限に注意する）。

## 後続の段への注意

- `add_header` は内側の階層に 1 つでもあると外側の指定が引き継がれない。上流へ転送する `location` を足すときは、HSTS の `add_header` と `proxy_hide_header Strict-Transport-Security` の両方を書く（後者が無いと、上流の値の行が前段の行より先に残る）。`no-store` と `error_page` も引き継がれないので、前段が返す誤りの扱いも合わせて書く。
- https の server の階層に `error_page` を置かない。長すぎる要求行（414）や版の誤り（505）が 500 になる。
- ブラウザでの `Secure`・`__Host-` の Cookie の保存と送信は、Chromium とダミーの Cookie の範囲で観測した（[検証の記録](../../docs/records/task-97-verification.md)）。Firefox・Safari・実機は未確認。
- HSTS を覚えたブラウザは、http を https に直すとき 80 以外の明示ポートを保つ（RFC 6797 §8.3）。`18443` を開いた後の `http://auth.example.test:18080/` は平文の待ち受けへの https になり失敗するので、301 は HSTS を覚える前に確かめる（Chromium で観測した）。
- HTTP/2 を無効にしているので、本番の負荷分散との差になりうる。
- 上流が受ける `X-Forwarded-For` の区切りは `, `（コンマと空白）。
- 上流の実体は未決のままで、`18081` は模擬である。実体が決まったら `upstream app` のポートと実体を差し替える。
