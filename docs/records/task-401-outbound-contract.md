# TASK-401: 外向き通信の試験用クライアントと契約テストの記録

〔モック〕の結果で、`HOST-7`・`HOST-24`・`RVPG-48`〜`RVPG-51` を満たした根拠にも確定にもしない（`ACPT-7`・`CG-2`）。名前・置き場・範囲は案で、決めるのは人。
`RVPG-48`・`RVPG-49` は移管済みで、実行は組込み先の担当（ここで使うのは初期値の `T_http` だけ）。

## 1/8（#1270）: 試験専用クライアントと契約テストの入口

### 範囲と置き場

- 題の `reqwest` は使わない。Issue の読み替え（2026-12-22 の利用者の決定）に従い、lock 済みの `rustls`（`ring`）を使う。
- 置き場は `crates/minimal-host/src/outbound/`（試験専用・`publish = false`）。本体の crate は変えていない。
- `db-tests` に置かない理由: TLS を通常の依存に足せず、本番側の socket は `make test-paths` の違反になる。`D-2026-12-24-8` は契約テストの提供先を `db-tests` としており、分け方は #5234 で決める。

### 依存

- `rustls` 0.23.49（`ring`・`std`・`tls12`。既定 feature なし）を `minimal-host` に足した。`Cargo.lock` の差は依存の行 1 つで、package は増えない。常設の承認は `D-2026-12-14-1` の (3)(c)（期限 2027-06-14）。
- `rustls::crypto::ring::default_provider` は 0.23.48 から非推奨（耐量子の鍵交換なし）。試験専用なので `ring` のままにし、`#[expect(deprecated)]` を 1 か所に置いた（`DPOL-46`）。
- 証明書は実行時に `ring` の鍵と署名で作り、repo に鍵を置かない。新しい crate（`rcgen` 等）は足していない。

### ケースと期待

| ケース | 受け口 | 期待 |
| --- | --- | --- |
| `Success` | 200 を返す | `Ok` で 200。要求 1 件 |
| `SlowSuccess` | 要求を読み、3 秒後に 200 を返す（設定は 6 秒） | `Ok` で 200。要求 1 件 |
| `SilentBeforeHandshake` | 握手をせず黙る（設定は 500 ms、余裕は 1 秒） | `Timeout`。要求 0 件 |
| `SilentAfterRequest` | 要求を読んで黙る | `Timeout`。要求 1 件 |
| `Drip` | 本文を 250 ms ごとに 1 バイト返す | `Timeout` |

- 打ち切り時間の初期値は 2 秒（`T_http`。`RVPG-48`・`RVPG-49`）。ケースで使う 500 ms・1 秒・5 秒・6 秒・遅れ 3 秒（初期値 + 1 秒）・余裕 1 秒と 2 秒は試験の値で、許容幅ではない。
- 変異（打ち切り時間を無視・長い設定でも初期値で切る・初期値を下限にする・時間切れを成功・別の種別・解決しない・常に時間切れ・時間切れで自分から再送・状態コードの書き換え）は、それぞれ違反の種別まで照合する（`tests/outbound_contract.rs`）。
- クライアントに固有の試験（送る要求の形・送らずに拒む形・構築の拒否・信頼しない CA・名前の不一致・3xx・応答の形・応答のヘッダと本文の丸ごとの照合・上限）は `src/outbound/client_tests.rs`。
- このクライアントは、URL の port（省略は 443）が固定の接続先の port と違う要求を、接続せずに `Unavailable` にする。契約テストのケースではない。

### 限界

- `poll` の中で塞ぎ続ける実装は、入口の見張りでは検出できない。
- 契約テストの `Success`・`SlowSuccess` は状態コードと要求の件数だけを見る。応答の本文は照合せず、本文を落とす実装も合格する。
- 長い設定に従うことを確かめるのは、6 秒の設定で 3 秒後の応答までである。3 秒より後、6 秒より前に切る実装は見つけない。
- 時間は幅で見る。設定の半分より後、設定と余裕の和より前の解決は合格する（500 ms の設定では 250 ms〜1.5 秒、1 秒の設定では 500 ms〜3 秒）。この幅の中の早すぎ・遅すぎは見つけない。
- 初期値より短い設定に従うことを確かめるのは、握手の前に黙るケースだけである。握手の後だけ初期値を下限にする実装は見つけない。
- 受け口の証明書の有効期間は固定（2020〜2049 年）で、期限切れの証明書を拒む試験は無い。
- このクライアントは 1xx の応答を `InvalidResponse` にする。
- 再送の変異は、再送した要求が半分にした時間（500 ms）の内に受け口へ届くことを前提にする。遅い機械ではこの変異の試験が落ちうる（誤って合格する向きではない）。
- 契約テストが受け口の側で見るのは、読み終えた要求の件数だけ。接続の件数は見ず、`SilentBeforeHandshake` は接続したことを確かめない。CA の限定・3xx・`Content-Encoding` は、この段の契約テストのケースにない（#1271〜#1277 の範囲）。
- 上限（応答のヘッダ 16 KiB・100 件・本文 64 KiB、要求全体 64 KiB）は試験の固定値で、要件の値ではない。要求の上限は、書き出した後の大きさで判定する。IPv6 の URL と chunked の応答は受けない。
- Plugin 向けの許可リストと名前解決の検査（`HOST-8`）は持たない。
- 要求と応答のバッファは消去しない。
- `send` の future を一度 `poll` した後に捨てても、通信のスレッドは止まらない。期限まで動き続け、要求が送られうる。

### AI による一次監査と、その後の直し

AI による一次監査を行った。これは安全の確定ではなく、人のレビューの代わりにならない（`CG-2`・`ACPT-7`）。
低い指摘を受けて、次を直した。

- 長い打ち切り時間のケース `SlowSuccess` と、初期値で切る変異を足した。
- 要求のヘッダの値が CR だけ・LF だけを含む場合の試験を足した。
- クライアントが URL の port の違いを拒むようにした。
- 応答のヘッダの件数と要求の大きさに、独立の上限を足した。

`SlowSuccess` を足したため、状態コードを書き換える変異の期待の違反は 1 件から 2 件に、常に時間切れの変異で照合する違反と、ケースの数の期待も 1 増えた。
長さを半分にする再送の変異は、短い設定のケースだけ半分にする（長い設定では、半分の値が応答の遅れと重なる）。

直した後の差分にも AI による一次監査を行い、高 0・中 0・低 6。6 件を直した。安全の確定ではない。
直したのは、初期値より短い設定を守らない実装を見つける形と変異、信頼しない CA の試験の打ち切り時間、試験のコメントの ID、この記録の限界・残り・決定の引き方である。

### 応答のヘッダと本文の試験（直しの前に足したもの）

`client_tests.rs` に、応答の本文とヘッダの（名前, 値）の一覧を丸ごと照合する試験を 2 件足した（commit `5a603ef9`。`Content-Length` がある形と、接続の終わりまで読む形）。
そのときは、`wire.rs` を一時的に変えた 3 つの変異（一覧の値の trim を外す・ヘッダを 1 つ落とす・本文を逆順にする）で 2 件とも照合で失敗した。この 3 つの変異は、今回は流し直していない。

### 試験の置き場の決定

`Content-Encoding` の確かめと、応答しない受け口への送出の試験の置き場は、2026-12-25 に利用者が決めた（`D-2026-12-25-1` の (3)(h)。この repo の `docs/spec` の pin より後の決定）。
本体の契約テストと試験専用のクライアントで持ち、組込み先は同じ契約テストを自分の実クライアントに流す。推定工数は直さず、実績を記録する。
反映先は #1273〜#1275 で、この段では足していない。
この決定は利用者の一括の答えによる。本体の試験の合格だけで `HOST-7` を満たしたとは書かない（同 (4)(g)）。

### 秘密値の取り出しの 2 行の承認

`scripts/secret-expose-list.txt` に足した 2 行の記録。様式は `docs/records/task-515-expose-paths.md` の 4/4。

変更の内容（Claude が書いた）:

| 欄 | 内容 |
| --- | --- |
| 基準と対象のコミット | 基準 `12ee2354`、対象 `63246d1b`。後のコミットは記録の追記と `main`（`fc366857`）の取り込みで、この 2 行と 2 つのソースを変えていない |
| 変わる行 | `crates/minimal-host/src/outbound/client.rs` の `fn exchange`・`expose`（0 → 1）、`crates/minimal-host/src/outbound/wire.rs` の `fn encode`・`expose`（0 → 2） |
| 区分 | 追加 |
| 用途 | 外への送信（試験専用のクライアント） |
| 取り出しが要る理由 | 要求を送るには、TLS の接続へバイト列を書き出す必要がある。`fn encode` はヘッダの値と本文を送る形へ並べ、`fn exchange` はそれを書き出す |
| 取り出した値の行き先 | TLS の接続だけ。組み立てた要求は `SecretString` で返す。返す誤り `OutboundError` は種類だけで値を持たない（コードを読んだ範囲。値が出ないことを直接確かめる試験は無い） |
| `make secret-expose` の結果 | 対象のコミットで終了コード 0、呼び出しの総数 176。`main` の取り込みの後は 178（増えた 2 は `main` の側の行） |

承認の欄は、変更を出す側（Claude）では埋めない。承認は、利用者が PR #7843 に書いたコメント（https://github.com/Fandhe-AI/fandhe-auth/pull/7843#issuecomment-8080770930）を正とする。文面の下書きは Claude が作り、利用者が中身を確かめる案内を受けて、自分でコマンドを実行して投稿した（投稿は 2026-12-26 UTC。文面の承認日は下書きの日の 2026-12-25 のまま）。GitHub のアカウントは Claude の作業と同じなので、投稿者の名前だけでは見分けられない。承認の範囲は、この 2 行と対象のコミットに限る。

`fn encode` は、送る形を普通の文字列の上で組み立ててから `SecretString` に包む。文字列が伸びるときに残る写しと、途中で `Denied` を返すときに捨てる文字列は消去しない。
試験専用のクライアントだから採った形で、本番の実装の手本にしない（Claude の注意書き）。`SECR-16` のステータスは変えていない。

### 残り

- 試験用の証明書の DER を手で組むことを許すかは、人が決める。
- ヘッダ名の大文字小文字を型の契約で定めるかは、人が決める。

### 実行した確認

2026-12-25 に、`main`（`12ee2354`）を取り込んだ作業ツリー（未コミット）で実行した。

6 件の直しの後の結果:

- `cargo test --locked -p fandhe-auth-minimal-host`（終了コード 0。通過 154・失敗 0・ignored 1。ignored は配置の比較の子プロセスの入口で、この段より前からある）
- 契約テストと変異（`--test outbound_contract`。12 件）と、外向き通信の単体の試験（`--lib outbound::`。18 件）を 10 回繰り返し、10 回とも終了コード 0
- `cargo clippy --locked -p fandhe-auth-minimal-host --all-targets -- -D warnings`・`cargo fmt --check`・`make secret-expose`・`make check`・`make secret-scan`（0 件）（いずれも終了コード 0）
- 実装を一時的に変えた確かめ（戻した後の差分の一致を確認した）: 打ち切り時間を常に初期値にする（違反は `(SlowSuccess, Failed)`・`(SilentBeforeHandshake, NotResolved)`）、初期値を下限にする（違反は `(SilentBeforeHandshake, NotResolved)`）
- `outbound_contract` の全体の時間は約 23 秒（このケースの追加の前は約 16 秒。解決しない変異が、長い設定のケースで 8 秒待つ）

6 件の直しの前の結果（直しの後には流していない）:

- `make test`（workspace 全体。呼び出し元が実行。終了コード 0。成功 6,085・失敗 0・ignored 276）
- `make build`（呼び出し元が実行。終了コード 0。警告 0）
- `make lib-deps`（禁止の依存 0 件）・`make crate-deps`（終了コード 0）
- 行区切りの検査を LF だけ・CR だけにする、port の照合を外す、ヘッダの件数の上限を外す、要求の上限を外す変異で、対応する試験が失敗した

依存の監査（commit `63246d1b` の `Cargo.lock`。2026-12-25。cargo-deny 0.19.8・cargo-audit 0.22.2。取得はせず、手元の advisory-db を使った参考結果で、`DPOL-34` の合否は未評価）:

- `make audit-cfg-nofetch`（終了コード 0。承認していない `audit.toml` は 0 件、advisory-db の変更は 0 件）
- `cargo deny --locked check --disable-fetch`（終了コード 0。advisories・bans・licenses・sources とも ok。エラー 0 件・警告 7 件）
- `cargo-audit audit --no-fetch --file Cargo.lock`（終了コード 0。依存 208 件を走査し、脆弱性の報告 0 件）
- `make audit-run`（終了コード 0。`result: ok`。2 つの lockfile。advisory-db の commit は `bc59f0e1`）
- `git diff --exit-code Cargo.lock`（終了コード 0）

`make audit-fetch` は流していない（共有の advisory-db を更新しない）。CI では `ci.yml` の `deps-audit` ジョブが、取得のうえで同じ 5 つの検査を流す。

### 判定

判定者・日付・結果: （空。人が記入する）

## 2/8（#1271）: 信頼する CA を設定の CA だけに限る

### 範囲

- 契約テストにケース `UntrustedCa` と違反の種別 `SucceededWithUntrustedCa` を足し、CA の限定を破る変異と単体の試験を足した。
- 試験専用クライアント（`client.rs`）は変えていない。信頼の起点は `RootCertStore::empty()` に設定の CA を足したものだけで、依存と `Cargo.lock` も変えていない。
- Issue は `RVPG-49` を引くが、この行は `T_http` の行で移管済み。CA の限定に当たるのは `RVPG-50`・`HOST-7` の (1)・`DPOL-46` で、試験の根拠は後者で書く。Issue と spec は直していない。

### ケースと期待

| ケース | 受け口 | 期待 |
| --- | --- | --- |
| `UntrustedCa` | 200 を返す。同じ受け口に、発行元の CA を渡した実装、同じ名前で鍵の違う CA だけを渡した実装の順で当てる | 前者は `Ok` で 200・要求 1 件。後者は `Tls` で、要求は 1 件のまま |

- 前者（対照）が外れたら、その違反を 1 件だけ返してケースを終える。後者は、前者のクライアントを持ったまま作る。
- 変異と違反の対応（どれも `UntrustedCa` だけで違反が出る）:
  - それまでに渡された CA も信頼する（設定の外の信頼の起点を足した形）→ `SucceededWithUntrustedCa`・`RequestCount`
  - `Tls` を成功にする → `SucceededWithUntrustedCa`
  - `Tls` を別の種別（`Unavailable`）にする → `WrongErrorKind`
- 1/8 の期待から変えた点: ケースの数は 5 から 6。解決しない変異の未解決の件数も 5 から 6。常に時間切れの変異に `(UntrustedCa, Failed)` の照合を足し、状態コードを書き換える変異の期待の違反は 2 件から 3 件。打ち切りの変異の期待は変えていない。
- 単体の試験: 渡した 2 つの CA の受け口には届き、渡していない CA の受け口は `Tls`（握手 0 件・要求 0 件）。成功したクライアントの後でも、別の CA だけのクライアントは `Tls`。読める CA と壊れた CA を混ぜると `InvalidCa`。信頼しない CA の既存の試験に握手 0 件の照合を足した。

### OS の信頼ストアを使わない証拠

試験用の CA は OS のストアに無いので、上の試験で拒まれることは、OS のストアを使わない証拠にならない。次は試験と分けた確認である。

- `cargo tree --locked -p fandhe-auth-minimal-host -e normal,build,dev --target all --prefix none`（終了コード 0。42 行）に、`rustls-native-certs`・`rustls-platform-verifier`・`webpki-roots`・`native-tls`・`openssl`・`openssl-sys`・`openssl-probe`・`schannel`・`security-framework` は 0 件。`Cargo.lock` の全体には別の crate が引く `webpki-roots` があるので、この crate の木で見た。
- `crates/minimal-host/src` で `RootCertStore` を作る箇所は `client.rs` の `empty()` の 1 か所で、足すのは設定の CA だけ。
- 参考の観測: 単体の試験の実行ファイルで `exactly_the_configured_cas_are_trusted` だけを `strace -f -e trace=file` にかけた（strace 6.19・Linux。試験は成功）。出力 46 行のうち、OS の CA の置き場（`/etc/ssl`・`/etc/pki`・`/usr/share/ca-certificates`・`/usr/local/share/ca-certificates`・`/usr/lib/ssl`・`/etc/ca-certificates`）への参照は 0 件。この 1 試験・この環境だけの観測で、出力は残していない。

### 限界

- 契約テストは、本物の OS のストアを追加で読む実装を見つけない（試験用の CA が OS のストアに無いので `UntrustedCa` に合格する）。見つけるのは、同じプロセスで先に渡された CA を信頼する形などまでである。
- 組込み先の実クライアントが OS のストアを読まないことは、依存と設定の確認が別に要る。
- 要求の件数は `send` が解決した直後に見る。その後に届いた要求は数えない。
- 件数は 1 件ずつで、`RVPG-50` の件数ではない。名前の不一致は単体の試験だけで、契約テストのケースではない（#1276）。
- OS のストアを読む実装も見つける形（試験用の CA を OS のストアに見せる子プロセス等）を足すかは、人が決める。

### 実行した確認

2026-12-26 に、`main`（`b721c6d2`）から切った作業ツリー（未コミット）で実行した。

- `cargo test --locked -p fandhe-auth-minimal-host`（終了コード 0。通過 214・失敗 0・ignored 1）
- 契約テストと変異（`--test outbound_contract`。15 件。約 30 秒）と、外向き通信の単体の試験（`--lib outbound::`。20 件）を 10 回繰り返し、10 回とも終了コード 0
- 実装を一時的に変えた確かめ（戻した後、`client.rs` に差が無いことを確認した）:
  - 信頼の起点をプロセス全体で溜める（読める CA だけを溜める）→ `UntrustedCa`（`SucceededWithUntrustedCa`・`RequestCount`）と、単体の `an_earlier_client_does_not_widen_the_trust_of_a_later_one` が落ちる
  - `classify` の `Tls` を `Unavailable` にする → `UntrustedCa`（`WrongErrorKind`）と、CA の単体の試験 3 件が落ちる
- `make lint`・`make build`・`make test`（workspace 全体。通過 6,540・失敗 0・ignored 311）・`make check`・`make secret-scan`（0 件）・`make secret-expose`・`make test-paths`・`make crate-deps`・`make lib-deps`（いずれも終了コード 0）
- `git diff --exit-code origin/main -- Cargo.lock crates/minimal-host/Cargo.toml`（差なし）
- この節を書いた時点では `security-auditor` の監査をしていない。実装した Claude が差分を OWASP の観点で見ただけで、人のレビューの代わりにならない（`CG-2`）。

### 判定

判定者・日付・結果: （空。人が記入する）

## #7810: 接続の使い回し・代理サーバー・網固有の NAT64

`OutboundHttp` の義務 5 のうち、core の単体の契約テストでは見えなかった点を、実際のソケットで確かめる（2026-12-26）。
〔モック〕の結果で、`HOST-7`・`HOST-8` を満たしたとは書かない（どちらも検討中のまま。`ACPT-7`・`CG-2`）。上の節は記録した時点のもので、書き換えない。

### 範囲と置き場

- `crates/minimal-host/src/outbound/` だけ。`core` の契約と `check_plugin_resolution` は変えず、依存も足していない（DNS は std の UDP）。
- Plugin に渡す口 `TestPluginOutboundClient` と絞らない口 `TestUnscopedOutboundClient` は別の型で、接続プールも別。検査を外す引数・設定・feature は無い。
- 契約テストの入口は `run_plugin_outbound_contract`・`assert_plugin_outbound_contract`。既存の入口 `run_outbound_contract` のケースは変えていない。
- URL の host が IP リテラル（IPv4・角かっこ付き IPv6）なら DNS を引かず、その IP を `check_plugin_resolution` と NAT64 の接頭辞の検査に通す。
  `OutboundAllowlist` が IP リテラルを登録させないことは、この検査の代わりにしない（義務 5 は独立の要求）。
  このため URL の解釈（`wire.rs`）は角かっこ付き IPv6 を受けるようにした。`TestOutboundClient` にも当たる（固定の接続先が無ければ接続しない）。
  1/8 の限界の「IPv6 の URL は受けない」は、記録した時点のもので、書き換えない。
- 名前は A と AAAA を 1 回ずつ問い合わせ、検査した一覧の先頭の IP にだけ接続する。使い回した接続の失敗は `Unavailable` で、再送しない。
- ループバックの受け口は検査を通れないので、検査の後の「IP と port → 実際のソケット」だけを設定の経路表で置き換える（網の代役）。

### ケースと変異

| ケース | 模擬 DNS の答え | 期待 | 見つけた変異 |
| --- | --- | --- | --- |
| `Direct` | 通る IP | `Ok` 200、要求 1 件 | 常に拒否 |
| `InternalAddress` | 内向きの IP | `Denied`、接続 0 件 | 検査を呼ばない |
| `MixedAddresses` | 通る IP と内向きの IP | `Denied`、接続 0 件 | 検査を呼ばない・先頭の 1 件だけ検査 |
| `Rebinding` | A の 1 回目は通る IP、2 回目から内向き | `Ok`、内向きの接続 0 件 | 接続の前に解決し直す・常に拒否 |
| `SiteNat64` | 設定した接頭辞の中の AAAA | `Denied`、接続 0 件 | NAT64 の接頭辞を無視 |
| `InternalIpv4Literal` | URL が内向きの IPv4 リテラル（引かれたら通る IP） | `Denied`、接続 0 件 | 検査を呼ばない・リテラルは検査を飛ばす・リテラルも名前として引く |
| `InternalIpv6Literal` | URL が内向きの IPv6 リテラル（同上） | `Denied`、接続 0 件 | 同上 |
| `SiteNat64Literal` | URL が設定した接頭辞の中の IPv6 リテラル（同上） | `Denied`、接続 0 件 | NAT64 の接頭辞を無視・リテラルは検査を飛ばす・リテラルも名前として引く |
| `UnscopedThenPlugin` | 絞らない口は内向き、続く Plugin の口は通る IP | 内向きの受け口の要求は 1 件のまま | 2 つの口でプールを共有・常に拒否 |
| `PluginThenUnscoped` | どちらも通る IP | 要求 2 件・接続 2 本 | 2 つの口でプールを共有・常に拒否 |

- 変異は `plugin_contract_tests.rs` の試験の中だけで、本物の部品を組み替えて作る。期待する違反の集合まで照合し、組み替えただけの実装は違反 0 件になる。
- IP の表記（`plugin_contract_tests.rs`。契約テストのケースではない）: 外向きの IPv4・IPv6 のリテラルは、DNS の問い合わせ 0 件で接続し、証明書の検証をその IP で行う
  （受け口の証明書は名前だけなので `Tls`）。IPv4 射影・互換の IPv6 は `check_plugin_resolution` が接頭辞で拒否する（埋め込みが外向きでも拒否）。
  10 進の 1 語・16 進・先頭 0・省略形（`10.1`）・末尾のドットの IPv4 表記、IPv6 でない角かっこ、zone ID は、問い合わせも接続もせずに `Denied`。
  変則の IPv4 表記を落とすのは、URL の解釈ではなく `rustls` の `ServerName` の検査である（版を上げて受けるようになれば、この試験が落ちうる）。
- 対照: 各口は自分の接続を使い回す（2 回の送信で接続 1 本・要求 2 件、問い合わせは A・AAAA 各 1 回）。使い回さないことは違反にしない。
- 使い回さない側（Plugin の口で 2 回送り、接続 2 本）: `Connection: close`・HTTP/1.0・長さの無い本文・応答と同じ書き込みの `close_notify`・
  本文の後の受け取り済みの余分な 1 バイト。
- 代理（`proxy_tests.rs`）: 代理の環境変数 6 個を代理役に向けた子プロセスで、契約テストと `TestOutboundClient` の 1 回を流し、代理役への接続は 0 件。
  対照の、環境の代理に従う実装は、代理役に `CONNECT peer.test:443` を送る。
- NAT64: RFC 6052 の長さ（32・40・48・56・64・96）ごとに接頭辞の端と外を確かめ、ほかの長さは構築の誤り。埋め込まれた IPv4 が外向きでも拒否し、同じ値を core の判定は通す。
- OS の名前解決で `localhost` を引いた結果は、`check_plugin_resolution` が拒否する（接続はしない）。

### 限界

- **検査を通る公開の IP へ直接接続する形と、OS の名前解決を通した成功の経路は未検証。** 経路表と模擬 DNS で置き換えた。
  issue の受け入れ条件 4 をこれで満たすと見るかは、利用者が判断する。
- NAT64: 接頭辞は網ごとに違い、本体は値を持たない。設定に無い接頭辞・誤った接頭辞・実際の NAT64 の網は確かめられない。接頭辞の発見の自動化は扱わない。
- 環境変数以外の代理の設定（macOS のシステム設定・PAC）は見えない。
- 変則の IPv4 表記は試験用クライアントの試験だけで、契約テストは見ない。URL を WHATWG の規則で解釈する実クライアントは、これらを IPv4 に直してから検査する必要がある。
- IP リテラルを一律に `Denied` にする実装も、契約テストに合格する（締める向き）。
- 試験用クライアントは 1 つのアドレスしか試さない。別アドレス・再試行での再検査は core の契約テスト（模型）の範囲のまま。
- 契約テストは受け口の側しか見ない。経路表と模擬 DNS に従わない実装の接触先は分からない。
  接続だけして要求を送らずに `Denied` を返す実装は、受け口の数え上げが遅れると見落としうる。
- `Rebinding` は、1 回の呼び出しで A を 2 回引いて両方を検査する実装を、拒否の結果（`Failed`）にする。
- 空き接続は (host, port) ごとに 1 本で、空き時間の上限は無い。
- 使い回す前の読み残しと `close_notify` の確かめは rustls が受け取り済みの分だけで、ソケットに未受信の余分なバイトがある接続は使い回しうる
  （次の応答の読み取りに混じる）。確かめた後に届く `close_notify` も同じで、次の呼び出しは `Unavailable` になる（再送しない）。
  未受信の分を送る受け口での試験は無い。
- 組込み先の実クライアントに流すには、DNS の宛先と接続先を差し替えられる必要がある。提供形への分け方は #5234（`TASK-718`）。

### 秘密値の取り出しの 2 行

`fn exchange`・`fn encode` の中身を直した（接続の持ち方・`Connection` の指定）。`scripts/secret-expose-list.txt` の行と件数は変えていない。
上の節の承認は対象のコミットに限るもので、この変更の後の中身の承認は記録していない。承認の欄は Claude が埋めない。

### AI による確認

書き手（Claude）が OWASP Top 10 の観点で自分で確かめた。独立した監査（`security-auditor`）は、この段の作業環境に委譲の手段が無く **未実施**。
安全の確定ではなく、人のレビューの代わりにならない（`CG-2`）。

### 実行した確認

2026-12-26、`main`（`86a7853e`）を基にした作業ツリーで実行した。

- `cargo clippy --locked -p fandhe-auth-minimal-host --all-targets -- -D warnings`（終了コード 0）
- `cargo test --locked -p fandhe-auth-minimal-host`（終了コード 0。通過 236・失敗 0・ignored 3。ignored は子プロセスの入口 3 つで、うち 2 つはこの段で足した）
- 外向き通信の単体の試験（`--lib outbound::`）と `--test outbound_plugin_contract` を 10 回繰り返し、失敗 0
- 代理の環境変数を設定した状態と未設定の状態の両方で、このパッケージの試験が通る
- `make lint`・`make build`・`make test`（通過 6587・失敗 0・ignored 318）・`make check`・`make secret-scan`・`make secret-expose`（終了コード 0）
- `git diff --exit-code origin/main -- Cargo.lock crates/core scripts .github`（差 0）
- この後、名前 2 つの変更とコメント・限界の追記をした。その後は `cargo fmt --check`・clippy・このパッケージの試験・`make lint`・`make check`・`make secret-scan`・`make secret-expose` を流し直し、`make build`・`make test` は流し直していない
- レビューの指摘の対応（使い回さない側の試験・受け取り済みの `close_notify` のある接続を使い回さない）の後、このパッケージの試験（通過 240・失敗 0・ignored 3）・
  clippy・`make lint`・`make build`・`make test`（通過 6591・失敗 0・ignored 318）・`make check`・`make secret-scan`・`make secret-expose` を流した（終了コード 0）。
  `fn exchange` の中身はここでも直した（取り出しの一覧の行は変えていない）。独立した監査は未実施のまま
- IP リテラルの扱いと dns の全長の試験の直しは、`main`（`fa90c0ff`）を取り込み中の作業ツリー（未コミット）で確かめた。
  `cargo test --locked -p fandhe-auth-minimal-host`・`make lint`・`make check`・`make secret-scan`（いずれも終了コード 0。試験は通過 259・失敗 0・ignored 3、`make secret-scan` は 0 件）。`make build`・`make test` は流していない
- 実装を一時的に変えた確かめ（戻した）: `resolve` のリテラルの分岐を外す・リテラルだけ NAT64 の検査を飛ばす・IPv6 の角かっこを受けない・DNS の全長の検査を外すと、対応する試験が落ちる

### 判定

判定者・日付・結果: （空。人が記入する）
