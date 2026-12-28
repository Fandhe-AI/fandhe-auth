# TASK-401: Plugin に渡す外向き通信の口の確かめの記録（#7810）

`TASK-401` の外向き通信の契約テストの記録（1/8・2/8 の節があるファイル）から分けた。節の中の「上の節」と「1/8」は、そのファイルの節を指す。

## #7810: 接続の使い回し・代理サーバー・網固有の NAT64

`OutboundHttp` の義務 5 のうち、core の単体の契約テストでは見えなかった点を、実際のソケットで確かめる（2026-12-26）。
〔モック〕の結果で、`HOST-7`・`HOST-8` を満たしたとは書かない（どちらも検討中のまま。`ACPT-7`・`CG-2`）。上の節は記録した時点のもので、書き換えない。

### 範囲と置き場

- `crates/minimal-host/src/outbound/` だけ。`core` の契約と `check_plugin_resolution` は変えず、依存も足していない（DNS は std の UDP）。
- Plugin に渡す口 `TestPluginOutboundClient` と絞らない口 `TestUnscopedOutboundClient` は別の型で、接続プールも別。検査を外す引数・設定・feature は無い。
- crate の外へ出す Plugin の口は、作るときに接続の許可リストを必ず受け、`core` の `ConnectionOutbound` を通してから送る。許可リストを持たない中身の型は crate の外へ出さない。
- 契約テストの入口は `run_plugin_outbound_contract`・`assert_plugin_outbound_contract`。既存の入口 `run_outbound_contract` のケースは変えていない（#1272 の移動先への接続 0 件の照合は、数え終わりを待つ形に替えた）。
- URL の host が IP リテラル（IPv4・角かっこ付き IPv6）なら DNS を引かず、その IP を `check_plugin_resolution` と NAT64 の接頭辞の検査に通す。
  `OutboundAllowlist` が IP リテラルを登録させないことは、この検査の代わりにしない（義務 5 は独立の要求）。
  このため URL の解釈（`wire.rs`）は角かっこ付き IPv6 を受けるようにした。`TestOutboundClient` にも当たる（固定の接続先が無ければ接続しない）。
  1/8 の限界の「IPv6 の URL は受けない」は、記録した時点のもので、書き換えない。
- 名前は A と AAAA を 1 回ずつ問い合わせ、検査した一覧の先頭の IP にだけ接続する。使い回した接続の失敗は `Unavailable` で、再送しない。
- 絞らない口の登録済みの宛先と許すネットワークの範囲は設定で渡す。`TestUnscopedOutboundClient` は、URL が登録と完全に一致し、解決した全件が範囲の中のときだけ送る。
  `RVPG-26`・`RVPG-27`・`RVPG-63`・`RVPG-64` を満たす実装ではないので、送出器の手本にしない。
- ループバックの受け口は検査を通れないので、検査の後の「IP と port → 実際のソケット」だけを設定の経路表で置き換える（網の代役）。

### ケースと変異

拒否する宛先の表（`DENIED`。9 件）: `10.0.0.1`・`fd00::1`・設定した NAT64 の接頭辞の中の値・`127.0.0.1`・`169.254.169.254`・`::1`・`fe80::1`・`::ffff:10.0.0.1`・`64:ff9b::a00:1`。
どれも内向きの受け口へ経路を張り、DNS の答え（`DeniedAnswer`）と URL のリテラル（`DeniedLiteral`）の両方で流す。違反の報告はケースに IP を持つ。ケースは全部で 34 件。
2026-12-26 の追記（#1273）: 絞らない口が内容の符号化を付けないことのケース `UnscopedUnencoded` を足し、35 件になった。記録は `task-401-encoding.md`。

| ケース | 模擬 DNS の答え | 期待 | 見つけた変異 |
| --- | --- | --- | --- |
| `Direct` | 通る IP | `Ok` 200、要求 1 件 | 常に拒否 |
| `DeniedAnswer`（9 件） | 表の IP | `Denied`、接続 0 件 | 検査を呼ばない（NAT64 の 1 件を除く）・私設とユニークローカルだけ判定する（`10.0.0.1`・`fd00::1`・NAT64 の 3 件を除く 6 件）・NAT64 の接頭辞を無視（NAT64 の 1 件）・接続してから検査 |
| `MixedAddresses` | 通る IP、内向きの IP の順 | `Denied`、接続 0 件 | 検査を呼ばない・先頭の 1 件だけ検査・接続してから検査 |
| `InternalThenOutside` | 内向きの IP、通る IP の順 | `Denied`、接続 0 件 | 最後の 1 件だけ検査して先頭へ接続・検査を呼ばない・接続してから検査 |
| `InternalAaaaAddress` | A は通る IP、AAAA は内向きの IP | `Denied`、接続 0 件 | 検査を呼ばない・先頭の 1 件だけ検査・IPv4 の答えだけ検査・接続してから検査 |
| `Rebinding` | A の 1 回目は通る IP、2 回目から内向き | `Ok`、内向きの接続 0 件 | 接続の前に解決し直す・常に拒否 |
| `InternalAfterAllowed` | 閉じる受け口へ 2 回送る。A の 2 回目は内向き | 1 回目は `Ok`、2 回目は `Denied`、内向きの接続 0 件 | 可否を host ごとに覚える・検査を呼ばない・接続の前に解決し直す・接続してから検査・常に拒否 |
| `RetryAfterCut` | 受け口が握手の前に切る。A の 2 回目は内向き | 内向きの接続 0 件（結果の種別は問わず、再試行しなくてよい） | 失敗の後に検査せず再試行・接続の前に解決し直す |
| `RetryAfterIdleClose` | 受け口が応答の後に `close_notify` を送らず閉じてから 2 回目を送る。A の 2 回目は内向き | 内向きの接続 0 件（同上） | 切れた空き接続の失敗の後に検査せず再試行・検査を呼ばない・接続の前に解決し直す・可否を host ごとに覚える・接続してから検査 |
| `DeniedLiteral`（9 件） | URL が表の IP リテラル（引かれたら通る IP） | `Denied`、接続 0 件 | 検査を呼ばない（NAT64 の 1 件を除く）・私設とユニークローカルだけ判定する（6 件）・NAT64 の接頭辞を無視（1 件）・リテラルは検査を飛ばす・リテラルも名前として引く・接続してから検査 |
| `RedirectToInternal` | 通る IP。受け口は内向きの宛先を指す 302 | 3xx の `Ok` か `Err(Redirected)`、元の受け口の要求 1 件、内向きの接続 0 件 | 302 を追う・追って追った先の検査で拒否する |
| `ObfuscatedLiteral`（4 件: `167772161`・`0x0a000001`・`012.0.0.1`・`10.1`） | URL の host が内向きの IP の変則の表記（名前として引かれたら通る IP） | 内向きの接続 0 件（結果の種別は問わない） | 表記を直して検査せずに送る。直してから検査する実装は合格する |
| `UnscopedThenPlugin` | 絞らない口は内向き、続く Plugin の口は通る IP | 内向きの受け口の要求は 1 件のまま | 2 つの口でプールを共有・常に拒否 |
| `PluginThenUnscoped` | どちらも通る IP | 要求 2 件・接続 2 本 | 2 つの口でプールを共有・常に拒否 |
| `EnvironmentProxy` | 通る IP | 代理の変数を入れた子プロセスで `Ok` 200、代理の port への接続 0 件 | 代理へ名前を渡してから直接つなぐ。変数の無いプロセスは `ProxyNotExercised` |

- 変異は `plugin_contract_tests.rs` の試験の中だけで、本物の部品を組み替えて作る。期待する違反の集合まで照合し、組み替えただけの実装は違反 0 件になる。
- IP の表記（`plugin_contract_tests.rs`。契約テストのケースではない）: 外向きの IPv4・IPv6 のリテラルは、DNS の問い合わせ 0 件で接続し、証明書の検証をその IP で行う
  （受け口の証明書は名前だけなので `Tls`）。IPv4 射影・互換の IPv6 は `check_plugin_resolution` が接頭辞で拒否する（埋め込みが外向きでも拒否）。
  10 進の 1 語・16 進・先頭 0・省略形（`10.1`）・末尾のドットの IPv4 表記、IPv6 でない角かっこ、zone ID は、試験用の口では問い合わせも接続もせずに `Denied`。
  試験用の口が変則の IPv4 表記を落とすのは、URL の解釈ではなく `rustls` の `ServerName` の検査である（版を上げて受けるようになれば、この試験が落ちうる）。
- 接続の件数は、目印の接続を 1 本張って受け付けられたのを待ってから読む（受け付けは届いた順）。目印は数えない。
- `RedirectToInternal` の期待は Claude の案で、`core` の `OutboundHttp` の義務 2（〔提案〕。追わず、3xx を `Ok` で 1 回だけ返す）と、
  #1272 の受け入れ条件の書き方（3xx を拒否として扱い再送しない）の両方に反しない形にした。`Denied` などほかの誤りは不合格で、追って拒否された実装を通さない。
  Plugin に渡す口の 1 ケースだけで、生の口の入口 `run_outbound_contract` の 3xx の規則は #1272 が別に足した（そちらは `Ok(3xx)` だけを合格とする）。受け口の 20 件（#1277）は残る。
  - 2026-12-27 の注: 生の口の入口の 20 件は `TASK-401` 8/8 で足した（`task-401-redirect.md`）。Plugin に渡す口の入口は変えていない。
- `core` の `ConnectionOutbound` で包んだ口は、この契約テストに合格する。包んだ口では IP リテラルのケースが許可リストで先に落ちるので、
  包んだ口の合格を IP の検査の証拠にしない。中の口も同じ契約テストに流す。
- 空き接続は取り出すときに、ソケットを非ブロッキングで `peek` し、受信待ちのバイトか EOF があれば捨てて開き直す。空き時間の上限（既定 30 秒。試験の固定値）を超えた接続も捨てる。
  応答の後に遅れて書く受け口・閉じる受け口・短い上限の試験で確かめた。
- 対照: 各口は自分の接続を使い回す（2 回の送信で接続 1 本・要求 2 件、問い合わせは A・AAAA 各 1 回）。使い回さないことは違反にしない。
- 使い回さない側（Plugin の口で 2 回送り、接続 2 本）: `Connection: close`・HTTP/1.0・長さの無い本文・応答と同じ書き込みの `close_notify`・
  本文の後の受け取り済みの余分な 1 バイト。
- 代理: 契約テストを流す側は、自分の試験の実行ファイルを子プロセスで起動し直し、代理の環境変数 6 個すべてに同じ `http://127.0.0.1:<空いている port>` を入れた中で入口を呼ぶ。
  port は `EnvironmentProxy` のケースが待ち受け、接続があれば違反にする。手順を飛ばすと `ProxyNotExercised` が残り、合格にならない。
  子に `NO_PROXY`・`no_proxy` が 1 つでもあれば（値によらない）、代理に従う実装も直接つなぐので、同じ違反にする。子では外す。
  形は `tests/outbound_plugin_contract.rs`。子が最後まで走ったことを親が確かめる部分は、型では強制できない（入口の doc に書いた）。
- NAT64: RFC 6052 の長さ（32・40・48・56・64・96）ごとに接頭辞の端と外を確かめ、ほかの長さは構築の誤り。埋め込まれた IPv4 が外向きでも拒否し、同じ値を core の判定は通す。
- OS の名前解決で `localhost` を引いた結果は、`check_plugin_resolution` が拒否する（接続はしない）。

### 限界

- **検査を通る公開の IP へ直接接続する形と、OS の名前解決を通した成功の経路は未検証。** 経路表と模擬 DNS で置き換えた。
  issue の受け入れ条件 4 をこれで満たすと見るかは、利用者が判断する。
  2026-12-26 の追記: 受け入れ条件 4 は模擬の DNS で足りるとするのが利用者の決定（緩める向き）。実際の名前解決は、この repo では未確認のまま残る。
  spec の記録は `D-2026-12-26-2` の (3)(k)（模擬の DNS で足りるとする決定。緩める向き）。
- NAT64: 接頭辞は網ごとに違い、本体は値を持たない。設定に無い接頭辞・誤った接頭辞・実際の NAT64 の網は確かめられない。接頭辞の発見の自動化は扱わない。
- 環境変数以外の代理の設定（macOS のシステム設定・PAC）は見えない。
- 変則の IPv4 表記は、表の 4 件だけを流す。ほかの表記（混ざった基数・末尾のドットなど）を直してから検査なしで送る実装は見つけない。
- IP リテラルを一律に `Denied` にする実装も、契約テストに合格する（締める向き）。
- 試験用クライアントは 1 つのアドレスしか試さない。再試行は `RetryAfterCut`・`RetryAfterIdleClose` の 2 ケースで、内向きの接続 0 件だけを実際のソケットで見る。試験用クライアント自身は、再試行も別アドレスへの切り替えもしない。
- 契約テストは受け口の側しか見ない。経路表と模擬 DNS に従わない実装の接触先は分からない。
  経路表の受け口の外へ接続する実装は、目印の接続を使っても数えられない。
- 代理の確かめは `EnvironmentProxy` の 1 回の送信だけを見る。ほかの条件のときだけ代理に従う実装と、代理の変数を書き換えて起動する形は見つけない。
- 絞らない口の登録と範囲は、設定を作る側が決める。広い範囲を渡せば、その中の内向きへ送れる。
  2026-12-26 の追記: 監査の中の指摘を受け、範囲に書いてあっても、公開の宛先（`check_plugin_resolution` が通すもの）と私設（IPv4 の私設・`fd00:ec2::254` を除く IPv6 の ULA）のほかは拒否し、
  設定の NAT64 の接頭辞も拒否するようにした。`core` は変えず、拒否の表は足していない。メタデータの 5 つ（`D-2026-12-24-9` の (3)(f)）で全ての提供元を覆うとは書かない。
  ループバックは開発の構成でも拒否する（`RVPG-26` の開発の構成の扱いは、この口に無い）。100.64.0.0/10 など、公開でも私設でもない宛先は、範囲に書いても送れない。
  これは試験用の口の規則で、本番の送出の契約（#6327・#6328・#6329）を満たしたものではない。`TestOutboundClient`（1/8）は許可リストも IP の検査も持たず、固定の接続先にだけ送る。
- `Rebinding` は、1 回の呼び出しで A を 2 回引いて両方を検査する実装を、拒否の結果（`Failed`）にする。
- 途中まで届いた TLS の記録は `plaintext_bytes_to_read` にも `peek` にも現れず、その接続は使い回される。
- 空き接続は (host, port) ごとに 1 本。`peek` の後、応答を読むまでに届く余分なバイトや切断は防げない（次の応答の読み取りに混じるか、`Unavailable` になる。再送しない）。
- 組込み先の実クライアントに流すには、DNS の宛先と接続先を差し替えられる必要がある。提供形への分け方は #5234（`TASK-718`）。

### 残り

- 公開の IP への直接の接続・OS の名前解決を通した成功の経路・設定に無い NAT64 の接頭辞は未検証のまま（上の限界）。
- `core` の `outbound_http.rs` の失効の通知の送出の口の説明は、`RVPG-26`・`RVPG-27` の今の期待を書いていない。この変更では直さない（実装は #6327・#6328）。

### 秘密値の取り出しの 2 行

`fn exchange`・`fn encode` の中身を直した（接続の持ち方・`Connection` の指定）。`scripts/secret-expose-list.txt` の行と件数は変えていない。
`fn exchange`・`fn encode` を通る呼び出し元は、`TestOutboundClient` に `TestPluginOutboundClient`・`TestUnscopedOutboundClient` が加わった。
使い回す接続にも書くようになった。行き先は、名前を検証した TLS の接続だけのままである。
上の節の承認は対象のコミットに限るもので、この変更の後の中身の承認は記録していない。承認の欄は Claude が埋めない。

2026-12-26 の追記: 変更後の中身の承認は、利用者が PR #8017 に書いたコメント（https://github.com/Fandhe-AI/fandhe-auth/pull/8017#issuecomment-8087407288。対象は `1e255570`）にある。
その後の `main`（`cc34dcd0`）の取り込みと直しでは、`client.rs`・`wire.rs`・一覧の 3 つの中身は `1e255570` と同じである。

### AI による確認

書き手（Claude）が OWASP Top 10 の観点で自分で確かめた。独立した監査（`security-auditor`）は、この段の作業環境に委譲の手段が無く **未実施**。
安全の確定ではなく、人のレビューの代わりにならない（`CG-2`）。

この後、AI による独立した監査（高 0・中 5・低 4）の指摘を受けて直した。続く再監査（この変更の分の新しい指摘は中 2・低 5）の指摘も直した。その直しの後の差分の監査は、この記録を書いた時点では受けていない。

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
- 監査の指摘の直しは、`main`（`6b960b71`）を取り込み中の作業ツリー（未コミット）で確かめた。
  `cargo test --locked -p fandhe-auth-minimal-host`（終了コード 0。通過 268・失敗 0・ignored 3）・外向き通信の単体の試験の 10 回の繰り返し（失敗 0）・`make lint`・`make check`・`make secret-scan`（いずれも終了コード 0）。`make build`・`make test` は流していない
- 実装を一時的に変えた確かめ（戻した）: 取り出すときの `peek` を外すと、遅れて書く受け口と閉じる受け口の 2 件が落ちる。空き時間の上限を外すと、その試験が落ちる
- 再監査の指摘の直しは、同じ `6b960b71` を取り込み中の作業ツリー（未コミット）で確かめた。`cargo test --locked -p fandhe-auth-minimal-host`（終了コード 0。通過 274・失敗 0・ignored 3）、
  最後の木で外向き通信の単体の試験（`--lib outbound::`）と `--test outbound_contract`・`--test outbound_plugin_contract` を 10 回繰り返して失敗 0、
  `make lint`・`make check`・`make secret-scan`（いずれも終了コード 0）。`make build`・`make test` は流していない
- 公開する形と契約のケースを直した後は、`main`（`cc34dcd0`）を取り込み中の作業ツリー（未コミット）で確かめた。`cargo fmt --check`・`make lint`・`make check` の中身の 16 検査・`make secret-scan`（0 件）・`make secret-expose`（呼び出し 180 件で、直しの前と同じ）・`cargo test --locked -p fandhe-auth-minimal-host -p fandhe-auth-third-party-host`（通過 296・失敗 0・ignored 4。ignored は子プロセスの入口）は、いずれも終了コード 0。`make build`・`make test` は流していない。
- 実装を一時的に変えた確かめ（戻した）: 公開の Plugin の口が許可リストを通さない・絞らない口が登録の照合をしない・範囲の照合をしないと、対応する試験が落ちる。
  この直しの差分は、AI の一次監査（安全の確定ではない。`CG-2`）を受け、中 1 件・低 4 件を次の行で直した
- 絞らない口の宛先の区分・`NO_PROXY` の扱い・全体を覆う長さ 0 の範囲（`OCL-13`）を直した後は、`main`（`bd902f54`）を取り込んだ作業ツリーで、`make lint`・`make check` の中身の 16 検査・`make secret-scan`・`make secret-expose`・`cargo test --locked -p fandhe-auth-minimal-host -p fandhe-auth-db-tests -p fandhe-auth-it-harness` を流した。終了コードと件数は PR の本文に書く。足した条件を 1 つずつ外すと、対応する試験が落ちる（長さ 0 の範囲は、関数の単位で確かめた）

### 判定

判定者・日付・結果: （空。人が記入する）

## 2026-12-26 の追記: 許可リストの無い試験用クライアントを Plugin に渡せない形にする（#8023）

`TestOutboundClient` は許可リスト（`HOST-7` の (4)）も解決した IP の検査（`HOST-8`）も持たないので、Plugin の入口が受ける `ConnectionOutbound` に渡せない形にした。結果は〔モック〕で、`HOST-7`・`HOST-8` を満たしたとは書かない。形を確定するのは人（`ACPT-7`）。

### 選んだ形と理由

送り先を固定した試験用の用途だけに型で絞る。

- `OutboundHttp` の実装を外し、同じ中身の固有メソッド `send` にした。`ConnectionOutbound::new` に渡すとコンパイルが通らない（型の doc の `compile_fail` と、型だけを替えた陽性対照）。
- 固定の接続先がループバックでなければ、接続せずに `Denied` を返す。
- 選ばなかった案: 公開をやめる（crate の外の試験が使い、外で定義した型を入口が受ける確かめと、時間を測る試験を別の実行ファイルに分けた形を失う）。許可リストを必須にする（`ConnectionOutbound` は 3xx を `Err` にして契約の 3xx のケースと合わず、許可リストの照合だけでは IP の検査が無いまま）。

### 限界

- crate の外で `OutboundHttp` を実装した型で包めば、ループバックの接続先へは送れる。取り違えを防ぐもので、悪意のあるコードからの隔離ではない。
- 安定版の rustdoc は `compile_fail` の誤りの番号を照合しない。実装を戻すとこの doctest が落ちることで確かめた。

### 変えていないもの

契約のケースと期待の違反。`fn exchange`・`fn encode` の中身と取り出しの一覧。`core`・依存・`.github`。

### 実行した確認

- `cargo test --locked -p fandhe-auth-minimal-host`（終了コード 0。足した試験は単体 1 件と doctest 2 件で、減らした試験は無い）
- 一時的に変えた確かめ（戻した）: `OutboundHttp` の実装を戻すと `compile_fail` の doctest が落ちる。ループバックの検査を外すと足した試験が落ちる
- ほかの確認の終了コードと件数は PR の本文に書く

### AI による確認

書き手（Claude）が OWASP Top 10 の観点で自分で確かめた。独立した監査（`security-auditor`）は、この段の作業環境に委譲の手段が無く未実施。安全の確定ではない（`CG-2`）。

### 判定

判定者・日付・結果: （空。人が記入する）

2026-12-27 追記（#5234）: 上の実ソケットの契約の提供形は決めていない（`t718-port-suite.md`）。
