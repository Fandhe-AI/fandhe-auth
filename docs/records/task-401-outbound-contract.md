# TASK-401: 外向き通信の試験用クライアントと契約テストの記録

〔モック〕の結果で、`HOST-7`・`HOST-24`・`RVPG-48`〜`RVPG-51` を満たした根拠にも確定にもしない（`ACPT-7`・`CG-2`）。名前・置き場・範囲は案で、決めるのは人。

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
| `SilentBeforeHandshake` | 握手をせず黙る | `Timeout`。要求 0 件 |
| `SilentAfterRequest` | 要求を読んで黙る | `Timeout`。要求 1 件 |
| `Drip` | 本文を 250 ms ごとに 1 バイト返す | `Timeout` |

- 打ち切り時間の初期値は 2 秒（`T_http`。`RVPG-48`・`RVPG-49`）。ケースで使う 1 秒・5 秒・余裕 2 秒は試験の値で、許容幅ではない。
- 変異（打ち切り時間を無視・時間切れを成功・別の種別・解決しない・常に時間切れ・時間切れで自分から再送・状態コードの書き換え）は、それぞれ違反の種別まで照合する（`tests/outbound_contract.rs`）。
- クライアントに固有の試験（送る要求の形・送らずに拒む形・構築の拒否・信頼しない CA・名前の不一致・3xx・応答の形と上限）は `src/outbound/client_tests.rs`。

### 限界

- `poll` の中で塞ぎ続ける実装は、入口の見張りでは検出できない。
- 契約テストの `Success` は状態コードと要求の件数だけを見る。応答の本文は照合せず、本文を落とす実装も合格する。
- 契約テストが受け口の側で見るのは、読み終えた要求の件数だけ。接続の件数は見ず、`SilentBeforeHandshake` は接続したことを確かめない。CA の限定・3xx・`Content-Encoding` は、この段の契約テストのケースにない（#1271〜#1277 の範囲）。
- 応答の上限（ヘッダ 16 KiB・本文 64 KiB）は試験の固定値。IPv6 の URL と chunked の応答は受けない。
- Plugin 向けの許可リストと名前解決の検査（`HOST-8`）は持たない。
- 要求と応答のバッファは消去しない。
- `send` の future を一度 `poll` した後に捨てても、通信のスレッドは止まらない。期限まで動き続け、要求が送られうる。

### 残り

- `D-2026-12-22-7` の (5)(f)（`Content-Encoding` の確かめと応答しない受け口への送出の試験の置き場など）の答えは確かめていない。この段では決めていない。
- `scripts/secret-expose-list.txt` に足した 2 行は、人の承認が要る。
- セキュリティの監査役による監査は行っていない（未検証）。

### 実行した確認

2026-12-25 に、`main`（`d2fa54fd`）を取り込み済みの commit `fcb016cd` で実行した（いずれも終了コード 0）。この後の commit は本節の文書の更新だけである。

- `make fmt`・`make lint`・`make build`・`make test`（通過 6034・失敗 0）・`make check`・`make secret-scan`（0 件）
- `make lib-deps`（禁止の依存 0 件）。`core`・`secret`・`db-tests`・`client`・`plugin-oidc` の normal・build の依存木に `rustls` は 0 件
- `make audit-fetch`・`make audit-run`（`result: ok`）。`rsa`・`openssl`・`native-tls`・`reqwest` は依存木にない
- 契約テストと変異（`--test outbound_contract`）10 回と、クライアントに固有の試験 10 回で、失敗 0

追記（2026-12-25。`fcb016cd` の後に足した試験）: `client_tests.rs` に、応答の本文とヘッダの（名前, 値）の一覧を丸ごと照合する試験を 2 件足した（`Content-Length` がある形と、接続の終わりまで読む形）。
`wire.rs` を一時的に変えた 3 つの変異（一覧の値の trim を外す・ヘッダを 1 つ落とす・本文を逆順にする）で 2 件とも照合で失敗し、戻した後の `cargo test -p fandhe-auth-minimal-host --locked`・`cargo fmt --check`・同 crate の clippy（`-D warnings`）・`make check` は終了コード 0。

### 判定

判定者・日付・結果: （空。人が記入する）
