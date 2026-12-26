# TASK-401 4/8（#1273）: 外向きの要求に内容の符号化を付けないことの確かめの記録

`TASK-401` の外向き通信の契約テストの記録（1/8〜3/8 の節があるファイル）から分けた。「1/8」「3/8」は、そのファイルの節を指す。
〔モック〕の結果で、`RVPG-16` を満たした根拠にも確定にもしない（検討中のまま。`ACPT-7`・`CG-2`）。名前・範囲は案で、決めるのは人。

## 範囲

- 実装を 1 つ受ける入口 `run_outbound_contract` に、ケース `Unencoded` と違反の種別 `ContentEncodingAdded`・`BodyChanged` を足した。
- 2 つの口の組を受ける入口 `run_plugin_outbound_contract` に、ケース `UnscopedUnencoded` と同じ名前の違反の種別を足した。当てるのは絞らない口だけである。
  `RVPG-16` は失効の通知の行で、通知を送る役は絞らない口が持つ。この口は登録済みの宛先にだけ送り、ループバックを拒むので、`run_outbound_contract` には流せない。
- Plugin に渡す口には当てていない。この口が送るのは通知ではなく、`RVPG-16` の対象の外と読んだ（Claude の読み。広げるかは人が決める）。
- 受け口（`peer.rs`）は、符号化のヘッダが付いた要求の件数と、期待と違う本文の件数を数える（値と本文は残さない）。使い回した接続の 2 件目以降の要求も同じ関数で数える。
- `core` は `OutboundHttp` の doc だけを変えた（コードは変えていない）。失効の通知の送出に使う口だけの義務として、利用者が決めた `D-2026-10-23-6`（`RVPG-16` の期待。ステータスは検討中）をなぞって書いた。Plugin に渡す口には広げていない。
- 試験専用クライアント（`client.rs`・`wire.rs`・`plugin.rs`）、依存、`Cargo.lock`、`scripts/secret-expose-list.txt` は変えていない。根拠は `RVPG-16`・`D-2026-10-23-6`、置き場は `D-2026-12-25-1` の (3)(h)。

## ケースと期待

| ケース | 送り方 | 期待 |
| --- | --- | --- |
| `Unencoded` | 本文を持つ `POST` を、小さい本文と 48 KiB の本文で 1 回ずつ | 200。要求は各 1 件。`Content-Encoding` は 0 件。本文は渡したバイト列と一致 |
| `UnscopedUnencoded` | 絞らない口で、同じ 2 つの大きさの本文を 2 回ずつ。受け口は接続を閉じない | 200。要求は各 2 件。ほかは同じ |

- 本文の大きさは試験の値で、中身はダミー。`.`・`-`・`%2E`・`+`・改行（CRLF と LF）・非 ASCII を、どちらの大きさの本文にも混ぜる。`Content-Encoding` は、値が `identity` や空でも数える。
- 変異と違反の対応（足したケースだけで違反が出る。送らない変異だけは、本文を持つ `POST` を流す `Redirect` でも `WrongStatus`・`RequestCount` が出る）:
  - `Content-Encoding: gzip` か `identity` を足し、本文は変えない → `ContentEncodingAdded`
  - 本文だけを別の文字列に置き換える → `BodyChanged`。`Unencoded` では、`%2E` を `.` に直すだけの形も流す
  - ヘッダを足して本文も置き換える → 両方。全ての要求と、1 KiB 以上の本文だけの 2 つ。`UnscopedUnencoded` では、2 回目の要求だけの形も流す
  - 本文を持つ要求を送らずに 200 を返す → `Unencoded` は `RequestCount`、`UnscopedUnencoded` は `Failed`
- 本文は UTF-8 の型なので、変異は実際の圧縮でなく別の文字列への置き換えである。
- 前の期待から変えた点: `run_outbound_contract` のケースの数は 7 から 8（解決しない変異の未解決の件数も同じ）、`run_plugin_outbound_contract` は 34 から 35。
  常に時間切れの変異に `(Unencoded, Failed)` の照合を足し、状態コードを書き換える変異の期待の違反に `Unencoded` を足した。ほかの変異の期待は変えていない。

## 限界

- 「全件」は上の 2 ケースの 6 件である。件数を増やした送出は #1274 で、受け口の件数はそこで使える。
- 送る本文は、`RVPG-16` の前提の最大の構成（N_max 個の組）の大きさには届かない。その大きさでの測定は `TASK-384`。
- 受け口は HTTP/1.1 だけを話す。HTTP/2 以降で送るときの形は確かめていない。
- 受け口は `Transfer-Encoding: chunked` の本文を復号して照合する（受け口の単体の試験。chunked で送るクライアントを契約テストに流す試験は無い）。`chunked` 以外の値を含む要求は `BodyChanged` になる。
- chunked でない本文は `Content-Length` の分（無ければ 0）だけを照合し、渡した本文と違えば `BodyChanged` になる。
- 本文の終わりの後の余りは、chunked も含めて、本文を読み終えた時点で届いていた分だけを `BodyChanged` に数える。後から届く分は、この件数では見ない。
- 48 KiB より大きい本文だけを符号化する実装と、3 回目以降の要求から符号化する実装は見つけない。応答を見て次の要求から符号化する実装を見るのは `UnscopedUnencoded` だけである。
- 送信器が送った要求の全件での確かめは #2398（`TASK-384` の 3/4）で追う。組込み先の実クライアントでの確認は組込み先の担当。

## 人が決めること

- 呼び出し側が `Content-Encoding` を指定した要求を、クライアントが拒むべきか（今の試験専用クライアントはそのまま送る）。遅くとも #2398 の着手の前に伺う（同 issue の受け入れ条件に足した）。
- Plugin に渡す口にも同じケースを当てるか。

`core` の `OutboundHttp` の doc に義務として書く点は、利用者が決めた `D-2026-10-23-6` をなぞるだけなので、この一覧から外した（外したのは Claude の判断。異議があれば戻す）。破壊的変更の印を付けたのも、義務だけを足した前例にならった Claude の案で、要否は人の確認待ち。送信器の全件の確かめの追跡先は #2398（`TASK-384` の 3/4）。

## 実行した確認

2026-12-26 に、`main`（`d8542c1a`）を取り込み中の作業ツリー（未コミット）で実行した。着手は 07:04（UTC）。

監査の指摘を直した後の結果:

- `cargo test --locked -p fandhe-auth-minimal-host`（終了コード 0。通過 307・失敗 0・ignored 5。ignored は子プロセスの入口）
- `cargo test --locked -p fandhe-auth-core --doc outbound_http`（終了コード 0。通過 11・失敗 0）
- `--lib outbound::`（82 件）と、`--test outbound_contract`（22 件）・`--test outbound_plugin_contract`（2 件）を 5 回繰り返し、5 回とも終了コード 0
- `cargo fmt --check`・`cargo clippy -p fandhe-auth-minimal-host -p fandhe-auth-core --all-targets --locked -- -D warnings`（いずれも終了コード 0）
- 実装を一時的に変えた確かめ（戻した後、`client.rs`・`wire.rs`・`plugin.rs`・`scripts/` に `main` との差が無いことを確認した）:
  - `wire.rs` で `Content-Encoding: gzip` を必ず足す → `Unencoded` と `UnscopedUnencoded` の `ContentEncodingAdded`
  - `wire.rs` で本文を `Content-Length` の計算の前に短い文字列へ置き換える → 同じ 2 ケースの `BodyChanged`
  - 要求の件数の照合を外す → 入口ごとに、送らずに 200 を返す変異の試験が落ちる
  - 送る本文を `a` の並びだけに戻す → `%2E` を直す変異を見逃し、その試験と、本文の文字の試験が落ちる

指摘を直す前の結果（直した後には流していない）:

- `make secret-expose`・`make test-paths`・`make secret-scan`（いずれも終了コード 0）
- 受け口で、chunked の余りを数えない／使い回した接続の 2 件目以降を照合しない → `--lib outbound::` で、対応する試験が 1 件ずつ落ちる

workspace 全体の `make lint`・`make build`・`make test`・`make check` は、この節を書いた時点では流していない。

## AI による一次監査と、その後の直し

2026-12-26 に、`main` を取り込んだ後の差分へ AI による一次監査を行った。この変更の分は高 0・中 0・低 5、以前からの分は中 1。安全の確定ではなく、人のレビューの代わりにならない（`CG-2`・`ACPT-7`）。直したのは次のとおり。

- 中（以前からの分）: `core` の `OutboundHttp` の doc に、失効の通知の送出に使う口の義務を書いた。
- 低: 送る本文に、変換で変わりやすい文字を混ぜた。
- 低: 最大の構成の大きさに届かないことを限界に書いた。
- 低: 送らずに 200 を返す変異と、絞らない口で大きい本文だけを符号化する変異を足した。
- 低: 受け口が HTTP/1.1 だけであることを限界に書き、`Content-Encoding` の行が複数ある形・折り返した形の試験を足した。
- 低: この記録の監査の文を直した。

直した後の差分も監査した（2 回目）。この変更の分は高 0・中 0・低 2、以前からの分は低 1。低は、変更記録の項の追加、この記録の決定の書き方、上の「人が決めること」の 1 つ目の伺う時期で、直した。

## 判定

判定者・日付・結果: （空。人が記入する）
