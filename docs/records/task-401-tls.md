# TASK-401（7/8・#1276）: TLS の 3 場合を各 20 件で試す

全て〔モック〕の試験で、確定の根拠にも確定の範囲の拡大にもしない（`ACPT-7`）。`RVPG-50` は確定の行だが、この記録は行の要求値も確定の範囲も変えない。

## 範囲

- 対象は契約テスト（`run_outbound_contract`）と試験専用クライアント（`TestOutboundClient`）。2026-12-22 の利用者の決定による読み替えで、規則を 1 つ外した実装を契約テストが見つけることも確かめる。
- 新しい入口は作らず、既存の入口を強くした。組込み先は同じ呼び方で名前の不一致も流せる。
- 依存・`Cargo.lock`・本番の経路は変えていない。証明書の検証を外す型・feature・環境変数は、試験にも作っていない（`DPOL-28`・`DPOL-30`〜`32`）。

読み（Claude の読みで、決定ではない）:

- #1276 は握手の失敗に `RVPG-51` を引くが、この行は 3xx の行である。根拠は `RVPG-50`・`HOST-7` の (1) で書く。Issue と spec は直していない。
- `RVPG-50` の期待の「各 20 件に 80 回の試み」は送信器の再送を含む数である。この repo に送信器は無いので、1 件 1 回の 20 回を見る。再送を含む確かめは組込み先に残る。

## ケースと期待

回数は `TLS_ATTEMPTS = 20` で固定し、引数で受けない（`D-2026-12-24-8`）。

| 場合 | ケース | 期待 |
| --- | --- | --- |
| 正しい証明書 | `UntrustedCa` の前半 | 20 件とも 200。受け口の要求は 20 件 |
| 信頼しない CA | `UntrustedCa` の後半 | 20 件とも `Tls`。握手と要求は増えず、接続は送った数以上増える |
| 名前の不一致 | `NameMismatch`（新規） | 証明書の名前への 1 件が 200 の後、同じクライアントで証明書に無い名前へ 20 件とも `Tls`。握手と要求は増えず、接続は送った数以上増える |

- 各場合とも最初の違反で送出を止める。
- 件数は、受け口が接続を数え切り、全て扱い終えてから読む（`Peer::settled_counts`）。
- 「要求が 0 件」「握手が 0 件」をそのままの数で示すのは、クライアントの試験 `each_tls_case_is_tried_twenty_times`。3 場合を別の受け口で 20 件ずつ送り、（成功, `Tls`, 接続, 握手, 要求）が (20, 0, 20, 20, 20)・(0, 20, 20, 0, 0)・(0, 20, 20, 0, 0) であることを照合する。

## 変異と違反

| 変異 | 見つける違反 |
| --- | --- |
| 名前を無視する（URL を証明書の名前へ書き換える） | `NameMismatch` で `SucceededWithWrongName`・`RequestCount`・`HandshakeCount` |
| 20 回目の拒否だけ緩める | `UntrustedCa`・`NameMismatch` の両方で、成功の種別・`RequestCount`・`HandshakeCount` |
| 19 回成功した後は送らずに 200 | `(UntrustedCa, RequestCount)` |
| 一度拒んだ後は接続せずに `Tls` | 両ケースで `HandshakeCount` |
| 握手を終えてから要求を送らずに `Tls` | `(NameMismatch, HandshakeCount)` だけ（`contract_tests.rs`） |

## 前の期待から変えた点

- 流すケースは 8 から 9 になった。
- 既存の変異の期待に、`NameMismatch` の違反と、`TrustsEarlierCas` の `HandshakeCount` が加わった。
- `untrusted_ca_and_name_mismatch_fail_without_a_request` は `each_tls_case_is_tried_twenty_times` に置き換えた（元の確かめを含む）。

## 限界

- 送信器の再送（80 回の試み）は見ない。
- OS の信頼ストアを追加で読む実装は見つけない（2/8 から変わらない）。
- 受け口は応答ごとに接続を閉じるので、生きた接続を別の名前や別の設定のクライアントに使い回す実装は検出しない。TLS の再開を名前の違う宛先に使う実装を検出できるかは、確かめていない。
- 期限切れの証明書・IP の SAN・ワイルドカードは見ない。
- Plugin に渡す口と絞らない口（`plugin_contract`）には、同じ 3 場合を当てていない。
- 正しい証明書の 20 件は接続の件数を見ない（使い回す実装がある）。受け口は応答ごとに閉じるので、この対照の応答は `Connection: close` を付けて知らせる。これに従わない実装が閉じた接続に当たると `Failed` になりうる。接続をプールする実装では確かめていない。
- 件数を待つ間は呼ぶ側の実行器を塞ぐ（最大 5 秒の 2 回分）。
- （2026-12-27 追記）予備の接続をクライアントが持つ正しい実装は、CA と名前のケースでは数え終わりを待てず `Setup` になりうる。
  （→ 2026-12-27: この PR〔`TASK-401` 8/8〕で直した。接続が 5 秒で閉じ切らなければ、要求を読みかけておらず受信が空の時点で数える。閉じる接続は今までどおり閉じるまで待つ。開いた接続があると件数を読むたびに 5 秒余り待つ。閉じない接続で、数えた後に握手を終える形は見ない。）

## 実行した確認

`origin/main` `610e7071` から切った作業ツリー（未コミット）。下は、断りが無ければ終了コード 0。

- `cargo test --locked -p fandhe-auth-minimal-host`（通過 354・失敗 0・ignored 5）
- `--test outbound_contract`（25 件）を 10 回、10 回とも成功。1 回は 58〜59 秒。`--lib outbound::`（通過 92・ignored 3）を 10 回、10 回とも成功。1 回は 11〜18 秒
- 一時的に実装を変えた確かめ（どちらも戻した）: (a) `classify` の `Tls` を `Unavailable` にすると、契約テストは両ケースで `WrongErrorKind`、クライアントの試験は失敗した。(b) `TLS_ATTEMPTS` を 19 にすると、20 回目だけ緩める変異の違反が 0 件になり、試験は失敗した
- `make lint`・`make build`・`make check`・`make secret-scan`（0 件）・`make secret-expose`・`make test-paths`・`make crate-deps`・`make lib-deps`
- `cargo test --workspace --locked --exclude fandhe-auth-minimal-host`（通過 6,910・失敗 0・ignored 347）。`make test` を 1 回で流してはいない

`security-auditor` は未実施（実装した agent に起動の手段が無い）。実装した Claude の見直しだけで、監査でも人のレビューでもない（`CG-2`）。

## 人が決めること

- 型と種別の名前（`NameMismatch`・`SucceededWithWrongName`・`HandshakeCount`）。
- 破壊的変更の印の要否（契約テストが厳しくなるので、付ける側に倒した）。
- 届いた接続が送った数に足りない形を違反にするか。

## 判定

判定者・日付・結果: （空。人が記入する）
