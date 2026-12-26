# TASK-401 5/8（#1274）: 応答しない受け口への送出の試験の記録

`TASK-401` の外向き通信の契約テストの記録（1/8〜3/8 の節があるファイル）から分けた。
〔モック〕の結果で、`HOST-7`・`RVPG-48`・`RVPG-16` を満たした根拠にも確定にもしない（`ACPT-7`・`CG-2`）。名前・範囲は案で、決めるのは人。
時間は試験専用クライアントの値で、本番の実測ではない。

## 範囲

- 入口 `run_stalled_peer_contract`・`assert_stalled_peer_contract`（`crates/minimal-host/src/outbound/stalled_contract.rs`）を足した。組込み先は同じ入口を自分の実クライアントに流せる。置き場は `D-2026-12-25-1` の (3)(h)。
- 既存の `run_outbound_contract` のケースには足していない（既存の変異の試験が全ケースを流すため、約 50 秒のケースを分けた）。
- 試験は `crates/minimal-host/tests/outbound_stalled_contract.rs`。試験専用クライアント、依存、`Cargo.lock`、`scripts/secret-expose-list.txt`、`.github/workflows/` は変えていない。

## 読み（Plan と実装の Claude の読みで、決定ではない）

- `RVPG-48` は移管済みの行なので、契約の根拠は `HOST-7` の (3)、値の出典は PoC-10 手順 11 (a) と PoC-7 の固定値とした。
- 打ち切りの許容の 250 ms と `T_send` の 1 秒は PoC の固定値で、spec は要件の値としていない。試験の値として使う〔提案〕。早すぎる側の許容は PoC に無く、上側と対称に置いた。
- この repo に送信器・outbox・commit は無いので、正常な受け口の「遅れ」は、失効の予定時刻から応答が返るまでとした。握手と応答の分だけ、`t_send − t_commit` より厳しい側になる。

## 流し方と値

| 項目 | 値 |
| --- | --- |
| ラウンドと失効の件数 | 20 回 × 50 件。失効 1 件ごとに、応答しない宛先、正常な宛先の順で 1 回ずつ送る |
| 打ち切り時間と許容 | 2 秒（`INITIAL_TIME_LIMIT`）の前後 250 ms |
| 正常な宛先の遅れの上限 | 1 秒 |
| 失効の間隔 | 8 ms（50 件で 0〜392 ms。乱数は使わない） |
| 解決しないとするまで | 最後の打ち切りの後 2 秒 |

応答しない受け口は、要求を読み切ってから黙る。ラウンドごとに CA・受け口 2 つ・クライアント 1 つを作り直し、ラウンド内の 100 件を同じクライアントに通す。
同じ送出で、要求の件数（受け口ごとに 50）、`Content-Encoding` の 0 件、本文の一致も数える（`RVPG-16`。`task-401-encoding.md` の「限界」が #1274 に送った分）。

## 変異と違反の対応

| 変異 | 違反 |
| --- | --- |
| 打ち切り時間を 30 秒 | `NotResolved` |
| 打ち切り時間を 1 秒延ばす | `CutOffLate` |
| 打ち切り時間を半分 | `CutOffEarly` |
| `Timeout` を 200 の `Ok` に／`Unavailable` に | `SucceededInsteadOfTimeout`／`WrongErrorKind` |
| 応答しない宛先への送出が残る間、正常な宛先を待たせる | `HealthyDelayed` |
| 全ての送出を 1 件ずつにする | `HealthyDelayed` を含む（ほかの違反は順番で変わるので照合しない） |
| 時間を半分にして `Timeout` の後に 1 回送り直す | `RequestCount` |
| `Content-Encoding` を足す／本文を置き換える | `ContentEncodingAdded`／`BodyChanged` |
| 応答しない宛先への通算 100 件目だけ 1 秒延ばす | `CutOffLate`（2 ラウンド目で終える） |

## 測った値

2026-12-26、Linux・論理 CPU 10 の開発機、`dev` プロファイル。合格の試験は約 49 秒、このファイルの試験の全体は約 83 秒。

| 流し方 | 打ち切りの最大 | 正常な宛先の遅れの最大 |
| --- | --- | --- |
| 10 回の繰り返し（全て終了コード 0） | 2.065〜2.086 秒 | 70〜141 ms |
| 20 本の空回りのループを並走させて 1 回（`stress` は手元に無い） | 2.069 秒 | 123 ms |

上の値は、合格の試験が `run_stalled_peer_contract` の報告を出力していた版で測った。レビューの後、合格の試験は `assert_stalled_peer_contract` を呼ぶ形（値は出力しない）にし、違反で panic する試験を 1 件足した。その後の全体は約 84 秒（1 回）。

CI での時間と揺れは確かめていない。

## 実行した確認

`main`（`241c2faa`）から切った作業ツリー（未コミット）で実行した。着手は 12:34、検証の完了は 13:23（UTC。実績は約 50 分）。推定工数は直さない。

- `cargo test --locked -p fandhe-auth-minimal-host`（終了コード 0。通過 320・失敗 0・ignored 5）
- `cargo test --workspace --locked --exclude fandhe-auth-minimal-host`（終了コード 0。通過 6,592・失敗 0・ignored 325）。`make test` は 1 回で流すと 590 秒の上限に達して打ち切ったので、この 2 つに分けた
- `make lint`・`make build`（終了コード 0）
- `make check`・`make secret-scan`・`make secret-expose`・`make test-paths`・`make crate-deps`・`make lib-deps`（終了コード 0）
- 実装を一時的に変えた確かめ（戻した後、`client.rs` に `main` との差が無いことを確認した）:
  - `send` を全体で 1 件ずつにする → `HealthyDelayed`・`CutOffLate`・`NotResolved`・`RequestCount`
  - 期限を 1 秒延ばす → `CutOffLate`

## セキュリティの見直し

`security-auditor` は流していない（実装した agent に起動の手段が無い）。実装した Claude の見直しだけで、監査でも人のレビューでもない（`CG-2`）。
信頼する CA は実行時に作る試験用だけで、検証を緩める口・環境変数・feature・依存は足していない。接続先はループバックに固定。報告は種別・件数・時間だけを持ち、URL・ヘッダの値・本文を持たない（`SECR-23`）。

## 限界

- 送信器・outbox・再送は無く、commit からの遅れは測っていない。
- 握手の前に黙る受け口は、同時の送出では見ない（`SilentBeforeHandshake` のケースは 1 件だけ）。
- クライアントはラウンドごとに作り直すので、50 件を超えて溜まる枠の漏れは見つけない。
- 受け口はループバックで HTTP/1.1 だけ。
- `poll` の中で塞ぎ続ける実装は検出できない。

## 人が決めること

- 許容の 250 ms（早すぎる側を含む）と `T_send` の 1 秒を契約の値にするか。
- 「ほかの宛先を待たせない」を `OutboundHttp` の義務として書くか。
- `TestUnscopedOutboundClient` にも同じ試験を当てるか。

## 判定

判定者・日付・結果: （空。人が記入する）
