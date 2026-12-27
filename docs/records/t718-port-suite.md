# TASK-718 4/10 依存ポートの契約テストの提供形（#5234）

事実と残りだけを書く。結果は同じプロセスの〔仮想〕〔モック〕で、`HOST-24`・`LIB-11`〜`LIB-13`・`LIB-7` を満たした根拠にも確定にもしない（`ACPT-7`・`CG-2`）。名前はすべて仮称。

## 置いたもの

| 契約（入口 `suite::…`） | ケース | 試験側の口 |
| --- | --- | --- |
| `clock` | 逐次・並行の非減少 | なし（`Clock` だけ） |
| `rng` | 長さ分の充填と反復、並行の重複、期限切れの種別 | `RngTimeoutProbe` |
| `secret_provider` | 接続の範囲、`Missing`、4 種別、応答なし、回転、並行 | `SecretProviderProbe` |
| `host_authorizer` | 判定、失敗と期限切れの種別、応答なし | `HostAuthorizerProbe` |
| `outbound_http` | 解決結果の全件の検査と `Denied`、再解決と再試行、失敗の種別、応答なし、3xx | `OutboundHttpProbe` |

- 模擬の部品: `mock::{FixedClock,FixedRng,FixedSecrets}`。
- 陽性対照と壊した実装の検知: `crates/db-tests/tests/port_contract/`。入口ごとに不合格が 1 件以上になる対照は `tests/unit_suite/`。
- 代替アダプター: `crates/minimal-host/tests/port_contract.rs`（`clock`・`rng`・`secret_provider`・`host_authorizer`）。
- 第三者役: `crates/third-party-host/tests/port_contract.rs`（5 契約）。
- `fandhe-auth-core` の `ports::Clock` を公開した。

## 限界

- 待つ上限（`wait_limit`）は試験側が決める。解決しない上限を渡すと試験が止まる。同期の `Clock`・`Rng` の戻らない呼び出しは中断できない。
- 代替アダプターと第三者役は、応答なしを試験側の実装が `Timeout` に写すだけで、確かめたのは種別の対応だけである。実時間の打ち切りは確かめていない。
- 対象の panic は不合格にする。標準の panic hook が stderr に出す文は消さない。
- `outbound_http` は TLS・CA・Host・SNI・接続プール・代理を見ない。NAT64 は既知の接頭辞の 1 件だけで、網固有の接頭辞は見ない。接触の一覧は試験側の自己申告。
- `outbound_http` の対象は Plugin に渡す口だけで、失効の通知の送出の口（`RVPG-27`）には流さない。
- `outbound_http` の拒否の行は範囲ごとの代表の 1 アドレスで、境界は見ない。`check_plugin_resolution` の拒否する範囲のうち、192.0.0.0/24・198.18.0.0/15・224.0.0.0 以上・192.88.99.0/24・文書用の範囲（IPv4 と IPv6）・`2001::/23`（Teredo を含む）・IPv4 互換・`2000::/3` の外のほかの範囲（マルチキャストなど）には行が無い。
- 標準の述語だけの検査を検知する対照（`HttpMode::StdPredicates`）は、ケースが最初の不合格で止まるので、行ごとの検知は確かめない。0.0.0.0・100.64.0.0/10・168.63.129.16・6to4・NAT64 の行は、行を足す前にこの対照が全ケースに合格したことで欠けを確かめた。172.16.0.0/12・192.168.0.0/16・メタデータ以外のリンクローカルの行は標準の述語も拒否し、変異では確かめていない（網羅は #5235・#5238）。
- `outbound_http` は接続ごとの宛先の許可リストを見ない。絞るのは core の `ConnectionOutbound`。
- `outbound_http` の 307・308 の POST は本文だけを付ける。認可のヘッダ名のリテラルが `make test-paths` の E4 に当たるためで、走査は変えていない。認可ヘッダつきの検査は core の契約テストに残る。
- `minimal-host` の `FixedHttp`・`TestOutboundClient` は解決を差し替えられないため、`outbound_http` を流していない。
- 乱数の検査は明らかな欠陥だけを見つけ、暗号論的な強さは示さない。
- core の契約テストと検査が二重になる（提供形に分ける決定の代償）。

## 残り

| 残り | 追跡先 |
| --- | --- |
| `AuthEventSink` の組（`AuthEvent` を core の外で作れない。作る口を公開するかは人の決定） | 未定 |
| 実ソケット・TLS の契約を組込み先が流す形 | 未定（候補は #5240・`TASK-401`・`TASK-727`） |
| 変異の一覧と網羅 | #5235・#5238 |
| 全ポートの並行・共通の枠 | #5303〜#5308（並行は #5307） |
| 使い方の文書と、本番の依存に混ざらないことの確認の手順 | #5240 |
| core の `outbound_http` の契約テストは、応答なしの未解決を合格にする | 未定（候補は `TASK-723`。結び付けは利用者の確認待ち） |

## 確かめたこと（2026-12-27。`main` を取り込んだ作業ツリー）

- `make lint`・`make check`・`make secret-scan`（0 件）: 終了コード 0。`make build` は取り込みの前に終了コード 0。
- `make test` は 1 回では 590 秒の制限内に終わらなかった（終了コード 124）。3 回目の `main`（#8068）の取り込みの後に、crate を 3 群に分けた `cargo test --locked --no-fail-fast` で全メンバーを流し、失敗 0。
- `cargo semver-checks check-release --release-type minor`（基準は取り込んだ `main` の commit。core・db-tests・secret・client）: 破壊的変更の検出 0。
- `cargo tree -e normal,build --target all`: core・secret・client・plugin-oidc に `fandhe-auth-db-tests` は 0 件。
- 未検証: `make api-diff`・`make lib-api`（`cargo-public-api` が無い）。
- 既存の失敗: `make html-scan`・`make non-exhaustive` は落ちる（新しいファイルは指摘に含まれない）。どちらも `make check` の外。
- セキュリティの確認は実装の担当の自己確認だけで、`security-auditor` の監査は未実施。人のレビュー（`TASK-83`）の代わりにならない。
- レビューの指摘（素の IPv6 の内向きアドレス・未登録の接続 ID の種別）の修正の後に、`make lint`・`make check`・`make secret-scan` と、`db-tests`・`minimal-host`・`third-party-host` の試験、core の `attempt_gate_scan` を流し直して終了コード 0。

## 人が決めること

- 名前（入口・口・模擬の部品）と置き場。
- `AuthEventSink` と実ソケットの契約の扱い。
- `TASK-718` の完了の判定。
