# TASK-718 4/10 依存ポートの契約テストの提供形（#5234）

事実と残りだけを書く。結果は同じプロセスの〔仮想〕〔モック〕で、`HOST-24`・`LIB-11`〜`LIB-13`・`LIB-7` を満たした根拠にも確定にもしない（`ACPT-7`・`CG-2`）。名前はすべて仮称。

## 置いたもの

| 契約（入口 `suite::…`） | ケース | 試験側の口 |
| --- | --- | --- |
| `clock`（2 ケース） | 逐次・並行の非減少 | なし（`Clock` だけ） |
| `rng`（6 ケース） | 短い長さと長い長さ（65・257・1024）の充填と反復、並行の重複、インスタンス間の違い、`Timeout`・`Unavailable` | `RngProbe` |
| `secret_provider`（8 ケース） | 接続の範囲、`Missing`、空への入れ替え、外した接続、4 種別、応答なし、回転、並行 | `SecretProviderProbe` |
| `host_authorizer`（5 ケース） | 判定、失敗と期限切れの種別、応答なし、本人と申告した軸の組ごとの判定（逐次・並行） | `HostAuthorizerProbe`（軸の申告は `scope` と `DecisionScope`） |
| `outbound_http`（8 ケース） | 解決結果の全件の検査と `Denied`、公開の IPv4 は届く、再解決と再試行、失敗の種別、応答なし、3xx、要求の到達、応答の取り違え | `OutboundHttpProbe` |

- 模擬の部品: `mock::{FixedClock,FixedRng,FixedSecrets}`。
- 陽性対照と壊した実装の検知: `crates/db-tests/tests/port_contract/`。入口ごとに不合格が 1 件以上になる対照は `tests/unit_suite/`。
- `HOST-7/failure-kinds` と `HOST-24/no-response` は、`Denied` 以外の失敗で、解決先への接触の記録が 1 件以上あり他の相手が無いことも見る（回数は問わない。接触を記録しない対照 `ForgetsContact` は `HOST-8/retry` でも落ちる）。
- 代替アダプター: `crates/minimal-host/tests/port_contract.rs`（`clock`・`rng`・`secret_provider`・`host_authorizer`。4 契約とも全件合格の形）。`rng` は別のインスタンスに別の種を渡す（代替は種を呼び出し側が渡す作り）。`FixedRng`（`minimal-host`・`mock`）は std の `DefaultHasher` で種・呼び出し・ブロックの番号を混ぜる（自前の混ぜ合わせの定数は `make crypto-scan` の C1 に当たるため置かない。Rust の版をまたぐ値の一致は保証しない）。暗号論的な乱数ではない。種を固定した実装が `HOST-25/distinct-instances` で落ちる対照は db-tests の側にある。
- 代替アダプターと第三者役の認可は、引数で引き分けるのが試験の包み（組の表）である。`FixedAuthorizer` 自体は引数を見ないので、表を流した対象は実質は包みである。
- 第三者役: `crates/third-party-host/tests/port_contract.rs`（5 契約）。
- `fandhe-auth-core` の `ports::Clock` を公開した。

## この合格だけで本番に使わない

組込み先が別に確かめる（理由は Claude の読み）。

- 時計の単位（UTC ミリ秒）と進み。固定値の時計も合格する。基準の時刻を読むか実時間を待つ試験でないと見えない。
- `OutboundHttp` の TLS・CA・名前の不一致（`HOST-7`）。契約の口は通信を伴わず、証明書と接続を作れない。
- 接続ごとの宛先の許可リスト（`HOST-8`・`HOST-24`）。絞るのは core の `ConnectionOutbound` で、実装の口の外にある。

## 限界

- 待つ上限（`wait_limit`）は試験側が決める。解決しない上限を渡すと試験が止まる。
- poll の中や呼び出しの中で同期に止まる実装は中断できない（同期の `Clock`・`Rng` の戻らない呼び出しも同じ）。
- 並行は 1 スレッドの交互の poll（`clock`・`rng` はスレッド）で、実装の内部の並行度は作れない。A の応答待ちの間に B が引けるかは見ない（全体を 1 つの lock で直列にする実装も合格する）。
- 代替アダプターと第三者役は、応答なしを試験側の実装が `Timeout` に写すだけで、確かめたのは種別の対応だけである。実時間の打ち切りは確かめていない。
- 対象の panic は不合格にする。標準の panic hook が stderr に出す文は消さない。
- ケースは最初の不合格で止まるので、1 ケースに複数の行がある場合、後の行の結果は出ない。
- 乱数の検査は明らかな欠陥だけを見つけ、暗号論的な強さは示さない。別のインスタンスは試験側の `another` の作り方（種の渡し方を含む）の自己申告で、時刻を種にする実装は見つからないことがある。失敗の注入も試験側の口の自己申告で、実装の供給元の失敗を作ったかは確かめない。
- 秘密の提供の空への入れ替えは、`rotate` が `ProbeFailed` を返した場合に限り前の秘密を許す（Claude の案）。注入と拒否の区別は試験側の申告による。
- 認可は注入していない組の結果を問わない。見分ける軸（`DecisionScope`）は試験側の自己申告で、実際は見分ける軸を申告しなければ、その軸の取り違えは見つからない。本人は申告によらず見る。本人の属性（役割など）でまとめて決める方針は、試験の本人ごとに違う判定を注入できる形でないと流せない。操作の許可を固定で持つ方針（常に拒む操作がある、役割ごとの表が固定）は、判定の元を差し替えてどの操作も許可と拒否の両方にできる形でないと流せず、固定の方針そのものの正しさは見ない。操作は 9 つ（`main` に入った管理者の招待を 2026-12-28 に足した）。申告した軸（本人は常に見る）が違うどの 2 組も、判定が食い違う割り当てを通す。列挙子が増えても契約の一覧は自動では増えない。
- 乱数と秘密の提供は、自分では失敗を作れない実装（OS の乱数をそのまま呼ぶ、起動時に読んだ秘密を持つ）を、そのままでは流せない。供給元や保管先を差し替えられる形にして流す。
- `outbound_http` は Host・SNI・接続プール・代理を見ない。接触の一覧と、宛先が受けた要求（`Echo`）は試験側の自己申告である。
- `outbound_http` の NAT64 は既知の接頭辞の 1 件だけで、網固有の接頭辞は見ない。拒否の行は範囲の代表と一部の端だけで、範囲の全部の端は見ない。
- 拒否が広すぎることは見ない（IPv6 を使わない実装や広く拒む実装は安全側として合格する）。届くことを求めるのは公開の IPv4 の行（`11.0.0.2`・`11.0.0.3` と台本の無い URL）だけである。
- 再試行の後の失敗の種別は固定しない。解決し直さない実装も合格する。
- 応答の取り違えは、要求のヘッダ 1 つと POST の本文と GET・POST だけを見る（GET の本文は付けず、見ない）。応答の状態コード以外の宛先ごとの違いは作らない。
- `outbound_http` の対象は Plugin に渡す口だけで、失効の通知の送出の口（`RVPG-27`）には流さない。
- 307・308 の POST は本文だけを付ける。認可のヘッダ名のリテラルが `make test-paths` の E4 に当たるためで、走査は変えていない。認可ヘッダつきの検査は core の契約テストに残る。
- `minimal-host` の `FixedHttp`・`TestOutboundClient` は解決を差し替えられないため、`outbound_http` を流していない。
- core の契約テストと検査が二重になる（提供形に分ける決定の代償）。

## 秘密値の取り出し

この追加で `src/` の `expose` の呼び出し箇所は増やしていない。比較の関数 `contract::plugin::inspect::same`（内部で取り出す）を使う箇所は、`secret_provider.rs` の `expect_own`・`rotated_to_empty` と、`outbound_http.rs` の `expect_not_followed`（`location`）・`Sent::expect`（ヘッダ・本文）。`mock.rs` の `FixedSecrets` と `minimal-host` の `StubSecrets` は使わず、秘密を型に包む前の文字列で受けて空を判定する。取り出しの一覧で用途を限って承認された箇所（`memory_store/digest.rs` など）を、ほかの用途に使い回さない。`minimal-host` の試験の包みは、試験の側（走査の対象外）で取り出して渡す。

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

## 監査の指摘の修正の後に確かめたこと（2026-12-27。上の節は修正の前の記録）

- `cargo test --locked`: `minimal-host`・`db-tests`・`third-party-host` は 1,332 件成功・失敗 0・無視 5。`plugin-oidc`（247 件）と `core`（4,109 件・無視 1）は失敗 0（この 2 つは最後の `minimal-host` の直しの前に流した。直しはこの 2 つの依存の外）。
- `cargo clippy --all-targets -- -D warnings`・`cargo fmt --check`・`make lint`・`make check`・`make secret-expose`・`make secret-scan`: 終了コード 0。
- 未検証: `make lib-api`（`cargo-public-api` が無い。終了コード 2）。`cargo semver-checks` は流し直していない。
- `security-auditor` の再監査と人のレビューは、この修正の後には行っていない。

## 2 回目の監査の指摘の修正の後に確かめたこと（2026-12-27。上の節は修正の前の記録）

- `cargo test --locked -p fandhe-auth-db-tests -p fandhe-auth-minimal-host -p fandhe-auth-third-party-host`: 成功 1,334・失敗 0・無視 5。
- `make lint`・`make check`・`make secret-expose`・`make secret-scan`: 終了コード 0。
- `core`・`plugin-oidc` の試験と `cargo semver-checks` は流し直していない。`make lib-api` は道具が無く未検証のまま。

## AI の監査（2026-12-27）

`security-auditor` の指摘は、1 回目が中 11・低 4、2 回目が中 4・低 6。どちらも AI による一次監査で、安全の確定ではない（`CG-2`）。指摘の修正をこの記録と同じ変更に入れた。2 回目の修正の後の再監査と人のレビュー（`TASK-83`）は行っていない。

## 管理者の招待を足した後に確かめたこと（2026-12-28。上の節は前の版の記録）

- 認可の割り当てを、組の通し番号の桁で許可と拒否を分ける形に変えた。前の割り当て（番号の偶数・奇数）に戻すと、管理者の招待に一般の招待の判定を流用する実装を見逃すことを、変異で確かめた。
- `cargo test --locked -p fandhe-auth-db-tests -p fandhe-auth-minimal-host -p fandhe-auth-third-party-host -p fandhe-auth-core`: 失敗 0。`make lint`・`make check`・`make secret-expose`・`make secret-scan`: 終了コード 0。件数と `cargo semver-checks` の結果は PR の本文に置く。
- この直しの監査（AI による一次監査）は高 0・中 0・低 3 で、3 件とも直した（列挙子の側の注意書き、この節、割り当て）。直した後の再監査はしていない。

## 人が決めること

- 名前（入口・口・`DecisionScope`・模擬の部品。全て仮称）と置き場。
- `AuthEventSink` と実ソケットの契約の扱い。
- `TASK-718` の完了の判定。

## 追記（2026-12-31。操作の数）

「限界」の「操作は 9 つ」は記録した時点の数で、今の `HostAuthorizerProbe` の説明（`crates/db-tests/src/contract/host_authorizer.rs`）では 11 である。

## 2027-01-01 追記（`TASK-727`・#5305。上の文は記録した時点のもので、書き換えない。名前は仮称）

- `AuthEventSink` の入口 `suite::auth_event_sink`（4 ケース。試験側の口は `AuthEventSinkProbe`）が入った。見る事象は `AuthEvent::AdminActionRejected` の 1 種だけで、ほかの種別は確かめていない。
- 代替アダプターの束の試験は `crates/minimal-host/src/port_contract_tests.rs` へ移り、`auth_event_sink` と `outbound_http` も流す。
- `TestOutboundClient` は `OutboundHttp` を実装しない。`OutboundHttp` の契約テストに流すのは Plugin の口の中身（`src/outbound/port_contract_tests.rs`）である。
- 詳しくは [t727-port-bundle.md](./t727-port-bundle.md) の 3/6。

## 追記（2026-12-31。#8343 の 4 つの口）

書いたのは Claude で、決定ではない。名前は仮称。

設計:

- 4 つの入口は `suite::PortDutyReport` を返す。実行 0 件・不合格・確かめられない件があると `assert_clean` が失敗する。
- `AttemptGate`・`AttemptDecision` は `db-tests` の公開の署名に出さない（`attempt_gate_scan` の規則を変えないため）。環境が口を呼び、`AttemptReach` を返す。この写しは自己申告である。
- `db-tests` は `plugin-oidc` に依存しないので、`JwksFetch` は `JwksFetchUnderTest` に包んで受ける。
- 更新と失効の口は、模擬の Provider を環境が持つ。受けた要求の URL と本文は環境が返し、値の有無は入口が `inspect::contains`、返った組の一致は `inspect::same` で突き合わせる。
- 走査の表に足した行: `attempt_gate_scan` の「契約テストの部品」に 5 行、`free_text_judgement_scan` の外部の型に 2 行と生の文字列の引数に 4 行。利用者が認めた（番号 381。#8343 のコメント）。
- `db-contract` の W1 が署名の方式の名前を SQLSTATE のコードと読むので、`jwks_fetch` の接続の設定では名前を組み立てている。

伺う項目（doc に無いか、読みが分かれるので、確定と読まない）:

1. `JwksFetch` の転送の応答を `InvalidResponse` と期待した（義務 6 の「受けられない形の応答」と読んだ）。
2. `JwksFetch` の 5xx を `IdpUnavailable` と期待した（義務 6 の「通信の失敗」と読んだ）。
3. 「proposed:」の 3 ケース（試行の制限）は、doc で人の確認待ちの案の義務を見る。
4. 更新の口の 400・401・429・`invalid_client` は、`NotConsumed` も通す（消費の前かは機械で分からない）。
5. 失効の口の再試行の回数の上限は doc に無く、応答の上限の内に戻ることだけを見る。
6. 更新の口の転送の応答は `Unavailable` を期待した（口の doc は、失敗の理由を名指ししていない。消費の前と確かめていない応答を利用不可と読んだ）。
7. 試行の制限の「上限内は通す」は doc の義務に無い。常に拒否する環境がほかのケースを素通りするのを止めるために残した。
8. `JwksFetch` の要求の回数・メソッド・本文は doc の義務に無いので見ない。宛先が登録した `jwks_uri` だけであることを見る。これらを義務に足すか。
9. 秘密値の比較の関数の新しい使用は、利用者の承認をまだ得ていない（`SECR-16`）。マージの前に伺う。範囲は次のとおり。使うファイルは `crates/db-tests/src/contract/client_port.rs` の 1 つ。比較の関数を直接呼ぶ関数は 3 つ、呼び出しの式は 4 つ。`inspect::contains` が 2（`not_in_url` に 1、`placed` に 1）、`inspect::same` が 2（`same_tokens` に 2）。3 つとも crate の中だけの関数で、比べるのは実行ごとの合成値と、模擬の Provider が受けた URL・本文、または返った組。外へ出るのは真偽（固定の理由の文）だけ。
10. 試行の制限が単位を分けて数えること（ある単位が上限でも別の単位は通す）は、doc に義務が無いのでケースを足していない。単位を無視する実装も合格する（`not_checked` に出る）。義務に足すか。

取り込みの追記（main を取り込んだ後。書いたのは Claude で、決定ではない）:

- `AttemptKind::ClientAuthentication`（`TASK-305`）も、申告した実装にはケースを流す。口の doc に従い本人ありの呼び出しはしない。扱わない種類の 1 件も、この種類を含む。
- 同じ doc の「単位は復号済みの `client_id`」「登録の有無によらず同じ上限」は、環境の口に `client_id` が無いので確かめていない（報告の `not_checked` に出る）。
- `PortDutyReport` は `suite::HostPortReports` に束ねない別の型で、`suite::HOST_PORTS` にも載せていない。`assert_clean` は 4 つの入口の流し忘れを不合格にしないので、入口ごとに呼ぶ。束に含めるかは決めていない。
- `suite.rs` の冒頭の「見ない範囲」は、別の module や docs へ移していない（30 KB の上限を `.rs` に当てるかは未確認）。
