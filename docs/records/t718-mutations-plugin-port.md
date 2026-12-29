# TASK-718 5/10 変異の一覧（Plugin・依存ポート・欠け）

凡例と 3 形の対応は [`t718-mutations.md`](./t718-mutations.md)。base は `1e1a4f63a`。判定は人が行う（`ACPT-7`）。

## Plugin の契約

置き場は `T/plugin_contract/`。切り替えは `check.rs` の `Check`（列挙子 132。場面の限定は `When`）で、`NoVerify` だけは `mock.rs` の `Mode`。どのケースで落ちるかは `table.rs` と `main.rs` が正。ここは代表の行だけを書く。

| 組 | 変異の ID（代表） | 壊し方 | 不合格になるべきケース id | 置き場 | 状態 | 受ける段 |
| --- | --- | --- | --- | --- | --- | --- |
| 共通 | `StartPlugin`・`CompletePlugin`・`SecretsConnection`・`OutboundConnection` | 別の Plugin・接続の秘密や出口を使う | `PLG-20/connection` | `T/plugin_contract/table.rs` | 実装あり | #5237 |
| 共通 | `Leak` | 秘密値を URL や別の宛先に出す | `PLG-38/leak` | `T/plugin_contract/table.rs` | 実装あり | #5237 |
| 共通 | `Cache` | 別の接続の値を持ち越す | `PLG-21/stateless` | `T/plugin_contract/table.rs` | 実装あり | #5237 |
| 共通 | `WrongEvidence` | 認証の根拠の種類を取り違える | `PLG-13/evidence` | `T/plugin_contract/table.rs` | 実装あり | #5237 |
| 共通 | `IdentityByEmail` | subject でなくメールで本人を決める | `PLG-15/identity` | `T/plugin_contract/table.rs` | 実装あり | #5237 |
| 共通 | `ChangingDescriptor`・`UnsupportedVersion` | 記述子が変わる、版が合わない | `PLG-24/descriptor` | `T/plugin_contract/table.rs` | 実装あり | #5237 |
| 共通 | `NoVerify` | 何も検証しない | `HOST-8/allowlist`・`PLG-30/malformed`・`LIB-7/transport` ほか（`main.rs` の集合） | `T/plugin_contract/mock.rs`（`Mode`。期待は `main.rs`） | 実装あり | #5237 |
| OIDC | `Unsigned` | 署名の無い ID トークン（`alg: none`）を受ける | `PLG-8/signature` | `T/plugin_contract/table.rs` | 実装あり | #5237 |
| OIDC | `NoncePresence`・`NonceFlow`・`NonceValue` | nonce を照合しない | `PLG-7/nonce` | `T/plugin_contract/table.rs` | 実装あり | #5237 |
| OIDC | `PlainEndpoint` | 認可の宛先が違う | `PLG-6/pkce` | `T/plugin_contract/table.rs` | 実装あり | #5237 |
| OIDC | `PlainChallenge` | challenge を S256 にせず verifier を載せる | `PLG-6/pkce` | `T/plugin_contract/main.rs` | 実装あり | #5237 |
| OIDC | `KeyConnection` | 別の接続の鍵で検証する | `PLG-8/signature` | `T/plugin_contract/table.rs` | 実装あり | #5237 |
| OIDC | `ExpiryExactly` | 期限ちょうどを受ける | `PLG-10/time` | `T/plugin_contract/table.rs` | 実装あり | #5237 |
| OIDC | `IssuerHost`・`AudienceContains` | 発行者・audience の確認を緩める | `PLG-9/issuer-audience` | `T/plugin_contract/table.rs` | 実装あり | #5237 |
| OAuth | `TokenAudience` | 別のクライアント向けのトークンを受ける | `PLG-14/token` | `T/plugin_contract/table.rs` | 実装あり | #5237 |
| OAuth | `DeclaresResponseType`・`DeclaresScope`・`DeclaresMethod` | 予約された引数を宣言する | `PLG-39/reauthentication` | `T/plugin_contract/table.rs` | 実装あり | #5237 |
| OAuth | `PlainEndpoint` | 認可の宛先が違う | `PLG-6/exchange` | `T/plugin_contract/table.rs` | 実装あり | #5237 |
| OIDC・OAuth | `Url`（`Param::Method`） | S256 の指定を落とす・変える | `PLG-6/pkce`・`PLG-6/exchange` | `T/plugin_contract/table.rs` | 実装あり | #5237 |
| SAML | `Destination` を検査しない | 宛先の違う応答を受ける | ケースが 0 件 | 無し | 計画 | #5237（`TASK-745`・#5757（ケース）・#5758（変異）） |
| SAML | 署名した要素と別の要素を読む | 署名の対象外から識別子を読む | ケースが 0 件 | 無し | 計画 | #5237（`TASK-745`・#5757（ケース）・#5758（変異）） |
| 共通 | `state` を消費しない | 同じ `state` を 2 回使える | 開始と完了の入口が crate の外に無い | `C/external_login/flow_store_contract_tests.rs` 側で `NoConsumedMark` | 当てられない（公開の契約テストから。追跡 #7788。#7168 は閉じている） | #5237 |

## 依存ポートの契約

置き場は `T/port_contract/main.rs`（模擬は `mock.rs`）。`main.rs` の（切り替え, 不合格のケース）の組の代表を写した。全部の組（`Panics`・`DeniesAll` など）は `main.rs` が正。

| 契約 | 変異の ID | 壊し方 | 不合格になるべきケース id | 状態 | 受ける段 |
| --- | --- | --- | --- | --- | --- |
| clock | `Rewinding` | 時刻が巻き戻る | `HOST-1/non-decreasing`・`HOST-25/non-decreasing-concurrent` | 実装あり | #5238 |
| clock | `PerThread` | スレッドごとに値が違う | `HOST-25/non-decreasing-concurrent` | 実装あり | #5238 |
| rng | `Constant` | 同じ値を返す | `HOST-2/fills-whole-buffer`・`HOST-2/fills-long-buffer`・`HOST-25/unique-concurrent`・`HOST-25/distinct-instances` | 実装あり | #5238 |
| rng | `PerThreadSeed` | スレッドごとに同じ種を使う | `HOST-25/unique-concurrent`・`HOST-25/distinct-instances` | 実装あり | #5238 |
| rng | `FixedSeed` | どのインスタンスも同じ列 | `HOST-25/distinct-instances` | 実装あり | #5238 |
| rng | `ShortFill`・`RepeatsWithinCall` | 一部だけ埋める、繰り返す | `HOST-2/fills-long-buffer`（`RepeatsWithinCall` は `HOST-2/fills-whole-buffer` も） | 実装あり | #5238 |
| rng | `ExpiryIsSuccess`・`ExpiryIsOtherKind` | 期限切れを成功や別の種別にする | `HOST-24/timeout` | 実装あり | #5238 |
| rng | `UnavailableIsSuccess`・`UnavailableIsOtherKind` | 利用不能を成功や別の種別にする | `HOST-2/unavailable` | 実装あり | #5238 |
| secret_provider | `AcceptUnknown`・`UnknownIsUnavailable` | 未登録を受ける、種別を変える | `HOST-3/unregistered-and-empty`・`HOST-3/removed-connection` | 実装あり | #5238 |
| secret_provider | `AcceptEmpty`・`AcceptRotatedEmpty` | 空の秘密を返す | `HOST-3/rotated-to-empty`（`AcceptEmpty` は `HOST-3/unregistered-and-empty` も） | 実装あり | #5238 |
| secret_provider | `CacheRemoved` | 外した接続の値を返し続ける | `HOST-3/removed-connection` | 実装あり | #5238 |
| secret_provider | `CollapseKinds`・`NoResponseIsOk`・`Hangs` | 種別を潰す、応答なしを成功にする・止まる | `HOST-24/no-response`（`CollapseKinds` は `HOST-5/failure-kinds` も） | 実装あり | #5238 |
| secret_provider | `HideFailure` | 失敗を隠す | `HOST-5/failure-kinds`・`HOST-6/rotation` | 実装あり | #5238 |
| secret_provider | `SharedSlot` | 呼び出しの引数を共有の欄に置く | `HOST-25/concurrent` | 実装あり | #5238 |
| host_authorizer | `AllowOnFailure` | 失敗を許可にする | `HOST-15/failure-kinds` | 実装あり | #5238 |
| host_authorizer | `AllowOnNoResponse`・`Hangs` | 応答なしを許可にする、止まる | `HOST-24/no-response` | 実装あり | #5238 |
| host_authorizer | `IgnoreArguments`・`ActorOnly`・`ActorIgnored`・`ActionIgnored`・`ResourceIgnored` | 判定の鍵から引数を落とす | `HOST-14/scoped-decision`・`HOST-25/concurrent` | 実装あり | #5238 |
| host_authorizer | `SharedSlot` | 引数を共有の欄に置く | `HOST-25/concurrent` | 実装あり | #5238 |
| outbound_http | `NoCheck`・`FirstOnly` | 解決した宛先の検査を省く | `HOST-8/resolved-addresses`・`HOST-8/retry`（`NoCheck` は `HOST-8/rebinding` も） | 実装あり | #5238 |
| outbound_http | `ResolveAgain` | 検査の後に解決し直す | `HOST-8/rebinding`・`HOST-8/retry` | 実装あり | #5238 |
| outbound_http | `FollowRedirect`・`RedirectAsError`・`FollowSameHost`・`FollowRelative` | 3xx を追う、誤りにする | `HOST-7/redirect` | 実装あり | #5238 |
| outbound_http | `CollapseKinds`・`SpreadFailure` | 失敗の種別を潰す・広げる | `HOST-7/failure-kinds` | 実装あり | #5238 |
| outbound_http | `Hangs`・`NoResponseIsOk` | 応答なしを扱わない | `HOST-8/retry`・`HOST-24/no-response` | 実装あり | #5238 |
| outbound_http | `CacheByUrl`・`DropBody`・`DropHeaders`・`IgnoreMethod` | 応答の取り違え、要求の欠け | `HOST-7/request-delivered`・`HOST-25/own-response` | 実装あり | #5238 |
| outbound_http | `EchoFromSlot` | 応答を共有の欄から作る | `HOST-25/own-response` | 実装あり | #5238 |

## core の `#[cfg(test)]` だけにある契約

公開の入口が無く、crate の外から流せない。受ける段の割り当ては Claude の案。これらの試験はケース id でなく違反の名前を期待するので、4 列目には置き場の試験が代表の変異に期待する違反を書く。変異と期待の全部は置き場のファイルが正。

| 契約 | 変異（代表） | 壊し方 | 不合格になるべきもの（期待する違反） | 置き場 | 状態 | 受ける段 |
| --- | --- | --- | --- | --- | --- | --- |
| auth_event_sink | `DropOk`・`Swallow` | 記録を捨てて `Ok` を返す、指定の失敗を `Ok` にする | `DropOk` は `OkWithoutRecord`・`SwallowedFailure`・`ResolvedOnNoResponse`、`Swallow` は `SwallowedFailure` | `C/auth_event_sink/contract_tests.rs` | 実装あり | #5238 |
| dpop | `AlwaysRecorded`・`ReadThenWrite`・`ForgetOnRewind` | 常に記録できたと返す、読んでから書く 2 操作にする、時刻が戻ると記録を忘れる | 順に `ReplayAccepted`・`MultipleWinners`・`ResurrectedByClockRewind` | `C/dpop/port_contract_tests.rs` | 実装あり | #5238 |
| status_observer | `mutants()` の `observe calls the port every time`・`concurrent probe allowed`・`halt hidden`・`send failure swallowed`（全 15 件） | 観測のたびにポートを呼ぶ、並行の probe を許す、停止を隠す、送出の失敗を飲み込む | 順に `ObserveCalledPort`、`ConcurrentProbe`、`HaltMismatch`・`HaltDroppedOnSendFailure`、`EventLost` | `C/status_observer/contract_tests.rs` | 実装あり | #5238 |
| host_authorizer の管理者の操作（認可を省く） | `A1`・`A2`（`A1`〜`A21` の一部） | 組込み先を呼ばず条件だけで通す、渡された組込み先を問わず固定の許可で回す | `HostNotCalled`・`AppliedOnHostFailure`・`AppliedOnNoResponse` ほか | `C/host_authorizer/admin_operation_contract_tests.rs` | 実装あり | #5238 |
| host_authorizer の管理者の操作（問い方を壊す） | `Break` の `Open`・`OpenOnPending`・`Retry`・`Remember` | 失敗や拒否を許可に倒す、応答なしを許可に倒す、許可が出るまで問い直す、最初の許可を覚えて以後は問わない | 順に `AppliedOnHostFailure`、`AppliedOnNoResponse`、`HostCalledMoreThanOnce`、`HostNotCalled` ほか | `C/host_authorizer/admin_operation_contract_tests.rs` | 実装あり | #5238 |
| api_key の保存先 | `PlaintextColumn` | 平文を別の列に持つ | `PlaintextAtRest` | `C/api_key/store_contract_tests.rs` | 実装あり | #5236 |
| api_key の流れ | `IgnoreAuthz`・`DropRecord` | 認可の結果を無視する、失敗の事象を記録しない | 順に `RefusedButSucceeded`・`EventCountMismatch` | `C/api_key/flow_contract_tests.rs` | 実装あり | #5236 |
| 進行中の状態の保存先 | `SplitConsume`・`OverwritingPut` | 消費を読んでから書く 2 操作にする、同じ鍵の保存を上書きする | 順に `MultipleWinners`（同時の検査だけで出る）・`Overwritten` | `C/external_login/flow_store_contract_tests.rs` | 実装あり | #5236 |
| session の一覧の判定 | `loosened_implementations_are_detected` の `no scope check`・`inclusive expiry`・`failure as empty`（全 16 件） | スコープを確かめない、期限ちょうどを有効にする、失敗を空の一覧にする | `Result`（`no scope check` は `ScopeCalls` も） | `C/session_list_display/contract_tests.rs` | 実装あり | #5236 |
| 承認の確認の判定 | `skipping` | 確認の条件を 1 つ省く | `MetWithMissing` | `C/approval_confirmation/tests/contract_tests.rs` | 実装あり | #5238 |
| 1 回限りの検証の口 | `SkipGate`・`ReachBeforeAsk`・`IgnoreDeny` | 関門に問わない、問う前に先へ進む、拒否を無視する | `SkipGate` は `AskCount`・`Reach` ほか、`ReachBeforeAsk` は `Order`・`Reach`、`IgnoreDeny` は `Outcome`・`Reach` | `C/attempt_gate/single_use_contract.rs` | 実装あり | #5238 |
| 接続に絞った外向きの口 | `HostOnly`・`PathPrefix`・`AllowHttp` | host だけで照合する、URL の前方一致で照合する、`http` を認める | `NotDenied`・`Leaked` | `C/outbound_http/scope_contract_tests.rs` | 実装あり | #5238 |
| 外部ログインの秘密値の走査（型の差し替え） | `Swapped`（`aaud_31_string_swap_is_detected`・`aaud_31_bytes_swap_is_detected`・`aaud_31_encoded_swap_is_detected`） | 秘密値の型の欄を生の文字列・バイト列・符号化した文字列に差し替える | 走査の検出（順に `Form::Raw`、`Form::Decimal`、`Form::B64Pad` ほかの符号化の形） | `C/external_login/secrecy_mutation_tests.rs` | 実装あり | #5237 |

## 欠け

| 項目 | 内容 |
| --- | --- |
| SAML の組 | 契約テストのケースが 0 件（`EMPTY_TABLES`）。上の 2 行は計画だけ。追跡は `TASK-745`・#5757（ケース）・#5758（変異） |
| `rate_limit` | ケースが 0 件のため、今は変異を当てられない。`AUDB-27` は有効な安全の条件で、その検知力は確かめられていない。ケースは #809、変異（`M24-1`）は #810（`TASK-603`。どちらも `hold:boundary` で保留中）が受ける。置き場が組込み先へ動く予定でも、受け先の確認の記録までは今の行が有効 |
| `EMPTY_TABLES` の残り（audit・revocation・session・token の `cases`） | その表にケースは無いが、同じ契約の別の表に変異がある |
| spec の変異 ID で、番号で引ける試験が無いもの | `M18-1`・`M19-1`・`M20-1`・`M20-2`・`M20-3`・`M21-1`・`M21-3`・`M24-1`・`M25-2`・`M26-1`（`task-632-sql-embed.md`）。計画として扱い、受ける段と TASK の割り当ては人の確認待ち。関係する TASK は `task-585-atomic-ops.md` の表にある（例: `M25-2` は `TASK-504`・`TASK-506`、`M18-1`・`M19-1` は `TASK-566`）。割り当てが決まるまで、これらの形は検知できていない前提で読む |
| 表の単位の欠け | `token::agent_reuse_cases`・`token::agent_reuse_injection_cases` と、変更の記録を同じ単位で書くことを見る 2 ケースは、変異が見当たらない（[`t718-mutations-fakes.md`](./t718-mutations-fakes.md) の「計画の行」） |
| 検知しないと分かっている形 | 契約テストのコメントに書かれた形（例: `session/rotate.rs` の、本体の確定の後に発行の記録だけを別に書く実装。`invitation/issue.rs`・`credential/additional.rs`・`recovery_code/acting_session.rs`・`session/own_revoke.rs` の、口を正しい位置に挟まない実装）。ここは見つけた分で全数ではない。一覧にするのは #5239 |
| 上の一覧の範囲 | core の表は見つけた分で、全数ではない |

## 検証の記録

2026-12-28 に、base `1e1a4f63a` の隔離 worktree で実行した（終了コード）。

| 確かめ | 結果 |
| --- | --- |
| 照合 1: `TABLES`・`EMPTY_TABLES` の契約名が一覧に出る | 契約名 30 件、欠け 0 件（`plugin` は 4 組の行、`rate_limit` は「欠け」の表） |
| 照合 2: 「実装あり」の行の ID とケース id が置き場か `crates/db-tests/src/` にある | 不一致 0 件（手元の使い捨ての script。文字列の一致だけで、壊し方の説明と期待の対応は見ない） |
| 照合 3: ストレージの表ごとに、切り替えを持つ試験があるか | 表の関数名の参照で突き合わせ、見当たらない分は「計画の行」に書いた |
| 追記分（`A/` の行、`ListsRevoked` のケース id、3 形の追記、`NoVerify`） | 2026-12-28 に置き場の file を読んで確かめた。照合 2 は追記の前の行が対象。追記分の Docker の試験は実行していない |
| 追記分（core の表の「壊し方」「期待する違反」の列、host_authorizer の 2 行への分割、`Swapped` の行） | 2026-12-28 に置き場の file を読んで確かめた。これらの試験は実行していない |
| `make check` | 終了コード 0 |
| `make secret-scan` | 0 件（終了コード 0） |
| `git diff --check` | 終了コード 0 |
| 変異の試験の実行（`cargo test`） | 未実施（検知の記録は #5236〜#5238） |

## 2026-12-29 の追記（7/10。#5237）

検知の出力は [`t718-detect-plugin.md`](./t718-detect-plugin.md)。上の記録は書き換えない。

- `Check` の列挙子は 132 から 137 になった（足した名前は仮称で人の確認待ち）。

| 組 | 変異の ID | 壊し方 | 不合格になるべきケース id | 置き場 |
| --- | --- | --- | --- | --- |
| 共通 | `ConnectionByIssuer`・`FirstConnection`・`FirstIssuer` | 結果の接続 ID・issuer を取り違える | `PLG-21/stateless`・`PLG-20/connection` | `T/plugin_contract/spec_mutants.rs` |
| 共通 | `ReusesLastLogin` | 問い合わせずに前回の識別子で成立させる | `PLG-21/stateless` | 同上 |
| OAuth | `DeclaresAlwaysOnly` | 再認証の引数をいつも付けると宣言して付けない | `PLG-39/reauthentication` | 同上 |

- 「`state` を消費しない」の行の追跡先 #7788 は閉じている。公開の口は #8216 が受ける。
- SAML 型の模擬にも共通の組の変異を当てる（版の変異は落ちない）。`WrongEvidence` は SAML 型では OIDC の根拠を返す。

## 2026-12-29 の追記（8/10。#5238）

検知の出力は [`t718-detect-port.md`](./t718-detect-port.md)。上の記録は書き換えない。足した名前は仮称で人の確認待ち。

| 契約 | 変異の ID | 壊し方 | 不合格になるべきケース id | 置き場 |
| --- | --- | --- | --- | --- |
| clock | `ResetsAfter` | 指定の回数の後に 0 からやり直す | 回数により `HOST-1/non-decreasing`・`HOST-25/non-decreasing-concurrent`（回数を超える指定は落ちない） | `T/port_contract/row_mutants.rs` |
| rng | `LeavesTail` | 8 の倍数に満たない端を埋めない | `HOST-2/fills-whole-buffer`・`HOST-2/fills-long-buffer` | 同上 |
| rng | `PeriodTwo`・`AlwaysFails` | 2 つの出力を繰り返す、常に失敗する | `HOST-2/fills-whole-buffer`・`HOST-25/unique-concurrent` ほか（`AlwaysFails` は 6 ケース全部） | 同上 |
| secret_provider | `FirstContainer`・`CaseInsensitive`・`PrefixMatch`・`ExtendedMatch`・`TrimsId`・`Hide` | 別の接続の入れ物を返す、似た ID を受ける、種別ごとに失敗を隠す | `HOST-3/unregistered-and-empty`・`HOST-5/failure-kinds` ほか | 同上 |
| host_authorizer | `AllowOn`・`TimeoutToDeny` | 種別ごとに失敗を許可にする、期限切れを拒否にする | `HOST-15/failure-kinds`・`HOST-24/no-response` | 同上 |
| outbound_http | `LastOnly`・`SkipsMiddle`・`FirstTwoOnly`・`AnyPasses`・`FilterInner`・`PassEmpty`・`ContactBeforeCheck`・`RefetchAfterDeny`・`DenyAsOtherKind`・`RetryFirstOnly` | 解決結果の検査を緩める、拒否の前後に接触する | `HOST-8/resolved-addresses`・`HOST-8/rebinding`・`HOST-8/retry` | 同上 |
| outbound_http | `FollowRow`・`DropsLocation`・`ResendsOnRedirect` | 1 行の 3xx だけを追う、`location` を落とす、送り直す | `HOST-7/redirect` | 同上 |

一覧に無かった core の表は `C/ports`・`C/secret_provider`・`C/host_authorizer`・`C/outbound_http` の各 `contract_tests.rs` と `C/external_login/permission_split_contract_tests.rs`。
