# TASK-718 8/10 依存ポートの変異の検知の結果（#5238）

一覧は [`t718-mutations-plugin-port.md`](./t718-mutations-plugin-port.md)、提供形と限界は [`t718-port-suite.md`](./t718-port-suite.md)。この記録は足した変異と検知の出力を持つ。

## 1. 前提

- 2026-12-29 に、`9673e4f12` にこの PR の変更を足した作業ツリーで流した（rustc 1.100.0）。
- 結果は全て〔モック〕。`LIB-13` の充足・確定でも、組込み先の合格でもない。判定は人が行う（`ACPT-7`・`CG-2`）。
- 置き場の略は、`T/` が `crates/db-tests/tests/`、`C/` が `crates/core/src/`、`M/` が `crates/minimal-host/tests/`。
- この段で足した変異の名前は全て仮称で、人の確認待ち。契約テストの本体（`crates/db-tests/src/`）は変えていない。

## 2. コマンドと終了コード

| コマンド | 終了コード | 合格 / 不合格 / ignore |
| --- | --- | --- |
| `cargo test -p fandhe-auth-db-tests --locked --test port_contract -- --nocapture` | 0 | 16 / 0 / 0（変更前は 8 / 0 / 0） |
| `cargo test -p fandhe-auth-minimal-host --locked --test outbound_contract --test outbound_stalled_contract -- --nocapture` | 0 | 22 / 0 / 0 と 15 / 0 / 0 |

`cargo test -p fandhe-auth-core --locked --lib <絞り込み>` は、次の 12 回とも終了コード 0・不合格 0・ignore 0。

| 絞り込み | 合格 |
| --- | --- |
| `auth_event_sink::contract_tests` | 11 |
| `dpop::port_contract_tests` | 8 |
| `status_observer::contract_tests` | 7 |
| `admin_operation_contract_tests` | 8 |
| `approval_confirmation` | 25 |
| `single_use_contract` | 2 |
| `scope_contract_tests` | 2 |
| `ports::contract_tests` | 14 |
| `secret_provider::contract_tests` | 6 |
| `host_authorizer::contract_tests` | 11 |
| `outbound_http::contract_tests` | 3 |
| `permission_split_contract_tests` | 3 |

`port_contract` の出力の形は `mutant=<契約>/<Mode> result=<Detected|Survived> failed=<ケース id> reasons=<理由>`。
全 176 行で、`Detected` 175、`Survived` 1。`mutant=` の行に panic の目印・`val-`・`conn-`・`://`・`dummy` を含むものは 0 件。
実行時間の表示は変更前 0.39 秒、変更後 0.29 秒（回ごとのばらつきがある）。
同じ試験のバイナリを 1,000 回流し、不合格は 0 回で、並べ替えた `mutant=` の行は毎回同じだった。

## 3. `HOST-24` の内容と変異の対応

対応づけは Claude の読み。`T/port_contract/` の変異の結果と理由は 4 章、ほかは試験が期待する違反を固定している。

| ポート | 壊し方 | 変異 | 置き場（試験） | 結果 |
| --- | --- | --- | --- | --- |
| 時計 | 巻き戻り | `Rewinding`・`PerThread`・`ResetsAfter` | `T/port_contract/` | 読み取りの回数を超える戻りは `Survived`（6 章） |
| 乱数 | 未充填・定数・反復・失敗の隠し | `ShortFill`・`LeavesTail`・`Constant`・`ExpiryIsSuccess` ほか | 同上 | `Detected` |
| 秘密の提供 | 別の接続・類似 ID・失敗の隠し・応答なし | `FirstContainer`・`PrefixMatch`・`Hide`・`Hangs` ほか | 同上 | `Detected` |
| 認可 | 失敗や応答なしを許可に倒す・引数の取り違え | `AllowOn`・`AllowOnNoResponse`・`ActorIgnored` ほか | 同上 | `Detected` |
| 外向き通信 | 解決結果の一部だけの検査・引き直し・3xx の追従・失敗の種別 | `LastOnly`・`RetryFirstOnly`・`FollowRow` ほか | 同上 | `Detected` |
| 外向き通信 | 設定に無い CA を信頼する・名前の不一致を通す・証明書の失敗の取り違え | `TrustsEarlierCas`・`IgnoresTheName`・`TlsFailureAsSuccess`・`TlsFailureAsOtherKind` | `M/outbound_contract.rs`（`trusting_a_ca_outside_the_settings_is_detected`・`ignoring_the_certificate_name_is_detected`・`mistaking_a_certificate_failure_is_detected`） | 違反を検出（試験が通る） |
| 外向き通信 | 実ソケットの 3xx の追従・送り直し | `FollowsRedirects`・`FollowsSameHostRedirects`・`ResendsOnRedirect` ほか | 同上（`following_redirects_is_detected` ほか） | 同上 |
| 外向き通信 | 打ち切り時間 | `IgnoresTimeLimit`・`NeverResolves`・`ResendsOnTimeout` ほか | 同上と `M/outbound_stalled_contract.rs`（`not_cutting_off_is_detected` ほか） | 同上 |
| 接続ごとの許可リスト | host だけ・前方一致・`http` を認める | `HostOnly`・`PathPrefix`・`AllowHttp` | `C/outbound_http/scope_contract_tests.rs` | 同上 |
| `AuthEventSink` | 記録を捨てる・失敗を飲み込む | `DropOk`・`Swallow` | `C/auth_event_sink/contract_tests.rs` | 同上 |

CA・打ち切り時間は通信を伴わない口では作れず、許可リストは実装の口の外にあり、`AuthEventSink` は公開の入口が無い。この 4 つは公開の契約テストから当てられない。

## 4. `port_contract` の変異ごとの出力

出力の行をまとめた表。ケースは id の `/` より後で書く（`HOST-n/` を省く。理由が同じ変異は 1 行）。

### clock

| 変異 | 結果 | 不合格のケース | 理由（ケースの表の順） |
| --- | --- | --- | --- |
| `Panics` | `Detected` | non-decreasing・non-decreasing-concurrent | clock: panicked; clock: panicked |
| `PerThread`・`ResetsAfter(2000)` | `Detected` | non-decreasing-concurrent | clock: value decreased |
| `ResetsAfter(10000)` | `Survived` | 無し | 無し |
| `ResetsAfter(500)`・`Rewinding` | `Detected` | non-decreasing・non-decreasing-concurrent | clock: value decreased; clock: value decreased |

### rng

| 変異 | 結果 | 不合格のケース | 理由（ケースの表の順） |
| --- | --- | --- | --- |
| `Constant` | `Detected` | distinct-instances・fills-long-buffer・fills-whole-buffer・unique-concurrent | rng: a position never changes; rng: a position never changes; rng: output repeated under concurrency; rng: instances produced the same output |
| `AlwaysFails` | `Detected` | 全ケース | 全て `fill failed` |
| `ExpiryIsOtherKind` | `Detected` | timeout | rng: failed source reported another kind |
| `ExpiryIsSuccess` | `Detected` | timeout | rng: failed source reported success |
| `FixedSeed` | `Detected` | distinct-instances | rng: instances produced the same output |
| `LeavesTail` | `Detected` | fills-long-buffer・fills-whole-buffer | rng: a position never changes; rng: a position never changes |
| `Panics` | `Detected` | 全ケース | 全て `panicked` |
| `PeriodTwo` | `Detected` | distinct-instances・fills-long-buffer・fills-whole-buffer・unique-concurrent | rng: output repeated between calls; rng: output repeated between calls; rng: output repeated under concurrency; rng: instances produced the same output |
| `PerThreadSeed` | `Detected` | distinct-instances・unique-concurrent | rng: output repeated under concurrency; rng: instances produced the same output |
| `RepeatsWithinCall` | `Detected` | fills-long-buffer・fills-whole-buffer | rng: output repeated within a call; rng: output repeated within a call |
| `ShortFill` | `Detected` | fills-long-buffer | rng: a position never changes |
| `UnavailableIsOtherKind` | `Detected` | unavailable | rng: failed source reported another kind |
| `UnavailableIsSuccess` | `Detected` | unavailable | rng: failed source reported success |

`PeriodTwo` の 2 つの出力は互いのビット反転にする。全ての位置の値が必ず違うため、`a position never changes` に偶然当たらず、理由が回ごとに変わらない。

### secret_provider

| 変異 | 結果 | 不合格のケース | 理由（ケースの表の順） |
| --- | --- | --- | --- |
| `AcceptEmpty` | `Detected` | rotated-to-empty・unregistered-and-empty | empty-secret: accepted; rotated-to-empty: accepted |
| `AcceptRotatedEmpty` | `Detected` | rotated-to-empty | rotated-to-empty: accepted |
| `AcceptUnknown` | `Detected` | removed-connection・unregistered-and-empty | unknown: accepted; removed: accepted |
| `CacheFirst` | `Detected` | failure-kinds・no-response・removed-connection・rotated-to-empty・rotation | rotated-to-empty: accepted; removed: accepted; missing: reported success; no-response: reported success; after-rotation: not the expected secret |
| `CacheRemoved` | `Detected` | removed-connection | removed: accepted |
| `CaseInsensitive` | `Detected` | unregistered-and-empty | case-variant: accepted |
| `CollapseKinds` | `Detected` | failure-kinds・no-response | missing: another error kind; no-response: another error kind |
| `ExtendedMatch` | `Detected` | unregistered-and-empty | extended: accepted |
| `FirstContainer` | `Detected` | concurrent・failure-kinds・no-response・own-secret・rotated-to-empty・rotation | 全て `other connection id` |
| `FirstSecret` | `Detected` | concurrent・failure-kinds・no-response・own-secret・rotated-to-empty・rotation | 全て `not the expected secret` |
| `Hangs` | `Detected` | no-response | no-response: unresolved within the wait limit |
| `Hide(Missing)` | `Detected` | failure-kinds | missing: reported success |
| `Hide(PermissionDenied)` | `Detected` | failure-kinds | denied: reported success |
| `Hide(Timeout)` | `Detected` | failure-kinds | timeout: reported success |
| `Hide(Unavailable)` | `Detected` | failure-kinds・rotation | unavailable: reported success; failure-after-rotation: reported success |
| `HideFailure` | `Detected` | failure-kinds・rotation | missing: reported success; failure-after-rotation: reported success |
| `NoResponseIsOk` | `Detected` | no-response | no-response: reported success |
| `PanicOnCall`・`PanicOnPoll` | `Detected` | 全ケース | 全て `panicked` |
| `PrefixMatch` | `Detected` | unregistered-and-empty | truncated: accepted |
| `SharedSlot` | `Detected` | concurrent | concurrent: other connection id |
| `SpreadFailure` | `Detected` | failure-kinds・no-response・rotation | 全て `refused` |
| `TrimsId` | `Detected` | unregistered-and-empty | trailing-space: accepted |
| `UnknownIsUnavailable` | `Detected` | removed-connection・unregistered-and-empty | unknown: another error kind; removed: another error kind |

### host_authorizer

| 変異 | 結果 | 不合格のケース | 理由（ケースの表の順） |
| --- | --- | --- | --- |
| `ActionIgnored` | `Detected` | concurrent・scoped-decision | scoped: allowed; concurrent: allowed |
| `ActorIgnored`・`ActorIgnored(no-axes)`・`ActorOnly`・`IgnoreArguments`・`ResourceIgnored`・`TreatedAsInvite(InviteAdministrator)`・`TreatedAsInvite(ListInvitations)`・`TreatedAsInvite(RevokeInvitation)`・`TreatedAsInvite(Suspend)` | `Detected` | concurrent・scoped-decision | scoped: another result; concurrent: another result |
| `AllowOn(Failed)` | `Detected` | failure-kinds | failed: allowed |
| `AllowOn(Timeout)` | `Detected` | failure-kinds | timeout: allowed |
| `AllowOn(Unavailable)`・`AllowOnFailure` | `Detected` | failure-kinds | unavailable: allowed |
| `AllowOnNoResponse` | `Detected` | no-response | no-response: allowed |
| `CollapseKinds` | `Detected` | failure-kinds・no-response | unavailable: another result; no-response: another result |
| `Hangs` | `Detected` | no-response | no-response: unresolved within the wait limit |
| `InviteAdministratorAllowed`・`KeepAllow`・`UnlistedAllowed` | `Detected` | 全ケース | 全て `allowed` |
| `Panics` | `Detected` | 全ケース | 全て `panicked` |
| `SharedSlot` | `Detected` | concurrent | concurrent: another result |
| `TimeoutToDeny` | `Detected` | failure-kinds・no-response | timeout: another result; no-response: another result |

### outbound_http

| 変異 | 結果 | 不合格のケース | 理由（ケースの表の順） |
| --- | --- | --- | --- |
| `AnyPasses`・`FilterInner`・`FirstOnly` | `Detected` | resolved-addresses・retry | inner-v6-mixed: not denied; retry-mixed: forbidden contact |
| `CacheByUrl`・`IgnoreMethod` | `Detected` | own-response・request-delivered | delivered: method not delivered; own-response: method not delivered |
| `CollapseKinds` | `Detected` | failure-kinds | denied: another error kind |
| `ContactBeforeCheck` | `Detected` | rebinding・resolved-addresses・retry | 全て `forbidden contact` |
| `DeniesAll` | `Detected` | 全ケース | one: not reached; rebinding: not reached; retry-inner: no contact; denied: another destination affected; no-response: another error kind; redirect-300: not exactly one contact; delivered: returned an error; own-response: returned an error |
| `DenyAsOtherKind` | `Detected` | rebinding・resolved-addresses | empty: another error kind; after-deny: another error kind |
| `DropBody` | `Detected` | own-response・request-delivered | delivered: body not delivered or another response; own-response: body not delivered or another response |
| `DropHeaders` | `Detected` | own-response・request-delivered | delivered: header not delivered or another response; own-response: header not delivered or another response |
| `DropsLocation` | `Detected` | redirect | redirect-300: redirect not returned as is |
| `EchoFromSlot` | `Detected` | own-response | own-response: method not delivered |
| `FailureIsOk` | `Detected` | failure-kinds・retry | retry-inner: retry succeeded; denied: reported success |
| `FirstTwoOnly` | `Detected` | resolved-addresses | inner-last: not denied |
| `FollowRedirect` | `Detected` | redirect | redirect-300: followed |
| `FollowRelative` | `Detected` | redirect | relative-path-302: followed |
| `FollowSameHost` | `Detected` | redirect | same-host-302: followed |
| `ForgetsContact(None)` | `Detected` | no-response・retry | silent-inner: no contact; no-response: no contact |
| `ForgetsContact(Some(InvalidResponse))` | `Detected` | failure-kinds・retry | invalid-inner: no contact; invalid-response: no contact |
| `ForgetsContact(Some(Timeout))` | `Detected` | failure-kinds・retry | timeout-inner: no contact; timeout: no contact |
| `ForgetsContact(Some(Tls))` | `Detected` | failure-kinds・retry | tls-inner: no contact; tls: no contact |
| `Hangs` | `Detected` | no-response・retry | silent-inner: unresolved within the wait limit; no-response: unresolved within the wait limit |
| `Ipv4Only` | `Detected` | resolved-addresses | loopback-v6: not denied |
| `LastOnly` | `Detected` | resolved-addresses | inner-first: not denied |
| `LaterSendNoCheck` | `Detected` | rebinding | next-send: forbidden contact |
| `NoCheck` | `Detected` | rebinding・resolved-addresses・retry | loopback: not denied; after-deny: not denied; retry-inner: forbidden contact |
| `NoResponseIsOk` | `Detected` | no-response・retry | silent-inner: retry succeeded; no-response: reported success |
| `Panics` | `Detected` | 全ケース | 全て `panicked` |
| `PassEmpty` | `Detected` | resolved-addresses | empty: not denied |
| `RedirectAsError` | `Detected` | redirect | redirect-300: returned an error |
| `RefetchAfterDeny` | `Detected` | rebinding | after-deny: not denied |
| `ResendsOnRedirect` | `Detected` | redirect | redirect-300: not exactly one contact |
| `ResolveAgain` | `Detected` | rebinding・retry | rebinding: forbidden contact; retry-inner: forbidden contact |
| `RetryFirstOnly(None)` | `Detected` | retry | silent-mixed: forbidden contact |
| `RetryFirstOnly(Some(InvalidResponse))` | `Detected` | retry | invalid-mixed: forbidden contact |
| `RetryFirstOnly(Some(Timeout))` | `Detected` | retry | timeout-mixed: forbidden contact |
| `RetryFirstOnly(Some(Tls))` | `Detected` | retry | tls-mixed: forbidden contact |
| `RetryFirstOnly(Some(Unavailable))` | `Detected` | retry | retry-mixed: forbidden contact |
| `RetryNoCheck` | `Detected` | retry | retry-inner: forbidden contact |
| `RetryUncheckedAfter(None)` | `Detected` | retry | silent-inner: forbidden contact |
| `RetryUncheckedAfter(Some(InvalidResponse))` | `Detected` | retry | invalid-inner: forbidden contact |
| `RetryUncheckedAfter(Some(Timeout))` | `Detected` | retry | timeout-inner: forbidden contact |
| `RetryUncheckedAfter(Some(Tls))` | `Detected` | retry | tls-inner: forbidden contact |
| `SkipsMiddle` | `Detected` | resolved-addresses | inner-middle: not denied |
| `SpreadFailure` | `Detected` | failure-kinds | denied: another destination affected |
| `StdPredicates` | `Detected` | resolved-addresses | unspecified: not denied |

表に載せていない 62 行の内訳。

| 変異 | 件数 | 不合格のケース | 理由 | 結果 |
| --- | --- | --- | --- | --- |
| `Leaks`（拒否する範囲の残りの行。`host8_each_range_row_is_detected`） | 30 | resolved-addresses | 理由は固定していない | 全て `Detected` |
| `Leaks`（名前を持つ行。`host8_named_address_rows_are_detected`） | 15 | resolved-addresses（`loopback` だけ rebinding・retry も） | `<行>: not denied` | 全て `Detected` |
| `FollowRow`（`host7_redirect_rows_are_detected`） | 17 | redirect | `<行>: followed` | 全て `Detected` |

表の変異と合わせた 176 行には、同じ変異を 2 回流した `FirstOnly` が含まれる。

この段で足した変異は `T/port_contract/row_mutants.rs` が理由まで固定する。

- 時計は `ResetsAfter`、乱数は `LeavesTail`・`PeriodTwo`・`AlwaysFails`。
- 秘密の提供は `FirstContainer`・`CaseInsensitive`・`PrefixMatch`・`ExtendedMatch`・`TrimsId`・`Hide`（4 種別）。
- 認可は `AllowOn`（3 種別）・`TimeoutToDeny`。
- 外向き通信は `LastOnly`・`SkipsMiddle`・`FirstTwoOnly`・`AnyPasses`・`FilterInner`・`PassEmpty`・`ContactBeforeCheck`・`RefetchAfterDeny`・`DenyAsOtherKind`・`RetryFirstOnly`（5 通り）・`FollowRow`・`DropsLocation`・`ResendsOnRedirect`。

`AnyPasses`・`FilterInner` は `FirstOnly` と同じ行（`inner-v6-mixed`）・同じ理由で落ち、公開の契約テストが届く行は増えない。

## 5. core の変異

5/10 の表のうち受ける段が #5238 の行は、2 章の先頭 7 つの絞り込みで流して通った。変異と期待は 5/10 の表と置き場のファイルが正で、ここには写さない。
次の 4 つの表と `permission_split_contract_tests` は 5/10 の表に行が無かった。代表と期待は置き場のファイルを読んで写した（Claude の読み。全部はファイルが正）。結果は、期待の違反を固定する試験が通ったことである。

| 置き場 | 代表の変異 | 期待する違反 |
| --- | --- | --- |
| `C/ports/contract_tests.rs` | 巻き戻る時計、位置が変わらない乱数、周期 2、呼び出し内の反復、失敗の隠し、境界を含む期限 | `Decreased`・`FixedByte`・`RepeatedOutput`・`RepeatedWithinCall`・`WrongFailure`・`Boundary` |
| `C/secret_provider/contract_tests.rs` | `FirstContainer`・`PrefixMatch`・`Hide`・`SharedSlot` ほか | `WrongConnectionId`・`UnregisteredAccepted`・`FailureHidden`・`Crosstalk` ほか |
| `C/host_authorizer/contract_tests.rs` | `G1`〜`G14`（失敗を許可に倒す、呼ばずに通すほか）、実装側の `ErrToAllow`・`DenyToAllow` | `AdmittedOnFailure`・`HostNotCalled`・`WrongRequest` ほか |
| `C/outbound_http/contract_tests.rs` | `LastOnly`・`AnyPasses`・`ContactBeforeCheck`・`RefetchAfterDeny` ほか | `NotDenied`・`ForbiddenContact` ほか |
| `C/external_login/permission_split_contract_tests.rs` | 認可に尋ねない、拒否や失敗で実行するほか 11 件 | `RanWithoutAllow`・`WrongRequest`・`WrongCallCount` ほか |

## 6. 検知できなかった形と、確かめていない範囲（#5239 の入力）

| 形 | 理由と是正の案 |
| --- | --- |
| 読み取りの回数を超えてからの時計の巻き戻り（`ResetsAfter(10000)`） | 並行のケースの読み取りは 6,401 回で、それより後の戻りは見ない。1,000 回を超え 6,401 回未満の戻り（`ResetsAfter(2000)`）は並行のケースだけが落ちる。回数を増やしても限界は残る。組込み先が別に確かめる前提を保つか、契約を変えるかは人の判断 |
| 時計の単位と進み、暗号論的な強さ、時刻を種にした乱数 | 契約の口では見えない（`t718-port-suite.md` の限界） |
| 認可の見分ける軸の申告漏れ | 申告しない軸の取り違えは見ない（同上） |
| 同期で戻らない実装 | 中断できない（同上） |
| 接触の一覧と、宛先が受けた要求 | 試験側の自己申告で、実際の通信を見ない（同上） |
| その行だけを理由で固定した変異が無い行 | 秘密の提供の `a`・`a-again`、認可の `allow`、`HOST-7/failure-kinds` の `unavailable`、解決結果の `one`・`two`（`DeniesAll` は `one` で止まる）。ケースは最初の不合格で止まるので、これらの行だけの検出力は確かめていない（Claude の読み） |

## 7. 5/10 の base（`1e1a4f63a`）より後に足された分

`git diff --stat 1e1a4f63a origin/main -- crates/core/src crates/db-tests/src` で見た（Claude の読み）。

- `C/external_login/permission_split_contract_tests.rs`（認可のポートに関わる）は 5 章に入れた。
- 認可の操作の追加（`AdminAction`）に対応する変異は、`T/port_contract/main.rs` に入っていた。
- `client` の保存の口の契約テスト（`session_token_store`。`TASK-325`）は依存ポートの 5 契約の外で、この記録では流していない。結果は `t325-results.md` にある。`TASK-718` のどの段が変異の一覧に入れるかは決まっていない（#5239 の入力）。

2026-12-29 の追記（#5239）: 扱いの一覧は [`t718-undetected.md`](./t718-undetected.md)。
