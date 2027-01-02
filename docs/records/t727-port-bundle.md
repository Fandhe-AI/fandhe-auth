# TASK-727 依存ポートの契約テストの束ね（#5303〜#5308）

根拠は `HOST-24`・`HOST-25`・`LIB-11`・`LIB-12`・`LIB-13`・`AUDB-6`。結果は〔モック〕の範囲で、どの行も確定にしない（`ACPT-7`・`CG-2`）。

## 1/6 共通の枠（#5303。名前は全て仮称）

- 枠: `crates/db-tests/src/suite/host_ports.rs` の `HostPortReports`・`HOST_PORTS`・`HOST_PORTS_WITHOUT_ENTRY`。
- 失敗の条件: `HOST_PORTS` の報告の欠け、ポートでない契約の報告の混入、不合格か表 0・0 件の報告。問題は全部まとめて出す。
- 試験: `tests/port_contract/bundle.rs`、`host_ports.rs` 内の試験、`tests/suite_entries.rs`（`HOST_PORTS` の足し忘れ・契約の分類）。
- 代替アダプター: `minimal-host` は時計だけを束に載せた（欠けは残り 4 ポート）。`third-party-host` は 5 ポートを束ねて流す。

### 検知力の確かめ（一時の変更。コミットしていない）

| 外したもの | 落ちた試験 |
|---|---|
| 欠けの判定 | `bundle.rs` の 3 件 |
| 混入の判定 | `host_ports.rs` の 1 件 |
| 不合格の判定 | `host_ports.rs` の 2 件、`bundle.rs` の 4 件 |
| `HOST_PORTS` の `rng` の行 | `bundle.rs` の 2 件、`suite_entries.rs` の 1 件 |

## 2/6 時刻・乱数・秘密（#5304）

- 代替アダプター: `minimal-host` の束（`tests/port_contract.rs`）に `clock`（2 件）・`rng`・`secret_provider` が載った。欠けは `host_authorizer`（#5306）と `outbound_http`（#5305）。`host_authorizer` は束に載せていないだけで、契約テストは別の試験（`lib7_host24_substitute_authorizer_passes_the_port_contract`）で流す。`outbound_http` は `minimal-host` では流していない。
- 束の `HostPortReports::assert_clean` は欠けがある間は呼べないので、報告ごとに `Report::assert_clean` を呼ぶ。不合格の件数が 0 かを見る形と違い、表なし・0 件の表も不合格にする。
- 限界: 応答なしは包みが `Timeout` に写すだけで、実時間の打ち切りは見ない。`FixedRng` は予測できる値で、合格しても本番に使わない。結果は〔モック〕で、どの行も確定にしない（`ACPT-7`・`CG-2`）。

### 検知力の確かめ（一時の変更。コミットしていない）

束の試験の結果。`4eb889336` に 1 つずつ当て、`cargo test --locked -p fandhe-auth-minimal-host --test port_contract` を流した。どれも束の試験が落ち、終了コード 101 だった。

| 一時の変更 | 落ちた箇所 |
|---|---|
| `rng_report` を束から外す | `missing()` の照合（`rng` が欠けに出る） |
| `secret_provider_report` を束から外す | `missing()` の照合（`secret_provider` が欠けに出る） |
| `HostRng::another` が同じ種を返す | `rng` の報告の `HOST-25/distinct-instances` |
| 応答なしを `Unavailable` に写す | `secret_provider` の報告の `HOST-24/no-response` |
| `minimal-host-source` の `clock_report` を束から外す | 載せた (契約, 実装) の組の照合（`missing()` の照合は通る） |

## 3/6 外向き通信・イベント（#5305。名前は全て仮称）

- イベント: 契約テスト `crates/db-tests/src/contract/auth_event_sink.rs`（4 ケース。試験側の口は `AuthEventSinkProbe`）と入口 `suite::auth_event_sink` を足し、`HOST_PORTS` に載せた。`HOST_PORTS_WITHOUT_ENTRY` は空になった（公開項目は残す）。
- 事象は公開の `authorize_admin_action_recorded` の拒否で作り、core は変えていない。作る口は公開していない。この形で入口を作れるというのは Claude の読みで、決定ではない。
- 束: `minimal-host` と `third-party-host` に載せた。`minimal-host` の欠けは `host_authorizer`（#5306）だけ。
- 外向き通信: `minimal-host` の Plugin の口の中身（許可リストを持たない型）を、名前ごとに答える模擬の DNS と、台本つきの受け口へ流す（`src/outbound/port_contract_tests.rs`）。中身を crate の外へ出さないため、束の試験は `tests/port_contract.rs` から `src/port_contract_tests.rs`（`cfg(test)`）へ移した。crate の外から公開の口だけで流す形は `third-party-host` が持つ。
- client の打ち切り時間は 2 秒、待つ上限は 10 秒（試験の固定値）。打ち切りまで待つ送信があるので、束の試験は 1 件で 13 秒前後かかる（手元の実行）。
- 限界: イベントの種別は `AdminActionRejected` の 1 つだけで、ほかは確かめていない。秘匿の違反・記録の順・永続化は見ない。外向き通信の接触は受け口が観測した分で、経路の無い宛先への接続の試みは観測できない。TLS・時間切れ・到達不能の注入では、受け口が観測するのは SNI のホスト名と宛先だけで、記録する URL は注入した側の値のため、これらの接触の URL 照合はパスを確かめていない。TLS の名前の不一致と接続ごとの許可リストは契約の範囲外。結果は〔モック〕で、どの行も確定にしない（`ACPT-7`・`CG-2`）。

### 検知力の確かめ（一時の変更。コミットしていない）

`cargo test --locked -p fandhe-auth-minimal-host --lib -- port_contract` の束の試験の結果。どれも落ちた。

| 一時の変更 | 落ちた箇所 |
|---|---|
| 2 ポートの報告を束から外す | `missing()` の照合 |
| Plugin の口の解決結果の検査を外す | `outbound_http` の `HOST-8/resolved-addresses`・`HOST-8/rebinding`・`HOST-7/failure-kinds` |
| 解決結果の先頭の 1 件だけを検査する | `outbound_http` の `HOST-8/resolved-addresses` |
| `MemorySink` が失敗を `Ok` にする | `auth_event_sink` の `HOST-12/failure-kinds`・`HOST-24/no-response` |
| `MemorySink` が積まない | `auth_event_sink` の `HOST-24/recorded`・`HOST-12/failure-kinds`・`HOST-25/concurrent` |

契約のケースを空の合格にした形では、変異の試験（`host12_host24_auth_event_sink_contract_passes_and_detects`）が落ちることを先に確かめた。

## 4/6 認可（#5306。名前は全て仮称）

- 束: `minimal-host` の束が `HOST_PORTS` の 6 ポートを全部載せ、束の `assert_clean` を呼ぶ形になった。単独の認可の試験（`lib7_host24_substitute_authorizer_passes_the_port_contract`）は束へ畳んだ。
- 認可の契約テスト・入口・変異の試験（`crates/db-tests/tests/port_contract/`）は既にあり、変えていない。
- 限界: 引数で引き分けるのは試験の包み `Authorizer` で、`FixedAuthorizer` 自体は引数を見ない。流した対象は実質は包みである。
- 限界: 応答なしは包みが `Timeout` に写すだけで、実時間の打ち切りは見ない。`DecisionScope` は自己申告で、固定の方針そのものの正しさは見ない。`AttemptGate`（`HOST-26`）など束の対象外の口は引き続き見ない。
- 限界: 束の合否は最後の `assert_clean` で 1 回だけ見る。どれかのポートの準備（外向き通信の CA・模擬 DNS・受け口など）が panic すると、そこで試験が落ち、ほかのポートの結果は出ない。合格にはならないが、同時に壊れたほかのポートは、準備を直して流し直すまで見えない。載せる順を変えても同じである。
- 結果は〔モック〕で、どの行も確定にしない（`ACPT-7`・`CG-2`）。

### 検知力の確かめ（一時の変更。コミットしていない）

`70c16a6fa` に 1 つずつ当て、`cargo test --locked -p fandhe-auth-minimal-host --lib -- port_contract` を流した。どれも束の試験が落ち、終了コード 101 だった。

| 一時の変更 | 落ちた箇所 |
|---|---|
| `host_authorizer_report` を束から外す | `assert_clean` の `missing ports` |
| `FixedAuthorizer` が失敗を `Ok(Allow)` にする | `host_authorizer` の `HOST-15/failure-kinds`・`HOST-24/no-response` |
| 包みが応答なしを `Ok(Deny)` に写す | `host_authorizer` の `HOST-24/no-response` |
| 包みの鍵で対象を無視する | `host_authorizer` の `HOST-14/scoped-decision`・`HOST-25/concurrent` |
| `minimal-host-source` の `clock_report` を束から外す | 載せた (契約, 実装) の組の照合（`assert_clean` は通る） |

## 5/6 並行（#5307。名前は全て仮称）

- 6 ポート: `minimal-host` の代替を実スレッド 64 本で呼ぶ（`src/port_concurrency_tests.rs`）。`clock` を除く 5 ポートは試行ごとにそろえて呼ぶ。そのうち外向き通信を除く 4 ポートは各 100 試行（6,400 呼び出し）。外向き通信だけは 1 要求ごとに実際の TLS とスレッドを使うので 4 試行（256 要求。16 の宛先を 4 本ずつで共有）。不合格はポート名つきで全部まとめて出し、`PORTS` の名前を `HOST_PORTS` と照合する。`clock` は公開の表の `HOST-25/non-decreasing-concurrent` を流す（開始時に 1 回だけそろえ、各スレッドが 100 回続けて読み、最後に呼び出し元が 1 回読む）。
- 値の入れ替えの割り込み（#7768 からの引き継ぎ）: `src/memory_store/session_value_race_tests.rs`。各 100 試行。同じ旧い値の入れ替えを 64 本同時に出して成功が 1 件だけであること（`SESS-16`）、入れ替え 8 本と本人の失効 1 本を同時に出して失効した行が戻らないこと（`AUDB-2`）を見る。
- `Send + Sync` と、非同期の 4 ポートの future が `Send` であることは、総称の関数でコンパイル時に固定した。
- 所要時間: `d5ab5866d` で、ビルド済みの状態から `cargo test -q --locked -p fandhe-auth-minimal-host --lib -- host25_substitute host25_ports_require session_value_race`（新しい試験 4 件）を続けて 20 回流し、全部通った。全体は約 22 秒、試験の実行は 1 回あたり 0.47〜2.16 秒（論理 10 CPU の手元。ほかの作業と共用）。CI の時間は未計測。
- 限界: スレッドの重なりは確率的で、合格は競合が無いことの証明ではない。同じプロセスの中だけを見る。`db-tests` の非同期の 4 ポートの `HOST-25` のケースは 1 スレッドの交互の poll のままで変えていない。定数を返す代替（`FixedClock`・`FixedAuthorizer`・`FixedHttp`）は混線を観測できないので流さず、認可は実質は試験の包み `Authorizer` を見ている。結果は〔モック〕で、どの行も確定にしない（`ACPT-7`・`CG-2`）。
- 限界: `clock` は、状態を持たない `SourceClock` に試験の `fetch_add` を渡したもので、実質は渡した源と素通しを見ている。下の符号の反転は逐次でも落ちる種類である。並行のときだけ壊れる読み直しの変異は、20 回のうち 1 回しか落ちなかった。
- 限界: スレッドを作れなかったときは、先に作ったスレッドが `Barrier` で待ち続け、試験は落ちずに止まる（CI では job の打ち切りで止まる）。

### 検知力の確かめ（一時の変更。コミットしていない）

`2583ec525` に 1 つずつ当て、各 20 回流した。コマンドは `cargo test -q --locked -p fandhe-auth-minimal-host --lib -- <絞り込み>`（値の入れ替えは `session_value_race`、ほかは `port_concurrency_tests::host25_substitute`）。どれも 20 回とも終了コード 101 だった。

| 一時の変更 | 落ちた箇所 |
|---|---|
| `renew_value` の確認と書き込みを別のロックに分ける | 値の入れ替えの 2 件。`race_tabs_*` の試験は通ったまま |
| `FixedRng` の `fetch_add` を読みと書きに分ける | `rng`（出力の重複） |
| `StubSecrets` が最後に引かれた接続を別のロックから読み直す | `secret_provider` |
| `MemorySink` の追加を「写しを取る・足す・戻す」に分ける | `auth_event_sink`（欠け・重複） |
| 包み `Authorizer` が直前の問いの鍵を別のロックから読み直す | `host_authorizer` |
| Plugin の口が応答を共有の置き場を通して返し、別の要求の応答と入れ替わる | `outbound_http` |
| `SourceClock` が読み取った値の符号を反転する（値が減る） | `clock` |
| `PORTS` から `rng` の行を外す | `HOST_PORTS` との照合 |

追加の確かめ（見直しの後）。`d5ab5866d` に 1 つずつ当て、上と同じ形のコマンドで各 20 回流した。

| 一時の変更 | 結果（20 回中） |
|---|---|
| Plugin の口の `Pool` の鍵から host を落とす | 20 回落ちた。`outbound_http`（呼び出しの失敗） |
| `renew_value` の確認と書き込みを別のロックに分け、2 回目は確かめずに写した行を書く | 20 回落ちた。`audb_2_…` は 19 回落ち、内訳は「成功が 1 件まで」16 回・「失効した行が戻る」3 回 |
| `renew_value` の 1 回目のロックで行を写し、2 回目は旧い鍵の有無だけを見て写した行を書く | 9 回落ち、11 回は通ったまま。落ちた 9 回は全て `audb_2_…` の「失効した行が戻る」 |
| `SourceClock` が読んだ値を共有の置き場に書いて読み直す | 1 回落ち（`clock`）、19 回は通ったまま |

## 6/6 全体の実行（#5308）

AI が流した事実の記録で、判定ではない。結果は〔モック〕〔仮想〕で、どの行も確定にしない（`ACPT-7`・`CG-2`）。

- 流した commit: `660cc9b2c`（`main`。下の表は作業ツリーに変更が無い状態で流した）
- 日付: 2027-01-02。rustc 1.100.0。手元の計算機（ほかの作業と共用。1 分の負荷の平均は 17〜32）
- 出力は件数と終了コードだけを残す。ログは貼らない。

### 依存ポートの名指し

| コマンド（`cargo test --locked` に続ける指定） | 終了コード | 合格 / 不合格 / ignore / filtered out |
|---|---|---|
| `-p fandhe-auth-db-tests --lib` | 0 | 126 / 0 / 0 / 0 |
| `-p fandhe-auth-db-tests --test port_contract -- --nocapture` | 0 | 25 / 0 / 0 / 0 |
| `-p fandhe-auth-db-tests --test suite_entries` | 0 | 7 / 0 / 0 / 0 |
| `-p fandhe-auth-db-tests --test port_duties` | 0 | 11 / 0 / 0 / 0 |
| `-p fandhe-auth-minimal-host --lib -- port_contract port_concurrency session_value_race` | 0 | 5 / 0 / 0 / 228 |
| `-p fandhe-auth-third-party-host --test port_contract` | 0 | 1 / 0 / 0 / 0 |
| `-p fandhe-auth-third-party-host --test port_duties` | 0 | 4 / 0 / 0 / 0 |
| `-p fandhe-auth-core --lib -- secret_provider outbound_http host_authorizer auth_event_sink ports` | 0 | 239 / 0 / 0 / 3248 |

出力で名前と合格を確かめた試験: `lib7_host24_substitute_ports_go_into_the_port_bundle`・`host25_substitute_ports_answer_each_concurrent_call`・`host25_ports_require_send_and_sync`・`sess_16_threads_renew_one_old_value_once`・`audb_2_renewal_does_not_revive_a_revoked_session`・`lib11_host24_port_implementations_run_the_suites`。

### 3 crate の全体

| コマンド | 終了コード | 合格 / 不合格 / ignore |
|---|---|---|
| `cargo test --locked --no-fail-fast -p fandhe-auth-db-tests` | 0 | 1348 / 0 / 0 |
| `cargo test --locked --no-fail-fast -p fandhe-auth-minimal-host` | 0 | 408 / 0 / 5 |
| `cargo test --locked --no-fail-fast -p fandhe-auth-third-party-host` | 0 | 108 / 0 / 1 |

ignore の 6 件は、別の試験が起こす子プロセスの入口か補助プロセスの入口である。上の表は最初の実行の結果で、落ちた試験は無い。記録の後に同じコードで流し直し、件数は一致した。そのうち 1 回は、`db-tests` の全体が 570 秒の制限で打ち切られた（終了コード 124。その時点で 1240 合格・0 不合格）ので、対象を分けて流した（全て終了コード 0、合計 1348 / 0 / 0）。流し直しの内容は PR #8457 のレビューのコメントによる。

### ポートごとのケース数と変異

`minimal-host` の束の件数は、`assert_clean` の後に件数を出す行を一時的に足して取った（コミットしていない）。不合格は全て 0。

| 契約 | `auth_event_sink` | `clock`（実装 2 つ） | `rng` | `secret_provider` | `outbound_http` | `host_authorizer` | 合計 |
|---|---|---|---|---|---|---|---|
| 件数 | 4 | 2 + 2 | 6 | 8 | 8 | 5 | 35 |

`db-tests` の `port_contract` の変異は `mutant=` 191 行で、`Detected` 190、`Survived` 1（`clock/ResetsAfter(10000)`。時計の巻き戻りの `A2`。[t718-usage-limits.md](./t718-usage-limits.md) の 4 章）。

### 流していないもの・限界

- PostgreSQL の参照実装（保存先の契約で、依存ポートではない）と `make test`（workspace 全体）。
- 実際の名前解決と本番の TLS。
- 欠けた構成がコンパイル失敗になる試験（道具の承認 #6358 と試験 #6359 は、流した時点で open）。
- `660cc9b2c` より後の `main`。契約テストを変えた #8437 などを含むので、件数は今の `main` と違うことがある。
- `minimal-host` の打ち切り時間に頼る変異の試験 2 件は、以前に落ちたことがある（#8331。流した時点で open）。今回は落ちなかったが、原因は調べていない。
- 限界は上の各節と [t718-usage-limits.md](./t718-usage-limits.md) の 4 章。

## 残り

- 代替アダプターを束に載せる: 乱数・秘密（#5304）、外向き通信・イベント（#5305）、認可（#5306）。全ポートの並行（#5307）、結果の記録（#5308）。
- `AuthEventSink` は事象を core の外で作れず、契約テストの入口が無い。作る口を公開するかは未決（人の決定）。#5305 に影響する。
- `minimal-host` の `FixedHttp` は通信も名前解決もしないので、`outbound_http` の契約テストを流せない。`TestPluginOutboundClient` は `PluginOutboundSettings` の `dns_server` と `with_route` で解決と届け先を差し替えられるが、`OutboundHttpProbe`（URL ごとの台本・接触の記録・応答の注入）を実装した包みが無い。今の模擬の DNS は crate の中だけで、名前を見ずに答える。包みで流せるかは確かめていない。#5305 に影響する。
- `D-2026-11-21-12` が `TASK-727` に送った、欠けた構成のコンパイル失敗の試験の道具（`D-2026-11-21-8`）は、#5303〜#5308 のどれにも書かれていない。
- 走査（`suite_entries.rs`）は字面だけを見る。直の指定（`contract::port::`・`super::port::`）と、まとめた形を含む `use` の文は数えるが、`use crate::contract::*;` や `contract` の別名を経た使い方は見つけない。`contract::port` の部品を使わないポートの契約も数えない。
- 全ての契約は `HOST_PORTS` か `NOT_HOST_PORTS`（`suite_entries.rs`）への分類を求める。ポートを `NOT_HOST_PORTS` に入れる誤りと、`TABLES`・`EMPTY_TABLES` に載らない形の入口は見つけない。
- 2026-12-31 の追記（上の行は記録した時点のもの）: 乱数・秘密は束に載せた（#5304）。
- 2027-01-01 の追記（上の行は記録した時点のもの）: 欠けた構成の試験の道具は #6357〜#6359 が持つ（道具の比較は #6357 の記録。PR #8371）。
- 2027-01-01 の追記（上の行は記録した時点のもの。#5305）: `AuthEventSink` の入口と、外向き通信・イベントの束への追加は入った（上の 3/6）。`AuthEvent` を作る口を公開するかは未決のままで、残りの種別を確かめるにはその決定か、ほかの公開の操作が要る。
- 2027-01-01 の追記（上の行は記録した時点のもの。#5306）: 認可は束に載せた（上の 4/6）。残りは全ポートの並行（#5307）と結果の記録（#5308）。
- 2027-01-02 の追記（上の行は記録した時点のもの。#5307）: 全ポートの並行は入った（上の 5/6）。残りは結果の記録（#5308）。
- 2027-01-02 の追記（上の行は記録した時点のもの。#5308）: 全体を流した結果は上の 6/6 に記録した。残りは欠けた構成の試験（#6358・#6359）と、`AuthEvent` を作る口を公開するかの未決。
