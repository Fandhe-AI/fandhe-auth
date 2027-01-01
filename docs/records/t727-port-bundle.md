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

## 残り

- 代替アダプターを束に載せる: 乱数・秘密（#5304）、外向き通信・イベント（#5305）、認可（#5306）。全ポートの並行（#5307）、結果の記録（#5308）。
- `AuthEventSink` は事象を core の外で作れず、契約テストの入口が無い。作る口を公開するかは未決（人の決定）。#5305 に影響する。
- `minimal-host` の `FixedHttp` は通信も名前解決もしないので、`outbound_http` の契約テストを流せない。`TestPluginOutboundClient` は `PluginOutboundSettings` の `dns_server` と `with_route` で解決と届け先を差し替えられるが、`OutboundHttpProbe`（URL ごとの台本・接触の記録・応答の注入）を実装した包みが無い。今の模擬の DNS は crate の中だけで、名前を見ずに答える。包みで流せるかは確かめていない。#5305 に影響する。
- `D-2026-11-21-12` が `TASK-727` に送った、欠けた構成のコンパイル失敗の試験の道具（`D-2026-11-21-8`）は、#5303〜#5308 のどれにも書かれていない。
- 走査（`suite_entries.rs`）は字面だけを見る。直の指定（`contract::port::`・`super::port::`）と、まとめた形を含む `use` の文は数えるが、`use crate::contract::*;` や `contract` の別名を経た使い方は見つけない。`contract::port` の部品を使わないポートの契約も数えない。
- 全ての契約は `HOST_PORTS` か `NOT_HOST_PORTS`（`suite_entries.rs`）への分類を求める。ポートを `NOT_HOST_PORTS` に入れる誤りと、`TABLES`・`EMPTY_TABLES` に載らない形の入口は見つけない。
- 2026-12-31 の追記（上の行は記録した時点のもの）: 乱数・秘密は束に載せた（#5304）。
- 2027-01-01 の追記（上の行は記録した時点のもの）: 欠けた構成の試験の道具は #6357〜#6359 が持つ（道具の比較は #6357 の記録。PR #8371）。
