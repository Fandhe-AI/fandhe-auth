# TASK-718 10/10 契約テストの使い方（組込み先と Plugin の作者向け。#5240）

根拠は `LIB-11`・`LIB-12`・`LIB-13`。手順の書き方とコマンドの形は Claude の案で、決定は ID で引く。名前はすべて仮称。
契約テストの合格は、行の「確定」にも充足の根拠にもしない（`ACPT-7`・`CG-2`）。
**この合格だけで本番に使わない。** 見ない範囲と、別に確かめる項目は [t718-usage-limits.md](./t718-usage-limits.md) にある。
適合性の下限と、通すための手順（`TASK-801`・#5383）はこの文書に書かない。
2027-01-02 追記（#5383。上の文は記録した時点のもので、書き換えない）: 通すための手順は [t801-host-steps.md](./t801-host-steps.md) に書いた。

## 1. 使える時期と取得

**最初の公開までは、この手順は実行できない**（`D-2026-12-25-1` の (3)(a)）。

- 取得は crates.io。git 依存は使わない（`DPOL-25`）。
- 契約テストの crate `fandhe-auth-db-tests` は `[dev-dependencies]` に置く。通常の依存に入れない。
- `fandhe-auth-db-tests` と本体の crate（`fandhe-auth-core` など）は、同じ版に `=` で固定する（`D-2026-12-24-10`）。契約テストの組の表の版は別に照らさない。

```toml
[dependencies]
fandhe-auth-core = "=<版>"

[dev-dependencies]
fandhe-auth-db-tests = "=<版>"
```

- 版は、版の番号と `Cargo.lock` の `checksum` で識別する（`D-2026-12-25-1` の (3)(a)）。crate の中の `.cargo_vcs_info.json` の commit は補助にだけ使う。
- checksum の取り出し例。0 行は「調べられなかった」と扱う（path の依存には checksum が無い）。使う `fandhe-auth-*` の crate の数だけ行が出ることを照らす。行が無い crate は、checksum で識別できていない。

```bash
awk '/^\[\[package\]\]/{n="";v=""} /^name = /{n=$3} /^version = /{v=$3} /^checksum = /{if(n ~ /^"fandhe-auth-/)print n,v,$3}' Cargo.lock
```

## 2. 流し方（共通）

1. 入口に渡すものを用意する。渡すものは入口で違う。
    - 3.1 の core の保存の契約と台帳、3.2 の Plugin、3.3 の依存ポートは、非同期の入口に `factory` を渡す。保存先の `factory` は、呼ぶたびに ID を登録していない新しい保存先を返す。
    - 3.1 の `session_token_store`・`session_logout_store`・`pending_start_store`・`pending_seal_port` と、それらの任意の入口は同期の関数で、`factory` ではなく試験側の環境の実装（`&E`）を受ける。ほかの引数（時間を進める関数・応答の上限など）は入口で違う（[t325-store-usage.md](./t325-store-usage.md)・[t538-pending-contract.md](./t538-pending-contract.md)）。
2. `fandhe_auth_db_tests::suite` の `<契約>` か `<契約>_report` を呼ぶ。`<契約>` は不合格か 0 件で試験を失敗させる。`<契約>_report` は件数の報告を返すので、`assert_clean` を必ず呼ぶ。
3. 不合格・0 件は試験の失敗として扱う。期待を緩めない（`AUDB-6`）。
4. `cargo test --locked` で流す。5 章で本番と比べる組込み先は、`cargo test --locked -p "$PROD_CRATE" --features "$PROD_FEATURES"` で流す。本番が既定の feature を切るなら `--no-default-features` も足す（5 章と同じ指定）。
5. `cargo test` の終了コード 0 だけで、流したと扱わない。`#[ignore]`・名前の絞り込み・`cfg` で外れた試験と、完了まで進めていない非同期の入口は、何も流さずに成功する。DB などが要って `#[ignore]` を付けた試験は `-- --include-ignored` を付けて流す。出力の passed・ignored・filtered out の件数と、入口を呼ぶ試験の名前を照らし、流れていない入口は「流していない」と記録する。

準備用の trait は `db-tests` のものなので、本番の型ではなく、試験側の包みの型に実装する。
非同期の入口は、使う実行環境の `block_on` などで完了まで進める。

## 3. 種類ごと

### 3.1 保存先

実装した契約の入口を全部流す。入口が流す表は `suite::TABLES`、表はあるがケースが 0 件で流さないものは `suite::EMPTY_TABLES`（`rate_limit` は入口も無い）。表は呼び出し側で選べない。`client` の口（`session_token_store`・`session_logout_store`・`pending_start_store`・`pending_seal_port`）は `TABLES` に載らないので、下の表で照らす。

| 対象 | 入口（`suite::…`） | 注意 |
|---|---|---|
| core の保存の契約 | `audit`・`auth_code`・`credential`・`device_request`・`enrollment`・`external`・`identity_link`・`invitation`・`issuance`・`pending_authz`・`principal`・`recovery_code`・`recovery_flow`・`revocation`・`session`・`signing_key`・`token`・`webauthn_state`・`type_roundtrip`・`pairwise_id` | 実装した分を全部流す |
| 台帳の保存先の候補 | `ledger_candidate` | 台帳の 2 つの契約（`tombstone_ledger`・`ledger_application`）をまとめて流す |
| 台帳の残り | `distinct_ledgers`・`ledger_identity`・`ledger_backed`・`ledger_effects`・`ledger_invitations`・`ledger_settlement`・`ledger_raw_records`・`principal_state` | `distinct_ledgers`・`ledger_identity` は `ledger_candidate` に入らない。`ledger_effects`・`ledger_invitations`・`ledger_settlement` は `ledger_candidate` の後、`ledger_raw_records` の前に流す（後者は番号が止まった状態で終わる） |
| `client` の更新の保存の口 | `session_token_store` | `session_token_store_interleaved` は模擬専用。`session_late_commit_store` は、保存の失敗と遅れを起こせるときに使う任意の入口 |
| ログアウトの保存の口 | `session_logout_store` | `SessionLogoutStore` を実装するなら流す義務がある。流し忘れは機械では気付けない |
| 開始した値の保存の口 | `pending_start_store` | `pending_start_store_faults` は、保存の失敗を起こせるときの任意の入口 |
| 開始した値の暗号の口 | `pending_seal_port` | |

- 更新の保存の口の手順は [t325-store-usage.md](./t325-store-usage.md) を引く。別に確かめる項目は [t718-usage-limits.md](./t718-usage-limits.md) の 2.2。
- 開始の値の保存と暗号の口は [t538-pending-contract.md](./t538-pending-contract.md) を引く。
- 前提（`SessionExpirySeed` のスコープの有無など）は `crates/db-tests/src/suite.rs` の冒頭の説明に従う。

### 3.2 外部ログイン Plugin

共通の組と方式の組の両方を流す（`LIB-12`・`PLG-44`）。`suite::plugin_report` は、記述子の方式に割り当てた組を両方流す。

1. `suite::plugin_report` で報告を作る。
2. 登録の前に `PluginReport::assert_clean_for(&descriptor, core_version)` を呼ぶ。
    - `descriptor` は、登録に渡すものそのもの。
    - `core_version` は、組込み先が登録先と決めた本体の版。`report.core_version()` を渡すと照合にならない。
3. 失敗したら登録しない。本体の登録の口は合否を見ないので、呼び出し側で止める。
4. 登録する組み立てを変えるたびに流し直す。

SAML の方式の組は 0 件で、SAML の Plugin は合格にならない（`TASK-745`）。組の割り当てと形は [t718-plugin-suite.md](./t718-plugin-suite.md)。

### 3.3 依存ポート

`clock`・`rng`・`secret_provider`・`host_authorizer`・`outbound_http` を流す。試験側の口と限界は [t718-port-suite.md](./t718-port-suite.md)、別に確かめる項目は [t718-usage-limits.md](./t718-usage-limits.md) の 4 章。`AuthEventSink`・`AttemptGate` と、`client`・`plugin-oidc` の通信の口の入口は無い。

2026-12-31 追記（`TASK-727`・#5303。上の文は記録した時点のもので、書き換えない。名前は仮称）: 流し忘れを防ぐには、各ポートの `<ポート>_report` の結果を `suite::HostPortReports` の `with` で足して `assert_clean` を呼ぶ。`suite::HOST_PORTS` の報告が欠ければ失敗する。例は `crates/third-party-host/tests/port_contract.rs`。

2027-01-01 追記（`TASK-727`・#5305。上の文は記録した時点のもので、書き換えない。名前は仮称）: `AuthEventSink` の入口 `suite::auth_event_sink` が入った（試験側の口は `AuthEventSinkProbe`）。見る事象は `AdminActionRejected` の 1 種だけである。

2027-01-01 追記（#8343。上の「入口は無い」のうち `AttemptGate` と通信の口の分は記録した時点のもので、書き換えない）: 次の入口を足した（名前は仮称）。使い方の例は `crates/third-party-host/tests/port_duties/`。`AuthEventSink` の分は上の追記のとおり。4 つの入口の報告 `PortDutyReport` は `suite::HostPortReports` の束に含まれず、`assert_clean` は流し忘れを不合格にしないので、入口ごとに `assert_clean` を呼ぶ。

| 口 | 入口 | 実装する試験側の trait |
|---|---|---|
| `AttemptGate` | `suite::attempt_limit` | `AttemptLimitEnvironment` |
| `JwksFetch` | `suite::jwks_fetch` | `JwksFetchUnderTest`（検査済みの接続と口を受けて、本番の実装を 1 回呼ぶ） |
| `RefreshRequestPort` | `suite::refresh_request` | `RefreshRequestEnvironment`（模擬の Provider） |
| `RefreshRevocationPort` | `suite::refresh_revocation` | `RefreshRevocationEnvironment`（模擬の Provider） |

`abandon` か `set_fault` ができない実装では、その件が「確かめられない」になり、`attempt_limit` は失敗する。これは実装の不合格を意味しない。`attempt_limit_report` の結果に、その件名と理由を記録し、合格に数えない。

`jwks_fetch`・`refresh_request`・`refresh_revocation` には、future を進める関数と呼び出し 1 回の上限の時間も渡す。上限は、口の実装の打ち切り時間より長くする。各入口の `_report` は、ケースごとの結果と確かめていないことを返す。

2027-01-02 追記（`TASK-727`・#5308。上の文は記録した時点のもので、書き換えない。名前は仮称）:

- 依存ポートは 6 つの報告を `suite::HostPortReports` に足して `assert_clean` を呼ぶ。同じポートに実装が 2 つあるとき、2 つ目の流し忘れは `assert_clean` で見つからないので、載せた（契約・実装）の組を照合する。照合の例は `crates/minimal-host/src/port_contract_tests.rs`、crate の外から流す例は `crates/third-party-host/tests/port_contract.rs`。
- 公開の `HOST-25` のケースは、非同期の 4 ポートでは 1 スレッドの交互の poll で見る。非同期の 4 ポートには、実スレッドの並行を流す公開の入口が無いので（実スレッドで流す公開のケースは、`clock` の `HOST-25/non-decreasing-concurrent` と `rng` の `HOST-25/unique-concurrent` の 2 件だけ）、組込み先は自分の実装を実スレッドから同時に呼ぶ試験を書く。スレッドの重なりは確率的で、合格は競合が無いことの証明ではない。形の例は `crates/minimal-host/src/port_concurrency_tests.rs`（crate の中の試験で、そのまま呼び出せる部品ではない）。
- 全体を流した結果は [t727-port-bundle.md](./t727-port-bundle.md) の 6/6 にある。

### 3.4 例

`crates/third-party-host/tests/` の `contracts.rs`（保存の一部）・`plugin_contract.rs`・`port_contract.rs`・`session_token_store.rs`・`pending_start_store.rs`・`pending_seal_port.rs` が、crate の外から公開の口だけで流す形の例である。

## 4. 本番の依存に契約テストが混ざらないことの確かめ（CI に入れる）

本番の組み立ての crate ごとに、本番と同じ feature、全 target、通常とビルドの依存で調べる（`D-2026-12-24-9`・`D-2026-12-24-10`）。
`--all-features` は使わない。本番が既定の feature を切るなら `--no-default-features` も足す。この節を手順の正とする。
スクリプトのファイルに書いて `bash` で流す。

```bash
[ -n "${PROD_CRATE:-}" ] && [ -n "${PROD_FEATURES+x}" ] || { echo "cannot inspect" >&2; exit 2; }
out="$(cargo tree --locked -p "$PROD_CRATE" -e normal,build --target all --features "$PROD_FEATURES" --prefix none)" || { echo "cannot inspect" >&2; exit 2; }
case "$out" in "$PROD_CRATE v"*) ;; *) echo "cannot inspect" >&2; exit 2 ;; esac
printf '%s\n' "$out" | awk '$1 == "fandhe-auth-db-tests" { n++ } END { print n + 0; exit (n > 0) }' || exit 1
```

- 合格は、終了コード 0 で出力が `0`。1 は混入、2 は調べられなかった（`PROD_CRATE` が空か未指定・`PROD_FEATURES` が未指定・失敗・空の出力。0 件と読まない）。既定の feature だけなら `PROD_FEATURES` に空文字を明示する。
- 陰性の対照: 試験の依存を一時的に通常の依存へ移すと終了コード 1 になる。確かめたら戻す。
- 限界: CI に入れなければ効かない。ソースの写しと、別名の再公開は見えない。

## 5. 試験と本番で版と feature の解決が同じかの比較

契約テストを流した組み立てと本番の組み立てで、本体と Plugin の版・feature が違わないかを比べる（`D-2026-12-24-8`）。コマンドの形は Claude の案。
`TARGET_CRATES` は、本番の依存に入る本体の crate と、使う Plugin の crate を空白で区切って並べる。`bash` で流す。
`PROD_DEFAULT_FEATURES` には、本番が既定の feature を使うなら `on`、切るなら `off` を指定する。`off` のときは 3 つの `cargo tree` すべてに `--no-default-features` を足す。
前提は、契約テストを `PROD_CRATE` の `[dev-dependencies]` で、2 章の手順 4 の指定のまま流していること。`PROD_CRATE` の直接の dev 依存に `fandhe-auth-db-tests` が無ければ、終了コード 2 にする。
workspace のルートで `-p` を付けずに流した場合や、別の feature の指定で流した場合は、`match` でも確かめたと扱わない。

```bash
set -u
set -f
[ -n "${PROD_CRATE:-}" ] && [ -n "${PROD_FEATURES+x}" ] || { echo "cannot inspect" >&2; exit 2; }
case "${PROD_DEFAULT_FEATURES:-}" in on) no_default="" ;; off) no_default="--no-default-features" ;; *) echo "cannot inspect: PROD_DEFAULT_FEATURES must be on or off" >&2; exit 2 ;; esac
set -- ${TARGET_CRATES:-}
[ "$#" -gt 0 ] || { echo "cannot inspect: no target crate" >&2; exit 2; }
list() {
  out="$(cargo tree --locked -p "$PROD_CRATE" -e "$1" --target all --features "$PROD_FEATURES" $no_default --prefix none --no-dedupe -f '{p}|{f}')" || return 2
  printf '%s\n' "$out" | awk '{ for (i = 1; i <= split(t, a, " "); i++) if ($1 == a[i]) { print; break } }' t="$TARGET_CRATES" | LC_ALL=C sort -u
}
dev_="$(cargo tree --locked -p "$PROD_CRATE" -e dev --target all --features "$PROD_FEATURES" $no_default --depth 1 --prefix none)" || { echo "cannot inspect" >&2; exit 2; }
printf '%s\n' "$dev_" | awk '$1 == "fandhe-auth-db-tests" { f = 1 } END { exit !f }' || { echo "cannot inspect: no contract test in dev-dependencies" >&2; exit 2; }
prod="$(list normal,build)" || { echo "cannot inspect" >&2; exit 2; }
test_="$(list normal,build,dev)" || { echo "cannot inspect" >&2; exit 2; }
for c in $TARGET_CRATES; do
  printf '%s\n' "$prod" | awk -v c="$c" '$1 == c { f = 1 } END { exit !f }' || { echo "cannot inspect: $c" >&2; exit 2; }
done
diff_="$(LC_ALL=C comm -3 <(printf '%s\n' "$prod") <(printf '%s\n' "$test_"))" || exit 2
if [ -n "$diff_" ]; then echo "mismatch: $(printf '%s\n' "$diff_" | awk '{print $1}' | tr '\n' ' ')"; exit 1; fi
echo "match: $(printf '%s\n' "$prod" | wc -l)"
```

- 合格は終了コード 0。1 は、本番側と試験側の行が違う（どちらか片方にだけある版・feature を含む。止めて原因を調べる）。2 は調べられなかった（`PROD_DEFAULT_FEATURES` が `on`・`off` 以外か未指定、対象の指定が空、対象の行が 0 行、直接の dev 依存に契約テストが無い、を含む）。
- 契約テストを本番と別の crate や別の workspace で流す構成は、この手順では比べられない（一致を確かめたと扱わない）。workspace を分けているときは、少なくとも両方の `Cargo.lock` の版と checksum を比べる（feature の一致は確かめられない）。
- `cargo tree` の出力には手元のパスが入ることがあるので、そのまま記録や公開の場に貼らない。
- 限界: CI に入れなければ効かない。流した実装が本番と同じであることは、型では防げない。

## 6. 記録すること

版の番号・checksum・実行日・コマンド・終了コード・件数（「確かめられない」の件数と名前、宣言した組を含む。合格に数えない）・不合格のケースの ID・流した入口と流さなかった入口。判定の欄は人が書く。
本体の版を上げる前に、契約テストを流し直す。

## 7. 変異（検知力の根拠）

契約を壊した実装（変異）は公開しない。渡すのは変異の一覧と検知の結果だけである（`D-2026-12-25-1` の (3)(b)）。見ない範囲は手順に書く（同 (3)(c)）。
組込み先は、ケースが空でないこと（落とすべき実装を落とすこと）を自分の環境では確かめられない。
一覧と結果は [t718-mutations.md](./t718-mutations.md)・[t718-mutations-plugin-port.md](./t718-mutations-plugin-port.md)・[t718-mutations-fakes.md](./t718-mutations-fakes.md) と、`t718-detect-storage.md`・`t718-detect-plugin.md`・`t718-detect-port.md`。
検知できなかった形と確かめていない範囲は [t718-undetected.md](./t718-undetected.md)。
