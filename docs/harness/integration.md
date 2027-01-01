# 結合試験のハーネス: 構成の下書き

`TASK-10`（結合試験のハーネス。MS-1）の構成の下書き。1/6（#90）で枠と起動・停止の入口を置いた。6/6（#95）で使い方とサンプルを追記した。
仕様は spec の `TASK-10` で引く（本文は写さない）。この文書は下書きで、crate の名前・置き場は仮称、人が確定する。

## 目的と範囲

最小の組込み先（`TASK-716`）・DB・RP の stub・console の stub をつなぐ、本体の結合試験の最小のハーネス。

含めないもの:

- 複数インスタンス・前段のリバースプロキシ・TLS の終端を含む統合の試験（組込み先の担当）
- 本番の前段を通した構成（`TASK-97`）
- E2E（`TASK-11`。`docs/harness/e2e.md`）・計測と負荷（`TASK-12`）

DB を共有する 2 つの呼び出し元で表す試験（`TASK-241`）は、このハーネスの構成には足さず `crates/adapter-pg/tests` に置く。起動手順は [task-241-revocation.md](../records/task-241-revocation.md)。

## 構成要素

| 種類（`ComponentKind`） | 担当の段 | 実体 | 形 |
| --- | --- | --- | --- |
| `Database` | 2/6（#91。実体あり: `database::Database`） | `dev/postgres`（`TASK-5`） | 外部プロセス（`docker compose`） |
| `Host` | `TASK-716`（#7886。実体あり: `host::HostComponent`） | 最小の組込み先 `crates/minimal-host`（保存先は型で選ぶ。既定はメモリ） | in-process |
| `RpStub` | 3/6（#92。実体あり: `rp_stub::RpStubComponent`） | `crates/rp-stub`（`TASK-7`） | in-process（sans-IO。ソケットなし） |
| `ConsoleStub` | 4/6（#93。実体あり: `console_stub::ConsoleStubComponent`） | `crates/console-stub`（`TASK-8`） | in-process（sans-IO。ソケットなし） |

実体は `fandhe_auth_it_harness::Component` を実装して置く。種類はこの 4 つだけで、増やさない。

## 起動と停止

- 入口は Rust の API: `Harness::start(HarnessConfig) -> RunningHarness`、`RunningHarness::stop()`。
- 起動順は Database → Host → RpStub → ConsoleStub、停止はその逆。渡した順には依らない。
- 同じ種類の重複は起動前にエラー（複数インスタンスを作らない）。
- 起動の途中で失敗したら、起動済みを逆順に停止してから誤りを返す。`Drop` でも停止を試みる。
- 誤りは種類と構成要素の種類だけを持つ。秘密値・接続文字列を載せない（`SECR-11`・`SECR-23`）。

Database の起動: 試験ごとに固有の compose project 名・空きポート（既定）で `dev/postgres/compose.yaml` を
`docker compose up -d --wait` し、ループバックだけの公開・ホストからの到達・`sslmode=require` の接続を確かめる。
どれかが満たされなければ起動の失敗にする（fail-closed）。停止は `down --volumes`。

起動の入口を make ターゲットにしない理由: パスワードを make から渡せないため（`SECR-6`）。
Docker を使う試験の入口 `make it-db` は、パスワードを試験プロセスの中で生成するので、この理由に当たらない。

RP の stub の起動: `RpStubComponent::new(RpStubConfig)` を作り、`Box` に入れる前に `handle()` で
`RpStubHandle` を取る。起動は設定から模擬一式（JWKS・生存確認・`fandhe-auth` の JWKS 取得・変更のフィード）を
組んでハンドルに置くことで、ソケット・スレッド・子プロセスは作らない。試験は `handle.with(|s| ..)` で起動中の模擬を
呼ぶ。起動前と停止後は `None`。鍵・期待値の要る受け口（本人トークン・Logout Token・assertion）はセッションに
含めず、`session.config()` から試験が組む。障害注入は `TASK-13` の担当（[fault-injection.md](fault-injection.md)）。

console の stub の起動: `ConsoleStubComponent::new(ConsoleStubConfig, AgentCredentialConfig)` を作り（両方必須。
既定値なし）、`Box` に入れる前に `handle()` で `ConsoleStubHandle` を取る。起動は設定から模擬一式（introspection・
配送の時点の確認・資格情報の発行と失効の呼び出し）を組んでハンドルに置くことで、ソケット・スレッド・子プロセスは作らない。
相手側の口の偽物（`Scripted*Ports`）はセッションに含めず、試験が渡す。console の stub と RP の stub の結線は作らない
（RP の stub に `ADLG-31` ③ の口が無い）。

Host の起動（`TASK-716`・#7886）は次の順で組む。

1. `MinimalHost::new(&config, ports)` で作る（設定の検査 `HOST-17` を通らなければ作れない。認可の結果は呼び出し側が明示する）。
2. 要る模擬 Plugin を `register_plugin` で登録する（`MockPlugin` と引数の型は `fandhe_auth_minimal_host` の再公開から使う）。
3. `HostComponent::new(host)` を作り、`Box` に入れる前に `handle()` で `HostHandle` を取る。
4. `Harness::start` で起動する。

試験は `handle.with(|h| ..)` で起動中の組込み先を呼ぶ。起動前と停止の開始後は `None`。`handle.accept()` は受付の値を返し、
手放すまで停止は進行中に数える。停止は `HostComponent::with_stop_limit` の上限まで待つ（指定が無ければ待たない）。
時間切れは `StopFailed`。もう一度停止できるのは `Component::stop` を直接呼ぶ場合だけで、
`Harness::start` で起動した場合は停止し直せない（`RunningHarness::stop` はハーネスを消費し、Host が失敗しても残りの停止へ進む）。`f` の中で同じ組込み先は停止しない（自分を待つ。#8208、[t716-drain-stop.md](../records/t716-drain-stop.md)）。
再起動はできず、停止すると保存先の値は捨てる（メモリの保存先は状態も消える）。`started real` は「stub の構成要素ではない」の意味で、
本番の組込み先を動かした意味ではない。結果は〔仮想〕〔モック〕で、確定に数えない（`ACPT-7`）。

保存先は型で選ぶ（`MinimalHost::with_store`。`new` はメモリ版）。起動後にしか作れない保存先は
`HostComponent::deferred(build)` で起動時に組み立て、`build` が `None` なら起動の失敗になる（#7888）。
DB 版は `adapter-pg` の試験の側で組む（`crates/adapter-pg/tests/common/minimal_host.rs`。`PgHostStores` が参照実装の store を欄に持つ）。

1. `Database` の `endpoint_handle()` を先に取る。
2. `deferred` の中で接続情報を読み、接続して表を作り、`pg_host` で組み立てる。`build` と `handle.with` の中で `block_on` するので、
    試験は `#[tokio::test]` でなく同期の `#[test]` と multi-thread の runtime にする。
3. 停止の前にプールを閉じる（`PgHostStores::close`）。

`adapter-pg` の `tests/minimal_host_pg.rs` が例で、DB を使う試験は `make it-db` で流す。参照実装に無い保存先は
`docs/records/task-716-harness-wiring.md` に挙げる。

DB の遮断を Host に効かせるときは、転送器 `DbFaultProxy` を挟む（#7889。例は `adapter-pg` の `tests/minimal_host_fault_pg.rs`）。

1. `DbFaultProxy::start_for(db.endpoint_handle())` を Harness の起動の前に作る。
2. `deferred` の中では `proxy.proxied_endpoint()` の接続情報で組み立てる。検証用には転送器を通らない直結のプールを別に作る。
3. `block`・`release_block` と重なる操作は流さない（`ORST-17`）。時間切れ・転送の失敗は比較不能とし、本体の拒否に数えない。

時計のずれを Host に効かせるときは `HostClock` を通す（#7887。例は `it-harness` の `tests/host_clock.rs`）。

1. `ClockSkewInjector` を作り、`HostClock::new(injector.clock())` の `port()` を `HostPorts::new` に渡す。
2. 判定は `HostClock::judge` を通して呼ぶ。`Err` は時刻を読めなかった比較不能で、合格にも拒否にも数えない。その Host は使い続けない。
3. `ClockSkewInjector::finish` で記録を確定する。

停止と再起動の試験だけは、`minimal-host` を子プロセスで動かす（#7890。`crates/adapter-pg/tests/common/minimal_host_proc.rs`。例は `tests/minimal_host_restart_pg.rs`）。

1. 呼び出す試験のバイナリに、子の入口を `#[test] #[ignore]` で置き、`run_db_child`（DB なしは `run_memory_child`）を呼ぶ。
2. 親は `HostProc::start_db`（`start_memory`）で起動する。`send` は番号を振って返し、`recv_for(番号)` で応答を取る（`call` は両方）。子は行の順に受け付けて並行に処理する。応答が `None` は比較不能で、拒否に数えない。
3. 停止は `Op::stop()`（上限つきで進行中を待ち、`ok` の前にプールを閉じる。待ち切れなければ `timed-out`）と `finish`（stdin を閉じて終了を待つ。打ち切った子は非 0）。打ち切った操作は反映されたか不明。途中で止めるときは `HostProc::handle` の `sigterm`・`sigkill`。行の形は `common/minimal_host_wire.rs`、待つ停止の例は `tests/minimal_host_drain_pg.rs`。
4. 起動し直すときは、子の接続が `pg_stat_activity` から消えてから、同じ接続情報で `start_db` を呼ぶ。

## DB の接続情報の受け方

- 設定は `DatabaseConfig`（引数の型）で試験ごとに差し替える。環境変数・ファイルは読まない（`DPOL-32`）。
- パスワードは `openssl rand -hex 16` を試験プロセスの中で呼んで生成し、`SecretString` で持つ。子プロセスへは
  環境変数だけで渡し、argv・誤り・`Debug`・記録に載せない（`SECR-6`・`SECR-11`・`SECR-23`・`SECR-30`）。
  `docker compose config`・`docker inspect` は展開した値を出すので呼ばない。
- 接続情報は `EndpointHandle`（共有のハンドル）で渡す。試験が `Database::endpoint_handle()` を先に取る。
  Host は `HostComponent::deferred` の組み立ての中で受け取る。起動前と停止後は `None`。URL の形（userinfo 付き）の接続文字列は作らない。

## 後処理での DB 全体の取り出し（TASK-510 1/8）

試験の後に認証 DB の全体をテキストで取り出し、秘密値の走査の面（`SurfaceKind::DbDump`）にする（`SECR-6`）。

1. `Box` に入れる前に `Database::dump_handle()` を取る。
2. 起動して試験を流し、試験が持つ接続プールを閉じる。
3. `running.stop_with(|| collect_db_dump(&dump))` で面と停止の結果を受ける。Database 以外を停止した後、Database を停止する前に取り出す。

停止の後・取り出しの失敗・途切れでは、面は検査不能（終了コード 2）になる。走査は呼び出し元が `secret_scan` の口で行う。
範囲の定義と段ごとの限界は `docs/records/t510-db-backup-scan-stages.md`、全体の結果は `docs/records/task-510-db-backup-scan.md`。

運用の試験（鍵の更新・復元・再起動・障害・監査）で使う値の登録簿は、起動済みのハーネスに
`adapter-pg` の試験の `common/ops_run.rs` の `run_operations` を流して集める（2/8。試験は `tests/ops_registry_pg.rs`）。
同じ試験が、停止の前に `plain_dump()` を 1 回取り、`common/ops_registry.rs` の `scan_ops_dump`・`is_clean` で登録簿の全件の一致 0 件を判定する（3/8）。
同じ試験は、そのダンプの表の行だけを `table_rows` で取り出し、`scan_tables` で KEK と DB パスワードの 0 件も判定する（4/8）。

### 論理バックアップとリストア（TASK-510 5/8）

`Database::backup_handle()`（起動の前に取る）の 3 つの口で、認証 DB の論理バックアップを取り、戻す。

1. `backup()` が custom 形式のバイト列を返す。
2. `backup_text(&bytes)` が同じ内容をプレーンの SQL にする（DB は変えない）。走査の面にはこれか、戻した後の `plain_dump()` を渡す。
3. 接続プールを閉じてから `restore(&bytes)` を呼ぶ。認証 DB を捨てて作り直し、全部を戻す。

バックアップはメモリだけで扱う。`restore` には同じ試験が取ったバイト列だけを渡し、使い捨ての DB でだけ使う
（中の SQL がそのまま実行され、途中で失敗すると DB は空か無い状態で残る）。手順の試験は `adapter-pg` の `tests/backup_restore_pg.rs`。
運用の試験（`tests/ops_registry_pg.rs`）も `stop_with` の中で、ダンプ → バックアップ → テキスト化 → 復元 → ダンプの順に流す。
3/8・4/8 の判定には復元の前のダンプを使う。
バックアップのテキストと復元後のダンプにも、登録簿の全件の走査を掛けて 0 件を判定する（6/8。custom 形式のバイト列は検査不能）。
同じ 2 つの出力は、`COPY` の行を列の値へ戻し `bytea` を復号してから同じ全件を掛ける（7/8。`tests/common/backup_values.rs`。
値の取り出しの判定だけは、Docker の要らない `tests/backup_values_scan.rs` でも確かめる）。

KEK・HMAC 鍵が認証 DB と同じ保存面に無いことの検査（`SECR-9`。TASK-509 4/8）は `adapter-pg` の `tests/key_separation_pg.rs`
（Docker）と `tests/key_separation_scan.rs`（Docker 不要）。範囲と限界は `docs/records/task-509-secret-store.md` の 8 章。
合成の試行の passkey の鍵の走査（TASK-509 5/8）は `tests/synthetic_passkey_pg.rs`（Docker）と `tests/synthetic_passkey_scan.rs`。同じ記録の 9 章。

## CI との関係

CI の runner に DB は無い。Docker を使う試験は `#[ignore]` にして `make test` から分け（「ignored」と数えられ、
黙って合格にはならない）、`make it-db` で明示に流す。Docker の有無で自動に飛ばす分岐・feature は作らない
（`DPOL-30`〜`DPOL-32`）。CI の DB ジョブ（`it-db-ci`。`#52`）は枠の試験 `db_job_frame` と関数の実行権限の点検 `function_privilege_pg`（`AUDB-80`。#7753）だけを `make it-db-ci` で流す。
他の `#[ignore]` の試験を CI に載せるかは人が決める（`TASK-6`）。

## stub の扱い

stub の合格を実物の合格に数えない（`A-2026-10-28-9`・`ACPT-7`）。

- `ComponentKind::is_stub()`: `RpStub`・`ConsoleStub` が `true`（網羅の `match`）。
- `RunningHarness::composition_record()`: 起動順の `CompositionRecord`。stub は「実物ではない」の印で残る。
  種類と印だけを持ち、設定の値・接続情報・鍵を載せない。
- `RpStubHandle::provisional_record()`: 設定の欄ごとの「仮置き」の印（`RpStubConfig::provisional_record`）。
- `ConsoleStubHandle::contract_record()`: 契約が仮定である旨の記録（`A-2026-10-28-12`）。値・URL を載せない。
- 記録への取り込み: `RunRecord::with_rp_stub_record`・`with_console_contract` で、欄名・項目名・印・根拠 ID だけを
  実行の記録に写す（次の節）。

## 実行の記録の形式

`crates/it-harness/src/record.rs` の `RunRecord`（5/6。#94）。形式・キー名・文言は仮置きで、人が確認する。
記録は実行の事実の出力で、合否の判定でも spec の「確定」でもない（`ACPT-7`）。

### 作り方と出力先

- `RunningHarness::run_record(VersionInfo)` で作り、必要なら stub の記録を取り込み、`RunRecord::write_new(dir)` で書く。
- 出力先 `dir` は呼び出し元が渡す（無ければ作る）。ファイル名は `it-run-<起動時刻の秒>-<pid>-<通し番号>.txt`。
  既存のファイルは上書きしない（`create_new`）。試験では `CARGO_TARGET_TMPDIR`（`target/` の下）を使い、追跡ツリーに書かない。
- 環境変数・設定ファイルは読まない（`DPOL-32`）。

### 形式

UTF-8・LF の 1 行 1 項目 `key: value`。キーは ASCII 固定。

| キー | 中身 | 出どころ |
| --- | --- | --- |
| `format` | 形式の識別子 `fandhe-auth-it-run-record/1` | 定数。形式を変えたら末尾の版を上げる |
| `started_at`・`recorded_at` | UTC・RFC 3339（秒） | ハーネスの起動時刻・記録を作った時刻 |
| `harness_version` | crate の版 | `CARGO_PKG_VERSION`（コンパイル時） |
| `source_revision_at_record` | 記録時点のソースの git revision（16 進 40 または 64 文字） | `git rev-parse HEAD`（記録時） |
| `source_dirty_at_record` | 記録時点で作業ツリーに変更があるか（`true`/`false`） | `git status --porcelain` が空かだけ。ファイル名は載せない |
| `spec_revision_at_record` | 記録時点で pin している spec の revision | `git rev-parse HEAD:docs/spec`（記録時。submodule を取得していなくても取れる） |
| `rustc_at_build` | ビルド時のコンパイラの版 | `rustc --version`（`build.rs` がビルド時に取得） |
| `component` | 種類ごとに `started real`・`started stub`・`not_started` | 構成の記録。4 種すべてを出す |
| `note` | stub を含むときだけ。stub の合格を実物の合格に数えない旨 | `A-2026-10-28-9`・`ACPT-7` |
| `rp_stub_field` | RP の stub の欄名と「仮置き」の印 | `ProvisionalRecord`（取り込んだとき） |
| `console_contract` | console の stub の項目名・印・根拠 ID | `ContractRecord`（取り込んだとき） |

`*_at_record` は記録を作った時点の情報で、`*_at_build` はビルド時の情報である。記録時の作業ツリーとビルド対象が食い違いうるため、キー名で時点を区別する。

未起動の種類も `not_started` と出すのは、渡していない構成要素（Host など）を試したと読まれないようにするため。

### 出してはいけないものと守り方

設定の値・接続情報・ポート・compose project 名・パス・ホスト名・パスワードを記録に入れない（`SECR-11`・`SECR-23`・`SECR-26`）。

- 記録の型は値を持たない部品（種類・印・静的な欄名・数値の時刻）と検査済みの版の文字列だけで組む。設定の値が入る経路が無い。
- 実行時に外から入る文字列（revision・`rustc` の版）は文字種と長さで検査し、外れたら誤りにする（黙って省かない）。
  改行・制御文字を通さないので、偽の行を差し込めない。
- 誤り（`RecordError`）は種類だけを持ち、パス・コマンドの出力・`io::Error` の文言を載せない。
- 試験 `tests/run_record.rs` が、設定に入れた目印の文字列と crate のパスが `Display`・`Debug` に出ないことを確かめる。

## 使い方

形式・名前・節立ては仮置きで、人が確認する。正本の見本は `crates/it-harness/tests/sample.rs`（そのまま実行できる）で、
ここには手順の骨格だけを書く（値の詳細は見本を見る。ずれを防ぐため）。

### 試験の置き場

結合試験は `crates/it-harness/tests/*.rs` に置く。ハーネスは試験専用で、本体・Plugin からは依存しない（`LIB-2`・`LIB-4`）。試験専用の `load-harness` だけが試験（dev）で依存する（`TASK-12` 5/10。許可表の行は人の確認待ち）。
他の crate からの辺を足すときは、許可表（`scripts/check-crate-deps.sh`）の人の確認が要る。

### 組み立ての手順（見本の「手順 N」と対応）

1. 試験ごとの設定を引数の型で組む。RP の stub は `RpStubConfig`（各欄 `StubValue::test`）、console の stub は
    `ConsoleStubConfig` と `AgentCredentialConfig`（両方必須）、DB は `DatabaseConfig`（`with_port`・`with_wait_timeout`・`with_compose_file`）。
    環境変数・ファイルは読まない（`DPOL-32`）。本番の値を推測で置かない（`A-2026-10-28-1`〜`14`）。
2. 構成要素を作り、`Box` に入れる前に `handle()` を取る。
3. `HarnessConfig::new().with(..)` で渡し、`Harness::start` で起動する。起動順は渡した順に依らない。
    失敗時は起動済みを逆順に停止し、`Drop` でも停止する。
4. `running.kinds()` で起動した種類を確かめる。
5. `handle.with(|s| ..)` で起動中の stub を呼ぶ。
6. 相手側の口の偽物（`Scripted*Ports`）は試験が渡す。
7. `running.run_record(VersionInfo::detect()?)` で記録を作り、`with_rp_stub_record`・`with_console_contract` で stub の記録を
    取り込み、`write_new(CARGO_TARGET_TMPDIR 配下)` で書く。
8. 設定の値が記録・`Debug` に出ないことを確かめる。
9. `running.stop()` で停止する。

### 実行の方法

- `make test`: Docker 不要。サンプルを含む。CI は 2 組に分けて流す。
- `make it-db`: Docker 必須。`#[ignore]` の試験を流す。CI の外。
- `make it-db-ci`: Docker・Docker Compose・openssl 必須。枠の試験 `db_job_frame` と関数の実行権限の点検 `function_privilege_pg` だけを流す。CI の DB ジョブの入口。どちらかが一致 0 件か、点検の必要な試験が無ければ失敗。
- Docker の有無で自動に飛ばす仕組みは作らない（`DPOL-30`〜`DPOL-32`）。

### 守ること

- 記録の出力先は追跡ツリーの外にする。
- 設定の値・接続情報・パスワードを記録・誤り・ログに出さない（`SECR-11`・`SECR-23`・`SECR-26`）。
- stub の合格を実物の合格に数えない（`A-2026-10-28-9`・`ACPT-7`）。記録は事実の出力で、合否の判定でも「確定」でもない。

### この段で使えないもの

- DB につながる Host は `adapter-pg` の試験だけが組む（#7888）。Host を渡さない構成では記録は `not_started`。Fake の Host は置かない。
- Host から RP・console の stub への接続、2 サービスの SSO の発行者の実体（#1020）。
- 障害注入: `TASK-13`（[fault-injection.md](fault-injection.md)）。
- 複数インスタンス・前段のリバースプロキシ・TLS の終端: 組込み先の担当。本番の前段: `TASK-97`。
  どれも種類を足して作らない。同じ種類の 2 つ目の拒否は見本の 2 本目の試験と `tests/lifecycle.rs` で確かめる。

## 2 サービスの SSO の構成（TASK-662）

1/4 の分（`DPOL-6` の前提部分）。`crates/it-harness/src/sso.rs` の `TwoServiceSso` が、1 つの発行者（`iss`）と
2 つ以上のサービス（`ServiceClient`）を検査済みの値として持つ。

- 発行者は構成に 1 つだけ持つ。サービスは `client_id` だけを持ち、本人 DB・ログイン実装・発行者を持たない。
  本人を作る元は `IdentitySource::Issuer` だけ（宣言。実際の確認は 3/4）。
- 構成の `iss` は `presentation_expectations`・`check_issuer` で RP の stub・console の stub の設定へ同じ値を配る。
- ハーネスの種類（`ComponentKind`）は足さない。ハーネスの構成上 Database は 1 つで、同じ種類の 2 つ目は拒否される
  （`Duplicate`。`tests/two_service_sso.rs`）。これは構成の制約を確かめるだけで、`DPOL-6` の「各サービスが別の本人 DB を
  持たない」ことの裏付けではない。その確認は 3/4（#1023）で行う。
- 発行者の実体は `TASK-716` の完了まで `IssuerInstance::NotStarted` で、Fake の発行者を置かず達成に数えない（`ACPT-7`）。
  stub の合格を実物の合格に数えない（`A-2026-10-28-9`）。
- 範囲外: 2 サービスへのログインと SSO の成立（2/4）、`iss` が 1 つであること等の確認（3/4）、結果の記録（4/4）、
  Safari・実機（`TASK-76`）、`iss` を引数で受ける規則（`TASK-780`）。

## 未決・人の確認待ち

- 662 の 1/4 の追加（すべて仮称。人が確認する）: モジュール名 `sso`・型名・試験のファイル名 `tests/two_service_sso.rs`
- 662 の「2 サービス」の当て方（書き手の読み）: PoC-4 の汎用 RP の模擬 Service-A・B か、`ACPT-2` の console ともう 1 つの自社サービスか。
  型は特定の stub に結び付けていない
- 662 の未達: 発行者の実体への登録。`TASK-716` の完了待ち
  - 2026-12-26 の追記（#7886）: Host の構成要素は置いた。発行者の実体への登録は未達のままで、#1020 が追う

- crate の追加・名前 `fandhe-auth-it-harness`・置き場 `crates/it-harness`・許可表の行
- 2/6 の追加: `fandhe-auth-it-harness` → `fandhe-auth-secret` の辺（許可表の行）、make ターゲット名 `it-db`、
  Database の待ち時間の既定 60 秒（開発の値で要件の値ではない）
- 2/6 の未達: Host（最小の組込み先）の起動。`TASK-716` の完了待ちで、試験内の Fake Host を達成に数えない（`ACPT-7`）
  - 2026-12-26 の追記（#7886）: メモリの保存先の Host は `host::HostComponent` で起動する。DB につながる Host は #7888
- 3/6 の追加: `fandhe-auth-it-harness` → `fandhe-auth-rp-stub` の辺（許可表の行。`Cargo.toml`・`coding-rust.md` の記述も）、
  構成の記録の文言（仮置き）
- 3/6 の未達: Host（最小の組込み先）から RP の stub への接続。`TASK-716` の完了待ちで、試験内の Fake Host を達成に数えない（`ACPT-7`）
- 3/6 でセッションに含めない受け口: 本人トークンの提示・失効の通知・assertion（鍵・期待値が要るため）
- 4/6 の追加: `fandhe-auth-it-harness` → `fandhe-auth-console-stub` の辺（許可表の行。`Cargo.toml`・`coding-rust.md` の記述も）、
  構成の記録・契約の記録の文言（仮置き）、`ConsoleStubComponent::new` が `AgentCredentialConfig` も必須で受ける設計（書き手の読み）
- 4/6 の未達: Host（最小の組込み先）から console の stub への接続。`TASK-716` の完了待ちで、試験内の Fake Host・Scripted の口を達成に数えない（`ACPT-7`）
- 4/6 でセッションに含めないもの: 相手側の口の偽物（`Scripted*Ports`・`Recording*`）・障害注入（`TASK-13`）
- 5/6 の追加（すべて仮置き。人が確認する）: 形式の識別子・キー名・文言・ファイル名の形、テキストの `key: value` にした選択
  （JSON は依存の辺が増えるので採らなかった）
- 5/6 の読み: 「版」の中身（crate の版・git の revision・作業ツリーの汚れの有無・spec の pin・`rustc` の版）は spec に規定が見当たらず、
  書き手の読み。DB のイメージの版は入れていない（`docker inspect` は展開した値を出すので呼ばない方針）
- 5/6 の設計: `git`・`rustc` を子プロセスで呼ぶことが `DPOL-32` の読みに沿うか
- 5/6 の未対応: 記録の出力先を秘密値の走査の対象に入れる扱い（本段は目印の文字列の試験で代える）。
  Docker 越しの記録（Database を含む）の試験は未追加で、Docker を使える環境で `make it-db` の対象に足す。Host の行は `TASK-716` まで常に `not_started`
- 6/6 の追加（すべて仮置き。人が確認する）: サンプルの試験のファイル名 `tests/sample.rs`・試験名・使い方の節立て
- 6/6 の未対応: Database を含むサンプルは未追加（実装の環境で `make it-db` を流せなかったため）。Host の結線は残り（`TASK-716`）で、
  TASK-10 は Host の結線が済むまで未達の部分を持つ
- 2026-12-26 の追記（#7886）: 上の 5/6・6/6 の「Host の行は常に `not_started`」「Host の結線は残り」は記録した時点のもの。
  Host の起動は `tests/host.rs` で確かめる。DB につながる Host（#7888）と stub への接続は残る。（DB につながる Host は
  #7888 で `adapter-pg` の試験に置いた。前の文は記録した時点のもの。）許可表の辺
  `fandhe-auth-it-harness` → `fandhe-auth-minimal-host` は利用者の決定（`D-2026-12-25-3` の (3)(h)。緩める向き）
- `LIB-14`・`LIB-15` との関係（段階 1 のリリースのメンバーに含めない扱い）
