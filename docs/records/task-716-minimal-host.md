# TASK-716 最小の組込み先（minimal-host）の記録

## 9/10 本番ビルドへの非混入の検査（#5210）

### 目的と範囲

試験専用の crate（`crates/minimal-host` など）が、本番の crate・Plugin の依存解決に入らないことを機械で確かめる。
根拠は `LIB-4`・`LIB-6`。「依存されない」の読みは `D-2026-12-12-1` の (3)(a) と `D-2026-12-19-2` の (3)(b)(iii)（`dev-dependencies` も含める）。

区分（段階 1・段階 2・試験専用）は `.claude/rules/coding-rust.md` の「workspace と crate」の表から読む。名前の表は新しく持たない。

### 検査の中身

`scripts/check-crate-deps.sh`（`make crate-deps`。`make lint` 経由で CI の lint ジョブでも流れる）。

| 検査 | 内容 | 追加の時期 |
| --- | --- | --- |
| 直接の辺 | 許可表との照合と、区分による拒否（試験専用でない member から試験専用の member への normal・build・dev・optional の辺） | 9/10 より前 |
| 推移の到達 | 段階 1・2 の member ごとに `cargo tree`（normal・build・dev、全 target、`--all-features`、`--locked`、深さ制限なし）を流し、試験専用の crate が現れたら失敗 | 9/10 |

推移の検査を足した理由は、直接の辺の検査が `fandhe-auth-*` でない crate を飛ばすため（workspace の外の path crate を経由すると通る）。
推移の検査の形は Claude の案で、決定ではない。

終了コードは、混入があれば 1。`cargo tree` の失敗・起点の crate の行が無い出力・陽性対照（試験専用の crate を起点にすると自分の名前が返る）の失敗は 2。
検査を外す引数・環境変数・許可リストは無い（`DPOL-30`〜`DPOL-32`）。

### 受け入れ条件との対応

| 条件 | 対応 |
| --- | --- |
| 本番ビルドに試験用の crate が入らない検査がある | 上の表の 2 つ。release 成果物の走査は `crates/e2e-harness/tests/prod_build_scan.rs` が持つ（今回は変えていない） |
| 混入させると失敗する試験がある | `scripts/hooks/test-hooks-7.sh` の `crate-deps: reach:`（直接・区分・経由の各形と正の対照）。normal の区分による拒否は `crate-deps: map:` が持つ |
| 検査が通る | 下の結果 |

### 結果

- `make crate-deps`: 終了コード 0（14 members、推移の到達を調べた crate は 6 件）
- `bash scripts/hooks/test-hooks-7.sh`: `passed 277, failed 0`（終了コード 0）
- `make lint`・`make check`: 終了コード 0。`make test-hooks`: `passed: 4227, failed: 0`（終了コード 0）
- `cargo test -p fandhe-auth-minimal-host --locked`: 終了コード 0
- 検査のスクリプトを追加前の版に戻して同じ試験を流すと、8 件が失敗した（経由の 4 件、検査できないときの 3 件、成功時の出力の文言を照合する 1 件）

### 限界

- 見るのはこの repo の workspace の依存解決だけ。組込み先の本番ビルドは対象外で、組込み先側の確認になる。
- 依存ではないソースの取り込み（`#[path]`・`include!`）は見えない。本番の `src` は `scripts/check-test-paths.sh` が見る。
- 別の workspace の `crates/trial-deps/fuzz` は対象外。
- 合格は `LIB-4`・`LIB-6` を確定にしない（`ACPT-7`）。人のレビューの代わりにもならない。

### 人の判定

未記入。

## 10/10 構成と使い方・全体の確かめ（#5211）

### 目的と範囲

`crates/minimal-host`（`fandhe-auth-minimal-host`。名前は仮称）の構成と使い方を書き、全体を流して確かめる。
この段は文書と確かめだけで、Rust のコード・試験・検査のスクリプト・CI は変えない。根拠は `LIB-4`〜`LIB-7`。

### 段ごとの対応

| 段 | issue | PR | 置いたもの |
| --- | --- | --- | --- |
| 1/10 | #5202 | #6283 | crate の雛形 |
| 2/10 | #5203 | #7458 | 起動・停止の骨組み |
| 3/10 | #5204 | #7617 | 依存ポートの代替実装 |
| 4/10 | #5205 | #7646 | メモリ実装の骨組み（外部接続の登録） |
| 5/10 | #5206 | #7659 | メモリ実装の一度だけの消費と原子性 |
| 6/10 | #5207 | #7690 | メモリ実装の失効の可視性と outbox、契約テストの一部の実行 |
| 7/10 | #5208 | #7696 | 模擬の外部ログイン Plugin |
| 8/10 | #5209 | #7718 | 代替だけで判定を続けて流す試験 |
| 9/10 | #5210 | #7731 | 本番の依存解決への非混入の検査 |

### 構成

| module | 公開の型 | 役割 |
| --- | --- | --- |
| `host` | `MinimalHost`・`HostState`・`HostError` | 起動・停止・模擬 Plugin の登録・流れの開始 |
| `ports` | `HostPorts`・`FixedClock`・`FixedRng`・`FixedHttp`・`StubSecrets`・`MemorySink`・`FixedAuthorizer` | 依存ポートの代替実装（固定値と失敗の注入） |
| `memory_store` | `MemoryStore` と、失敗の注入・読み返しの型（`*Injection`・`*Counts`・`*Effects`） | ストレージ契約のメモリ実装 |
| `mock_plugin` | `MockPlugin`・`MockCompletion` | 模擬の外部ログイン Plugin（OIDC 型・OAuth 型） |
| `outbound` | `TestOutboundClient`・`OutboundSettings`・`Outbound*`（誤り・ケース・報告・違反） | 試験専用の外向き HTTP クライアントと、その契約テストの入口（詳細は `docs/records/` の TASK-401 の外向き通信の契約の記録） |

依存は `core`・`secret`・`ring`・`rustls`・`rcgen`、試験だけ `db-tests`。
本番の crate・Plugin からは依存されない（`dev-dependencies` も含む）。守る検査は上の「9/10」の節。

### 使い方

見本は `crates/minimal-host/tests/judgement_flow.rs` と `HostPorts` の doc 試験。コードはここに写さず、骨格だけを書く。

1. `HostPorts::new` に 6 つのポートを全て渡す。既定値は無く、認可の結果なども呼ぶ側が明示する。
2. `MinimalHost::new` で作る（状態は `Built`）。
3. 起動の前に、要る模擬 Plugin（`MockPlugin::oidc`・`MockPlugin::oauth`）を `register_plugin` で登録する。
4. `start` の後、流れは `accept` の戻り値から始める。`ports`・`store` は準備と読み返しの口で、状態を見ない。
5. 時刻は `ports().clock().now_ms()` を、`now_ms` を引数に取る判定へ渡す。
6. `stop` で止める。1 つの値は 1 回だけ起動できるので、試験ごとに作り直す。

失敗の注入（`LIB-7`）は、`FixedRng::failing`・`StubSecrets::failing` を使うか、
`FixedHttp::new`・`MemorySink::new`・`FixedAuthorizer::new` に `Err` を渡す。
`MemoryStore` の `seed_*`・`count_*`・`*_interrupted` は試験の準備・読み返し・失敗の注入の口で、契約の操作ではない。

守ること:

- 試験専用で、本番で使わない。`FixedRng` は予測できる値を返す。
- 秘密値は実行時に作り、`Debug`・誤りに出さない（`SECR-23`）。
- 検証を外す feature・環境変数を足さない（`DPOL-28`・`DPOL-30`〜`DPOL-32`）。
- 依存の辺を足すときは、許可表（`scripts/check-crate-deps.sh`）を人が確認する。

流し方は `cargo test -p fandhe-auth-minimal-host --locked`（Docker は要らない。`make test` にも含まれる）。

### `TASK-7`・`TASK-10` との受け皿の関係

| TASK | 置き場 | 受け持つもの |
| --- | --- | --- |
| `TASK-716` | `crates/minimal-host` | 本体の公開の判定を最小の構成で動かす、本体の側の受け皿 |
| `TASK-7` | `crates/rp-stub` | 組込み先の背後にいる相手側（RP）の模擬。`docs/stubs/rp-stub.md` |
| `TASK-10` | `crates/it-harness` | minimal-host・DB・RP の stub・console の stub をつなぐ側。`ComponentKind::Host` が minimal-host を置く場所。`docs/harness/integration.md` |

minimal-host は RP の検証用 stub の代わりではなく、stub も minimal-host の代わりではない。

今の状態: `it-harness` から `minimal-host` への依存の辺も、Host の `Component` の実体も無く、実行の記録では `not_started` になる。
Host と DB・stub の結線は未実施。minimal-host の側からは stub・`it-harness`・実 Plugin へ依存しない（辺を足すなら `it-harness` の側から）。

### 結果

2026-12-24 に、base の `f9f45703` にこの段の文書を足す作業ツリーで流した（コードの差は無い）。

| コマンド | 終了コード | 件数 |
| --- | --- | --- |
| `make build` | 0 | - |
| `make test` | 0 | passed 5790・failed 0・ignored 263 |
| `make lint` | 0 | - |
| `make crate-deps` | 0 | 14 members、推移の到達を調べた crate は 6 件 |
| `cargo test -p fandhe-auth-minimal-host --locked` | 0 | passed 119・failed 0・ignored 0（doc 試験を含む） |
| `make check` | 0 | この節を書いた後の作業ツリー |

`ignored` の試験（DB を使うものなど）は流していない。

### 受け入れ条件との対応

| 条件 | 対応 |
| --- | --- |
| 使い方の文書がある | この節の「構成」「使い方」。`README.md` の `minimal-host` の項から引く |
| `make check` が通る | 上の結果 |
| `TASK-7` と `TASK-10` との受け皿の関係を書いている | 上の「`TASK-7`・`TASK-10` との受け皿の関係」 |

### 限界・残り

| 内容 | 追跡先 |
| --- | --- |
| 本体の外部ログインの開始から完了までの通し（`LIB-5`）は未実施。入口が非公開で、Plugin の trait の形は未決 | `TASK-743` など |
| `Clock` の trait の実装が無い | #5234 |
| `AuthEventSink` を本体の判定に通す試験が無い（`AuthEvent` を core の外で作れない） | 追跡先なし（人の確認待ち） |
| 設定の検査による起動の拒否（`HOST-17`）が無い | #5294・#5295（core の側。minimal-host への結線の追跡先なし）→ 2026-12-25: #7771 |
| `MemoryStore` の未実装の操作と、足した操作・流した表は `task-716-memory-rest.md`（#7769） | #7903・#7904・#7906・#7772（→ 2026-12-25: #7903 で足した）（→ 2026-12-26: #7904 も） |
| 契約テストは一部の表だけで、`LIB-6` の全ての合格は示していない（2026-12-25 に足した表は `task-716-memory-rest.md`） | #5201 は閉じた。残りは #7903・#7904・#7906 ほか（→ 2026-12-25: #7903 で足した）（→ 2026-12-26: #7904 も） |
| 認証セッションの保存先の失敗の注入の口が無い | 追跡先なし（人の確認待ち） |
| `it-harness` の Host の結線と 2 サービスの SSO の発行者の実体（`component.rs`・`sso.rs`・`docs/harness/integration.md`） | 追跡先なし（人の確認待ち。`TASK-10` の親 #89 は閉じている） |
| `it-harness` の障害注入の Host への結線（`src/fault/`・`docs/harness/fault-injection.md`） | 追跡先なし（人の確認待ち） |
| 負荷の実物の経路（`load-harness`・`docs/harness/load.md`） | 追跡先なし（人の確認待ち） |
| E2E の RelyingParty と WebAuthn のサーバー側の検証（`e2e-harness`・`docs/harness/` の `e2e.md`・`handle-less-login.md`） | 追跡先なし（人の確認待ち） |
| Provider の実体（`docs/harness/conformance-login.md`） | 追跡先なし（人の確認待ち） |
| 組込み先の graceful な停止（`crates/adapter-pg/tests/` の注） | 追跡先なし（人の確認待ち） |
| 任意の別 crate なしで `LIB-5` を流せることを検査にする案（#5201 の注。材料で、決定ではない） | #5201 |

「追跡先なし」は、この段で見た範囲で専用の issue が見つからなかったもの。

- 名前・置き場・許可表の行は仮称で、人の確認待ち。人のセキュリティレビューは `TASK-83`。
- 結果は同じプロセスの中の〔仮想〕〔モック〕で、`LIB-4`〜`LIB-7` を確定にしない（`ACPT-7`・`CG-2`）。プロセスをまたぐ原子性の証拠にもならない。

### 人の判定

未記入。親 #5201 の成果物が spec の記載とそろうかの判定も、人が行う。

### 参照

- spec の `05-tasks.md` の `TASK-7`・`TASK-10`・`TASK-716`
- `04-behavior/library-boundary.md` の `LIB-4`〜`LIB-7`
- `D-2026-12-12-1` の (3)(a)、`D-2026-12-19-2` の (3)(b)(iii)

## 残り: 試験の土台に結ぶ形の案（#7773）

### 目的と範囲

`it-harness`・`load-harness`・`e2e-harness`・`adapter-pg` の試験に残る Host の役の結線について、結び方の案と作業の分け方を並べる（2026-12-25。コードは `9c3ec7bb` を読んだ）。
結線の実装はしない。案は Claude の案で、決定ではない。結ぶ形は利用者が選ぶ（`D-2026-12-24-6` の (5)(d) で未決という扱いは作業の計画の記録による。原文はこの作業で読んでいない）。
根拠は `LIB-1`・`LIB-4`〜`LIB-7`。どの案でも受付などの実行は試験専用の crate に置き、本体には足さない（`LIB-1`）。

対象から除くもの:

- 2 サービスのログインの発行者の実体（`TASK-662`。#1020）
- 適合性テストの Provider の実体（`TASK-112`。#3675。`docs/harness/conformance-login.md` の Provider を含む）

別の担当の issue は #5234（依存ポートの契約テストの提供形。`Clock` の公開も同じ `TASK-718` の作業で扱うと読む）・#7768・#7769（メモリの保存先）・#7771（設定の検査）・#7772（監査の記録）・#7844（外部ログインの通し）。

上の「限界・残り」で追跡先なしだった行のうち、`it-harness` の Host の結線、障害注入の結線、負荷の実物の経路、E2E の RelyingParty、graceful な停止は #7773 が追う（2026-12-25）。
同じ行の SSO の発行者は #1020、Provider の実体は #3675 の担当。ほかの行は変えない。

### `TODO(TASK-716)` の一覧と要るもの

`9c3ec7bb` の 38 行（`crates/` 18・`docs/harness/` 11・`docs/records/` 9）。`crates/` のうち `sso.rs` 以外の 17 行は、この追記と同じ変更で `TODO(#7773)` にした。
`docs/` の 20 行は書き換えず、この表で #7773 に結ぶ。パスは `crates/` と `docs/` の下を略して書く。

| 所在（行数） | 何の結線か | 起動の形 | HTTP の受付 | Provider の実体 | ほかに要るもの |
| --- | --- | --- | --- | --- | --- |
| `it-harness` の `component.rs`・`tests/database_docker.rs`、`load-harness` の `condition.rs`、`load.md`（4） | Host の `Component` | 同じプロセスで足りる | 不要 | 不要 | `it-harness` から `minimal-host` への辺、起動・停止を包む型 |
| `fault/clock.rs`、`fault-injection.md`（2） | 時計のずれ | どちらでも | 不要 | 不要 | ずれる時計を受ける `HostPorts` |
| `fault/db.rs`・`fault/external_store.rs`、`fault-injection.md`（5） | DB・外の保存先の遮断 | どちらでも | 不要 | 不要 | DB につながる保存先を持つ Host。外の保存先の実体は未決（`ORST-2`） |
| `fault-injection.md` の RP の stub の節（1） | Host から RP の stub への呼び出し | どちらでも | 未確認（stub は関数で呼ぶ形） | 不要 | Host の中の呼び出し元 |
| `fault-injection.md` の「使い方」（1） | 実物の経路の全体 | どちらでも | 未確認 | 未確認 | 上の 3 行の結線 |
| `fault/instance.rs`、`fault-injection.md`、`task-555-steps-4-8.md`（3） | インスタンスの停止 | 子プロセス | 不要（パイプで足りる） | 不要 | プロセスとして立つ Host |
| `adapter-pg/tests/` の 5 ファイル、`task-480`（3）、`task-555` の graceful な停止の記録（2）、`task-555-steps-4-8.md`（3）（13） | graceful な停止・同じサービスの再起動 | 子プロセス | 不要 | 不要 | 停止の合図を受ける口、進行中の流れの扱い、停止の後も残る保存先 |
| `load-harness` の `stage.rs`・`target.rs`、`load.md`（7） | 負荷の実物の経路 | どちらでも | 通信を含めて測るなら要る | 測る経路による | 並行に呼べる Host、同期の閉包からの橋渡し |
| `e2e-harness` の `component.rs`（1） | E2E の `RelyingParty` | 未定（下の伺い） | 要る（ブラウザが届く試験用の origin） | 不要 | サーバー側の WebAuthn の検証（PKEY の実装タスク） |
| `it-harness` の `sso.rs`（1） | 2 サービスの SSO の発行者 | 除外（#1020） | - | - | - |

`TODO(#5201)` の印（`minimal-host/src/memory_store/` の 4 ファイル・5 行）はメモリの保存先の中の残りで、ここでは付け替えない。
印の無い「`TASK-716` 待ち」の記述（`docs/harness/` の `integration.md`・`e2e.md` など、各 crate の doc）は、結線を実装する段で直す。

### どちらの案でも先に要ること

コードで確かめたもの:

- `HostPorts` は具体型の `FixedClock` を受け、core の `Clock` は `pub(crate)`。`SkewedClock::now` は `Result<SystemTime, _>` を返し、`Clock::now`（失敗を返さない `i64` ミリ秒）とも型が違う。今のままでは渡せない。
- `MinimalHost::new` は保存先を `MemoryStore` に固定し、`DbFaultProxy::proxied_endpoint` の接続情報を渡す口が無い。
- `MinimalHost` は 1 回だけ起動でき、停止後は再起動できない。`MemoryStore` の状態は値と一緒に消える。
- `accept(&self)` が借用を返し、`stop(&mut self)` が排他の借用を取る。流れの途中で停止を始める形は、今の型では書けない。
- `adapter-pg` は dev の依存で `it-harness` を使う。`minimal-host` の依存先は `core`・`secret`（試験だけ `db-tests`）の範囲（許可表）。

`Clock` の公開の形は決定済み（失敗を返さない今の形で公開し、期限切れ・遅延の注入の対象から外す。`D-2026-12-24-9`・`D-2026-12-24-10`。#5233・#5234 の本文による）。残るのは公開の実装。`TASK-718` の作業（#5233・#5234）で行うと読むが、どちらの段で公開するかは受け入れ条件に明記がない（Claude の読み）。
失敗を返さない `Clock` に、`Result` を返す `SkewedClock::now` をどうつなぐか（ずれた時刻が表せないときの扱い。黙って丸めない約束との整合）は、結線の作業の論点として残る。

未確認（試していない）:

- DB 版の Host を `it-harness` で組むと `it-harness` から `adapter-pg` への辺になり、dev の依存との循環になる。組めるか、型が食い違わないかは試していない。`adapter-pg` の試験の側で組めば辺は `adapter-pg` の dev に足す。
- `adapter-pg` の参照実装だけで、流したい流れの保存先がそろうか。
- `MinimalHost` を複数のスレッドから共有して呼べるか（型の上の確認をしていない）。

辺を足すとき（`it-harness`・`load-harness`・`e2e-harness` から `minimal-host` など）は、`scripts/check-crate-deps.sh` の許可表の行ごとに人の確認が要る。
`minimal-host` からハーネス・stub へは依存させない（2026-12-01 の利用者の決定による、この crate の方針）。`adapter-pg` への辺も `minimal-host` には足さない案とする。

### 案の比較

- 案 A（同じプロセス）: `it-harness` に Host の `Component` を置き、`RpStubComponent` と同じようにハンドルを試験へ渡す。
- 案 B（別プロセス）: 試験のバイナリを子として起動し、stdin・stdout の行でやり取りする。先例は `minimal-host/tests/placement_rpc/` と `adapter-pg/tests/common/outbox_proc.rs`。
  変種は、試験専用 crate の実行ファイル（`[[bin]]`）と、ローカルの HTTP で呼ぶ形。後者は受付の実装か依存が要る。
- 組み合わせ: A を基本にして、停止の試験などだけ B にする。

| 観点 | 案 A | 案 B |
| --- | --- | --- |
| 時計のずれ | 受ける口ができれば、共有の値のまま途中の段階の変更・解除まで試せる見込み | 値を共有できない。ずれを子へ送る操作と、適用の時刻の記録の扱いが要る |
| DB の障害 | 保存先を差し替えられれば、転送器の接続情報を構築時に渡せる | 同じ。接続情報は stdin で渡す（`SECR-6`） |
| 停止（`SIGTERM`・`SIGKILL`） | 試せない（signal は試験のプロセスごと止める）。状態の遷移だけを見られる | `InstanceFaultHandle` を当てられる。stdin を使うので `spawn` でなく `adopt` |
| 再起動 | 新しい値を作る形だけ。メモリの状態は残らない | 同じ役の子を起動し直せる。状態の引き継ぎには DB が要る |
| graceful な停止 | 受付を止めた状態の確認まで。進行中の完了待ちは型の変更が要る | 停止の命令の行なら依存を足さずに試せる。`SIGTERM` の handler は依存の追加などが要る（workspace は `unsafe_code = "forbid"`） |
| 負荷 | 閉包から直接呼べる。通信と DB を含まず、メモリの保存先（1 つのロック）を測る | 転送の時間が混ざる。1 本のパイプでは並行の測定にならない |
| E2E | 試験の側の受け口から直接呼べる | 子が待ち受けるか、親が中継する |
| 代償 | 辺と `Component` の追加が中心 | 転送の符号化、子の後始末、待ちの上限、停止の注入は Unix 限定、秘密値の受け渡しの管理 |

どちらの案でも守る条件:

- 秘密値と接続情報は、引数・環境変数・誤り・記録に出さない（`SECR-6`・`SECR-11`・`SECR-23`・`SECR-26`）。子へはパイプだけで渡す。
- 子への要求は決まった操作名と型の決まった値だけを受け、シェルを通さず、読めない行は拒否する。
- 転送の失敗と時間切れは「比較不能」にし、合格にも本体の拒否にも数えない。
- 待ち受けを置くならループバック限定・試験専用 crate の中だけにする。環境変数・feature で形を切り替えず、検証を外す経路を作らない（`DPOL-28`・`DPOL-30`〜`DPOL-32`）。

E2E の試験用ページの置き場は `docs/harness/e2e.md` の「試験用ページと origin の置き場」の (a)〜(c) で未決。WebAuthn の検証の外部 crate は workspace に無く、足すなら本体の新しい依存として伺いが要る。
`AVLB-33` の再起動の試験の置き場の予定は組込み先（`D-2026-12-03-20`）で、受け先の確認が記録されるまで今の行の要求値は有効。停止の合図の実装（#667）は not planned で閉じている。
どの案の合格も〔仮想〕〔モック〕で、組込み先の合格に数えない。

### 作業の分け方の案

起票はしない。順は前提の少ないものからの案。

| 順 | 作業 | 前提 | 案 A で足りるか | 増える辺の案 |
| --- | --- | --- | --- | --- |
| 1 | Host の `Component`（メモリの保存先。`not_started` から起動済みへ） | なし（辺の確認） | 足りる | `it-harness` → `minimal-host` |
| 2 | 時計の受け口と時計のずれの結線 | `Clock` の公開の実装（待つかは下の伺い 5） | 足りる | 1 の辺 |
| 3 | 保存先の差し替えと DB 版の組み立て | 1 | 足りる | 組み立てる場所により `adapter-pg` との辺 |
| 4 | DB の遮断の結線（外の保存先は `ORST-2` の後） | 3 | 足りる | 3 と同じ |
| 5 | 子プロセスの Host と停止・再起動 | 3 | B が要る | 子を置く crate → `minimal-host` |
| 6 | graceful な停止 | 5 と型の変更 | B が要る | signal を使うなら依存の追加 |
| 7 | 負荷の実物の経路 | 1（DB を含めるなら 3） | 通信を含めないなら足りる | `load-harness` → `minimal-host`（dev） |
| 8 | E2E の `RelyingParty` | PKEY の実装、置き場の答え | 置き場による | `e2e-harness` → `minimal-host` |

### 利用者に伺う点

| 番号 | 問い | 答え |
| --- | --- | --- |
| 1 | 結ぶ形を、案 A・案 B・組み合わせのどれにするか | 未記入 |
| 2 | DB 版の Host を作るか。作るなら組み立てる場所 | 未記入 |
| 3 | 許可表に足す辺 | 未記入 |
| 4 | 停止・再起動・graceful な停止をこの repo でどこまで作るか。停止の合図（命令の行か signal か）と依存を足すか | 未記入 |
| 5 | 時計の結線は、`TASK-718` の作業（#5233・#5234）の `Clock` の公開の実装を待つか | 未記入 |
| 6 | E2E の `RelyingParty` の置き場と時期（`e2e.md` の (a)〜(c)・WebAuthn の依存） | 未記入 |
| 7 | 結線の作業を issue に分けて起票するか。起票後に `TODO(#7773)` を付け替えるか。`docs/harness/` の印を、ファイルの分割と合わせていつ直すか | 未記入 |

### 限界・人の判定

- 案はコードの読み取りによるもので、結線は試していない。`LIB-4`〜`LIB-7` を確定にしない（`ACPT-7`・`CG-2`）。
- #7773 が閉じると、付け替えた 17 行は閉じた issue を指す。上の 7 の答えが出るまではその状態になる。
- `docs/harness/` の `fault-injection.md`・`load.md` は 30 KB を超えていて、今回は触っていない。
- `docs/records/` の 9 行は、日付のある記録を書き換えないために印をそのままにし、上の表で #7773 に結ぶ。

人の判定: 未記入。

## 認証セッションの残りの操作と失敗の口（#7768）

### 目的と範囲

`MemoryStore` に値の回転（`rotate_session_with_notice`）・引き継ぐ再認証の値の入れ替え（`renew_session_value`）・
再認証の記録（`record_session_reauthentication`）と、認証セッションの保存先を失敗させる口を足した。根拠は `LIB-6`・`LIB-7`・`SESS-10`〜`SESS-13`。
再認証の記録は、入れ替えの表と時刻の表が準備と本体で呼ぶので、ここで足した。
上の「限界・残り」の「認証セッションの保存先の失敗の注入の口が無い」は、この節で扱った（上の節は書き換えない）。

### 失敗の口（試験専用。契約の操作ではない）

- `fail_session_operation(操作, 失敗の形)` は解除（`clear_session_failures`）まで続く。操作は `SessionStore` の 11 操作と `revoke_session_with_notice`。
  失敗の形は `Retryable`・`Unknown`（何も書かない）と `UnknownAfterCommit`（実行して応答だけ失う。`AUDB-28`）。
- 途中の失敗は `rotate_session_with_notice_interrupted`・`renew_session_value_interrupted`・`record_session_reauthentication_interrupted`。
- 失敗にしか倒せず、環境変数・feature で切り替えない（`DPOL-28`・`DPOL-30`〜`DPOL-32`）。

### 流した契約テストの表

`session_rotation_cases`・`session_renewal_cases`・`session_renewal_record_cases`・`session_renewal_notice_cases`・
`session_renewal_count_cases`・`session_renewal_token_cases`・`session_times_cases`・`reauthentication_cases`。
`reauthentication_cases` はスコープ未保存の行を前提にするので、試験の中の包みで流す。
同時の再認証の表 `race_tabs_all`・`race_tabs_keep_one_value`・`race_tabs_keep_confirmed_auth_time`（`SESS-16`）も流した（`race_tabs_*` のうち流さないものは無い）。
`race_tabs_all` は記録を返すだけなので、試験の側で指定した遅れの組の照合と、各試行の成功 1 件・拒否 1 件を見る（実際に待ったかは db-tests の `send_tab` の `applied` が見る）。待つ口は依存を足さず試験の中に置いた。
各操作は途中で待たないので 2 つのタブは順に実行され、読みと書きが割り込む原子性は見ない。

### 結果

| コマンド | 終了コード | 件数 |
| --- | --- | --- |
| `cargo test -p fandhe-auth-minimal-host --locked` | 0 | 成功 144・失敗 0・ignored 1 |
| `make test`（監査の指摘を直す前） | 0 | 成功 6230・失敗 0・ignored 284 |
| `cargo fmt --check`・`make lint`・`make build`・`make crate-deps`・`make db-contract`・`make secret-scan`・`make secret-impl`・`make secret-expose`・`make check` | 0 | `make secret-scan` の検出は 0 件 |

`origin/main` の取り込み後に流した。

`crates/core/tests/deprovision_call_site_scan.rs` の期待の表に、メモリ実装の `rotate_session_with_notice` の定義の 1 行を足した
（試験専用の実装の定義で、本体からの失効の呼び出し経路ではない。`IDLK-11`）。

同時の再認証の表の一時的な変異（戻した）: 旧い値を消さないと 3 件とも失敗、`auth_time` を進めないと 1 件が失敗。
確認と書き込みを別のロックに分けても 3 件とも成功し、検知できない。

系列の持ち主の付け替え・発行物の付け替え・失敗の切り替え 1 操作を一時的に外すと、対応する試験が失敗することを見て戻した。

### 限界

- 入れ替えの前に発行した未交換の認可コードは、この実装では交換できなくなる。扱いは未決で、決めるのは利用者。
- 本体の認証の入口は crate の外に公開されていない。流れの試験が見るのは公開の契約と試験の接着部までで、本体の入口の通しは示していない。
- 〔仮想〕〔モック〕の結果で、`LIB-4`〜`LIB-7` を確定にしない（`ACPT-7`・`CG-2`）。

### 人の判定

未記入。
