# TASK-716 試験の土台に最小の組込み先を結ぶ記録

`task-716-minimal-host.md` から分けた記録（30 KB の予算のため。下の節の本文は原文のままで、日付つきの追記だけを足した）。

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

> 2026-12-26 の追記（利用者の決定。`D-2026-12-25-3` の (3)(h)。上の表は記録した時点のもので、書き換えない）

| 番号 | 答えの要旨 |
| --- | --- |
| 1 | 組み合わせ。同じプロセスを基本にし、停止・再起動の試験だけ別プロセス |
| 2 | DB 版を作る。組み立ては `adapter-pg` の試験の側 |
| 3 | 3 本に限る（緩める向き）: `it-harness` →（通常）、`load-harness` →（試験）、`adapter-pg` →（試験）`minimal-host`。#7886 で足すのは 1 本目だけ |
| 4 | 停止は命令の行。依存は足さない。途中の停止は `InstanceFaultHandle`（この道具の名指しの出所は #7880 の決定の記録）。本物の `SIGTERM` の受け取りは作らない |
| 5 | `Clock` の公開（#5233・#5234）を待つ |
| 6 | E2E のログイン先は今は決めない |
| 7 | 作業は issue に分けた（#7886〜#7891）。印の付け替えは各作業の中で行い、`docs/harness/` は超過の分割と一緒に直す（後ろの 2 点の出所は #7880 の決定の記録） |

読みの決定（どちらも利用者の決定で、緩める向き）:

- `LIB-4` の「組込み先の crate」に、試験専用の `minimal-host` は当たらない（`D-2026-12-25-4` の (3)(i)）。
- `LIB-6` の「本番の crate・Plugin」に、`it-harness`・`load-harness`・`adapter-pg` は当たらない（`D-2026-12-25-5` の (3)(b)）。
- 本体の公開 crate と Plugin から `minimal-host` への依存は、試験用も含めて 0 本のまま検査で守る（同じ (3)(b)）。
- `adapter-pg` を本番用に公開するときは、先に `minimal-host` への辺を外す（同じ (3)(b)）。

`TODO(#7773)` の割り当て。この段（#7886）で済ませたのは `it-harness` の `component.rs`・`tests/database_docker.rs` と `load-harness` の `condition.rs`（#7891 へ付け替え）。残りは各 issue で直す。

| 所在 | 担当 |
| --- | --- |
| `it-harness` の `fault/clock.rs` | #7887 |
| `it-harness` の `fault/db.rs` | #7889 |
| `it-harness` の `fault/instance.rs` と `adapter-pg` の試験の 5 ファイル | #7890 |
| `load-harness` の `stage.rs`・`target.rs`・`condition.rs` | #7891 |
| `it-harness` の `fault/external_store.rs` と `e2e-harness` の `component.rs` | #7880 |

結線の 1 段目（#7886）の結果と限界:

- `it-harness` に `host::HostComponent`・`HostHandle` を置き、許可表に `it-harness` → `minimal-host` の 1 本を足した。`minimal-host` が再公開する core の型は、組み立てと模擬 Plugin の登録に要る `AuthConfig`・`Decision`・`PluginId`・`AssertionIssuer`・`ExternalSubject`・`PluginError` だけ（core への辺を増やさないための Claude の案）。再公開する `core` の型を増やすときは利用者に確かめる（直接の辺の検査では見えないため。Claude の案）。
- 確かめ: `crates/it-harness/tests/host.rs`（起動で記録が `not_started` から `started real` に変わる・ハンドル・起動順と停止・二重の起動・再起動不可・`Debug`）と、`scripts/hooks/test-hooks-7.sh` の正逆 2 件。
- 流した結果（2026-12-26。作業ツリー上）: `tests/host.rs` 7 件合格。`make test` 6575 件合格・失敗 0・ignored 316。`make build`・`make lint`・`make check`・`make secret-scan`・`make crate-deps` は終了コード 0。`make test-hooks` は合格 4457・失敗 0。`make test`・`make build` は `tests/host.rs` の rustfmt だけの整形より前に流し、整形の後は `tests/host.rs` だけを流し直した（7 件合格）。`make it-db`（Docker）は未実施。
- レビュー指摘の反映（2026-12-26。上の行の件数は反映前）: 模擬 Plugin の登録の試験を 1 件足し、`tests/host.rs` は 8 件合格。反映後の `make lint`・`make crate-deps` は終了コード 0。ポートの代替実装へ `Err` を注入する誤りの型は再公開しておらず、`it-harness` からは誤りの型を名指しできないと考えられる（コンパイルでは未確認）。
- 限界: 保存先はメモリだけ。stub への接続、DB、別プロセス、時計、負荷は確かめていない。結果は〔仮想〕〔モック〕で、`LIB-4`〜`LIB-7` を確定にしない（`ACPT-7`・`CG-2`）。

結線の 3 つ目（#7888。2026-12-26。案の表の順 3）の結果と限界:

- `MinimalHost<S = MemoryStore>` に `with_store` を置き、`HostComponent`・`HostHandle` を同じ型引数にして、起動時に組み立てる `HostComponent::deferred` を足した。束ねる trait は作っていない（Claude の案）。
- DB 版は `adapter-pg` の試験の側だけで組み（`tests/common/minimal_host.rs`・`tests/minimal_host_pg.rs`）、許可表に `adapter-pg` → `minimal-host`（dev だけ）を足した（`D-2026-12-25-3` の (3)(h)）。
- 流した結果（作業ツリー上）: `tests/minimal_host_pg.rs` を `--include-ignored`（Docker）で流し 2 件合格。18 個の表作成の関数は同じ DB に 2 回流して通った。`make it-db` の全体は流していない。
- `make build`・`make lint`・`make check`・`make secret-scan`・`make secret-expose`・`make crate-deps`・`make db-deps` は終了コード 0。`make test` は 6797 件合格・失敗 0・ignored 317。`make test-hooks` は合格 4467・失敗 0。
- 限界: 確かめた操作はセッションの保存・認証・失効と認可要求の保留の保存・参照だけ。流れの通しは組んでいない。結果は〔仮想〕〔モック〕で、`LIB-4`〜`LIB-7` を確定にしない（`ACPT-7`・`CG-2`）。

参照実装に足りない保存先（作っていない。2026-12-26 に `crates/core/src` と `crates/adapter-pg/src` を `grep` で確かめた。core の契約の trait 23 件のうち、参照実装があるのは 19 件）:

| 契約 | 参照実装の状態 | 追跡先 |
| --- | --- | --- |
| `ExternalStore`（接続の登録） | 実装なし | 追跡先なし |
| `IdentityLinkStore`（外部 Identity の連結） | 実装なし | 追跡先なし（契約の作業は #5519。本文に参照実装の記載なし） |
| `EnrollmentStore` の最初の passkey の許可の 3 操作（発行・消費・照会） | 上書きなし。既定の未対応の誤り | 消費の経路は #5573（`TASK-759`。`adapter-pg` の `tests/enrollment_pg.rs` の記載）。発行・照会は追跡先なし（許可の作業は #5567） |
| `AuditCopyReconciler`（監査の写しの照合） | 実装なし（メモリ版にも無い） | 追跡先なし |
| `RateLimitStore` | 実装なし。操作が 0 件の trait | 契約の作業は #806（`TASK-603`）。参照実装は追跡先なし |
| `PgFlowStateStore`（外部ログインの進行中の状態） | core の trait につながっていない。束に入れていない | 追跡先なし |

> 2026-12-26 の追記（#7891。上の記述は記録した時点のもので、書き換えない）

結線（#7891）の結果と限界:

- 測るのは同じプロセスの `minimal-host` のメモリの保存先で、通信と DB を含まない。取るロックは状態の 1 つのほかに、失敗の切り替えのロックと `HostHandle` の読みのロックがあり、測った時間には提示値の SHA-256 も入る。
- 許可表に足した辺は `load-harness` → `minimal-host`（試験の依存だけ）の 1 本（利用者の決定 `D-2026-12-25-3` の (3)(h)。緩める向き）。
- `minimal-host` に、core の型を外に出さない口（`prepare_session_call`・`authenticate_session_call`）を足した。再公開する core の型と `load-harness` から core への辺は増やしていない。口の形と名前は Claude の案。
- Host が起動中の測定の条件には、固定の `note:` が必ず出る。`docs/harness/load.md` の形式の節への反映は、ファイルの分割のときに行う。
- 段階実行と記録のファイルは、実物の経路では流していない。区間名を `RECORD_INTERVALS` に足すのは人で、追跡先は #7880 とする。ただし、区間名の追加と実物の経路の段階実行・記録の出力は、#7880 の「この issue に残すもの」に未記載（記載は未実施）。
- 確かめ: `crates/load-harness/tests/on_minimal_host.rs`・`crates/minimal-host/tests/session_call.rs`・注の試験・`scripts/hooks/test-hooks-7.sh` の正逆 4 件。
- 流した結果（2026-12-26。作業ツリー上）: `make test` 6800 件合格・失敗 0・ignored 316。`make crate-deps`・`make build`・`make secret-scan`・`make load-trial` は終了コード 0。その後、注の定数の書き方だけを `concat!` に直し、`make lint`・`make check`（終了コード 0）と `load-harness`・`minimal-host` の試験（391 件合格）を流し直した。`make test-hooks` は合格 4467・失敗 0。`make it-db`（Docker）は未実施。
- `origin/main` の `7f40a917` に載せ替えた後の結果: `make crate-deps`・`make lint`・`make build`・`make check`・`make secret-scan` は終了コード 0。`make test` は 6879 件合格・失敗 0・ignored 330。`make test-hooks` は流し直していない（載せ替えで `scripts/` と `Makefile` の差分は無い）。
- 結果は〔仮想〕〔モック〕で、`LIB-4`〜`LIB-7` を確定にしない（`ACPT-7`・`CG-2`）。stub の合格を実物の合格に数えない。

結線の 4 つ目（#7889。2026-12-26）の結果と限界:

- `adapter-pg` の `tests/minimal_host_fault_pg.rs` で、Host の構築時に `DbFaultProxy` の接続情報を渡した。依存の辺・`Cargo.toml`・公開 API は変えていない。
- 分類（Claude の案で、利用者の決定ではない）: 成功は「完了」、`Rejected` は「契約の答え」（遮断中はどちらも失敗）。`Unknown` は、遮断の前の成功・`block` の `Ok`・その操作の間の拒否の増加・直結の読み取りの成功がそろうときだけ「拒否側」。`Retryable`・呼び出しの上限（10 秒。開発の値）切れ・証拠の欠けは「比較不能」で、合格にも拒否にも数えず試験を失敗させる。
- 遮断中の 4 操作（セッションの認証・保存、認可要求の保留の参照・保存）は拒否側 4。保留の参照は `pending_authz_display` で `Unavailable`。解除の後は同じ Host で、再試行なしで戻った。
- 流した結果（作業ツリー上。Docker）: `tests/minimal_host_fault_pg.rs` を `--include-ignored` で 5 回続けて流し、毎回 6 件合格。手元で `block` の呼び出しを外すと「completed 4」で失敗した（コミットしていない）。`tests/minimal_host_pg.rs` は 2 件合格。`make it-db` の全体は流していない（CI でも流れない）。
- ほかの確認（作業ツリー上）: `make build`・`make lint`・`make check`・`make secret-scan`・`make secret-expose`・`make crate-deps` は終了コード 0。`make test` は 7176 件合格・失敗 0・ignored 341。`cargo test -p fandhe-auth-it-harness --locked` は終了コード 0。セキュリティの確認は実装者の自己確認で、`security-auditor` は流していない。
- 限界: 見た操作は 4 種だけで、応答の形（HTTP の `503` は組込み先。`AVLB-22`）と流れの通しは見ていない。遅延の注入は結んでいない。外の保存先の遮断は `ORST-2` の決定の後（追跡は #7880）。`docs/harness/fault-injection.md` の「Host への結線は TASK-716 待ち」の文は、ファイルの分割のときに直す。
- 結果は〔仮想〕〔モック〕で、`LIB-4`〜`LIB-7`・`ORST-17` を確定にしない（`ACPT-7`・`CG-2`）。

> 2026-12-27 の追記（#7890。上の記述は記録した時点のもので、書き換えない）

子プロセスの Host と停止・再起動（#7890。案の表の順 5）の結果と限界:

- 子の入口・行の符号化・親の操作口を `adapter-pg` の `tests/common/minimal_host_proc.rs` に、試験を `tests/minimal_host_restart_pg.rs` に置いた。依存・許可表・本体の crate は変えていない（`D-2026-12-25-3` の (3)(h)）。行の形と操作名は Claude の案。
- 途中で止める位置は、親が `pending_authz_requests` の表のロックを持ち、子の接続の待ちを `pg_locks` で確かめて決める。
- 流した結果（作業ツリー上）: `tests/minimal_host_restart_pg.rs` を `--include-ignored`（Docker）で 11 件合格（うち子の入口 2 件は親なしでは何もしない）。`tests/minimal_host_pg.rs` は同じ形で 2 件合格。`make test` は 7177 件合格・失敗 0・ignored 345。`make build`・`make lint`・`make check`・`make secret-scan`・`make crate-deps` は終了コード 0。`make test`・`make build` の後に、再起動の試験のファイルだけを lint と字下げの指摘で直し、`make lint`・`make check` とそのファイルの試験を流し直した。`make it-db` の全体と `make test-hooks` は流していない。
- CI の `it-db-ci` は枠の試験と権限の点検だけを流すので、DB を使う停止・再起動の 3 件は CI では確かめられない。
- 限界: 本物の `SIGTERM` の受け取りは作っていない（`SIGTERM`・`SIGKILL` はどちらも子の既定の終了）。HTTP の受付、進行中の流れを待つ停止、複数の子の同時実行は試していない。確かめた操作はセッションの保存・認証・失効と認可要求の保留だけ。
- 結果は〔仮想〕〔モック〕で、`LIB-4`〜`LIB-7`・`AVLB-33` を確定にしない（`ACPT-7`・`CG-2`）。組込み先の合格に数えない。

進行中の流れを待つ停止（案の表の順 6）に要る型の変更の候補（形は決めていない。#7880 の材料）:

| 所在 | 今の形 | 要る変更の候補 |
| --- | --- | --- |
| `MinimalHost::accept`・`stop` | `accept(&self)` が借用を返し、`stop(&mut self)` が排他の借用を取る | 停止の開始を共有の借用でできる形（状態を内部で同期する） |
| `accept` の戻り値 | `&Self` だけで、進行中の件数が分からない | 進行中を数え、手放すと減る受付の値 |
| `HostState` | `Built`・`Accepting`・`Stopped` | 新規を断り進行中だけ続ける状態 |
| `HostError`・停止の戻り値 | 待ち切れなかったことを表せない | 停止中の拒否と、上限で打ち切った結果（上限の値は設定で受け、ここで決めない） |
| `HostHandle::with`・`HostComponent::stop` | `with` は読みの lock を閉包の間握り、`stop` は書きの lock を上限なしで待つ | lock の外で進行中を数える形 |
| `HostHandle::with` の閉包 | 同期の閉包だけ | 非同期の流れをまたげる受付の値 |
| `ports()`・`store()` | 状態を見ない | 停止の後に使われない形にするか、今のまま契約に書くか |
| `accept` の呼び出し元（`session_call.rs`、`it-harness` の `host.rs`、`minimal-host` の `tests/`、`adapter-pg` の `tests/common/minimal_host_proc.rs`） | `&Self` を受ける | 戻り値の型が変わるときの追随 |
| 子の行のやり取り | 1 行ずつ順に処理し、流れの途中で停止の行を読めない | 要求の番号と並行の処理 |
| `PgHostStores::close` | プールを閉じる順は呼び出し側に任せる | 進行中が終わった後に閉じる順の契約 |

### 限界・人の判定

- 案はコードの読み取りによるもので、結線は試していない。`LIB-4`〜`LIB-7` を確定にしない（`ACPT-7`・`CG-2`）。
- #7773 が閉じると、付け替えた 17 行は閉じた issue を指す。上の 7 の答えが出るまではその状態になる。
- `docs/harness/` の `fault-injection.md`・`load.md` は 30 KB を超えていて、今回は触っていない。
- `docs/records/` の 9 行は、日付のある記録を書き換えないために印をそのままにし、上の表で #7773 に結ぶ。

人の判定: 未記入。

2026-12-27 追記（#5234）: `Clock` は公開した。5 番の結線の扱いは人の記入待ちのまま。

2026-12-28 の追記（#7887）: 時計のずれの結線の結果は [t716-clock-wiring.md](t716-clock-wiring.md)。

2026-12-28 の追記（#8208）: 停止の形の結果は [t716-drain-stop.md](t716-drain-stop.md)。
