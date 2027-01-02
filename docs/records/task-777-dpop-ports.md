# TASK-777 DPoP の検証が受ける口の記録

`TASK-777`（親 Issue #5309）の記録の置き場。対象のビヘイビアは `AGCR-56`（Must・検討中）。
後続の段が節を足す。2026-12-14 の追記: 1/6（Issue #5310）に加え、2/6（Issue #5311）に加え、3/6（Issue #5312）に加え、4/6（Issue #5313）に加え、5/6（Issue #5314）に加え、6/6（Issue #5315）の節を持つ。

この文書は設計の整理であり、判定・値の決定・「確定」への変更は人が行う（`ACPT-7`）。
`AGCR-56` のステータスは検討中のまま変えない。文書があることを、この行を満たしたことと読まない（CG-2）。
spec の本文は写さず、ID で引く。

- 基準: `docs/spec` の pin は `9d9f12c`、実装の base は `d543344`。
- `Clock`・`ReplayStore`・`NonceKeyProvider`・`PublicUrlResolver`・`DpopVerifier::verify`・`AuthConfig::validate`・`DpopLimits`・
  `HostDeps` などの名前はすべて仮称で、この repo の公開 API ではない（`AGCR-56` の〔提案〕、`D-2026-11-21-8` の D11）。
- この段は文書だけで、trait・コードは作らない。

## 1/6 口の一覧・`AGCR-56` との対応・論点（#5310）

### 1. 4 つの口の一覧と役割

| 仮称 | 役割の要旨 | 実装する側・呼ぶ側 | 関係する行 | 今のコード |
| --- | --- | --- | --- | --- |
| `Clock` | 検証の時点の時刻（UTC ミリ秒）を渡す。`iat` の窓の判定に使う | 組込み先が実装、本体が呼ぶ | `HOST-1`・`AGCR-20`・`AGCR-26`・`AUDB-36` | `crates/core/src/ports.rs` に `pub(crate) trait Clock` がある。`dpop/iat.rs` の `check_iat` は時刻を値で受け、まだ `Clock` を読まない |
| `ReplayStore` | `(鍵の thumbprint, jti の SHA-256)` の組を一度だけ記録し、2 回目を使用済みとして返す。保持は `iat` の窓以上 | 組込み先（ストレージ実装）が実装、本体が呼ぶ | `AGCR-23`・`AGCR-26`・`AUDB-71` | 無い |
| `NonceKeyProvider` | 状態を持たない nonce の検証に使う共有鍵を取り出す | 組込み先が実装、本体が呼ぶ | `AGCR-25`・`SECR-9` | 無い（nonce の検査は `TASK-429`） |
| `PublicUrlResolver` | `htu` と比べる、サーバーが信頼する公開 URL を返す | 組込み先が実装、本体が呼ぶ | `AGCR-19` | 無い。`dpop/htu.rs` の `check_htu` は公開 URL を値で受ける |

- 口を受ける入口（仮称 `DpopVerifier::verify`）は無い。`dpop` module は非公開で、受理を返す経路は 0 件。
- 依存の向きは組込み先から本体（`HOST-1`・`HOST-21`）。本体は OS の時刻・乱数・I/O を直接読まない（`DPOL-1`・`DPOL-3`・`HOST-22`）。
- 一覧から外すもの: `Rng`（`HOST-2`。nonce の生成は `TASK-429` の範囲）。資源の入口での `cnf.jkt` の適用は実行が組込み先。

### 2. `AGCR-56` との対応（書き手の読み）

| `AGCR-56` の要素 | 関わる口 | 検査の区分 | 受け持つ段（案） |
| --- | --- | --- | --- |
| 前提: 4 つの依存を検証へ渡す | 4 つ全部 | — | 2/6・3/6（口）、4/6（接続） |
| 操作 (a) 固定の時計 | `Clock` | D11（`AGCR-20`） | 4/6・5/6 |
| 操作 (b) 保持が窓より短い `ReplayStore` | `ReplayStore` | D14（`AGCR-23`）・設定の検査（`AGCR-26`） | 5/6（論点 P5） |
| 操作 (c) 欠けた `NonceKeyProvider` | `NonceKeyProvider` | D10（`AGCR-25`） | 3/6・5/6（論点 P3） |
| 操作 (d) 公開 URL と異なる `htu` | `PublicUrlResolver` | D9（`AGCR-19`） | 4/6・5/6 |
| 操作: `AGCR-11`〜`AGCR-24` の負の試験と陽性対照 | 4 つ全部 | D1〜D14 | 5/6（論点 P8） |
| 期待: 負の試験は受理 0 件、陽性対照は全件受理 | — | — | 5/6・6/6 |
| 期待: (b) の構成は設定の検査が拒否 | `ReplayStore` の保持と窓 | `AGCR-26` | 論点 P5 |
| 期待: 依存を渡さずに検証を呼ぶ経路 0 件 | 4 つ全部 | — | 4/6（型で縛る。論点 P6） |

件数は spec の操作の値を引くだけで、要件の値の決定ではない。

### 3. 論点（人が決める。どれも決定ではなく、案として並べる）

- **P1 `Clock` の流用**（`HOST-1`・`D-2026-11-21-8` の D8）: `ports.rs` の `Clock` をそのまま使うか。`now()` が失敗を返せない形と公開の範囲は人の判断待ちで、`pub(crate)` のまま。
- **P2 `ReplayStore` と認証 DB の契約の重なり**（`AUDB-71`・`AUDB-1`・`AUDB-2`・`AUDB-15`・`AUDB-16`）: 別の口にするか、領域の trait の操作にするか。
  同期か非同期か（I/O を伴う口は非同期、`Clock`・`Rng` は同期。`D-2026-11-21-8`）。時刻を引数で受けるか。組の SHA-256 と thumbprint を誰が計算するか
  （自作の禁止は `LIB-21`・`DPOL-47`、SHA-256 の本番の実装は未結線で `TODO(TASK-427)`）。接続障害・保存失敗は拒否側に倒す形か。
- **P3 `NonceKeyProvider` の形**（`HOST-21`・`HOST-4`）: `SecretProvider` との関係、鍵を秘密値の型で返すか、同期か非同期か。
  (c) の「欠けた」を、型で渡せない（コンパイルで失敗）と読むか、`Err` を返す実装と読むか。nonce 自体は `TASK-429` の範囲で、`TASK-777` の前提タスクには入っていない。
- **P4 `PublicUrlResolver` の形**（`AGCR-19`）: 戻り値の形（文字列か正規化済みの型か）、要求ごとに解決するか固定か、同期か非同期か。
  解決できないときは拒否に倒す。比較の基準を返すだけで外向きの通信をしない形にする。値とプロキシの信頼設定は組込み先。
- **P5 保持 ≧ 窓の検査の受け持ち**（`AGCR-26`）: `AGCR-56` の期待の設定の検査（仮称 `AuthConfig::validate`）と、`AGCR-26` の関係式の検査（仮称 `DpopLimits`。`TASK-428`）のどちらがどこで持つか。`IatWindow` は既定値を持たず `TODO(TASK-428)`。
- **P6 依存の渡し方**（`HOST-21`）: 4 つの口を、まとめて渡す口（仮称 `HostDeps`）に入れるか、検証の入口の引数で受けるか。
  「依存を渡さずに呼ぶ経路 0 件」を型で縛る方法（欠けた構成はコンパイルで失敗）。`dyn` の取り方は未決（`TASK-714`）。
- **P7 置き場**: 線引きの対応表では `AGCR-56`・`AGCR-19`・`AGCR-20`・`AGCR-26` が `crate-client`、`AGCR-23`・`AGCR-25` が `crate-provider` の予定。
  `LIB-15` の判定が未決（`D-2026-12-03-20` の (5)(d)）なので、記録までは今の置き場（`crates/core` の非公開 module）で扱い、別の crate は作らない。
- **P8 後続の段への申し送り**: (i) `dpop.rs` の module doc は、自前の解析の人の確認（`TASK-431`・`AGCR-29`）が済むまで判定を検証の入口へ繋げないとしている。4/6 の接続との関係を着手前に確かめる。
  (ii) D7（署名の検証。`AGCR-17`）の本番の実装は無く、陽性対照の全件受理は今の base では流せない。
  (iii) D10（`TASK-429`）・D12（`ath`）・D13・D14（`TASK-427`・`TASK-428`）は未実装か作業中で、`AGCR-11`〜`AGCR-24` の全区分の負の試験を 5/6 で揃えられるかは前提に依る。
- **P9 spec の欠けの候補**（利用者に知らせる候補。`docs/spec` は直さない）: `AGCR-56` に置き場の追記が無い一方、対応表は `crate-client` に置く。
  `ReplayStore`・`NonceKeyProvider` は `crate-provider` 側の行（`AGCR-23`・`AGCR-25`）に出ており、1 つの行の 4 つの口の置き場が割れて見える。`HOST-21` の依存の一覧に 4 つの口が入っていない。

## 2/6 時刻の口と使用済み jti の保管の口（#5311）

すべて仮称・提案で、人の確認待ち（`ACPT-7`）。基準: `docs/spec` の pin は `9d9f12c`、実装の base は `88cae4a`。

- **時刻の口**: 既存の `crate::ports::Clock`（同期・UTC ミリ秒）をそのまま使う（P1 の安全側）。2 つ目の trait・失敗の種別は足さない。
  検証の入口（4/6）が 1 回読み、`now_ms` の値で渡す。`Clock` の形・可視性は変えない。
- **使用済み `jti` の保管の口**: `crates/core/src/dpop/replay.rs` に `ReplayKey`・`RecordOutcome`・`ReplayStoreError`・`ReplayStore::record_once`（`impl Future + Send`）を置く。
  `ReplayKey` は署名検証済みの `SignedProof` からだけ作れ、`(鍵の thumbprint, jti の SHA-256)` の組（`AGCR-23`・`AUDB-71`）。
  SHA-256 は `Sha256Port` で受け、自作しない。失敗・成否不明・使用済みはどれも拒否に倒し、再試行しない（`AUDB-28`・`AUDB-30`）。
  既定の実装は置かない（`HOST-23`）。`crate` の外に出さない（`pub(crate)`）。
- **作らないもの（受け先）**: 保持の値と「保持 >= 窓」の検査（`TASK-428`。P5）、期限後の掃除と `db_contract` との関係（`TASK-613`。P2）、
  D14 の判定と検査の順序（他の検査に落ちる proof の `jti` を消費しない順序を含む。`TASK-428`・4/6）、口の接続（4/6）、
  `NonceKeyProvider`・`PublicUrlResolver`（3/6）、代替アダプターと契約テスト（5/6）。受理を返す経路は 0 件のまま。
- 2026-12-12 の復元の後の待ち（`AUDB-71` の追記）は、この段の実装の根拠にしていない。

## 3/6 nonce の鍵の取得口と公開 URL の解決の口（#5312）

すべて仮称・提案で、人の確認待ち（`ACPT-7`）。基準: `docs/spec` の pin は `9d9f12c`、実装の base は `97326b4`。

- **nonce の鍵の取得口**: `crates/core/src/dpop/nonce_key.rs` に `NonceKey`・`NonceKeyError`・`NonceKeyProvider::current_key`（`impl Future + Send`）を置く。
  秘密の保管先（`SECR-9`）から引くので非同期にする。`NonceKey` は空の値を作れず、`Debug` は固定の文字列。
  `SecretString` で受ける（バイト列の秘密値の型は人に伺ってから足す。`SECR-31`）。符号化は `TASK-429`。
  鍵が無い・保管先に届かない場合は `Err` で、呼ぶ側は拒否に倒す。既定の実装は置かない（`HOST-23`）。
- **公開 URL の解決の口**: `crates/core/src/dpop/public_url.rs` に `RequestPath`・`TrustedPublicUrl`・`PublicUrlError`・`PublicUrlResolver::resolve`（同期）を置く。
  入力は要求の path だけで、authority は組込み先の設定だけから作る（`CSRF-40`・`CSRF-48`。移管済みで、実行は組込み先）。
  戻り値の `TrustedPublicUrl` は `htu::normalize` を通った値だけで、userinfo つき・query・fragment つきは作れない（`AGCR-19`）。
- **作らないもの（受け先）**: 口の接続と `check_htu` の引数の変更（4/6）、代替アダプターと契約テストの本体（5/6）、nonce の生成・検証・HMAC（`TASK-429`）、鍵の材料の口の範囲（G6。`TASK-722`）。受理を返す経路は 0 件のまま。
- **P10 `NonceKeyProvider` と G6・`TASK-722` の関係**（案）: 用途を DPoP の nonce の鍵 1 つに絞り、`SecretProvider`・`HostDeps` に足していない。これで G6 を決めたと読まない。決めるのは利用者。
- **P4 の残り**（案）: resolver の入力の形（path のみ）、場所の指定（開始の要求・`/token`・下流のどれか）、返した URL の path が要求の path と一致することを本体で確かめるか、https に絞るか。
- **P3 の残り**（案）: 鍵の符号化と、`AGCR-56` の (c) の「欠けた」を型で縛るか `Err` で表すか。

## 4/6 口の接続（#5313）

すべて仮称・提案で、人の確認待ち（`ACPT-7`）。基準: `docs/spec` の pin は `9d9f12c`、実装の base は `1a07e64`（`#6697` 取り込み済み。D14 の記録は `record_proof_jti` を使う）。

- **束と段**: `crates/core/src/dpop/verifier.rs` に `DpopPorts::new(clock, replay, nonce_key, public_url)`（4 つとも必須。`Default`・`Option`・既定の実装なし。`HOST-23`）と
  `check_with_ports` を置く。入力は D7 を通った `&SignedProof` で、D1〜D6 は呼ばない（`TASK-431`・`AGCR-29` の確認待ちを破らない）。
- **順序**: 時計を 1 回読む（`AUDB-16`）→ D8 → D9（resolver の `Err` は `Htu`）→ D11 → 資源のみ D12・D13 → nonce の鍵の取得（`Err` は拒否。値は捨てる。`TODO(TASK-429)`）→
  最後に D14 の記録。`jti` は他の検査が全て通った後にだけ消費する。`AlreadyUsed`・保存の失敗・成否不明は拒否で、再試行しない（`AGCR-23`）。
- **成功の意味**: `PortsChecked` は受理ではない。D1・D2・nonce の検証・設定の検査は通していない。受理を返す経路は 0 件のまま。
- **`DpopError` は変えない**: D10・D14 の列挙子は足さず、`PortCheckError`（`Proof`・`NonceKeyUnavailable`・`ReplayRefused`）で表す。
- **P11（案）資源の経路での nonce の鍵の扱い**: 今は両方の場所で鍵を取り、取れなければ拒否する。資源でも nonce を求めるかは `TASK-429` の判断。
- **P12（案）`PortCheckError` の対外の種類**: `use_dpop_nonce` かサーバーの誤りかの写しは `TASK-430` と、D10・D14 の列挙子（`TASK-428`）との統合で決める。
- **P13（案）`PortsChecked` を受理へ繋ぐ時期**: `TASK-431`・`TASK-428`・`TASK-429` の後。

## 5/6 代替アダプターと契約テスト（#5314）

すべて仮称・提案で、人の確認待ち（`ACPT-7`）。基準: `docs/spec` の pin は `9d9f12c`、実装の base は `8279084`。本番コードの差分は 0（試験ビルドだけの module）。

- **代替アダプター**（`dpop/port_fakes.rs`）: `MemoryReplayStore`（1 回の lock で「無ければ入れる」。`failing(Unavailable | Unknown)` で失敗を注入）、
  `ConfiguredNonceKey`（`present`・`missing`・`unavailable`。空の材料は欠けに倒す）、`ConfiguredPublicUrl`（構成の base だけから作り、未知の path は `Unresolvable`）。
  `Clock` は既存の `FixedClock` を使う。`Clock` に失敗の種別は無く（P1）、失敗の注入は作らない。
- **契約テスト**（`dpop/port_contract_tests.rs`）: 検査関数を実装に差し替えて流す。保管の口は R1 初回と再提示・R2 組の独立・R3 64 並列で勝者 1 件・R4 窓の内側の再提示・
  R5 時計の巻き戻り・R6 注入した失敗。鍵の口は N1・N2 同じ鍵・N3 欠けと使えない。URL の口は U1 path と host の結び付き・U2 未知の path・U3 並行で同じ結果・U4 不正な構成。
  変異（常に Recorded・jti だけ／thumbprint だけで引く・読んでから書く・保持が窓より短い・時刻が戻ると忘れる・失敗を隠す・インスタンスごとに別の鍵・欠けで仮の鍵・未知の path で既定の URL・path を無視）を、期待する違反の種別まで照合して検知する。
- **差し替えの試験**（`dpop/port_swap_tests.rs`）: `check_with_ports` 越しに、陽性対照 100 件・窓の外の時計（`AGCR-56` の (a)）・鍵の欠け（(c)）・公開 URL の違い・解決不能（(d)）・使用済みと保存の失敗（D14）を流す。陽性対照は受理ではない。
- **作らないもの・残り**: (b) の設定の拒否（保持 >= 窓。`TASK-428`・P5・`AGCR-26`）。D1〜D6 は `TASK-431`・`AGCR-29` の人の確認待ちで接続していない。D7 の本番の実装は無い。D10 は `TASK-429`。
  2 プロセスでの共有は `TASK-428`・〔実機〕は含まない。`Clock` の失敗の種別は P1。依存を渡さずに呼ぶ経路 0 件は 4/6 の型で縛っている（コンパイルの失敗の試験は置かない）。
- **P14（案）契約テストの検査関数を組込み先が流せる形（crate の外への提供）にするか**: `ports` の `TASK-718` と同じ論点で、決めるのは人。今は crate の外に出さない。

## 6/6 使い方と全体の確かめ（#5315）

すべて仮称・提案で、人の確認待ち（`ACPT-7`）。基準: `docs/spec` の pin は `9d9f12c`、実装の base は `791a772`。本番コードの差分は 0（文書だけ）。
この節は `AGCR-56` を満たした根拠にならない（CG-2）。

### 使い方（crate の中の呼び出し側向け。crate の外からは呼べない）

- `DpopPorts::new(clock, replay, nonce_key, public_url)` で 4 つの口を束ねる。4 つとも必須で、`Default`・`Option`・既定の実装は無い（`HOST-23`・`HOST-21`）。
  フィールドは非公開で、`new` 以外に作る経路は無い。依存を渡さずに呼ぶ経路は型で 0 件。
- `check_with_ports(&SignedProof, &ProofRequest, IatWindow, &dyn Sha256Port)` を await する。入力は D7 を通った proof だけ。
  時計は 1 回読む（`AUDB-16`）。順序は D8 → D9 → D11 →（資源のみ）D12・D13 → nonce の鍵の取得 → 最後に D14 の記録（`AGCR-23`）。他の検査で落ちる proof の `jti` は消費しない。
  `IatWindow` は呼び出し側が渡す（既定値なし。`TASK-428`）。
- 返り値: `Ok(PortsChecked)`（受理ではない）／`Err(PortCheckError::Proof(_))`／`NonceKeyUnavailable`／`ReplayRefused`。
  各口の失敗（公開 URL の解決不能は `Htu` の拒否、鍵の欠け・使えない、保管の失敗・成否不明・使用済み）はどれも拒否に倒れ、再試行しない（`AUDB-28`・`AUDB-30`）。
- 口を実装する側の義務: `ReplayStore::record_once` は組 `(thumbprint, jti の SHA-256)` を一度だけ記録し、保持は窓以上（値と検査は `TASK-428`）。
  `NonceKeyProvider` は空の鍵を作れず、欠けは `Err`。`PublicUrlResolver` は設定だけから authority を作り、転送ヘッダを読まない（`AGCR-19`）。
- 試験用: `port_fakes`（`MemoryReplayStore`・`ConfiguredNonceKey`・`ConfiguredPublicUrl`。時計は `FixedClock`）と `port_contract_tests` の検査関数を差し替えて流す。どれも `cfg(test)`。

### まだできないこと（待ち先）

- crate の外から呼べない（`LIB-15`・P7）。`PortsChecked` は受理ではなく、受理を返す経路は 0 件（P13: `TASK-431`・`AGCR-29`・`TASK-428`・`TASK-429` の後）。
- D1〜D6 は未接続（`TASK-431`・`AGCR-29`）。D7 の本番の実装は無い（`TASK-428`）。nonce の検証は `TASK-429`。対外の種類への写しは `TASK-430`（P12）。
- 契約テストの crate の外への提供は `TASK-718`（P14）。`HostDeps`・`dyn` の取り方は `TASK-714`（P6）。

### 読み違えの注意

- `PortsChecked` も陽性対照の通過も受理ではない。`Debug` は値を出さない固定の文字列で、比較に使わない。`Clock` に失敗の種別は無い（P1）。

### `AGCR-56` の要素と試験の対応

| 要素 | 試験（`crates/core/src/dpop/` 内の関数名） | 残り |
| --- | --- | --- |
| 前提: 4 つを渡す | `verifier_tests.rs` の `agcr_56_token_endpoint_passes_with_all_four_ports`・`agcr_56_resource_passes_with_ath_and_cnf`、`port_swap_tests.rs` の `agcr_56_positive_control_and_replay_rejected` | — |
| (a) 固定の時計 | `verifier_tests.rs` の `agcr_20_fixed_clock_outside_window_rejects`、`port_swap_tests.rs` の `agcr_56_a_clock_outside_window_rejects_before_other_ports` | — |
| (b) 保持が窓より短い保管 | `port_contract_tests.rs` の `host_25_mutants_of_replay_store_are_detected`（保持が窓より短い変異の検知） | 設定の拒否（仮称 `AuthConfig::validate`）は未実装（`TASK-428`・P5・`AGCR-26`） |
| (c) 欠けた鍵 | `port_swap_tests.rs` の `agcr_56_c_missing_nonce_key_rejects_without_recording`、`verifier_tests.rs` の `agcr_25_nonce_key_failure_rejects_without_recording`、`nonce_key_tests.rs` の `agcr_56_nonce_key_provider_present_and_missing` | D10（nonce の検証）は `TASK-429` |
| (d) 異なる公開 URL | `port_swap_tests.rs` の `agcr_56_d_wrong_or_unresolvable_public_url_rejects`、`verifier_tests.rs` の `agcr_19_resolver_decides_htu`、`port_contract_tests.rs` の `agcr_19_public_url_resolver_passes_contract` | — |
| 負の試験と陽性対照 | `port_swap_tests.rs`（陽性対照と使用済み・保存の失敗の `agcr_23_store_failures_reject_and_do_not_consume`）、`replay_tests.rs`・`d14_*`・`d9_*` ほか各検査の試験 | `AGCR-11`〜`AGCR-24` の負の試験を口越しに全区分は流していない（D1〜D6 未接続、D7 の本番なし、D10 は `TASK-429`）。件数は spec の操作の値を引く |
| 依存なしで呼ぶ経路 0 件 | 型で縛る（`DpopPorts::new` の引数が 4 つとも必須）。下の走査 | コンパイル失敗の試験は置かない |

2 プロセスでの共有・〔実機〕・組込み先での確認は含まない。〔モック〕〔仮想〕の合格で確定にしない（`ACPT-7`）。

### 受け入れ条件との対応

| 条件 | 置き場 |
| --- | --- |
| 使い方の文書がある | 上の「使い方」 |
| `cargo test` が通る | 下の検証の記録 |
| 結果の出力を記録に残す | 下の検証の記録 |

### 検証の記録

| コマンド | 結果 |
| --- | --- |
| `cargo test -p fandhe-auth-core --locked --lib dpop` | `test result: ok. 240 passed; 0 failed`（終了コード 0） |
| `make test` | 全 `test result` の合計 1880 passed・0 failed・17 ignored（終了コード 0） |
| `make lint` | 終了コード 0 |
| `rg -n 'check_with_ports\|DpopPorts::new' crates/` | 呼び出し箇所は `verifier.rs`（定義と束の作成）2・`verifier_tests.rs` 3・`port_swap_tests.rs` 3・`d14_token_resource_tests.rs` 3。本番の呼び出し元は 0 件 |
| `rustc --version`・`cargo --version` | 1.100.0 の両方 |

`make check`・`make secret-scan` の結果はコミット前の実行で別に確かめる（この表に値を入れない）。

### 申し送り（人が決める）

- `dpop.rs` の `TODO(TASK-777)`（入口の接続は残りが後の段）は、6/6 の後に指し先が古くなる。残りの受け先は P13 の `TASK-428`・`TASK-429`・`TASK-431` と読める（書き手の読み）。
  この段ではコードを触らず、直すかは別の issue で人が決める。P1〜P14 は全て未決のまま。

## 判定（人が記入する。AI は埋めない）

| 項目 | 判定 |
| --- | --- |
| 4 つの口の一覧と役割 | 未記入 |
| 論点 P1〜P8 | 未記入 |
| spec の欠けの候補（P9） | 未記入 |
| 2/6 の選び（上の節） | 未記入 |
| 3/6 の選び（上の節） | 未記入 |
| 論点 P10 | 未記入 |
| 4/6 の選び（上の節。P11〜P13 を含む） | 未記入 |
| 5/6 の選び（上の節。P14 を含む） | 未記入 |
| 6/6 使い方の文書と全体の確かめ（上の節） | 未記入 |

2026-12-31 追記（#1300）: `NonceKeyProvider`・`NonceKey` は、鍵を渡さず計算を頼む口 `NonceMacPort`（`dpop/nonce_mac.rs`）に替わった。上の文は記録した時点のもので、書き換えない（`docs/records/task-429-dpop-nonce.md`）。

2027-01-02 追記（#1302）: `PortCheckError` に `UseDpopNonce`（次の nonce と組）を足し、`DpopError` に D10 の列挙子 `Nonce` を足した（「`DpopError` は変えない」は記録した時点のもの）。P11 は今も人の判断待ちで、資源では nonce を求めない。P12 のうち `UseDpopNonce` の対外の種類は `DpopRejection::UseDpopNonce`、`NonceUnavailable`・`ReplayRefused` は未決のまま（`docs/records/task-429-dpop-nonce.md` の 3/8）。
使い方の節への追記: `check_with_ports` の `signed` は返る future が借りる。返り値に `Err(PortCheckError::UseDpopNonce(次の nonce))` が増え、`PortCheckError` は `Copy`・`PartialEq` を持たない（比較は `matches!`）。
