# TASK-730 認可コードフローの PKCE と OIDC の nonce の記録

`TASK-730`（親 Issue #5455、MS-4）の記録の置き場。対象のビヘイビアは `PLG-6`・`PLG-7`（どちらも Must・検討中）。
1/8（Issue #5456）の節を埋め、2/8〜8/8 は見出しだけ置く。コードと試験は 2/8 以降で扱う。

この文書は設計の整理で、判定・値の決定・「確定」への変更は人が行う（`ACPT-7`）。
`PLG-6`・`PLG-7` のステータスは検討中のまま変えない。この文書は規則 1 の確認の記録ではない。
型や試験の合格を、行を満たしたことと読まない（`CG-2`）。spec の本文は転記せず、ID と位置で引く。名前は全て仮称〔提案〕。

- 基準: spec の pin は `9d9f12c`（`docs/spec`）。実装の base は origin/main の `82a6d56`。
  読んだ原文は `plugin-contract.md` の `PLG-5`・`PLG-6`・`PLG-7`・`PLG-36`・`PLG-41`〜`PLG-43`・`PLG-46`、`db-contract.md` の `AUDB-73`、`host-ports.md` の `HOST-13`、`01-brainstorm.md` の `Q-2026-10-30-12`・`D-2026-10-30-3`。

## 1/8 認可コードフローの PKCE の要件の整理（#5456）

### 1. 目的と範囲

- 認可コードフローを使う接続（方式が OIDC または OAuth 2.0）で、PKCE を必須にする（`PLG-6`）。方式は S256 だけ（`PLG-6`）で、`plain` は使わない。
- `nonce`（`PLG-7`）は 5/8・6/8 の対象。この節では申し送り（8 章）だけを置く。

### 2. SAML は対象外

- SAML の接続は `code_challenge`・`code_verifier` を持たず、PKCE を要求されない（`PLG-6` の前提・`PLG-42`・`PLG-36` の組の割り当て）。
- SAML の接続は SAML 固有の検査で守る（`PLG-41`・`PLG-33`・`PLG-34`・`PLG-43`）。
- 期待: SAML の接続の開始と完了に PKCE の値を要求する経路が 0 件であることを、2/8 以降の試験で確かめる。

### 3. 要件の一覧

| # | 要件 | 根拠 | 持ち主 | 受ける段 |
|---|---|---|---|---|
| R1 | `code_verifier` は本体が `Rng` から作る。乱数が使えなければ何も作らず失敗にする | `PLG-6`・`HOST-2` | 本体 | 2/8 |
| R2 | `code_challenge_method` は S256 だけ。S256 以外を送る件数を 0 件にする。接続ごとの例外・緩める設定・feature を置かない | `PLG-6`・`PLG-43`・`DPOL-30`〜`DPOL-32` | 本体・Plugin | 2/8・3/8 |
| R3 | 開始時に Plugin が `code_challenge` を送る。PKCE の無い認可の要求は拒否する | `PLG-6`・`PLG-41` | Plugin・本体 | 3/8 |
| R4 | `code_verifier` は `FlowState` に、組込み先の鍵で暗号化した形で保存する。平文の列は 0 件 | `PLG-6`・`PLG-5`・`AUDB-73` | 本体（契約）・組込み先（鍵と保存） | 2/8〜4/8（保存の契約の公開は `TASK-793`） |
| R5 | コード交換のときだけ復号して Plugin に渡す。復号した値は秘密値の型で持つ | `PLG-6`・`SECR-11`・`SECR-12`・`SECR-16` | 本体 | 4/8 |
| R6 | 不一致の `code_verifier` のコード交換は外部 IdP が拒否する。本体はそれを成功として受け入れない。照合するのは外部 IdP で、本体が持つのは受け入れない判定だけ | `PLG-6` | 外部 IdP・本体 | 4/8・7/8 |
| R7 | `code_verifier` をログ・監査・イベント・URL のクエリに出さない。保存のダンプに平文で現れない | `HOST-13`・`SECR-23`・`SECR-24`・`AUDB-73` | 本体 | 4/8・7/8 |
| R8 | 自社の Provider の側や RP の側の PKCE とは別の部品で、設定を共有しない | `PLG-28`・`LIB-19` | 本体 | 全段 |

### 4. 関わるが TASK-730 の外の要件

- 登録の側の検査（S256 に対応しない IdP を接続として登録できないこと）: `PLG-42`・`PLG-44`。`TASK-743` が受ける。
- IdP が `code_verifier` を照合しない OAuth 型の接続を登録しないこと: `PLG-46`（Should。実物の SNS での確かめは人の作業）。
- 契約テストの組への割り当て（`PLG-6` は OIDC の組と OAuth の組）と方式ごとの検査表: `PLG-36`・`PLG-41`。`TASK-743` ほか。
- discovery と `code_challenge` の計算の口: `crates/plugin-oidc` の `TODO(TASK-739)`。

### 5. 置き場

- `migration/library-boundary-map.md` の 2026-12-03 の線引きの表で、`PLG-6`・`PLG-7` は `core`。
- `AUDB-73` は `split`（契約の意味・原子性・契約テストは本体、ストレージの実装と暗号の鍵は組込み先の予定）。受け先の記録までは今の行が有効（`D-2026-12-03-20` の (4)(c)(i)）。

### 6. `PLG-6` との対応表

| `PLG-6` の点 | 要件 |
|---|---|
| 前提: 対象は OIDC・OAuth の認可コードフロー。SAML は対象外 | 2 章 |
| 前提: 本体が `Rng` で `code_verifier` を作る | R1 |
| 前提: 暗号化して保存し、交換時だけ復号。秘密値の型 | R4・R5 |
| 前提: Plugin が開始時に `code_challenge`、交換時に `code_verifier` を送る | R3・R5 |
| 前提: 方式は S256 のみ | R2 |
| 期待: S256 以外の件数 0 件 | R2 |
| 期待: 不一致のコード交換を成功として受け入れない | R6 |
| 期待: ログ・監査・イベント・ダンプに出ない | R7 |
| 期待: S256 非対応の IdP は登録不可 | 4 章（`TASK-743`） |
| 期待: SAML に PKCE を要求する経路 0 件 | 2 章 |

- 書き手の読み: 対応の無い点は 0 件。人が確かめる。
- 確かめの範囲は模擬の IdP〔モック〕で、実物は MS-10（`TASK-747`〜`TASK-749`）。〔モック〕の結果を確定の根拠にしない。

### 7. 決まっていないこと（人が決める。`ACPT-7`）

1. `code_challenge` の計算を本体と Plugin のどちらが行うか。`PLG-6` は Plugin が送ると書き、`TODO(TASK-739)` は計算を Plugin 側に置く。2/8 の「生成」を `code_verifier` の生成までと読むか、`code_challenge` の計算も含めるか。
2. S256 の SHA-256 を自前で実装しない方法（`DPOL-47`・`LIB-21`・`make crypto-scan`）。案: 既存の `dpop/thumbprint.rs` の `Sha256Port` と同じく、口で受ける形。
3. `code_verifier` を暗号化・復号する口の形。新しい口にするか、既存の口を使うか。鍵は組込み先が持つ。
4. `code_verifier` の長さと文字種。`PLG-6` に値は無い。RFC 7636 の範囲（43〜128 文字）を〔提案〕として示すだけで、値は決めない。
5. 名前（`PkceVerifier` 等）・置き場・公開の範囲。公開は `TASK-793`。

### 8. 5/8・6/8 への申し送り（`PLG-7`）

- `nonce` は本体が `Rng` で作る（`D-2026-10-30-3` による `Q-2026-10-30-12` の推奨 (a)）。
- 保存は比較用のハッシュだけで、取り出さない（`PLG-5`・`AUDB-73`）。比較は組込み先の口で定数時間に行い、`binding.rs` と同じ形にする案。
- 照合の 4 区分（一致・不一致・欠落・別の流れ）のうち、通るのは一致だけ（`PLG-7`）。
- OAuth 2.0（ID トークンなし）の接続には `nonce` を当てない（`PLG-42`）。
- `nonce` をログ・監査に出さない（`HOST-13`）。

### 9. 2/8 以降への申し送り

- 本体は I/O・時刻・ログを持たない（`DPOL-1`）。
- 外向きの失敗は `CompleteError` の 1 種類に畳む（`PLG-32`）。
- `BeginOutcome`・`FlowState` に欄を足すときは、既存の `compile_fail` の doctest と `flow_store` の契約の試験を通す。
- 落ちた試験を通すために期待を緩めない（`AUDB-6`）。

## 2/8 code_verifier と code_challenge の生成（#5457）

置き場は `crates/core/src/external_login/pkce.rs`（仮称〔提案〕。crate 内で、公開は `TASK-793`）。`begin_external_login`・`FlowState` には結線していない。

- 実装: `CodeVerifier`（`SecretString` を持つ。`Debug` は固定の文字列）・`generate_code_verifier`（`Rng` から取り、失敗なら何も作らず `RngError`）・
  `ChallengeMethod`（列挙子は `S256` の 1 つだけ）・`CodeChallenge`・`code_challenge`（S256 固定）。
- 満たした要件: R1（`PLG-6`・`HOST-2`）と、R2 の本体の部分（方式の選択・`plain`・緩める設定・feature を置かない）。
- 未決を〔提案〕で置いた点（決まったものではない。`ACPT-7`）:
  - 7 章の 1: `code_challenge` の計算を本体の部品として置いたが、Plugin 側の計算（`TODO(TASK-739)`）は消していない。
  - 7 章の 2: SHA-256 の口に `dpop` の `Sha256Port` を共用した（`dpop` の `thumbprint`・`base64url` を crate 内で見えるようにした）。最終の形は人が決める。
  - 7 章の 4: 乱数 32 バイト（16 進 64 文字）は仮の値。範囲（43〜128 文字・128 ビット以上）だけを const で縛った。
  - 7 章の 5: 名前・置き場は仮称。
- 残り: R3（認可の要求への付与）は 3/8、R4・R5（暗号化した保存・交換での利用）は 4/8 と `TASK-793`、nonce は 5/8 以降。
- 確かめたコマンド: `make lint`・`make test`・`make check`・`make crypto-scan`・`make secret-scan` がいずれも終了コード 0。
  試験の合格は `PLG-6` を満たした証拠ではなく、ステータスは検討中のまま（`CG-2`）。RFC 7636 付録 B の値での照合は入れていない。
  セキュリティ監査（`security-auditor`）は未実施（自己確認のみ）。

## 3/8 認可の要求への PKCE の付与（#5458）

- 実装したもの（名前・置き場は仮称〔提案〕で人の確認待ち）: 開始の入口 `begin_external_login` が OIDC・OAuth の接続で S256 の
  `code_challenge` を必ず作って結果（`BeginOutcome`）に載せる。作れなければ開始しない（乱数の失敗は `RandomUnavailable`）。
  方式が PKCE を扱えない（SAML）ときは `MethodNotSupported` で乱数を使う前に拒否する。口（乱数・結び付けの保護・SHA-256）は
  `BeginPorts` に束ねた。Plugin が組んだ認可の要求の引数を照合する `check_authorization_pkce` を `pkce` module に置いた
  （`code_challenge` と `code_challenge_method` がそれぞれ 1 つで、期待の値・S256 とバイト列で完全一致のときだけ受理。欠け・重複・`plain`・別の値は拒否。
  拒否の外向きの形は分類によらず同じで、値を含めない）。
- 満たした要件: R2 の開始の部分（S256 だけ・接続ごとの例外なし）と、R3 の本体の部分（PKCE の無い要求の拒否の判定）。
- 〔提案〕で置いた点:
  - 方式の出所は記述子の申告だけで、SAML は開始を拒否する暫定（`PLG-43`。接続の方式との照合は `TASK-743`）。
  - 照合の入力はデコード済みの名前と値の組の並び（URL の組み立てと parse は Plugin の側。`TASK-739`）。結線は Plugin の `begin` の型（`TASK-714`）の後で、今は試験だけが呼ぶ。
  - 平文の `code_verifier` は `BeginOutcome`・`FlowState` に持たず開始の後に捨てる暫定。暗号化した保存と交換での利用は 4/8（#5459）・`TASK-793`。
  - 7 章の 1（challenge を計算するのが本体か Plugin か）は 2/8 のまま〔提案〕。
- 残り: R4・R5（暗号化した保存・交換での利用・不一致の交換の拒否）は 4/8 以降、nonce は 5/8 以降、S256 非対応の IdP の登録拒否は `TASK-743`。
- 確かめたコマンド: `make lint`・`make test`・`make check` がいずれも終了コード 0。試験の合格は `PLG-6` を満たした証拠ではなく、
  ステータスは検討中のまま（`CG-2`）。セキュリティ監査（`security-auditor`）は未実施（自己確認のみ）。

## 4/8 トークン要求での code_verifier の利用（#5459）

- 実装したもの（名前・置き場は仮称〔提案〕で人の確認待ち。すべて crate 内）: 暗号化の口 `CodeVerifierCipherPort`（`seal`・`open`）と暗号文の型
  `SealedCodeVerifier`。開始（`begin_external_login`）は `code_verifier` を口で暗号化して `FlowState` に暗号文で持たせ、平文は持たない。
  暗号化できなければ開始しない（`VerifierSealUnavailable`）。交換の入口 `exchange_authorization_code` は、結び付けの照合を通った印
  （`BrowserBindingVerified`）を受け、交換のときだけ復号し、秘密値の型のまま交換の口 `CodeExchangePort` へ渡す。
  復号の失敗・形の不正は `DependencyUnavailable`、口の `Err` は種別によらず `PluginRejected` に畳み、`Ok` のときだけ成功にする。
- 満たした要件: R4 の本体の部分（契約と、平文を保存の形に持たないこと）、R5、R6 の本体の部分（受け入れなかった交換を成功にしない判定。照合するのは外部 IdP）、
  R7 のうち型の表示と `FlowState` 等の出力に平文が現れないこと。
- 〔提案〕で置いた点:
  - 7 章の 3: 暗号化と復号の口を crate 内の口にした。`FlowId` を関連データとして渡す（暗号文を流れに結び付けるため。spec に要求は無い）。
  - 復号した値の形の検査を生成の形（小文字の 16 進・長さ固定）に合わせた（7 章の 4 は未決）。
  - 交換の口 `CodeExchangePort` は `TASK-714` までの仮の形。
  - 新しい内部の分類 `VerifierSealUnavailable`。完了の側は既存の `DependencyUnavailable`・`PluginRejected` に畳んだ。
  - SAML を受けるときの `Option` 化は `TASK-743` に送る。
- 残り: 口の公開と保存の契約は `TASK-793`、結線は `TASK-714`・`TASK-724`、本物の IdP での確かめは MS-10、nonce は 5/8、負の試験のまとめは 7/8。
- 確かめたコマンド: `make lint`・`make test`・`make check`・`make secret-scan` がいずれも終了コード 0。セキュリティ監査（`security-auditor`）は未実施（自己確認のみ）。試験の合格（〔モック〕）は `PLG-6` を満たした証拠ではなく、ステータスは検討中のまま（`CG-2`・`ACPT-7`）。

## 5/8 nonce の比較用のハッシュでの保管（#5460）

- 実装したもの（名前・置き場は仮称〔提案〕で人の確認待ち。すべて crate 内）: `nonce` の発行 `issue_nonce`・平文の型 `IssuedNonce`・比較用の保存形 `NonceDigest`・
  口 `NonceDigestPort`（`protect`・`matches`）。開始（`begin_external_login`）は OIDC のときだけ `nonce` を `Rng` から発行し、口で比較用の形にして
  `FlowState` に持たせる。平文は `BeginOutcome` でだけ返し、`FlowState` には入れない。OAuth は持たない（`PLG-42`）。
  乱数または口が失敗したら何も返さない（`RandomUnavailable`・新しい `NonceProtectUnavailable`）。
- 満たした要件の部分: `PLG-7` の前提のうち保管の部分、`PLG-5`・`AUDB-73` の `nonce` の保存形（比較用のハッシュ・取り出さない・鍵なし）。
- 〔提案〕で置いた点:
  - 16 バイト・小文字の 16 進（`PLG-7` に値は無い。`state` の下限に揃えた）。生成の担当は `Q-2026-10-30-12` の推奨の暫定のまま。
  - 比較を組込み先の口で行う形。6/8 の照合の置き場をこれで決めることになる。
  - OAuth は `None`。方式の出所は記述子の申告だけ（接続の方式との照合は `TASK-743`）。
  - 新しい内部の分類 `NonceProtectUnavailable`。
- 残り: ID トークンとの照合（4 区分）は 6/8、負の試験のまとめは 7/8、口の公開と保存の契約は `TASK-793`、結線は `TASK-714`・`TASK-739`、本物の IdP での確かめは MS-10。
- 確かめたコマンド: `make lint`・`make test`・`make check` がいずれも終了コード 0。セキュリティ監査（`security-auditor`）は未実施（自己確認のみ）。試験の合格（〔モック〕）は `PLG-7` を満たした証拠ではなく、ステータスは検討中のまま（`CG-2`・`ACPT-7`）。

## 6/8 ID トークンの nonce との照合（#5461）

- 実装したもの（名前・置き場は仮称〔提案〕で人の確認待ち。すべて crate 内）: `verify_id_token_nonce` と印 `IdTokenNonceVerified`（`nonce.rs`）。
  結び付けの照合を通った流れ（`BrowserBindingVerified`）にだけ掛けられ、Plugin が ID トークンから取り出した `nonce` を口 `NonceDigestPort::matches` に渡して決める。
  通るのは口が `Matched` を返したときだけ。欠落・空は口を呼ばず拒否、不一致（別の流れの値を含む）は拒否、口の失敗は通さない。
- 満たした要件の部分: `PLG-7` の 4 区分（一致・不一致・欠落・別の流れ）の判定と区分ごとの試験。比較は口に委ね本体は値を `==` で比べない（`DPOL-47`）。値・保存形は誤りにもログにも出さない（`SECR-23`・`HOST-13`）。
- 〔提案〕で置いた点:
  - 拒否の分類は既存の `PluginRejected`（不一致・欠落・別の流れ）と `DependencyUnavailable`（口の失敗）。区分を外向きに見分けない（`PLG-32`・`THRT-25`）。分類の粒度は `TASK-724` で決める。
  - 流れに保存形が無い（OAuth 等）ときは、提示の有無によらず `MethodConfused`。`None` 同士を一致にしない。方式の出所の照合は `TASK-743`。
  - `BrowserBindingVerified` を受ける形（`pkce_exchange` と同じ）。
  - 定数時間であることは型でも core の試験でも示せず、組込み先の口の実装と契約テストに頼る限界。core の試験は、判定が口の結果だけで決まることを確かめる。
- 残り: 使い方の文書は 8/8（#5463）、公開は `TASK-793`、Plugin 側の結線は `TASK-714`・`TASK-739`・`TASK-731`、本物の IdP での確かめは MS-10。
  `CompleteRejectReason::FlowMismatch` の `TODO(TASK-730)`（`PLG-2` の (2)）は `nonce` の区分とは別で、この段では触らず、どの段に割り当てるかは人の判断。
- 確かめたコマンド: `make lint`・`make test`・`make check`・`make secret-scan` がいずれも終了コード 0。セキュリティ監査（`security-auditor`）は未実施（自己確認のみ）。試験の合格（〔モック〕）は `PLG-7` を満たした証拠ではなく、ステータスは検討中のまま（`CG-2`・`ACPT-7`）。

## 7/8 PKCE と nonce の負の試験（#5462）

- 足したもの: `crates/core/src/external_login/pkce_nonce_negative_tests.rs`（名前は仮称〔提案〕。試験だけで、本番のコードは変えていない）。
  100 は `PLG-7` の操作の件数。`PLG-6` 側は同じ数に揃えた試験の量で、要件の値ではない。値は実行時に作り、ソースに直書きしない。
- 試験と操作の対応（負の場合はすべて受理 0 件。対照の正の場合は全件通る）:

| 操作 | 今回の試験 | 既にある試験 |
| --- | --- | --- |
| `PLG-7` 一致（対照） | `plg7_matching_nonce_passes_100` | `plg7_matching_nonce_passes` |
| `PLG-7` 不一致 | `plg7_mismatched_nonce_rejected_100` | `plg7_mismatched_nonce_is_rejected` |
| `PLG-7` 欠落・空 | `plg7_missing_nonce_rejected_100`（口は呼ばれない） | `plg7_missing_nonce_is_rejected_without_port_call` |
| `PLG-7` 別の流れの値 | `plg7_other_flow_nonce_rejected_100` | `plg7_other_flow_nonce_is_rejected` |
| `PLG-42` OAuth の流れ | `plg42_oauth_flow_rejects_any_nonce_100` | `plg42_oauth_flow_never_passes_nonce_check` |
| `PLG-6` 交換の一致（対照） | `plg6_matching_verifier_exchange_accepted_100` | `plg6_roundtrip_exchange_succeeds` |
| `PLG-6` 不一致の verifier | `plg6_mismatched_verifier_exchange_never_accepted_100` | `plg6_mismatched_verifier_is_not_accepted` |
| `PLG-6` 復号の失敗・形の不正 | `plg6_unopenable_or_malformed_verifier_fails_closed` | `plg6_open_failure_and_malformed_fail_closed` |
| `PLG-6` 認可の要求の S256 と challenge | `plg6_authorization_request_without_valid_s256_rejected_100`（17 の不正な形） | `plg6_authorization_request_requires_exactly_s256_and_matching_challenge` |
| `PLG-32`・`THRT-25` 外向きの形 | `plg32_rejection_surface_is_uniform_across_reasons` | 同 |

- 乱数の代替を `Counter`（呼び出し回数を書く）にした理由: 既存の `Seq` は 256 バイトで周期があり、流れどうしの値が重なって「別の流れの値」が一致扱いになりうる。
  前提として 100 の流れの `nonce` と challenge が互いに異なることも試験する。
- 変異の確認: 別の流れの提示を自分の `nonce` に替えて `cargo test -p fandhe-auth-core --lib pkce_nonce_negative` を実行すると、`plg7_other_flow_nonce_rejected_100` だけが FAILED（10 passed・1 failed。終了コードは非 0）になることを確かめた（確かめたら戻し、コミットしていない）。
- core の試験で確かめられない残り: 定数時間の比較（組込み先の口と契約テスト）、verifier を `FlowState` に残さずに送る Plugin（`TASK-714`・`TASK-739`）、S256 に対応しない IdP の登録の拒否（`TASK-743`）、本物の IdP（MS-10）、口の公開（`TASK-793`）。
  `CompleteRejectReason::FlowMismatch` の `TODO(TASK-730)` は触らない（どの段に当てるかは人の判断）。
- 確かめたコマンド: `make lint`・`make test`・`make check`・`make secret-scan` がいずれも終了コード 0。セキュリティ監査（`security-auditor`）は未実施（自己確認のみ）。試験の合格（〔モック〕）は `PLG-6`・`PLG-7` を満たした証拠ではなく、ステータスは検討中のまま（`CG-2`・`ACPT-7`）。
- 8/8（#5463）: 使い方の文書（見出しだけ）。

## 8/8 使い方と全体の確かめ（#5463）

### 段ごとの対応

| 段 | Issue | PR | 置き場（`crates/core/src/external_login/` 下） | 主な試験 |
| --- | --- | --- | --- | --- |
| 1/8 要件の整理 | #5456 | #6674 | 本文書 | - |
| 2/8 生成 | #5457 | #6683 | `pkce.rs` | `pkce_tests` |
| 3/8 認可の要求 | #5458 | #6691 | `pkce.rs`・`external_login.rs` の `begin_external_login` | `pkce_request_tests`・`begin_tests` |
| 4/8 トークン要求 | #5459 | #6699 | `pkce.rs`・`pkce_exchange.rs` | `pkce_exchange_tests` |
| 5/8 nonce の保管 | #5460 | #6709 | `nonce.rs` | `nonce_tests` |
| 6/8 nonce の照合 | #5461 | #6725 | `nonce.rs` の `verify_id_token_nonce` | `nonce_tests` |
| 7/8 負の試験 | #5462 | #6732 | 試験のみ | `pkce_nonce_negative_tests` |

親の成果物（`TASK-730`。05 の欄を ID で引く）との対応: PKCE の検証は 2/8〜4/8、nonce の検証は 5/8・6/8、負の試験は 7/8 と各段の負の場合。

### 使い方

今呼べるものと、結線されたときの役割分担を分ける。組込み先が今すぐ呼べる手順ではない。

1. 今の公開の範囲
    - `pkce`・`nonce`・`pkce_exchange` の module は private で、中の項目は全て `pub(crate)`。`begin_external_login` も `pub(crate)`。
      公開は `TASK-793`。名前は全て仮称で〔提案〕。
2. 結線されたときの役割分担
    - 組込み先が持つもの: `Rng`（`HOST-2`）、`Sha256Port`（`dpop` と共用。`DPOL-47`）、`CodeVerifierCipherPort`（`code_verifier` の暗号化と復号。鍵は組込み先。`AUDB-73`）、
      `NonceDigestPort`（不可逆の比較用の形と定数時間の比較）、`BrowserBindingPort`、保存の実装、応答の実行。
    - Plugin が持つもの（`TASK-714`・`TASK-739`）: 認可の要求の組み立てと URL のエンコード、`CodeExchangePort`（今は仮の形）、ID トークンから `nonce` を取り出すこと。
    - 本体が持つもの: 判定と型（`DPOL-1`）。
3. 呼び出しの順（結線されたときの想定。決めるのは `TASK-714`・`TASK-724`・`TASK-793`）
    1. 開始: `begin_external_login`（`BeginPorts` に `rng`・`binding`・`digest`・`verifier_cipher`・`nonce` を束ねる）。
      OIDC・OAuth は S256 の `code_challenge` を返し、OIDC だけ `nonce` も返す（OAuth は持たない。`PLG-42`）。
      SAML は `MethodNotSupported` で、乱数を使う前に拒否する。`FlowState` が持つのは暗号文の `code_verifier` と比較用の `nonce` だけ。
    2. 認可の要求: Plugin が組んだ引数を `check_authorization_pkce(params, expected)` で照合する。通るのは S256 と challenge がそれぞれ 1 つで完全一致のときだけ（`PLG-43`）。
    3. 完了: 消費 → 結び付けの照合（`BrowserBindingVerified`）→ `exchange_authorization_code(verified, cipher, exchanger).await`（交換のときだけ復号。`Ok` のときだけ成功）
      → OIDC なら `verify_id_token_nonce(verified, presented, port)`（通るのは `Matched` だけ）。
    4. 外向きの失敗は `CompleteError` の 1 種類に畳む（`PLG-32`・`THRT-25`）。
4. 試験の流し方
    - `cargo test -p fandhe-auth-core --lib --locked external_login::pkce`
    - `cargo test -p fandhe-auth-core --lib --locked external_login::nonce`
    - どちらも `make test` に入る。
5. 変えるときの手順
    - 方式を足すと網羅の `match` がコンパイルで止まる。そこで判定と試験を合わせる。
    - 口の実装を足すときは、定数時間・不可逆・暗号文を流れに結び付けることを、組込み先の契約テストで確かめる。
    - 落ちた試験を通すために期待を緩めない（`AUDB-6`）。緩める変更は人に伺う。

### 結果（2026-12-14 に新しく実行した値）

基準は `363e820`（#6730 のマージ）。`cargo 1.100.0`・`rustc 1.100.0`。

| 順 | コマンド | 終了コード | 要点 |
| --- | --- | --- | --- |
| 1 | `cargo test -p fandhe-auth-core --lib --locked external_login::pkce` | 0 | 33 passed・0 failed |
| 2 | `cargo test -p fandhe-auth-core --lib --locked external_login::nonce` | 0 | 18 passed・0 failed |
| 3 | `cargo test -p fandhe-auth-core --lib --locked external_login` | 0 | 184 passed・0 failed。`pkce_tests` 6・`pkce_request_tests` 9・`pkce_exchange_tests` 7・`begin_tests` 8・`nonce_tests` 18・`pkce_nonce_negative_tests` 11 件が ok |
| 4 | `make build` | 0 | 成功 |
| 5 | `make test` | 0 | 全 test result の合計 1983 passed・0 failed |
| 6 | `make lint` | 0 | 成功 |

- `make check`・`make secret-scan` は、この文書を `git add` した後に流した（下の「確かめたコマンド」）。
- 7/8 の変異の確認は、この段では流し直していない。
- 確かめたコマンド（文書を `git add` した後）: `make check`・`make secret-scan` がいずれも終了コード 0（0 件）。セキュリティ監査（`security-auditor`）は未実施（文書だけの変更で、自己確認のみ）。

### 受け入れ条件との対応

| 条件 | 状態 |
| --- | --- |
| 使い方の文書 | この節の「使い方」 |
| `cargo test` が通る | 上の 1〜3・5 で通った |
| 結果の出力の記録 | 上の「結果」 |

### 限界・残り

- 未決: 1/8 の 7 章の未決 1〜5（challenge を計算する側・SHA-256 の口・暗号化の口の形・長さと文字種・名前と公開）は〔提案〕のまま。
- RFC 7636 付録 B の値での照合は入っていない（2/8 の記録のまま）。
- 定数時間の比較・不可逆の形は、組込み先の口と契約テストに頼る。core の試験では示せない。
- 受け先: 公開・保存の契約は `TASK-793`、Plugin の型と結線は `TASK-714`・`TASK-739`、ID トークンの検証は `TASK-731`、
  接続の方式との照合と S256 非対応の IdP の登録拒否は `TASK-743`、誤りの分類の粒度は `TASK-724`、本物の IdP での確かめは MS-10。
- `TASK-730` を指す `TODO` が 3 件残る（この段では消さず、付け替えもしない）: `external_login.rs` の `BeginOutcome`（リダイレクト先）、
  `complete_error.rs` の `FlowMismatch`（`PLG-2` の (2)）、`plugin-oidc/src/lib.rs`（Plugin 側の PKCE と nonce）。
  親 #5455 を閉じるとこの 3 件は追跡先を失う。付け替えの要否は人の判断。
- 合格は〔モック〕で、`PLG-6`・`PLG-7` を満たした証拠ではなく、ステータスは検討中のまま（`CG-2`・`ACPT-7`）。
  この文書は規則 1 の確認の記録ではない。
- この Issue が閉じても上の残りは解消しない。追跡は親 #5455。

### 判定（人が記入。AI は埋めない）

- 使い方の文書の扱い: 未記入
- 結果の扱い: 未記入
- 残り（`TODO` 3 件を含む）の扱い: 未記入

## 判定（人が記入。AI は埋めない）

- 要件の一覧の扱い: 未記入
- `PLG-6` との対応の扱い: 未記入
- 7 章の決まっていないことの扱い: 未記入

追記（2026-12-30。上の文は記録した時点のもの）: `CodeVerifierCipherPort` は `FlowCipherPort` に、`SealedCodeVerifier` は `SealedValue` に替わった（`t743-sealed-flow.md`）。
