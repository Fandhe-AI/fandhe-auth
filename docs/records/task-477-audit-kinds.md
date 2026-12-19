# TASK-477 監査の記録の種類と項目の記録

`TASK-477`（親 Issue #848）の記録の置き場。対象のビヘイビアは `AAUD-1`・`AAUD-2`・`AAUD-3`・`AAUD-5`。
関連は `AAUD-4`・`AAUD-6`・`AAUD-7`・`AAUD-8`・`AAUD-14`・`AAUD-15`・`AAUD-19`・`AAUD-30`・`HOST-10`・`HOST-11`・`HOST-13`・`PKEY-36`。
1/8（Issue #849）の節を埋めた。2/8（#850）〜8/8（#856）は後から節を足す。

この文書は洗い出しの整理であり、判定・値の決定・「確定」への変更は人が行う（`ACPT-7`）。
一覧は確定ではなく、規則 1 の確認の記録でもない。種類のコードは全て仮称で、要件の値ではない。
spec の本文・件数の列・組込み先の名前・ID・値は写さず、ID で引く（件数は 6/8 が `AAUD-1` の原文を読む）。

- 基準: `origin/main` は `fe734a77`、`docs/spec` の pin は `287e549`（この worktree では submodule を取得しておらず、spec の原文は未照合）。

## 1/8 記録する種類と項目（#849）

### 1. 範囲と受け持ち

`TASK-477` が持つのは、基本の種類（登録・ログイン成功・未知のハンドル・別の人の passkey での署名・トークンの発行と更新・セッションの失効）と、
本人 ID の有無の区分（`AAUD-2`・`AAUD-3`）。`AAUD-1` の範囲は `TASK-477` の内容より広く、ほかの TASK が持つ種類も区分を付けるために表に載せる。

| 受け持ち | 中身 |
| --- | --- |
| `TASK-477` 3/8（#851） | 登録・ログイン系 |
| `TASK-477` 4/8（#852） | トークン・セッションの失効 |
| `TASK-477` 5/8（#853） | 本人 ID を持てない事象 |
| `TASK-479` | 認可の拒否・コードの再使用・クライアント認証の失敗（`AAUD-6`〜`AAUD-8`） |
| `TASK-484` | セッションの失効の原因別の件数・passkey・エージェント・デバイス（`AAUD-14`・`AAUD-15`） |
| `TASK-485` | 署名鍵の操作 |
| `TASK-478` | sector ごとの値（`AAUD-4`） |
| `TASK-210` | `auth_rejected:` のラベル（`PKEY-36`） |

### 2. 種類の表

区分 A は本人 ID が必須（`AAUD-2` の列挙）、区分 B は本人 ID を持てない（`AAUD-3`。種類と時刻は必須）、
区分 C は A・B のどちらにも明示が無く人が決める。区分は〔提案〕。

| 種類（仮称） | 意味 | 区分 | 受け持ち | 出典 | 判定 |
| --- | --- | --- | --- | --- | --- |
| `register_ok` | 登録の成功 | A | 3/8 | `AAUD-2` | （人） |
| `login_ok` | ログインの成功 | A | 3/8 | `AAUD-2` | （人） |
| `token_issued` | トークンの発行 | A | 4/8 | `AAUD-2` | （人） |
| `token_refreshed` | トークンの更新 | A | 4/8 | `AAUD-2` | （人） |
| `session_revoked` | セッションの失効 | A | 4/8（原因別の件数は `TASK-484`） | `AAUD-2`・`AAUD-14` | （人） |
| `passkey_added`・`passkey_deleted` | passkey の追加・削除 | A | `TASK-484` | `AAUD-15` | （人） |
| `agent_revoked:user` | 本人の操作によるエージェントの失効 | A | `TASK-484` | `AAUD-15` | （人） |
| `login_start_unknown_handle` | 未知のハンドルでのログイン開始 | B | 5/8 | `AAUD-3`・`AAUD-5` | （人） |
| `auth_principal_mismatch` | 別の人の passkey での署名 | B | 5/8 | `AAUD-3`・`AAUD-5` | （人） |
| `client_auth_failed:secret` | クライアント認証の失敗 | B | 種類の定義は `TASK-479`、`AAUD-3` の観点は 5/8 | `AAUD-3`・`AAUD-8` | （人） |
| `code_replay`・`authz_denied:invalid_scope` | ログイン前の失敗 | B | `TASK-479` | `AAUD-6`・`AAUD-7` | （人） |
| `agent_registered`・`device_started`・`agent_revoked`（エージェント側） | エージェント側の記録 | B | `TASK-484` | `AAUD-15` | （人） |
| `device_approved` | デバイスの承認（承認者の actor は `AAUD-19`） | C | `TASK-484` | `AAUD-19` | （人） |
| `credential_deleted` | credential の削除 | C | `TASK-484` | `AAUD-15` | （人） |
| `key_registered`・`key_state_changed` | 署名鍵の登録・状態変更（運用者が主体） | C | `TASK-485` | — | （人） |

- 未知のハンドルと別の人の passkey での署名は別の種類として区別する（`AAUD-5`）。記録の区別は、外への応答の区別にならない（応答の統一は `THRT-25` ほかの行が持つ）。
- コードは仮称。別の人の passkey での署名の `auth_principal_mismatch` は例で、名前は人が決める。

### 3. 項目の表

| 区分 | 必須の項目 | 補足 |
| --- | --- | --- |
| A（`token_issued`・`token_refreshed`） | 本人 ID（内部）・時刻・クライアント ID・`sid`・認証イベント ID | 5 項目が必須（`AAUD-2`） |
| A（上以外） | 本人 ID（内部）・時刻 | 対象・詳細は種類ごと |
| B | 種類・時刻 | 本人 ID の欠けは `AAUD-2` の欠けに数えない（`AAUD-3`） |
| C | 人が決める | — |

- 対象の例: passkey は credential、鍵は署名鍵、デバイスはデバイス要求。詳細は理由コード（`:secret`・`:user` の部分）。
- 欄に自由な文字列・JSON・秘密値を持たせない。本人 ID は内部 ID に限り、メールアドレス・表示名を書かない（`HOST-10`・`HOST-13`・`AAUD-30`・`SECR-23`）。

### 4. 今の契約の欄との対応と欠け

`crates/core/src/db_contract/audit.rs` の `NewAuditEntry` が持つ欄は kind・actor・target・detail・source・at_ms。
次は欠けとして記録するだけで、設計はしない（2/8・4/8 へ渡す）。

- クライアント ID・`sid`・認証イベント ID の欄が無い。
- `AuditTarget` にセッション・クライアント・エージェントの列挙子が無い（今は本人・credential・署名鍵・デバイス要求）。
- `AuditActor` は本人だけ。
- 認証イベント ID の型は本体に無い（`docs/records/` の `TASK-785` の記録（監査の記録が持つ内部 ID の所在）の表 B）。

`AuditTarget`・`AuditActor` は `non_exhaustive`、`NewAuditEntry` の欄は private なので、足すのは互換を保つ追加になりうる。
ただし判断は 2/8 で行う（`conventional-commits.md` の破壊的変更の追記）。

### 5. 既存の種別の型との対応

- `AuthEvent`（`crates/core/src/auth_event_sink.rs`）: `Rejected` が `PKEY-36`・`TASK-210` に当たる。別の人の passkey での署名・未知のハンドルとの関係は人が決める。
- `ChangeKind`（`crates/core/src/db_contract/recorded_change.rs`）: `Issuance`・`Revocation` が `token_issued`・`session_revoked` に近い（`HOST-11`）。
- どの記録をどの経路（`AuditStore` に直接書く／`Recorded`／`AuthEvent`）で残すかは決めない。人が決める点に回す。

### 6. 人が決める点

- 種類のコードの名前（全て仮称）。
- 別の人の passkey での署名を 1 種類にするか、理由ごとの複数の種類にするか。
- `login_start_unknown_handle` と、利用者の決定の値 `auth_rejected:unknown_handle`（`D-2026-12-01-3`・`TASK-210`）の関係。
- 区分 C の各種類の区分、本人の操作でない `agent_revoked` の区分。
- `session_revoked` の数え方の境目（`TASK-477` と `TASK-484`）。
- 書く経路（`AuditStore`／`Recorded`／`AuthEvent`）。
- 契約に欠けている欄の足し方。

### 7. 数え方

発見的な確認で、人のレビュー（`TASK-83`）の代わりにならない。base の木（`fe734a77`）での値。

| 数えたもの | コマンド | 値 |
| --- | --- | --- |
| `AuthEvent` の列挙子（`auth_event_sink.rs` で `{` を持つもの） | `git grep -c '^    [A-Z][A-Za-z]* *{' crates/core/src/auth_event_sink.rs` | 16 |
| `AuditKind::new(` の呼び出し（`crates/` 全体。大半は試験とコメント） | `git grep -n 'AuditKind::new' -- crates \| wc -l` | 22 |

## 2/8 書き手と種類の列挙（#850）

判定・値の決定は人が行う（`ACPT-7`）。型を置いただけで `AAUD-1`〜`AAUD-3`・`AAUD-5`・`AAUD-9`・`HOST-11` を満たしたことにはならない。
試験は〔モック〕の単体試験で、充足の根拠にしない。

### 置いたもの

- `crates/core/src/audit_writer.rs`（module 名・型名はすべて仮称。crate 内の `pub(crate)`。`lib.rs` に `expect(dead_code)` 付きで 1 項目）。
  - `AuditEventKind`: 1/8 の表のうち 3/8〜5/8 の 7 種類だけの列挙（`ALL` に全列挙子。コードは `AuditKind::new` の const 検査を通る）。
  - `AuditEvent`: 種類（列挙）と時刻から作る 1 件。`AuditKind` を直接渡す口は無い。欄は `TASK-611` の既存の型だけ（`HOST-10`・`HOST-13`）。
  - `AuditWriter<S: AuditStore>`: `append_audit_entry` を 1 回だけ呼ぶ。誤りはそのまま返し再試行しない（`AUDB-28`）。
- `db_contract/` の下には置かない（契約 trait の置き場で `make db-contract` の範囲）。公開にするかは人が決める。
- store は値で持つ（`&T` への `AuditStore` の実装が無いため）。

### 7 種類と仮称コード

`register_ok`・`login_ok`・`token_issued`・`token_refreshed`・`session_revoked`（区分 A）、`login_start_unknown_handle`・`auth_principal_mismatch`（区分 B）。
区分は型に入れていない。ほかの TASK が受け持つ種類は各 TASK が足す（crate 内の列挙なので互換は壊れない）。

### 未決（人が決める点）

- 書く経路: 状態を変える操作の記録は契約の 1 つの原子的な操作の中で書く要求（`HOST-11`・`AAUD-9`）があり、
  `AuditStore` を別に呼ぶこの書き手では満たさない。どの種類をこの書き手で書くか、`Recorded`・`AuthEvent` を使うかは 3/8〜5/8 の前に決める。
- `login_start_unknown_handle` と `uniform_failure` のラベル `auth_rejected:unknown_handle`（`PKEY-36`・`TASK-210`）の関係。一本化していない。
- 名前・公開範囲・区分 A／B／C。
- `NewAuditEntry` へのクライアント ID・`sid`・認証イベント ID の欄（`AAUD-2`）の追加は 4/8 の担当。欄は private で `AuditTarget`・`AuditActor` は
  `non_exhaustive` のため、足し方によっては互換を保つ追加になりうる。判断は 4/8 で行う。

### 基準

基準は `origin/main` の `cfbde6b6`。この worktree では spec の submodule を取得しておらず、`docs/spec` の原文は未照合（計画段階で pin `287e549` を照合済みと計画に記載）。

## 3/8 登録とログイン系の記録（#851）

判定・値の決定は人が行う（`ACPT-7`）。口を置いただけで `AAUD-1`〜`AAUD-3`・`AAUD-5`・`AAUD-9`・`HOST-11` を満たしたことにはならない。
試験は〔モック〕の単体試験で、充足の根拠にしない。

### 置いたもの

- `crates/core/src/audit_writer/login.rs`（仮称。`pub(crate)`）。`AuditEvent` の作り方 4 つ:
  `register_ok`・`login_ok`（区分 A。`PrincipalId` を必須で受け `actor` に入れる）、
  `login_start_unknown_handle`・`auth_principal_mismatch`（区分 B。本人 ID・ハンドル・credential を受けず、種類と時刻だけ）。
- 新しい種類のコードは足していない（2/8 の 7 種類のまま）。対象（`target`）と詳細（`detail`）は埋めない。
- 実際の流れ（登録・ログイン成功を判定して終える処理）は `crates/core` に無いため結線していない。

### 線引き（Claude の案で、決定ではない）

- 1/8 の表は区分 B の 2 種類の受け持ちを 5/8 としているが、#851 の受け入れ条件が「失敗」と 2 種類の区別を含むため、この 2 種類の作り方と区別の試験は 3/8 で置いた（1/8 の表は書き換えない）。
- 5/8 に残す: クライアント認証の失敗・エージェント側など、ほかの本人 ID を持てない事象と、`AAUD-3` の観点の全体。4/8 に残す: トークン・セッション系と `NewAuditEntry` への欄の追加。
- #851 は 2 種類の区別の根拠を `AAUD-2` と書くが、行で区別を求めているのは `AAUD-5`（原文は未照合）。

### 未決（人が決める点）

- 書く経路（`AuditStore` 直接／`Recorded`／`AuthEvent`）と `HOST-11`・`AAUD-9` の両立。
- `login_start_unknown_handle` と `auth_rejected:unknown_handle` の関係（一本化・結線していない）。
- 別の人の passkey での署名を 1 種類にするか、理由ごとに分けるか。
- 名前・公開範囲。`AuditEvent::new` から区分 A の種類を本人 ID 無しで作れる道を絞るか。
- 登録・ログイン成功に対象（credential など）を持たせるか。

### 基準

基準は `origin/main` の `b505d5fb`。`docs/spec` は未取得で、原文は未照合。

## 4/8 トークンとセッション失効の記録（#852）

名前はすべて仮称で人の確認待ち。判定は人が行う（ACPT-7）。試験は〔モック〕と参照実装で、`AAUD-2` を確定・充足にしない。規則 1 の確認の記録でもない。

置いたもの:

- `db_contract/audit.rs`: `AuditClientId`・`AuditSid`・`AuditAuthnEventId`（空を拒否し、`Debug` は値を出さない）と、3 つを必須で束ねる `AuditIssuance`。`NewAuditEntry` に `with_issuance`・`issuance()`。
  認証イベント ID は内部 ID で外へ出さない（AAUD-42）。sector ごとの値は持たない（AAUD-4・TASK-478）。`sid` に `SessionId` の値を入れない（SESS-2・SECR-23）。
  型名は `AuthEvent` を含まない形にした（契約の外の記録の語の走査 `contract_sources_do_not_reference_event_sink` との衝突を避けるため）。
- `audit_writer/token.rs`: `token_issued`・`token_refreshed`（本人 ID・3 項目・時刻が全て必須の引数）、`session_revoked`（本人は target、actor なし）。
- 契約テスト `AUDB-50/fields`・`AUDB-50/missing` が発行の 3 項目の読み返しも求める。PG の参照実装は 3 列と「全部か無しか」の制約を持つ。

線引き（Claude の案）:

- issue の第 2 条件の根拠は `AAUD-3` ではなく `AAUD-2` の第 2 文。
- 失効は運用でも起こる（AAUD-14）ので本人を行為の主体にしない。actor と原因別の数え方は TASK-484。
- 流れへは結線しない（HOST-11・AAUD-9・AUDB-52。検討中）。`AuditTarget` に Session は足さない。

人が決める点:

- 書く経路（`AuditStore` 直接／`Recorded`／`AuthEvent`）と、状態変更と同じ原子的な単位で書くこと。
- `HOST-13` の「含めてよい項目」にクライアント ID・`sid`・認証イベント ID が無いことと `AAUD-2` の関係（どちらも有効で、ここでは解かない）。
- `AuditEvent::new` から区分 A の種類を本人 ID 無しで作れる道を絞るか。
- 3 つの型の名前と長さの上限（今は空だけを拒否）。
- 失効の actor と原因（TASK-484）。
- 契約テストの追加を破壊的変更とする印の要否（`!` を付けた）。

基準は `origin/main` の `c259f226`。`docs/spec` は未取得で、原文は未照合（行の ID は計画による）。

## TASK-601 2/4 で足した種類（#859）

失敗した試行 3 種を足した（`AuditEventKind` は 10 種類。上の 7 種類の記述は記録した時点の文として残す）。名前・コードはすべて仮称で人の確認待ち。

| 種類 | 仮称コード | 区分 |
| --- | --- | --- |
| `FailedAttemptInvalidPasskey` | `failed_attempt:invalid_passkey` | B（`AAUD-3`） |
| `FailedAttemptExpiredCode` | `failed_attempt:expired_code` | B |
| `FailedAttemptReuseDetected` | `failed_attempt:reuse_detected` | B |

- 書き手は `crates/core/src/audit_writer/failed_attempt.rs` の `AuditWriter::record_failed_attempt_after`。公開の `append_failure_audit_after`（`AUDB-26`）の上で、業務の単位が終わった後に 1 回だけ追記する（`AUDB-28`）。欄は種類・時刻・任意の接続元だけ。
- 成功の記録はこの口で書かず、状態を変える操作と同じ単位で書く（`HOST-11`・`AUDB-52`）。試験は成功の記録の数と成功の数の一致、巻き戻しでは成功の記録が残らないことを〔モック〕で見る。
- 実際の流れ（passkey の検証・コードの交換）は `crates/core` に無いため結線していない。〔モック〕の試験で、`AUDB-26` の充足の根拠にしない（ACPT-7・CG-2）。

### 未決（人が決める点）

- 3 種のコードの名前と、`auth_rejected:*`・`code_replay`（`AAUD-8`）との一本化。
- 各領域の結果（拒否の種別の仮置き・`Ok(None)`）から 3 種への当て方。
- `StoreError::Unknown`・`Retryable` を記録しない仮置き。
- refresh の再利用の検知を、同じ単位の失効の記録とこの失敗の記録のどちらで数えるか。
- `AuditStore` と `AuthEventSink` の 2 経路の関係。
- 公開にするか（#860 の契約テストが crate の外から 3 種を使う必要が出た段で伺う）。

## TASK-601 3/4 の契約テスト（#860）

名前・id・型はすべて仮称で人の確認待ち。〔モック〕と参照実装の合格は `AUDB-26` の確定にも組込み先の合格にも数えない（ACPT-7・CG-2）。

### 足したもの

- `fandhe-auth-db-tests` の `contract::audit::failure_cases`（3 件）。DB の語は持たず、試験専用の口 `AuditBusinessUnit`・`AuditBusinessReadBack` で業務の単位を流す（既定の実装なし。HOST-23）。
  - `ADB-23/rollback`: 業務の巻き戻し 100 回。結果が `Ok(RolledBack)`・業務と成功の監査が 0・失敗の監査が直後に 1 件。
  - `ADB-23/expired`: `now == expires` の 100 回。結果が `Rejected(Expired)`・業務と成功の監査が 0・失敗の監査が直後に 1 件。
  - `ADB-23/success-count`: 確定と巻き戻しを各 100 回。確定した数と成功の監査の数の食い違い 0 件・失敗の監査が 100 件。
- 失敗の監査は公開の `append_failure_audit_after` で追記する。core の 3 種（`FailedAttempt`）は公開していない。公開するかは未決で、決める人は利用者（2/4 の「#860 で伺う」点は自動運転のため伺えていない）。
- 巻き戻しを `Ok(RolledBack)` で返すのは、確定した失敗として、2/4 が記録しない `Unknown` と区別するため。`Rejection` に注入用の種類は足さない。
- 成否不明（`Unknown`・`Retryable`）と読み返しの失敗は、成功にも失敗の記録の対象にも数えず不合格にする（AUDB-28）。
- 偽の実装（`tests/audit_failure_fake.rs`）と参照実装（`adapter-pg/tests/audit_failure_contract_pg.rs`。Docker が要る `#[ignore]`）に流す。

### 持ち越し

- 変異 M23-1 の検知は #861。`rollback` ケースの直後の読み返しで落とす想定（案で、決定ではない）。
- ADB-23 の PoC の 200 件は `rollback` と `expired` の各 100 件の和で見る。
- 3 種のコード名と `auth_rejected:*` の一本化、2 経路の関係、実際の流れへの結線、組込み先での実測と `AUDB-26` の確定（人が記録する）。

## TASK-601 4/4 の変異 M23-1（#861）

- 置いたもの: `crates/db-tests/tests/mutation/audit_failure_m23_1.rs` と `Shape::AuditJoinsBusinessUnit`。どちらも試験専用で、名前は仮称（人の確認待ち）。
- 定義は `02-poc-plan.md` の ADB-23 の行を ID で引く（原文は未照合）。失敗の監査を業務と同じ単位に相乗りさせ、業務の巻き戻しで一緒に消す形。
- 狙いは `ADB-23/rollback`。実行で不合格になったのは `ADB-23/rollback` と `ADB-23/success-count`（巻き戻しの段を含むため）。対照は 3 件とも合格。
  `ADB-23/expired` は変異でも合格する。巻き戻さない単位では監査が残るため。
- 何を記録するか（種類・項目）は `TASK-477` ほか監査の TASK 群の範囲（`AAUD-1`〜`AAUD-8`）で、この変異と `failure_cases` は書く順序と単位だけを見る。
  試験の種類のコード（`adb_failure_*`）は試験の値で、`TASK-477` の種類ではない。
- 3/4 の節の持ち越しのうち M23-1 はこの節で扱った（記録した時点の文は書き換えない）。
- 〔モック〕での検知で、`AUDB-26` の確定にも組込み先の合格にも数えない（ACPT-7・CG-2）。PG の表に当てる検知は `TASK-627`。

## 5/8 本人 ID を持てない事象の記録（#853）

置いたもの（名前はすべて仮称で人の確認待ち）: 区分の列挙 `AuditClass`（A = 本人 ID 必須、B = 持てない）と `AuditEventKind::class()`（網羅の match）、
区分 B だけを種類と時刻で作る `AuditEvent::principal_absent`、区分 A の本人欠けだけを真にする `lacks_required_principal`（区分 B は常に偽。`AAUD-3`）。
割り当ては、A が登録・ログイン成功・トークン発行・更新・失効、B が未知のハンドル・別の人の passkey・失敗した試行 3 種。公開 API は増えない。

線引き（Claude の案で、決定ではない）:

- クライアント認証の失敗（`AAUD-8`）とエージェント側の記録（`AAUD-15`）の種類は足さない。置き場の都合で、定義は TASK-479（#4749）・TASK-484（#2452）が受け持ち、区分を必ず付ける。受け入れ条件 1 は一部だけ満たす。
- issue が件数の一致の根拠に引く `AAUD-5` は、本人 ID を持てない事象の件数の行としては `AAUD-3` と読む（ID の食い違い）。件数の一致は〔モック〕で見る。100 人分の再現は 6/8、表に無い種類の検査は 7/8。
- 結線しない。成功の記録は失敗の口で書かない（`HOST-11`・`AUDB-52`）。

人が決める点: 区分を型に入れること・名前、区分 C の扱い（今の列挙に無い）、エージェントの失効が区分 B か C か、`code_replay`・`authz_denied:*` と `FailedAttemptReuseDetected` の関係、`AuditEvent::new` の道を絞るか。

基準は `origin/main` の実装時点のコミット。`docs/spec` は未照合。判定は人が行う（`ACPT-7`）。〔モック〕の合格は `AAUD-3` を満たした根拠にならず、規則 1 の確認の記録でもない。

## 6/8 利用者 100 人の操作の再現（#854）

置いたもの（名前はすべて仮称で人の確認待ち。公開 API は増えない）: 試験専用の子 module `crates/core/src/audit_writer/replay.rs`（`#[cfg(test)]`）。
操作の列挙 `Op`（8 つ。`Op::kind()` が操作の表で、網羅の match）、回数の表 `PLAN`、`run()`（操作の回数を記録の列と別に数えた集計と、`AuditWriter::record` を 1 操作 1 回呼んだ記録の列を返す）、試験 6 件
（100 人・種類ごとの操作の回数・操作の表の種類・1 操作 1 回の追記・決定性・発行の ID）。

流した操作と回数（試験の値。出典は `AAUD-1`・`AAUD-2`・`AAUD-5` の前提の ID と PoC-10 の手順 8）: 登録 100・ログイン 100・発行 130・更新 20・ログアウト 20・運用の失効 10・未知のハンドル 20・別の人の passkey 20。
ログアウトと運用の失効は同じ `session_revoked`（30 件）に寄るので、操作 8 つが種類 7 つになる。記録は合計 420 件。

流さないもの: passkey の追加・削除とエージェントの登録・失効（TASK-484）、クライアント認証の失敗（TASK-479）、`failed_attempt:*`（TASK-601。`AAUD-1` の前提に無い）。
`AAUD-1` の前提の一部だけの再現で、`session_revoked` に passkey の削除の連鎖は入れていない。

線引き（Claude の案で、決定ではない）: 件数の比較（差の絶対値の合計 0）と、表に無い種類の記録 0 件の検査は 7/8。書く経路は結線しない（`HOST-11`・`AAUD-9`・`AUDB-52`）。

人が決める点: `session_revoked` に passkey の削除の連鎖を含めるか（TASK-484 との境目。PoC の結果表は含めている）、登録とログインの回数を 100 と置いた読み、配り方を任意の規則にしたこと、流さない種類が足されたときに再現へ足す段。

〔モック〕の再現で、`AAUD-1` の充足・確定の根拠にならず、規則 1 の確認の記録でもない（`ACPT-7`）。基準は `origin/main` の実装時点のコミット。試験結果の引用は 8/8（#856）。

## 7/8 件数一致と表に無い種類の検査（#855）

置いたもの（名前はすべて仮称で人の確認待ち。公開 API は増えない）: 試験専用の子 module `crates/core/src/audit_writer/tally.rs`（`#[cfg(test)]`）。
`table_kinds`（操作の表の種類の集合。7 種類）、`op_counts`・`record_counts`（種類ごとの数え直し）、`abs_diff_sum`（種類ごとの差の絶対値の合計。片方にしか無い種類も入れる）、`unlisted_records`（表に無い種類の記録の件数）、試験 8 件。
正の試験 3 件（再現の差の合計 0・表に無い種類 0・表と流した操作の種類が一致）と、検査が空振りしないことの変異 5 件（記録を 1 件消す→差 1、重ねる→差 1、種類を別の表の種類に替える→合計が同じでも差 2、
定義済みだが表に無い `failed_attempt:*` を足す→表に無い 1・差 1、列挙に無い仮のコードを足す→表に無い 1）。

表の正は `Op::kind()` と `PLAN`。`AuditEventKind::ALL` を使うと、定義済みで表に無い `failed_attempt:*` の 3 種が素通りするので使わない。失敗時の出力は種類のコードと件数だけ。

線引き（Claude の案で、決定ではない）: 流さない種類（TASK-484・TASK-479・TASK-601）は表にも記録にも無いので、検査の対象外。

人が決める点: 流さない種類を表に足す段、`session_revoked` に passkey の削除の連鎖を含めるか、書く経路の結線（`HOST-11`・`AAUD-9`）。

〔モック〕の検査で、`AAUD-1` の充足・確定の根拠にならず、規則 1 の確認の記録でもない（`ACPT-7`）。基準は `origin/main` の実装時点のコミット。試験結果の引用は 8/8（#856）。

## 8/8 結果の記録（#856）

1/8〜8/8 の節がそろった。この節は事実の記録で、`AAUD-1`〜`AAUD-5` を満たした・確定にしたとは書かない（`ACPT-7`・`CG-2`）。

### 実行の結果（事実。合否の判定ではない）

実行日は 2026-12-15。基準は `origin/main` の `c97ec248`。`docs/spec` の pin は `287e549` で、この worktree では submodule を取得していない（spec は計画の段階で git から照合済み）。

| コマンド | 結果行 | 終了コード |
| --- | --- | --- |
| `cargo test -p fandhe-auth-core --locked --lib audit_writer` | 44 passed; 0 failed | 0 |
| `cargo test -p fandhe-auth-core --locked --test db_contract_audit` | 1 passed; 0 failed | 0 |
| `cargo test -p fandhe-auth-db-tests --locked --test audit_fake --test audit_failure_fake --test audit_append_only_fake` | 3 + 3 + 3 passed; 0 failed | 0 |
| `cargo test -p fandhe-auth-adapter-pg --locked --test audit_contract_pg --test audit_pg -- --ignored`（PG の参照実装。Docker 利用） | 2 passed; 0 failed と 1 passed; 0 failed | 0 |
| `make lint` | 指摘 0 件 | 0 |
| `make test` | 失敗 0 件 | 0 |

44 件の内訳（module ごと）: 書き手 7・`login` 5・`token` 5・`failed_attempt` 6・`principal_absent` 7・`replay` 6・`tally` 8。`make api-diff` は流していない（未検証。公開 API はこの節で変えていない）。

### 05 の内容の各文と試験の対応

- 種類の区別（未知のハンドルと別の人の passkey）: `unknown_handle_and_mismatch_are_distinct`・`failure_kinds_are_distinct`。
- 発行・更新の 5 項目: `issue_and_refresh_carry_five_items`。契約テストは `AUDB-50/fields`・`AUDB-50/missing`（偽の実装と PG の参照実装）。
- 本人を特定できる種類で本人 ID の欠けが 0: `principal_absent_rejects_class_a`・`class_a_carries_principal`・`class_a_always_has_principal`。
- 本人 ID を持てない事象が種類と時刻だけを持つ: `principal_absent_has_only_kind_and_time`・`class_b_has_only_kind_and_time`。
- 100 人の再現: `replays_one_hundred_users`（ほか `replay` の 5 件）。
- 差の絶対値の合計 0・表に無い種類 0: `replay_kind_diff_sum_is_zero`・`replay_has_no_unlisted_kinds`・`table_matches_op_counts`（正の 3 件）と、変異 5 件（`dropping_a_record_is_detected`・`duplicating_a_record_is_detected`・`swapping_kind_keeps_total_but_is_detected`・`defined_but_unlisted_kind_is_detected`・`undefined_kind_is_detected`）。

### 成果物との対応

- 監査の書き手と種類の定義: `crates/core/src/audit_writer.rs`、`login.rs`・`token.rs`・`principal_absent.rs`、`db_contract/audit.rs` の発行の 3 項目（2/8〜5/8。#6845・#6847・#6853・#6857）。1/8 の洗い出しは #6841。
- 100 人分の件数一致の自動試験: `replay.rs`・`tally.rs`（6/8・7/8。#6861・#6863）。
- `failed_attempt` の 3 種（#6852）は TASK-601 の成果物で、`TASK-477` の成果物ではない。

### 公開の契約の変更（`LIB-12`）

4/8 で足した公開の型と口: `AuditClientId`・`AuditSid`・`AuditAuthnEventId`・`AuditIssuance`・`NewAuditEntry::with_issuance`・`issuance()`、契約テストの期待の追加。
4/8 の節は「`!` を付けた」と書くが、main の squash の件名（`342e57be`）には `!` も `BREAKING CHANGE:` も無い。印の要否は人が決める点で、迷うなら印を付ける側に倒す（`conventional-commits.md`）。
8/8 の変更は文書だけで、公開 API は変えていない。

### 外への応答の統一は別のビヘイビア

`AAUD-5` が求めるのは記録の側で種類を区別することだけである。外への応答の統一（列挙対策）は `THRT-25`〜`THRT-29` の行が扱い、`THRT-25`・`THRT-27`・`THRT-28` の追跡先は `TASK-473`。
`TASK-477` は外への応答を変えておらず、試験もしていない。記録の区別を応答の区別と読まない。

### issue の ID の照合（日付付きの注。2026-12-15）

pin `287e549` の原文で照合した。#851 が区別の根拠に引く `AAUD-2` は行の上では `AAUD-5` に当たり、#853 が件数一致の根拠に引く `AAUD-5` は `AAUD-3` に当たる。3/8・5/8 の節の「原文は未照合」は記録した時点の文として残す。

### `ACPT-7`

〔モック〕・偽の実装・PG の参照実装での合格は、`AAUD-1`〜`AAUD-5` の確定にも組込み先の合格にも数えない。行のステータスは変えていない。名前・コードは仮称で人の確認待ち。規則 1 の確認の記録でもない。親 #848 の第 2 条件（成果物が spec とそろっている）の判定は人が行う。

### 残り（追跡先付き）

- passkey の追加・削除、エージェントの登録・失効、デバイス、失効の原因別の件数（`AAUD-1` の前提の残り・`AAUD-14`・`AAUD-15`）: `TASK-484`。
- クライアント認証の失敗・認可の拒否・コードの再使用（`AAUD-3` の一部・`AAUD-6`〜`AAUD-8`）: `TASK-479`。
- sector ごとの値（`AAUD-4`）: `TASK-478`。
- 書く経路の結線と、状態変更と同じ単位で書くこと（`HOST-11`・`AAUD-9`・`AUDB-52`）: `TASK-480` ほか。経路の選び方は人が決める。
- `login_start_unknown_handle` と `auth_rejected:unknown_handle` の関係: `TASK-210`。
- 応答の統一: `TASK-473`。
- `crates/core/src/lib.rs` の `expect(dead_code)` の reason が古い（書く経路を結線する `TASK-480` ほかで直す）。
- 人が決める点: 前の節の未決（名前・公開範囲・区分 C・`AuditEvent::new` の道を絞るか・`session_revoked` の境目）。

## TASK-491 2/6 で足した種類（#3106）

`notice:delivery_rejected`・`notice:delivery_timeout` の 2 種類（区分 A。本人は対象に置く。通知の種類は detail。仮称）を足した。
列挙は 10 → 12、区分 A は 5 → 7。`AAUD-1` の操作の表には無いので `replay`・`tally` へは足していない。詳細は `task-491-notice-delivery.md` の 2/6 の節。

## TASK-456 3/8 で足した種類（#551）

`reinvite_issued` の 1 種類（区分 A。actor と対象の本人は必須。確認の明示・方法・ID の 3 項目を持つ。仮称）を足した。
列挙は 12 → 13、区分 A は 7 → 8。`AAUD-1` の操作の表には無いので `replay`・`tally` へは足していない（`notice:*` と同じ扱い）。
確認が偽なら記録を作らない。発行と同じ原子的な単位で書く結線は `TASK-263`。
