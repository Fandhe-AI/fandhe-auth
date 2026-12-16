# TASK-609 グラントと認可要求の保留の契約

`TASK-609`（#1521。`AUDB-48`）の記録。1/8（#1522）で、グラントと保留した認可要求に結び付ける値の一覧と、操作名・引数の下書きを足した。2/8 以降も、このファイルに節を追記する。
名前・型・形はすべて仮称〔提案〕で、人の確認待ち。この記録は `AUDB-48`・`OPRV-17`・`OPRV-23`・`OPRV-24`・`OPRV-32` を確定にしない（`ACPT-7`・`CG-2`）。規則 1 の確認の記録でもない。
spec の本文は写さず ID で引く。基準は pin 済みの spec の `287e549`、実装の base は `de1f8324`。組込み先の名前・ID・値は書かない。
置き場は、対応表で `AUDB-48` が `crate-provider`（任意の別 crate の仮の呼び名。2026-12-03 の線引き）の仮称 `GrantStore` になっている。`LIB-15` の判定を人が記録するまでは、今の置き場 `crates/core/src/db_contract/` で扱う（`auth_code.rs` の冒頭と同じ。`D-2026-12-03-20` の (4)(c)(ii)）。新しい crate は足さない。
この段はコードを変えない。trait に必須メソッド、`NewAuthCode` に必須欄を足すと、`AuthCodeStore`・`TokenStore` の実装箇所（参照実装・模擬・doctest・変異）が全て壊れ、2/8〜4/8 の範囲と重なるため、設計だけを記録する。

## 1/8（#1522）現状

- `auth_code.rs`（`TASK-589`）: `NewAuthCode` は値・不透明な `AuthCodeGrantId`・`SessionId`・期限だけを持つ。`exchange_auth_code(code, now_ms, issued)` はクライアント・`redirect_uri`・`code_verifier` を引数に持たず、返すのは `AuthCodeGrantId` だけ。付与の中身は「Provider の側」として型の外にある。`OPRV-32`（検証の失敗でもコードを消費する）は `TASK-589` の記録の「残り」に受けていない。
- `token.rs`（`TASK-594`）: `rotate_refresh` が見るのは、ハッシュ・未消費・系列が未失効・期限の 4 つ。セッションの有効性は条件に無い。系列 1 本だけを失効させる公開の口は無く、失効は再利用の検知と `RevocationStore` の本人・セッション・登録の口の中からだけ起きる。
- 参照実装（`crates/adapter-pg`）: `refresh_lineages` と `refresh_lineage_owners`（`TASK-608` 3/8 の仮置きの形 (i)。系列はセッションか登録のどちらかに属する）がある。`auth_code_issued_tokens`（最初の交換の発行物）は系列の表と別で、結び付きが無い。`PgTokenStore::seed_refresh` の系列には持ち主が無い（`TASK-608` の記録の 3/8 の所見）。`RevocationStore` の口を通ると系列も同じ操作で失効するが、`SessionStore::revoke_session` と期限切れでは系列は失効しない。
- 保留した認可要求の契約は無い。`PendingAuthzStore` は 04 の `OPRV-17`・`OPRV-24` にある仮称で、PoC-4 では側表で補ったもの。
- `auth_time`: `session_auth.rs` の `SessionAuthentication::auth_time_ms` は、ログインと再認証の新しい方の時刻を持つ（`SESS-40`。`OPRV-26` と同じ向き）。
- クライアント ID の型: `db_contract` に汎用の型は無い。あるのは `IssuedClientId`（`issuance.rs`）・`AuditClientId`（`audit.rs`）と、`client_registry.rs` の crate 内限定の `ClientId`・`RedirectUri`。外部ログインの PKCE（`TASK-730`）は自社 Provider の PKCE と別の部品で、共有しない（`PLG-28`・`LIB-19`）。

## 1/8 節 2: グラントに結び付ける値

| 値 | 根拠 | 保存の形（案） | 交換での使い方 | トークンへの反映 |
| --- | --- | --- | --- | --- |
| クライアント（`client_id`） | `AUDB-48`・`OPRV-32` (b) | 不透明な ID | 認証済みのクライアントとの一致を、消費と同じ操作で見る | `aud`・`azp` の材料（クレームの決め方は `token-claims.md` の行で、ここでは決めない） |
| `redirect_uri` | `OPRV-34`・`OPRV-32` | 登録の値と同じ文字列。比較は完全一致 | 提示値（省略を含む）との完全一致 | 反映しない |
| PKCE の `code_challenge`（S256 だけ） | `OPRV-10`・`OPRV-32` (a) | challenge そのもの。`code_verifier` は保存しない | 呼び出し側が `code_verifier` から作った S256 の値との一致 | 反映しない |
| scope | `OPRV-11`・`AUDB-48` | 許可した scope の集合 | 比べない | 発行するトークンの scope |
| `auth_time` | `OPRV-26`・`SESS-40`・`OPRV-29` | UTC ミリ秒（`AUDB-16`） | 比べない | ID トークン・アクセストークンの `auth_time` |
| 参考: `nonce`・セッション・本人 | `OPRV-17`・`AUDB-11` | `nonce` の持ち方は未決（節 6）。セッションは既存の `SessionId` | セッションは同じ文で有効性を見る（既存） | `nonce`・`sid`・`sub` の材料 |

- PKCE を任意にした登録（適合性テストの構成だけ。`OPRV-10`）では challenge が無い。扱いは未決。安全側の仮置きは「challenge 無しのグラントに `code_verifier` を付けた交換は拒否」。
- `auth_time` は 2 案。T1（Claude の推す案。決定ではない）: コードの発行の時点の `auth_time_ms` をグラントに写して固定する。T2: 交換の時点で読む。T1 を推す理由は、`OPRV-25`・`OPRV-26` の判定（`max_age` を判定した時点の値）とトークンに載る値が一致するため。

## 1/8 節 3: 保留した認可要求に結び付ける値

`OPRV-17` は落とす項目 0 件を求め、`OPRV-23` は画面の分岐と再開の条件の一致を求めるため、グラントより項目が多い。

| 項目 | 根拠 | 保存の形（案） |
| --- | --- | --- |
| 保留の鍵（`req` の不透明な値） | `OPRV-17`・`SECR-34` の向き | 秘密値の型で受け、鍵なしの SHA-256 だけを保存する。取り出さない |
| `client_id`・`redirect_uri`・`code_challenge`・`nonce`・scope・`state` | `OPRV-17` | そのまま引き継ぐ。`nonce`・`state` の保存の形は未決 |
| `max_age`・`prompt` | `OPRV-23`・`OPRV-25`・`OPRV-26` | 再開の判定に使う |
| 作成と期限の時刻 | `OPRV-24`・`AUDB-16` | UTC ミリ秒。時刻は引数で受ける |

値（期限 T・上限 N）は書かない。PoC の値を要件の値として扱わない（`OPRV-24`。N は `D-2026-10-17-4` で持ち越し）。

## 1/8 節 4: 操作名と引数の下書き

擬似シグネチャで、コンパイルしない。すべて仮称。

### (a) コードの発行

- `NewAuthCode::new(value, grant: AuthCodeGrant, session, expires_at_ms)`。`AuthCodeGrant` は節 2 の値を private の欄に持ち、`Debug` は固定の文字列。
- 既存の `AuthCodeGrantId` を残すか、`AuthCodeGrant` に置き換えるかは未決。

### (b) コードの交換（核。2 案）

- 案 X1（Claude の推す案。決定ではない）: `exchange_auth_code(code, presented: &CodeExchangeBinding { client, redirect_uri, pkce_s256 }, now_ms, issued) -> Result<GrantedAuthorization, StoreError>`。
  - 成功の条件: 未消費・期限内・セッションが有効・提示との一致の全部を、1 つの原子的な操作で判定する。そのときだけ消費して `issued` を保存し、結び付けた値を返す。
  - 不一致のとき: 消費（無効化）だけを確定して拒否し、`issued` は保存しない（`OPRV-32`）。
  - クライアント認証の失敗は、この操作を呼ぶ前に呼び出し側で拒否し、コードを無効化しない（`OPRV-33`）。
  - 不一致の拒否の種別（`Rejection` に足すか）は未決。外への応答にそのまま出さない（`THRT-25`）。
- 案 X2: 交換は今の形のまま、グラントの中身を返し、一致は呼び出し側が消費の後に確かめる。不一致でも `issued` が保存されるため、「別のクライアントの交換の成功 0 件」を契約テストで保証できず、系列を開始してから取り消す 2 往復になり `AUDB-2` にも反する。推さない。

### (c) 認可要求の保留（仮称 `PendingAuthzStore`）

- `save_pending_authz(&NewPendingAuthz { key, request, expires_at_ms }, capacity: PendingCapacity, now_ms) -> Result<(), StoreError>`
  - 全体の行数の上限を超えるときは保存せずに拒否する（行の増加 0 件）。数えることと挿入を 1 つの原子的な操作にする（`OPRV-24`・`AUDB-2`）。
  - 上限の値は設定で受け、数値は置かない。送信元ごとの計数は組込み先の前段（`THRT-26`）で、この操作に入れない。前段の制限が無い構成を、本体の要求を満たす構成と読まない。
- `resume_pending_authz(key, now_ms) -> Result<PendingAuthzRequest, StoreError>`
  - 期限後は拒否する（`now_ms == expires_at_ms` は期限切れ。`AUDB-16`）。返す項目は節 3 の全部。
  - 再開で一度だけ消費するかは未決。安全側の仮置きは一度だけで、再表示との関係と並べて決める。
- `purge_expired_pending_authz(now_ms) -> Result<u64, StoreError>`: 掃除の契約。ジョブとして実行するのは組込み先（`OPRV-24`）。

### (d) 系列の失効を公開する口

- `revoke_refresh_lineage(Recorded<LineageRevocation>)`。系列の refresh の全件と `jti` の記録を同じ単位で書く（`AUDB-18` と同じ単位）。
- 置き場は 3 つ並べ、決めない: `TokenStore`、`RevocationStore`（通知の記録を伴う `_with_notice` の形）、新しい trait。系列の識別子の型（新しい不透明な型）も仮称。

### (e) 回転でのセッションの有効性

- `rotate_refresh` の署名は変えず、契約の文に条件を足す。系列の持ち主のセッションが、同じ原子的な単位の中で有効（未失効で期限内）なときだけ成立する。無効なときは今の一様の拒否（`Expired`）で、どの行も変えない。
- 4/8 への申し送り: 交換 (b) で `issued` から系列を開始し、持ち主はコードのセッションとする（`TASK-608` 節 3 の形 (i) の仮置きに合わせる）。`auth_code_issued_tokens` と `refresh_lineages` の結び付けの欠け。持ち主の無い系列は、安全側で回転を拒否する。`SessionStore::revoke_session` と期限切れで系列が残る形は、回転の条件で塞ぐ。失効したセッションでの回転の時に系列も失効させるかは未決。

### (f) 共通の規則

- トランザクション・接続・ロックを外に出さない（`AUDB-2`・`AUDB-3`）。時刻は引数で受ける（`AUDB-16`）。成否不明は `Unknown`（`AUDB-28`）、拒否は再試行しない（`AUDB-30`）。
- 既定の実装を置かない（`HOST-23`）。誤りと `Debug` に値を出さない（`SECR-23`・`SECR-24`）。
- 2/8・3/8 への申し送り: 名前と引数名は `scripts/check-db-contract.sh` の G1〜G3 に当たらないようにする（trait 名に repository・row・generic などを使わない。引数名に filter・query・table を使わない）。

## 1/8 節 5: 外へ出さないもの

- 保留の鍵・コードの値・`code_verifier`・`nonce` の平文をログ・誤り・監査に出さない（`SECR-23`・`SECR-24`）。
- グラントの中身を照会する公開の口（`View`・`Export`、カーソル付きの一覧）を作らない。
- 呼び出し側が先に読んでから書く口（交換の前に別の読み取りでグラントを確かめる口）を足さない（`AUDB-11`・`AUDB-15`・`DPOL-37`）。

## 1/8 節 6: 未決（決める人は利用者）

- X1 と X2 のどちらにするか。不一致の拒否の種別。`AuthCodeGrantId` を残すか。
- T1 と T2 のどちらにするか。PKCE を任意にした登録の扱い。
- `nonce`・`state` の保存の形。再開で一度だけ消費するか。
- 系列の失効の口の置き場と、通知を伴うか。失効したセッションでの回転の時に、系列も失効させるか。持ち主の無い系列の扱い。
- クライアント ID の型: (i) 新しい不透明な型、(ii) `IssuedClientId` を共用する、(iii) `client_registry` の `ClientId`・`RedirectUri` を公開する。
- `HOST-11` の同じ単位の記録の対象にするか（`TASK-589` の未決を引き継ぐ）。
- 名前（すべて仮称）。

## 1/8 節 7: 段との対応

| 段 | 受け持つ下書き |
| --- | --- |
| 2/8（#1523） | 節 2 と (a)(b)。グラントの発行と交換（コードとクライアントの結び付け） |
| 3/8（#1524） | 節 3 と (c)。保留・再開・掃除・全体の上限 |
| 4/8（#1525） | (d)(e)。系列の失効の口と、回転でのセッションの有効性 |
| 5/8（#1526） | 別のクライアント・`redirect_uri` の不一致・PKCE の不一致の交換の成功 0 件。不一致の後に正しい持ち主が提示しても通らないこと（`OPRV-32`） |
| 6/8（#1527） | 交換が返す値が、発行時に結び付けた値と一致すること |
| 7/8（#1528） | 失効・期限切れのセッションに属する refresh の回転の成功 0 件 |
| 8/8（#1529） | 一式の実行と `AUDB-48` への対応づけ。合格を確定の根拠にしない |

## 2/8（#1523）

グラントの契約の操作と参照実装を足した。名前・形はすべて仮称で、下の仮置きは決定ではなく、人の確認待ち（ACPT-7）。

### 足したもの

- core（`crates/core/src/db_contract/auth_code.rs`）: `AuthCodeClientId`・`AuthCodeRedirectUri`・`PkceS256Challenge`・`AuthCodeScope`・`AuthCodeGrant`（付与の ID・クライアント・`redirect_uri`・PKCE の S256・scope・`auth_time_ms`）・`AuthCodeBinding`（提示の値）。
- `NewAuthCode::new` は `AuthCodeGrant` を受ける。`AuthCodeStore::exchange_auth_code` は `presented: &AuthCodeBinding` を受け、成功で `AuthCodeGrant` を返す（破壊的変更）。
- 不一致（クライアント・`redirect_uri`・PKCE のどれか、または省略）は、消費だけを確定して `Rejection::AlreadyConsumed`、発行物は保存しない。その後の正しい提示も同じ拒否（`AUDB-48`・`OPRV-32`・`OPRV-34`）。判定は消費と同じ 1 操作の中。期限切れ・セッション無効は今のまま `Expired` でどの行も変えない。消費済みの再提示は提示によらず `AUDB-10` のまま。
- 参照実装（`crates/adapter-pg`）: `auth_codes` に `client_id`・`redirect_uri`・`pkce_s256`・`scope`・`auth_time_ms`・`binding_mismatch` を足し、`EXCHANGE` の 1 文の中で `$3`〜`$5`（省略は NULL）と比べる（`COALESCE` で不一致に倒す）。
- 契約テスト・偽の実装・変異（`crates/db-tests`）を新しい署名に直した。ケースの中身と合否は変えていない。

### 仮置き（人の確認待ち）

- 照合の形は X1（交換の引数に提示を足す）。`auth_time_ms` は発行時に固定し、交換で読み直さない。
- PKCE は必須（challenge 無しのグラントは作れない）。`OPRV-10` の登録の扱いは未決。
- 不一致の拒否に `AlreadyConsumed` を使う（`Rejection` に足さない）。外の応答にはそのまま出さない（`THRT-25`）。
- scope は RFC 6749 3.3 の文字の集合の重複なしの集合で、空は作れない。`nonce`・`state` は扱わない。

### 申し送り

- 4/8: `auth_code_issued_tokens` と系列の結び付けは未着手。認可要求の保留は 3/8。100 件の不一致の契約テストは 5/8。
- 参照実装の合格は組込み先の合格に数えず、`AUDB-48`・`OPRV-32`・`OPRV-34` を確定にしない（`ACPT-7`・`CG-2`）。

## 3/8（#1524）

認可要求の保留の契約の操作と参照実装を足した。名前・形はすべて仮称で、下の仮置きは決定ではなく、人の確認待ち（ACPT-7）。

### 足したもの

- core（`crates/core/src/db_contract/pending_authz.rs`）: `PendingAuthzStore`（16 個目の領域 trait）。操作は `hold_pending_authz`（数えることと保存を 1 単位で行う）・`find_pending_authz`（消費しない読み）・`resume_pending_authz`（一度だけの消費）・`purge_expired_pending_authz`。
- 型: `PendingAuthzKey`・`PendingAuthzNonce`・`PendingAuthzState`（秘密値の型で包む）・`PendingAuthzPrompt`・`PendingAuthzRequest`・`NewPendingAuthz`・`HeldPendingAuthz`・`PendingAuthzCapacity`（0 を表せず、既定値なし）。`Debug` は固定の文字列。
- `Rejection::CapacityReached` を足した（`Rejection` は `non_exhaustive`。数えて列挙する試験を 5 種に直した）。
- 契約テスト（`crates/db-tests/src/contract/pending_authz.rs`）: 5 件（往復・find 後の再開が 1 回だけ・期限の境界・上限・掃除）。64 本の同時の再開と保存を含む。偽の実装は正しい版の合格と 4 種の壊れた版の検知（上限なし・再開が消さない・期限の境界のずれ・nonce の欠落）を確かめる。
- 参照実装（`crates/adapter-pg`）: 表 `pending_authz_requests`。鍵は鍵なしの SHA-256 だけを保存する。保存は 1 つのトランザクションの中で advisory lock を取り、数えて挿入する 1 文を実行する。再開は期限内のときだけ消して返す 1 文の `DELETE ... RETURNING`。

### 仮置き（人の確認待ち）

- `find` と `resume` を分ける（画面の分岐の前に読む口と、コードを出す判断に使う消費の口。`OPRV-23`）。コードを出す判断は `resume` の戻り値でする。
- 上限 N は引数で受け、期限切れで未掃除の行も数える。N と保留の期限 T の値は置かない。
- `PendingAuthzNonce`・`PendingAuthzState` を秘密値の型で包む（安全側。一覧に載るかは未決）。PKCE は必須。
- 再開で行を消す（印を付けるのでなく）。同じ鍵の再保存は `AlreadyRegistered`。
- `CapacityReached` を `Rejection` に足すかと、全ての名前は未決。

### 申し送り

- 実際の N での上限の試験・掃除のジョブ・送信元ごとの計数・`T ≥ PKEY-12` の検査は未着手（組込み先の前段・設定の検査の担当を含む）。
- 読んでから書く形の変異（分割した読み書き）の検知は未着手。8/8 で扱う。
- 参照実装の合格は組込み先の合格に数えず、`AUDB-48`・`OPRV-17`・`OPRV-23`・`OPRV-24` を確定にしない（`ACPT-7`・`CG-2`）。

## 4/8（#1525）

### 追加したもの

- core（`crates/core/src/db_contract/token.rs`）: `RefreshLineageRevocation`（提示された値と失効の時刻。`Debug` は固定の文字列）と、`TokenStore::revoke_refresh_lineage`（既定の実装なしの必須メソッド）。破壊的変更（`HOST-23`）。
- 契約: 提示の値のハッシュが保存された refresh のどれかと一致し系列が未失効なら、系列の失効・全 jti の失効の記録・失効の通知を 1 単位で書く。消費済み・期限切れの値でも失効させる。未知・失効済みは一様の `Rejected(Expired)` で何も変えない。記録に `Revocation` が無ければ `Unknown`。
- 回転の条件（`rotate_refresh` の doc）: 系列の持ち主が認証セッションなら、未失効で `now_ms < expires_at` のときだけ成立する。持ち主の無い系列は拒否（安全側）。エージェント登録が持ち主の系列は今のまま。
- 契約テスト（`crates/db-tests/src/contract/token.rs`）: `lineage_revocation_cases`（`AUDB-48/lineage-revoke`）。偽の実装は正しい版の合格と 3 種の壊れた版（記録なし・拒否で行を変える・系列を失効させない）の検知を確かめる。
- 参照実装（`crates/adapter-pg/src/token.rs`）: `revoke_lineage_tx` を再利用の経路と共有。回転の前に持ち主のセッションを共有ロックだけ取り（失効の経路の「セッション、系列」の順にそろえる）、`CONSUME` に持ち主の条件を足した。`seed_refresh` は期限なしの合成セッションを持ち主にする。統合試験は `tests/refresh_lineage_pg.rs`。

### 仮置き（人の確認待ち）

- 名前・型・拒否の種類（`Expired`）は仮。系列は提示された値で引き、系列の ID を返さない。
- 持ち主の無い系列の拒否と、セッション失効での回転拒否の同時の系列の失効は、系列を失効させない（回転の拒否だけ）。

### 申し送り

- 認可コードの交換の `issued` と系列・持ち主の結び付け、コードの再利用での系列の失効は未着手（追跡先は未確認）。
- `OPRV-53` の「他のクライアントの token の失効の拒否」は系列にクライアントが無いので未対応。同じ系列のアクセストークンの失効も範囲外。
- 失効したセッションでの回転の汎用の契約ケースは 7/8、変異と全体の実行は 8/8。
- 参照実装の合格は組込み先の合格に数えず、`AUDB-48`・`AUDB-18`・`OPRV-53` を確定にしない（`ACPT-7`・`CG-2`）。

## 5/8（#1526）

### 足したもの

- 契約テスト（`crates/db-tests/src/contract/auth_code.rs`）: `binding_mismatch_cases`。
  - `AUDB-48/client_mismatch`: 別クライアントの提示で 100 回交換し、結果が「消費済み」の拒否で、発行物が 0 件であること。その後の持ち主の正しい提示も拒否される（`OPRV-32`）。正しい提示のコードの交換が成功して 1 件残ることを陽性対照にする。
  - `AUDB-48/client_mismatch_race`: 別クライアント 32 本と持ち主 32 本の同時交換を 100 回。別クライアントの成功は 0 件、持ち主の成功は 0 件か 1 件、保存は持ち主の成功の件数と等しい。
- 提示の差はクライアント 1 点だけ（`redirect_uri`・PKCE は持ち主と同じ）。
- 偽の実装の試験（`crates/db-tests/tests/auth_code_client_mismatch.rs`）: 正しい版の合格と、6 種の壊れた版（クライアントを見ない・消費しない・保存する・再試行可能で返す・成否不明で返す・読み出しが空）の検知。
- 参照実装への統合試験（`crates/adapter-pg/tests/auth_code_contract_pg.rs`）。

### 仮置き（人の確認待ち）

- 名前・表の ID は仮。不一致の拒否の種類は 2/8 のまま `AlreadyConsumed`。
- 競合は順序に依らない不変条件だけを合否にする（別クライアントが先に着いて持ち主が負ける順序は正しい動作）。

### 申し送り

- `redirect_uri`・PKCE の不一致の共通ケースは未着手（単発の確認は参照実装の試験にある）。
- 「クライアント照合を欠く」変異と全体の実行は 8/8。
- 参照実装の合格は組込み先の合格に数えず、`AUDB-48`・`OPRV-32`・`OPRV-34` を確定にしない（`ACPT-7`・`CG-2`）。

## 6/8（#1527）

### 足したもの

- 契約テスト（`crates/db-tests/src/contract/auth_code.rs`）: `grant_reflection_cases`。
  - `AUDB-48/grant_reflection`: クライアント・`redirect_uri`・PKCE・scope・`auth_time` が全て異なる 2 つのコード（A・B）を発行し、B を先に、A を後に、全一致の提示で交換する。これを 100 回行う。各戻り値の 5 欄と `id` を欄ごとに発行時の値と比べ、失敗の理由には欄名・試行番号だけを出す。交換の後、発行物が 1 件ずつ有効に残ることも確かめる。
- 偽の実装の試験（`crates/db-tests/tests/auth_code_grant_reflection.rs`）: 正しい版の合格と、9 種の壊れた版（scope を固定・scope の要素を落とす・`auth_time` をずらす・`auth_time` に交換時刻を使う・最後に発行した値を返す・別コードの `redirect_uri`・PKCE を 0 埋め・別のクライアント・保存しない）の検知。
- 参照実装への統合試験（`crates/adapter-pg/tests/auth_code_contract_pg.rs`）: `grant_values_round_trip_through_exchange`。

### 仮置き（人の確認待ち）

- 「トークンへの反映」は、交換の戻り値のグラントの欄が発行時の値と一致することで読む。クレームの決め方は `token-claims.md` の行の担当で、ここでは決めない。
- `auth_time` は発行時に固定する（T1。2/8 の仮置きのまま）。交換時に読む形（T2）に変わると期待も変わる。
- scope は順序付きで比べる（順序の違いも検知する）。名前・表の ID は仮。

### 申し送り

- 変異として `tests/mutation/` に正式に足すこと・全体の実行・`AUDB-48` への対応づけは 8/8（#1529）。
- `nonce`・`state` の反映は未着手（保存の形が未決）。
- 参照実装の合格は組込み先の合格に数えず、`AUDB-48`・`OPRV-23`・`OPRV-32` を確定にしない（`ACPT-7`・`CG-2`）。

## 7/8（#1528）

### 足したもの

- 契約テスト（`crates/db-tests/src/contract/token/session_validity.rs`）: 試験専用の準備 `SessionOwnedRefreshSeed`（既存セッションを持ち主とする系列と未消費の refresh を 1 件置く。既定の実装なし）と、`session_validity_cases`（2 件）。
  - `AUDB-48/rotate-revoked-session`: 100 試行。セッション A・B を置き、A の系列の回転が `Rotated`（陽性対照）。`SessionStore::revoke_session` で A を失効させ、a1 から a2 への回転が未知の値と同じ一様の拒否であること、拒否の前後で保存・有効の件数が変わらないこと（新しいものを発行せず、旧いものを消費しない）、B の回転が `Rotated` のまま（失効が A だけに効く）ことを確かめる。系列の失効の口は使わない（セッションを見ない実装も通ってしまうため）。
  - `AUDB-48/rotate-expired-session`: 100 試行。セッションの絶対期限 `E` を refresh の期限より手前に置き、`now_ms` が `E`・`E + 1` で一様の拒否（行は不変）、同じ値が `E - 1` で `Rotated`（境界と、拒否で消費されないこと）、期限の長いセッションは `E + 1` でも `Rotated`。
  - 合格は未知の値の回転で得た拒否と同じ `Rejected` だけ。`Unknown`・再試行可・別の拒否は合格に数えない（`AUDB-28`・`AUDB-30`）。
- 偽の実装の試験（`crates/db-tests/tests/refresh_session_validity.rs`）: 正しい版の合格と、8 種の壊れた版（失効を見ない・期限を見ない・期限を含む判定・拒否で消費・拒否で発行・拒否が成否不明・常に拒否・失効の口が全セッションを失効）の検知。
- 登録つきの再利用のケース表の jti の印を 0xC8 から 0xCA に改めた（系列の失効のケースの印と同じで、同じ DB で jti が衝突し参照実装の統合試験が落ちたため）。
- 準備の成否不明の試験（`contract_domains.rs`）と、参照実装への統合試験（`crates/adapter-pg/tests/token_contract_pg.rs`。失効したセッション数の増分が 100）。

### 仮置き（人の確認待ち）

- 一様の拒否の種別は `Expired` のまま（必須要件にしない）。`SessionOwnedRefreshSeed` の名前・引数は仮。
- セッションの失効と同時に系列も失効させるかは未決のまま。本段は拒否の前後の不変だけを見て、系列の有効件数を固定しない。
- 消費済みの値の再提示の再利用判定がセッションの状態に依らないことは、ここでは確かめない。

### 申し送り

- 失効・延長・回転の同時実行の競合、変異として `tests/mutation/` に正式に足すこと、全体の実行、`AUDB-48` への対応づけは 8/8（#1529）。
- 参照実装の合格は組込み先の合格に数えず、`AUDB-48`・`OPRV-53` を確定にしない（`ACPT-7`・`CG-2`）。

## 8/8（#1529）
