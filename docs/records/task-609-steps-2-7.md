# TASK-609 2/8〜7/8 の節（原文のまま移動）

同じ ID の記録（`TASK-609` の本体のファイル） の 2/8〜7/8 の節を、予算（30 KB）のため原文のまま移した。要約・書き換えはしない。
名前・型・形はすべて仮称〔提案〕で、人の確認待ち。この記録は `AUDB-48` 等を確定にしない（`ACPT-7`・`CG-2`）。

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

2026-12-27 追記（#7906）: 上の「認可コードの交換の `issued` と系列・持ち主の結び付け、コードの再利用での系列の失効は未着手」は実装した（`task-594-rotation.md` の 2026-12-27 の追記）。上の文は書き換えない。
