# TASK-608 本人単位の失効（資格情報・セッション・系列・登録）

`TASK-608`（#1475。`AUDB-47`）の記録。1/8（#1476）で、対象の一覧と契約の操作名・引数の下書きを足した。2/8 以降も、このファイルに節を追記する。
名前・型・形はすべて仮称で、人の確認待ち。この記録は `AUDB-47`・`RVPG-3`・`RVPG-4`・`SESS-28`・`AGCR-40` を確定にしない（`ACPT-7`）。
spec の本文は写さず ID で引く。基準は pin 済みの spec の `287e549`。組込み先の名前・ID・値は書かない。
この段はコードを変えない。trait に必須メソッドを足すと `RevocationStore` の実装箇所が全て壊れ、2/8・3/8 の範囲と重なるため、設計だけを記録する。

## 1/8（#1476）現状

- `RevocationStore`（`crates/core/src/db_contract/revocation.rs`）には、`TASK-602` で入った 4 つの口がある。
  - `revoke_principal_with_notice`: 本人の未失効のセッション全件と、登録の全件が対象。登録を含めるのは厳しい側の仮置き。refresh の系列は対象外。
  - `revoke_credential_with_notice`: 認証手段と、`keep_session` を除く同じ本人のセッションが対象。登録は変えない（`AGCR-41`）。
  - `revoke_session_with_notice`・`revoke_agent_registration_with_notice`: 登録の口の系列の失効は、義務の宣言だけで満たしていない（TASK-602 の記録の「境界」）。
- `TokenStore`（`token.rs`）の上に `TODO(TASK-608)` がある（本人単位の失効を系列込みで 1 操作にする。`AUDB-62` の 4 種の外）。
- `SessionStore` には、本人単位の一覧も「操作中以外の全セッション」の失効も無い。`SessionId` は秘密値の型で、参照実装は `session_id_sha256` だけを保存するため、一覧で `SessionId` を返す形は取れない。既存の失効 2 操作の扱いは未決（`TODO(TASK-376)`）。
- 参照実装の `refresh_lineages` は `lineage_id` と失効時刻しか持たず、系列と本人・セッション・クライアントの結び付きが無い（追跡先は `TASK-378`・`TASK-589`）。
- 対応表の仮称: `AUDB-47` は `RevocationStore::revoke_user`、`RVPG-3`・`SESS-32`・`SESS-33`・`LIFE-32`・`LIFE-51`〜`LIFE-53` は `Revoker::revoke_user_all`、`SESS-28` は `Session::revoke_others`、`AGCR-40` は `AgentRegistrationStore::revoke_all_for_principal`。

## 1/8 節 1: 対象の一覧

| 対象 | 引く行 | 今の契約の口 | 今の口で足りない点 | 受け持つ段 |
| --- | --- | --- | --- | --- |
| 本人の全認証セッション | `AUDB-47`・`SESS-32`・`RVPG-3` | `revoke_principal_with_notice` | なし | 3/8・4/8 で確かめる |
| 本人の、操作中の 1 件を除く全セッション | `SESS-28`・`LGUI-19`・`D-2026-10-16-12` の (1) | 認証手段の口（`keep_session`）にだけある | 認証手段を伴わない口が無い | 2/8 |
| 本人のセッションの一覧 | `AUDB-47`・`SESS-28` の前提 | 無い | 一覧の口そのもの | 2/8 |
| refresh の系列 | `AUDB-47`・`SESS-32`（`OPRV-55` を引く）・`AGCR-40`・`AUDB-18` と同じ単位 | 無い（`TODO(TASK-608)`） | 本人と系列の結び付きが契約にも参照実装にも無い | 3/8 |
| エージェントの登録 | `AGCR-40`・`RVPG-4` | `revoke_principal_with_notice`（仮置き） | 系列の失効を伴うこと | 3/8 |
| 認証手段（passkey の削除） | `SESS-33`・`SESS-34`・`AGCR-41`・`RVPG-4` | `revoke_credential_with_notice` | 失効したセッションに属する系列の扱い、「削除」と「失効」の語の揃え | 5/8 |

対象外（境界）:

- 最後の 1 つの削除の判定（`AUDB-66`）。
- 墓標・台帳（`AUDB-68`・`LIFE-54`・`ORST-9`）と復旧コードの扱い（`LIFE-54`）。
- 操作中のセッションを残す判断（`SESS-34`・`TASK-234`。ここでは決めない）。
- 既存の `SessionStore` の失効 2 操作の扱い（`TASK-376`）。

## 1/8 節 2: 操作名と引数の下書き

擬似シグネチャで、コンパイルしない。すべて仮称。

### (A) 本人の全ての資格情報の失効（`AUDB-47`・`RVPG-3`・`SESS-32`・`AGCR-40`）

- 案 A1（Claude の推す案。決定ではない）: 署名は変えず `RevocationStore::revoke_principal_with_notice(Recorded<PrincipalRevocation>)` を使い、対象に「本人に属する refresh の系列の全件（系列内の refresh と失効した `jti` の記録。`AUDB-18` と同じ単位）」を足して義務を強める。
- 案 A2: 新しい口 `revoke_principal_credentials_with_notice` を足し、既存の口は残す。
- A1 を推す理由: 弱い口と強い口が並ぶと呼び出し側が弱い方を選びうる。A1 は署名を変えないが意味は強くなり、既存の実装は新しい契約テストに落ちうる。3/8 で `!` と変更記録（`LIB-12`）を要する。

### (B) 本人の全セッションの失効（`AUDB-47`・`SESS-28`）

```rust
// RevocationStore（仮称。既存の仮称は Session::revoke_others）
fn revoke_principal_sessions_with_notice(
    &self,
    rec: Recorded<PrincipalSessionsRevocation>,
) -> Result<(), StoreError>;

// PrincipalSessionsRevocation::new(principal: PrincipalId, keep_session: Option<SessionId>, at_ms: i64)
// 欄は private。Debug は値を出さない。
```

- 対象（仮置き）: その本人の未失効のセッションのうち `keep_session` 以外と、それらに属する系列（厳しい側）。登録は変えない。
- 通知は、失効したセッションの `sid` の行ごとに付ける。
- 対象が 0 件（2 回目の呼び出しを含む）でも `Ok(())` で、通知は二重にしない。
- 未知の本人は `Rejected` で何も変えない（`revoke_principal_with_notice` に揃える）。
- `keep_session` が本人の未失効のセッションでないときは無視し、全件を失効させる（失効を多くする側。認証手段の口と同じ形）。
- `keep_session` は本人で絞った後に除外する。他の本人のセッションを残す手段にしない。
- 置き場は `RevocationStore`。通知の記録を伴う口を 1 つの trait に集める既存の方針（`AUDB-62`）による。通知だけを単独で記録する口は足さない。

### (C) 本人のセッションの一覧（`AUDB-47`・`SESS-28` の前提）

```rust
// SessionStore（仮称）
fn list_principal_sessions(
    &self,
    principal: &PrincipalId,
    current: Option<&SessionId>,
    now_ms: i64,
) -> Result<Vec<PrincipalSessionSummary>, StoreError>;
```

- 要約の欄: `created_at_ms`・`auth_time_ms`・`last_active_at_ms`・`expires_at_ms`・`is_current: bool`。
- セッション値・`SessionId`・ハッシュは返さない（`SESS-2`・`SESS-3`・`SECR-23`）。
- 読み取りだけで、未失効かつ `now_ms < expires_at` の行を返す（`AUDB-16`）。
- 未知の本人は `Ok(vec![])`（`list_credentials` と同じ形。`THRT-25`）。
- 並び順は保証しない（未決）。
- 一覧の結果を (B) の入力にしない。一覧を読んでから失効を書く 2 往復の形を作らない（`AUDB-2`）。
- 個別の失効に使う識別子は未決（経路の名前は `D-2026-10-17-54` で持ち越し）。

### (D) passkey の削除から全セッションの失効まで（`SESS-33`・`AGCR-41`）

- 既存の `revoke_credential_with_notice` の署名は変えない。
- 失効したセッションに属する系列も同じ単位で失効させるかを、5/8 で決める論点として置く。厳しい側の仮置きは「含める」。

### 共通の契約（どの口も同じ。ID で引く）

- 引数は `Recorded<…>` で受け、種別は `ChangeKind::Revocation`（`HOST-11`・`HOST-12`）。
- 1 つのトランザクションで完結させ、トランザクションを外に出さない（`AUDB-2`・`AUDB-3`・`DPOL-37`）。
- 時刻は引数だけ（`AUDB-16`）。
- 成否不明は `Unknown`（`AUDB-28`）、拒否は再試行しない（`AUDB-30`）、DB の誤りを運ばない（`AUDB-5`）。
- 既定の実装は置かない（`HOST-23`）。
- 通知の `jti` は通知ごとに一意で、再送で変えない（`RVPG-8`）。
- 本人単位の口は他の本人の行を変えない（3/8 の受け入れ条件）。

## 1/8 節 3: 系列と本人の結び付き（未決。決める人は利用者）

並べるだけで決めない。

- (i) 系列はセッション（認可コードの交換の `sid`）か登録に属し、本人へはそれを経由して辿る。
- (ii) 系列に本人を直接持たせる。
- (iii) その両方。

選択肢ごとに、`TASK-589`（グラントの結び付け）・`TASK-609`（失効したセッションの系列の回転が 0 件。`OPRV-23`・`OPRV-24`）・`TASK-378` との関係と、他の本人に及ばないことの試験のしやすさを、3/8 の着手前に比べる。
(ii) は試験が書きやすいが、列と移行が増える。(i) は列が増えないが、結び付きが欠けた系列を見落とす危険がある。(iii) は両方の欠点を持つが、不整合を試験で検知できる。
3/8 は、この点が決まるまで系列の部分を完了にできない。

## 1/8 節 4: 通知の数え方（仮置きと未決）

- セッションは `sid` の行ごと、登録は登録ごとに数える（既存の形）。
- 系列について、所属するセッション・登録の通知とは別に 1 件積むか（再利用の経路 `AUDB-18` は系列ごとに 1 件）は未決。
- 少なくとも 1 回の配送で `jti` による冪等が前提（`AUDB-23`）なので、重複は安全側。通知の無い失効が 0 件であることを優先する。

## 1/8 節 5: 失敗の注入点の下書き（6/8・7/8 向け）

- 注入点: セッションの更新の後／系列の更新の後／登録の更新の後／記録の後／outbox の後・commit の前。
- 期待: 一部だけが失効した状態も、通知だけが残る状態も 0 件。
- 既存の注入の形に揃えるかは 6/8 で決める。

## 1/8 節 6: 仮称の対応表

| spec 側の仮称 | 下書き |
| --- | --- |
| `RevocationStore::revoke_user` | (A)（案 A1 なら既存の `revoke_principal_with_notice` の強化） |
| `Revoker::revoke_user_all` | (A) と (B) の組（実行は組込み先。本体は契約の口まで） |
| `Session::revoke_others` | (B) |
| `AgentRegistrationStore::revoke_all_for_principal` | (A) の登録の部分 |

最終の名前は人が付ける。

## 1/8 節 7: 段との対応と人が決める点

| 段 | 受け持つ下書き |
| --- | --- |
| 2/8（#1477） | (B)・(C) |
| 3/8（#1478） | (A) の系列と登録。他の本人に及ばないこと |
| 4/8（#1479） | 確定と通知の同時性（節 4） |
| 5/8（#1480） | (D)。保持の形は `TASK-234` に委ねる |
| 6/8（#1481） | 節 5 の注入 |
| 7/8（#1482） | 通知だけが残る状態が 0 件 |
| 8/8（#1483） | 一式の実行と `RVPG-1`〜`RVPG-6` への対応づけ |

未決（決める人はすべて利用者）:

- A1 と A2 のどちらにするか。
- (B) の置き場、未知の本人と `keep_session` の扱い。
- 一覧の欄・並び順・個別の失効の識別子。
- 系列の結び付き（節 3）。
- 系列の通知を別に数えるか（節 4）。
- (D) で系列を含めるか。
- 既存の `SessionStore` の失効 2 操作の扱い（`TASK-376`）。

## 2/8（#1477）全セッションの失効と一覧

1/8 の (B)・(C) の仮置きを、コードにした。名前・形はすべて仮称で、人の確認待ち。`AUDB-47`・`SESS-28` を確定にしない（`ACPT-7`）。

足したもの:

- `RevocationStore::revoke_principal_sessions_with_notice(Recorded<PrincipalSessionsRevocation>)`（必須。既定の実装なし。`HOST-23`）。`PrincipalSessionsRevocation` は本人・`keep_session`・時刻を持ち、`Debug` は値を出さない。
  - 対象は本人の未失効のセッションのうち `keep_session` 以外（本人で絞った後に除く）。通知は失効した `sid` の行ごと。0 件は `Ok(())` で通知を二重にしない。未知の本人は `Rejected(AlreadyConsumed)`（仮置き）。
- `SessionStore::list_principal_sessions(&PrincipalId, Option<&SessionId>, now_ms)`（必須）。`PrincipalSessionSummary` は 4 つの時刻と `is_current` だけを持つ（セッション値・ハッシュ・本人 ID は持たない）。未失効かつ `now_ms < expires_at` の行だけ。未知の本人は空。`is_current` は DB の条件の中で照合する。
- 参照実装（`crates/adapter-pg`）: 失効は既存の本人単位の口と同じ 1 トランザクション。記録の `operation` に `principal_sessions` を足した（既存の値を流用しない）。一覧は 1 文の SELECT。`session_principals` の定義を `session.rs` へ移し、`install_session_schema` からも作る。
- 全ての実装者に、2 メソッドの `Err(StoreError::Unknown)` の受け口を足した（一覧も空にしない）。破壊的変更（`!`）。

満たしていない義務（義務の宣言だけ）:

- 系列（refresh）の失効: 本人・セッションと系列の結び付きが契約に無い（節 3。3/8）。
- 原子性の失敗注入（6/8）・通知だけが残る状態が 0 件の確認（7/8）。この段は `Stop` の注入口を足していない。

未決の再掲（決める人はすべて利用者）: 名前と置き場、未知の本人と `keep_session` の扱い、一覧の欄・並び順・個別の失効の識別子、無操作の期限（`SESS-19`）を条件に入れるか、記録の `operation` の名前、系列の結び付き（節 3）と通知の数え方（節 4）。

この段の実行結果（〔モック〕・〔仮想〕。事実だけで、合否の判定ではない）: `cargo test -p fandhe-auth-core --test db_contract_principal_sessions` 6 件成功。`cargo test -p fandhe-auth-adapter-pg --test revocation_notice_pg -- --ignored`（Docker）2 件成功。

## 3/8（#1478）本人の系列と登録

1/8 の (A) のうち系列と登録を、コードにした。名前・形・結び付けはすべて仮置きで、人の確認待ち。`AUDB-47`・`RVPG-3`・`RVPG-4`・`AGCR-40` を確定にしない（`ACPT-7`）。この段は、系列の部分の結び付きが未決のため、本記録のいう完了に当たらない。

足したもの:

- 契約（`crates/core`）: 署名は変えず、`revoke_principal_with_notice` と `revoke_principal_sessions_with_notice` の義務を強めた（案 A1。破壊的変更）。前者は本人に属する refresh の系列の全件（失効済みのセッションに属する分を含む）を、後者は `keep_session` 以外のセッションに属する系列を、同じ操作で失効させ、`jti` の全件を記録する。本人の未失効の `keep_session` の系列と登録の系列は後者では変えない（失効済みの `keep_session` は残す対象にならず、その系列も失効させる）。他の本人は変えない。
- 契約テスト（`crates/db-tests` の `principal_scope`）: 本人 A・B の束で、A の系列・登録・セッションの全失効と B の不変、`keep_session` の扱い、持ち主が先に失効していても系列を取りこぼさないことを見る。系列の印は系列そのものを読む。結び付きは準備用 trait の実装が持ち、公開の型に入れない。登録 1 件の失効（`agent-lineage`）のケースも足した。偽の実装の陰性対照 8 つ（系列を失効させない・他の本人も失効させる・`keep` の系列も失効させる・失効済みの持ち主を飛ばす・失効済みの `keep` の系列を残す・登録の系列を残す・セッションの系列を残す・認証手段の失効でセッションの系列を残す）で、当たるケースが不合格になる。
- 参照実装（`crates/adapter-pg`）: 表 `refresh_lineage_owners`（系列はセッションか登録のどちらか 1 つに属する。(i) の形の仮置き）。系列の失効・`jti` の記録・系列ごと 1 件の通知（仮置き。節 4 の最終は 4/8）を、既存の失効と同じトランザクションで書く（既存の注入点の全部が巻き戻す。新しい注入点は足していない）。

ロックの順の読み: 失効は「セッション → 登録 → 系列」、回転は「系列（共有ロック）→ refresh」で輪にならない。回転が先なら系列の更新はその commit を待ち、後の記録の文は新しい `jti` を拾う。失効が先なら回転は失効済みの系列を除いて拒否になる。

対象外・限界:

- 登録 1 件の失効の口（`revoke_agent_registration_with_notice`）は、その登録の系列を同じ操作で失効させる（契約文と契約ケース `agent-lineage`）。認証手段の口（`revoke_credential_with_notice`）も、失効させたセッションの系列を `keep_session` 以外について失効させる（契約文と参照実装。契約ケース `credential-lineages` で確かめる）。セッション 1 件の失効の口（`revoke_session_with_notice`）も、そのセッションの系列を同じ操作で失効させる（契約ケース `session-lineage`）。系列ごとの通知の数え方は仮置き（4/8）。失敗の注入の追加は 6/8、通知だけが残る状態の確認は 7/8。
- 認可コードの交換で出した最初の発行物（`auth_code_issued_tokens`）は別の表で、この段の対象外（`TASK-589`・`TASK-594`・`TASK-609`）。
- (i) の形では、持ち主の無い系列（`PgTokenStore::seed_refresh` で作る系列）は本人へ辿れず、本人の失効で残る。(ii)・(iii) なら塞げる。決めるときの材料。

未決の再掲（決める人はすべて利用者）: A1 と A2、系列と本人の結び付き（節 3）、系列の通知の数え方（節 4）。

この段の実行結果（〔モック〕・〔仮想〕。事実だけで、合否の判定ではない）: `cargo test -p fandhe-auth-db-tests --test principal_scope_fake` 9 件成功（契約ケース 7 件の合格と陰性対照 8 件）。`cargo test -p fandhe-auth-adapter-pg --features fault-injection --test principal_scope_pg -- --ignored`（Docker）3 件成功（契約ケース 7 件・系列の回転と通知・認証手段と登録の系列）。

## 4/8（#1479）確定と通知の同時性

本人単位の 2 つの口で、確定と通知の記録が両方残ることを契約ケースにした。名前・ケースの id・型はすべて仮称で人の確認待ち。`AUDB-47`・`RVPG-3`・`RVPG-4` を確定にしない（`ACPT-7`）。本番コードと `RevocationStore` の署名は変えていない。

足したもの:

- 契約テスト（`crates/db-tests` の `principal_notice`）: ケース `AUDB-47/principal-notices`・`principal-sessions-notices`・`revoked-owner-notices`・`revoked-keep-notices`。通知の件数は `PrincipalNoticeReadBack`（outbox に実在する通知で数える）、準備は `PrincipalNoticeSeed`（束の各セッションにクライアントを結び付ける）。件数だけの型で、ID・セッション値は持たない。
  - 操作の前後の失効の印から「新しく失効した対象」を導き、通知の件数とも明示の表とも照らす。`keep_session`・他の本人・先に印だけで失効していたセッションの `sid` 行には通知が無く、記録は 1 件で、2 回目で通知が増えない。
  - 束は `PrincipalScopeFixture` に非公開の欄 `session_clients` を足して持つ（追加だけ）。
- 偽の実装（`principal_scope_fake.rs`）: 通知と記録の状態と、陰性対照 7 つ（系列の通知なし・セッションの通知なし・`keep_session` にも通知・2 回目の積み直し・記録なし・他の本人にも通知・失効済みのセッションにも通知）。
- 参照実装（`principal_scope_pg.rs`）: 2 つの trait の実装と、ケース表の実行。参照実装に固有の確かめとして、1 回の失効で書かれた 22 行（失効・記録・outbox・宛先）の `xmin` が 1 種類であることを見る。契約ではなく、組込み先の合格に数えない。セーブポイントを使わない実装が前提。
- 契約の doc（`crates/core`）: 「数え方は仮置き」の注を、仮置きのままで決める人は利用者、契約ケースが見る、と直した。意味と署名は変えていない。

仮置きと所見:

- 系列の通知の数え方は仮置き（新しく失効した系列ごとに 1 件）。試験では `expected_lineage_notices` の 1 か所にまとめた。決まったらここだけ直す。
- `revoked-owner-notices` は判断の材料。系列の通知を別に積まない案を採ると、持ち主の通知が無いまま系列が失効する形になる。
- 所見: 系列の通知（`refresh_lineage_notice_targets`）に宛先のクライアントが無い。持ち方は未決。
- 前の段までの参照実装の試験は `session_token_clients` を準備していなかったため、セッションの `sid` 行ごとの通知は 0 件で、「通知が残る」は空の確かめだった。この段でクライアントを結び付けて 0 件でない確かめにした。

証拠の限界: 正常系で両方が残ることまで。同じトランザクションの契約上の証拠は注入（6/8）・通知だけが残る状態の確認（7/8）・変異 M13-1 が持つ。`xmin` の確かめは参照実装に限る。

未決の再掲（決める人はすべて利用者）: 系列の通知の数え方（節 4）、系列と本人の結び付き（節 3）、A1 と A2、名前・置き場・ケースの id、系列の通知の宛先クライアントの持ち方。

この段の実行結果（〔モック〕・〔仮想〕。事実だけで、合否の判定ではない）: `cargo test -p fandhe-auth-db-tests --test principal_scope_fake` 17 件成功。`cargo test -p fandhe-auth-adapter-pg --features fault-injection --test principal_scope_pg -- --ignored`（Docker）5 件成功。

## 5/8（#1480）passkey の削除と全セッションの失効

認証手段の口を `keep_session = None`（操作中のセッションも含めて全て失効させる形。`SESS-33` の確定の範囲の形）で呼ぶ契約ケースを足した。名前・ケースの id・型はすべて仮称で人の確認待ち。`AUDB-47`・`SESS-33` を確定にしない（`ACPT-7`）。本番コードと `RevocationStore` の署名は変えていない（契約の doc の注記だけ足した）。

足したもの:

- 契約テスト（`crates/db-tests` の `credential_delete`）: ケース `AUDB-47/credential-delete-all-sessions`（1 回の呼び出しで、認証手段の印・A の全セッションと系列の失効・通知・記録がそろい、登録とその系列と B は変わらない）・`credential-delete-twice`（失効済みへの 2 回目は拒否で、印・通知・2 回目の時刻の記録は増えない）・`credential-delete-rejected`（他の本人の認証手段・未知の認証手段は拒否で、認証手段もセッションも系列も通知も記録も変わらない）。読み返しは `CredentialDeleteReadBack`（認証手段の失効の印）。
- 偽の実装: 陰性対照 5 つ（印だけ・印なし・拒否なのに失効・登録も失効・2 回目が `Ok`）。既存の「系列を失効させない」の対照も新しい束で落ちる。
- 参照実装: 読み返しの実装、ケース表の実行、認証手段の口 1 回で書かれた行の `xmin` が 1 種類であることの確かめ（参照実装に限る。契約ではなく、組込み先の合格に数えない。セーブポイントを使わない実装が前提）。

証拠の限界: 正常系と拒否の結果だけを見る。同じトランザクションの契約上の証拠は注入（`notice.rs`・6/8）と変異 M13-1 が持ち、`notice.rs` の認証手段の束は系列を含まない形である。

範囲外（追跡先）: `keep_session` を残す形と再認証（`SESS-34`・`SESS-38`・`TASK-234`）、最後の 1 つの削除の拒否（`AUDB-66`・`PKEY-28`・`TASK-614`）、削除済みの credential でのログイン拒否・一覧からの除外・カウンタ更新の拒否（`PKEY-26`・`TASK-201`）、新しい注入点（6/8）、通知だけが残る状態の確認（7/8）。

所見（決める人はすべて利用者）:

1. `list_credentials`・`update_sign_count`（参照実装）は `credential_revocations` を見ない。削除の後も一覧に出て、カウンタも更新できる（`PKEY-26` の範囲）。
2. 削除を物理的な削除で表すか失効の印で表すかの語の揃え。
3. 失効済みで `keep` でないセッションの系列を認証手段の口が失効させるかは、doc の文（「失効させたセッションに属する系列」）と参照実装（`keep` 以外の全セッションの系列）の読みに差がありうる。この段では契約ケースにしない。

未決の再掲: 系列の通知の数え方、系列と本人の結び付き、A1 と A2、名前・置き場・ケースの id。

この段の実行結果（〔モック〕・〔仮想〕。事実だけで、合否の判定ではない）: `cargo test -p fandhe-auth-db-tests --test principal_scope_fake` 19 件成功。`cargo test -p fandhe-auth-adapter-pg --features fault-injection --test principal_scope_pg -- --ignored`（Docker）7 件成功。

## 6/8（#1481）途中失敗の注入

- 足したもの: `principal_injection.rs`（db-tests）。注入点 `PrincipalRevokeInjection`（認証手段の印・セッション・登録・系列の印・系列の `jti` の記録・失効の記録・通知・commit の前の 8 点）、注入つきの口 `PrincipalInterruptedRevoke`、ケース 3 件（`AUDB-47/principal-injection`・`principal-sessions-injection`・`credential-delete-injection`）。
- 操作と点の組: 本人は 7 点、全セッションは 6 点、認証手段は 7 点（当たらない点は流さない）。各点で止めた後に A・B の印・認証手段の印・通知・記録が 0 件であること、呼び直しで期待どおりそろうことを見る。点ごとに 20 回（試験の値）。
- 参照実装: `RevocationFault` に列挙子 5 つを足した（`non_exhaustive` でない公開の列挙への追加で、互換を壊す追加として `!` を付ける。`fault-injection` feature の陰の試験専用の型）。全セッションの注入つきの口を足した。
- 偽の実装: 陰性対照 3 つ（途中までの書き込みを残す・止まらない・止めたのに拒否を返す）で、段の間の各点が効くことを確かめた。
- 参照実装に固有の確かめ（契約ではない）: 本人の口を 7 点で止めても、系列の `jti` の記録を含む書き込み先の行数が増えない。
- 実行したコマンドと終了コード（事実。合否の判定ではない。直しの巡で新規に実行）: `cargo test -p fandhe-auth-db-tests --test principal_scope_fake` は 23 件成功・終了コード 0。陰性対照に `AfterRecord`・`AfterNotice` を足した。`cargo test -p fandhe-auth-adapter-pg --features fault-injection --test principal_scope_pg -- --ignored`（Docker を要する参照実装。Docker は利用可能で実行した）は 9 件成功。`cargo fmt --check` は直しの後に `cargo fmt` で整形した。
- 参照実装の行数の確かめの対象表: `ALL_ROWS` は `refresh_change_records`（系列の `jti` の記録の書き込み先）を数える。
- 証拠の限界: 偽の実装は〔モック〕、参照実装は〔仮想〕で、組込み先の合格に数えず `AUDB-47` を確定にしない（ACPT-7）。「通知だけが残る状態が 0 件」の主張は 7/8、一式の実行は 8/8。
- 未決（決める人は利用者）: 名前・ケースの id・注入点の名前（仮称）、系列と本人の結び付け、系列の通知の数え方。

## 7/8（#1482）通知だけが残る状態

- 足したもの: `principal_notice_only.rs`（db-tests）。ケース 4 件（`AUDB-47/notice-only-principal`・`notice-only-principal-sessions`・`notice-only-credential-delete`・`notice-only-rejected`）。口ごとに分けたので、どの口で落ちたかが ID で分かる。
- 判定: 操作の前後で通知（または記録）が増えた対象が、その操作で新しく失効していない状態を「通知だけ」とし、A・B の 6 対象ずつと記録・認証手段の印で見る。系列の通知の数え方（仮置き）の件数には依存しない。
- 注入のケース: 3 つの口の各点で止めた後と、呼び直した後で判定する（素の束と、先に印だけ立てた束の 2 通り。点・束ごとに 10 回。試験の値）。呼び直し後に A の通知が 0 件でないことも見る（空の確かめにしない）。
- 拒否のケース: 未知の本人（本人の口・全セッションの口）・他の本人の認証手段・未知の認証手段で、拒否され、前後の観測が同じで通知も記録も増えない。失効済みの認証手段への 2 回目は、結果を問わず（未決）通知・記録・印が増えないことだけを見る。
- 6/8 との分担: 「一部だけの失効」は 6/8、「通知だけ」は 7/8。6/8 の偽の実装は通知を最後に書くため、通知だけが残る形を作れていなかった。
- 偽の実装: 陰性対照 5 つ（止めても通知が残る・系列の通知だけ残る・記録だけ残る・拒否で通知を積む・拒否で記録を積む）。前の 3 つは 3 つの口の全てで落ちる。失効だけが残る形は通知だけと誤分類しないことも確かめた。
- 参照実装に固有の確かめ（契約ではない。組込み先の合格に数えない）: 全セッションの口と認証手段の口を各点で止めても書き込み先の行数が増えない。新しいケースを流した DB 全体で、宛先の無い通知・未失効の対象を指す宛先が 0 件（宛先の行が 0 件でないことも見る）。
- 実行したコマンドと終了コード（事実。合否の判定ではない）: `cargo test -p fandhe-auth-db-tests --test principal_scope_fake` は 28 件成功・終了コード 0。`cargo test -p fandhe-auth-adapter-pg --features fault-injection --test principal_scope_pg -- --ignored notice_only sessions_and_credential`（Docker）は 2 件成功・終了コード 0。
- 証拠の限界: 偽の実装は〔モック〕、参照実装は〔仮想〕で、組込み先の合格に数えず `AUDB-47` を確定にしない（ACPT-7）。一式の実行は 8/8。
- 対象外: 同時の失効どうしの競合で失敗したときの形（別のタスク）。
- 未決（決める人は利用者）: 名前・ケースの id、失効済みの認証手段への 2 回目の結果、系列の通知の数え方、系列と本人の結び付け。

## 8/8（#1483）一式の実行と `RVPG-1`〜`RVPG-6` への対応づけ

- 一式の範囲: 5 つの表（3/8 の 7 件・4/8 の 4 件・5/8 の 3 件・6/8 の 3 件・7/8 の 4 件の計 21 ケース）を、偽の実装（`principal_scope_fake.rs` の `run_suite`）と参照実装（`principal_scope_pg.rs` の `principal_revocation_suite_passes_on_postgres`。`#[ignore]`・Docker）に流す入口を足した。明示の ID 一覧（21 件）で照らし、各 ID がちょうど 1 回流れて不合格が 0 件で、余分なケースが無いことを見る（件数で代えない。AUDB-6）。偽の実装には、不合格を握りつぶさないことの陰性対照を 1 つ足した。参照実装は表ごとに新しい DB へ流す（表どうしの通し番号の重なりを前提にしないため）。公開 API と本番コードは変えていない。`TASK-602` の `notice_cases`（`ADB-13/*`）は 602 の範囲で、この一式に入れない。
- 基準は pin 済みの spec の `287e549` の `04-behavior/revocation-propagation.md`。本文は写さず、ID・ステータス・置き場だけで引く（`TASK-602` 5/6 の表と同じ読み）。

| ID | 行のステータス | 置き場 | 本タスクで触れた範囲（事実） | 根拠の置き場（ケース ID） | 満たしていない期待（残り） | 追跡先 |
| --- | --- | --- | --- | --- | --- | --- |
| `RVPG-1` | Must・確定 | `split` | 本人の口・全セッションの口・認証手段の口で、確定と通知の記録が同じ操作でそろうこと | `principal-notices`・`principal-sessions-notices`・`credential-delete-all-sessions`・`*-injection` 3 件・`notice-only-*` 4 件 | 行の 4 種の操作と契約の口は切り口が違い、対応は断定しない。ログアウトの口は契約に無い。応答の直後に outbox を数える実際の経路の試験は無い | `TASK-376`（#2370）・`TASK-233`（#3368） |
| `RVPG-2` | Must・確定 | `split` | 登録の失効の口が系列も同じ操作で失効させること。他の本人の登録に通知が無いこと | `agent-lineage`・`principal-notices` | 通知の内容の組み立て、送受信。失効していない同じ本人の他の登録への通知 0 件の束 | `TASK-378`（#2379） |
| `RVPG-3` | Must・検討中 | `split` | (a)(c)(d) を本人の口で代理し、(b) を認証手段の口で扱った | `principal-*`・`revoked-*`・`notice-only-principal*`・`credential-delete-*` | 束は行の前提より小さい（2 セッション、セッションごとに 1 クライアント）。停止・削除・復旧の経路は口で区別していない。系列と本人の結び付け・系列の通知の数え方は仮置き | `TASK-376`・`TASK-233` |
| `RVPG-4` | Must・検討中 | 追記なし | 本人の口で登録が失効し通知があること（厳しい側の仮置き）。認証手段の口で登録とその系列が変わらないこと | `principal-notices`・`credential-delete-all-sessions` | 復旧の経路、`RVPG-2` と同じ経路の通知の形、登録 2 つの束 | `TASK-378`（#2379） |
| `RVPG-5` | Must・検討中 | 追記なし | 触れていない。再認証の操作は本タスクに無い | なし | 再認証で通知が 0 件であること | `TASK-377`（#3074） |
| `RVPG-6` | Must・検討中 | 追記なし | 触れていない。期限切れの操作は本タスクに無い | なし | 期限切れで通知が 0 件であること | `TASK-377`（#3074） |

- 注記: 偽の実装は〔モック〕、参照実装は〔仮想〕で、`AUDB-47`・各 `RVPG` の確定にも組込み先の合格にも数えない。行のステータスは変えておらず、判定と確定への変更は人が行う（`ACPT-7`・`CG-2`）。`split` の行の外へ移る部分は、受け先の行が同じ強さで持つことを人が確かめて 04 に記録するまで今の行が有効（`D-2026-12-03-20` の (4)(c)(i)）。対応は書き手の読みで、決定ではない。
- 実行したコマンドと終了コード（事実。合否の判定ではない）: 下の「実行の結果」の 8/8 の項。
- 未決（決める人は利用者）: 名前・ケースの id（仮称）、系列と本人の結び付け、系列の通知の数え方、失効済みの認証手段への 2 回目の結果。

## 実行の結果（事実。合否の判定ではない）

- 1/8 の時点: 変更は本ファイルだけで、Rust のソースと `Cargo.toml` は変えていない。cargo の build・test・lint は対象外で未実行。2/8 以降は上の節のとおり。
- 本記録の合格を `AUDB-47` などの充足の根拠にしない。
- 8/8: `cargo test -p fandhe-auth-db-tests --locked --test principal_scope_fake` は 30 件成功・終了コード 0。`cargo test -p fandhe-auth-adapter-pg --locked --test principal_scope_pg -- --ignored principal_revocation_suite`（Docker）は 1 件成功・終了コード 0。

## 2026-12-16 の追記（#6949。準備のセッションの期限）

- 原因: 回転が持ち主のセッションの有効期限を求める条件（`AUDB-48`）が入った後も、`principal_scope_pg.rs` の準備のセッションの期限が回転の時刻より前のままで、本人 1 の系列の回転が `Rejected(Expired)` になり `lineages_are_unusable_recorded_and_notified_on_postgres` が落ちた。`#[ignore]` のため CI では見つからなかった。
- 直し方: 準備のセッションの期限を回転の時刻より後の定数にした。試験の期待は変えていない（`AUDB-6`）。
- 実測: `cargo test -p fandhe-auth-adapter-pg --locked --test principal_scope_pg -- --ignored`（Docker）は 12 件成功・終了コード 0。参照実装の合格は `AUDB-47`・`AUDB-48` の充足の根拠にしない。

## 2026-12-25 の追記（#1510。一式の件数）

- `TASK-234` 3/6 がケース `AUDB-47/credential-delete-keep-session` を足し、5/8 の表は 3 件から 4 件、8/8 の一式は 21 件から 22 件になった。上の件数は記録した時点のもので書き換えない（詳細は `task-234-passkey-delete.md` の 6 章）。
