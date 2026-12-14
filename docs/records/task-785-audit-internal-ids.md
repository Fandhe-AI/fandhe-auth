# TASK-785 監査の記録が持つ内部 ID の所在の記録

`TASK-785`（親 Issue #5585）の記録の置き場。対象のビヘイビアは `AAUD-42`（Must・検討中）。関連は `AAUD-2`・`AAUD-4`・`AAUD-32`・`HOST-13`・`AUDB-67`。
1/4（Issue #5586）の節を埋めた。2/4（#5587）〜4/4（#5589）は後から節を足す。

この文書は洗い出しの整理であり、判定・値の決定・「確定」への変更は人が行う（`ACPT-7`）。
`AAUD-42` のステータスは検討中のままで、規則 1 の確認の記録でもない。型の名前（`AuditRecordView` など）は仮称。
spec の本文・組込み先の名前・ID・値は写さず、ID で引く。

- 基準: `origin/main` は `9962ade4`、`docs/spec` の pin は `9d9f12c`（Plan 時点の値。この worktree では submodule を取得していない）。
- 道具: cargo 1.100.0、rustc 1.100.0。

## 1/4 内部 ID の所在（#5586）

### 1. 内部の本人 ID（表 A）

型は `fandhe_auth_core::db_contract::PrincipalId`（`crates/core/src/db_contract/principal.rs`）。
不透明なバイト列で、空からは作れず、`Debug` は値を出さない。公開の `new`・`as_bytes` を持つ。

| crate / module | 公開の項目 | 向き | 区分（〔提案〕） | 判定 |
| --- | --- | --- | --- | --- |
| core `db_contract/audit.rs` | `AuditActor::Principal`・`AuditTarget::Principal`（どちらも `non_exhaustive`） | 組込み先へ渡す入力 | 保存の契約の口 | （人） |
| core `db_contract/audit.rs` | `NewAuditEntry::with_actor`・`with_target` | 組込み先へ渡す入力 | 保存の契約の口 | （人） |
| core `db_contract/audit.rs` | `NewAuditEntry::actor()`・`target()` | 組込み先が読む戻り値 | 保存の契約の口 | （人） |
| core `db_contract/audit.rs` | `AuditStore::append_audit_entry`（追記だけ。照会の操作は無い） | 組込み先へ渡す入力 | 保存の契約の口 | （人） |
| core `db_contract/credential.rs` | `NewCredential::principal()` | 組込み先が読む戻り値 | 保存の契約の口 | （人） |
| core `db_contract/invitation.rs` | `InvitationRedemption::principal()` | 組込み先が読む戻り値 | 保存の契約の口 | （人） |
| core `db_contract/recovery_code.rs` | `PresentedRecoveryCode::principal()` | 組込み先が読む戻り値 | 保存の契約の口 | （人） |
| core `db_contract/session_origin.rs` | `SessionOriginRevocation::principal()`（`Option`） | 組込み先が読む戻り値 | 保存の契約の口 | （人） |
| core `db_contract/principal.rs` | `PrincipalId::as_bytes` | 戻り値 | 保存の契約の口 | （人） |
| db-tests `contract/audit.rs` | `ReadBackAuditEntry::actor()`・`target()`、`AuditReadBack::read_back_audit_entries` | 試験の確認専用 | 試験の確認専用（照会の契約の操作ではない） | （人） |

補足: `host_authorizer/decide.rs` の `actor()` は別の型（`ActorId`）で、本人 ID ではない。数えた範囲では表 A に入れていない。

### 2. 内部の認証イベント ID（表 B）

0 件。型は本体に無い。`AuthEvent`（`crates/core/src/auth_event_sink.rs`）の列挙子は欄が空で、
本人の内部 ID の欄を足す予定が `TODO(TASK-752)` として 3 か所にある（外部ログインの成功・連結の拒否・解除の拒否）。
`IDLK-7` と `HOST-13` の項目の差は、その TODO のとおり人に伺う点。

### 3. 外へ出す形とカーソル（表 C）

0 件。`AuditRecordView` に当たる型も、監査の照会・エクスポートの口も、カーソルの型も本体に無い。
`TASK-785` に型を作る記載は無く、追跡先は未定（人に伺う）。`AAUD-22`・`AAUD-25`・`AAUD-42` は `library-boundary-map.md` で `TASK-785` を挙げる。

### 4. 公開 API の候補（2/4 の走査の対象の候補）

1. 戻り値: 表 A の取り出しの口（`principal()`・`actor()`・`target()`・`as_bytes`）。
2. 照会の口: 本体には 0 件。`AuditReadBack` は試験専用で、走査に入れるかは人が決める。
3. カーソル: 0 件。`AuditRecordView`・カーソルが足されたときの対象。
4. `AuthEvent` に本人の内部 ID の欄を足す予定（`TASK-752` ほか）は、sink を外へ出す経路と読むかの判断が要る。

対象 crate: `scripts/check-api-diff.sh` の `TARGET_PKGS`（core・secret・db-tests・client）。
`plugin-oidc` は含まれず、扱いは未定（本体の数え方では 0 件）。adapter-pg・rp-stub は本体の外の参考で、
`adapter-pg` に `PrincipalId` 等の言及が `audit.rs` 13・`recovery_code.rs` 2、`rp-stub` の `feed.rs` に cursor の言及が 13（stub の変更フィード用で対象外）。

### 5. 数え方

base の木で、対象は core・secret・db-tests・client・plugin-oidc の `src`。

| 観点 | パターン | 結果 |
| --- | --- | --- |
| (a) 本人 ID の型と運ぶ口 | `PrincipalId｜AuditActor｜AuditTarget` | core 7 ファイル（計 42 行）、db-tests 4 ファイル（計 31 行）。ほかの crate は 0 |
| (b) 取り出し | `fn (principal｜actor｜target)(` | 表 A のとおり。ほかに無関係の 3 件（`ActorId`・`ReturnTo`・状態遷移）と試験の補助関数 4 件 |
| (c) 認証イベント ID | `auth_?event_?id｜AuthEventId｜認証イベント ID｜evt` | 0 件 |
| (d) 外へ出す形・カーソル | `AuditRecordView｜Cursor｜カーソル` | 0 件 |
| (e) 照会の口 | `fn (read｜list｜query｜export｜find｜get)…audit` | `read_back_audit_entries` の 1 件（試験専用） |
| (f) 公開 API の道具での一覧 | `cargo public-api` | 未検証（道具が無い。2/4 で扱う） |

行数は `git grep -n` の行の数で、`#[cfg(test)]` の中の行を含みうる。ファイル別の数は再実行で照合できる。

### 6. 限界と人が決めること

- 発見的な grep で、人のレビュー（`TASK-83`）の代わりにならない。型がある・無いことは外へ出ないことの証明ではなく、`AAUD-42` を満たしたことも意味しない。
- 人が決める点: 区分の確定、`AuditReadBack`・`plugin-oidc`・adapter-pg を走査に含めるか、
  `AuditRecordView`・カーソルの型の追跡先、`AuthEvent` の将来の欄を外へ出す経路と読むか。
