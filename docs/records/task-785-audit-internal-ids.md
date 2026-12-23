# TASK-785 監査の記録が持つ内部 ID の所在の記録

`TASK-785`（親 Issue #5585）の記録の置き場。対象のビヘイビアは `AAUD-42`（Must・検討中）。関連は `AAUD-2`・`AAUD-4`・`AAUD-32`・`HOST-13`・`AUDB-67`。
1/4（Issue #5586）の節を埋めた。2/4（#5587）〜4/4（#5589）は後から節を足した（4/4 の節で 4 つとも済み）。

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

## 2/4 走査の仕組み（#5587）

`scripts/check-audit-ids.sh`（入口は `make audit-ids`。名前は暫定）を足した。基準の `origin/main` は `e69b7560`。
`make check`・CI への結線と結果の記録は 4/4（#5589）、違反を入れる負の試験は 3/4（#5588）で、この節では行わない。
発見的な走査で、人のレビュー（`TASK-83`）の代わりにならず、`AAUD-42` を確定にしない（`ACPT-7`）。照会・エクスポートの口は組込み先が持ち、本体は持たない。

### 規則（暫定。判定は人）

| 規則 | 内容 | 合否 |
| --- | --- | --- |
| R0 | 番兵の型・ファイル（`PrincipalId`・`AuditActor`・`AuditTarget`・`AuditStore`・db-tests の `contract/audit.rs`）が無ければ検査不能（2） | 2 |
| R1a | 境界 B の外の公開の口の fn の戻り値が T を含む | 合否 |
| R1b | 境界 B の外の pub struct の pub の欄・pub enum の中身が T を含む | 合否 |
| R1c | 名前が `View` で終わるか `Export` を含む型の定義と、その impl の公開の口の戻り値が T を含む（境界の内外を問わない） | 合否 |
| R2 | 公開の口の fn・trait の名前が監査の照会・エクスポートの形。`crates/db-tests/src/contract*` のものは X2 | R2 は合否、X2 は参考 |
| R3a〜R3d | Cursor を含む型が形を見せる・公開の口の戻り値・cursor 名の引数と欄の型が整数・タプル・T・定義が T を含む | 合否 |

- 境界 B（保存の契約の口）: core の `db_contract.rs` と `db_contract/`、db-tests の `contract.rs` と `contract/`。内部 ID は保存の契約の口を通ってよい（`AAUD-2`・`AAUD-4`）。個別の例外の許可リストは作らない。
- T: `PrincipalId`・`AuditActor`・`AuditTarget`、名前の形（`AuthEventId`・`Internal*Id`・`*InternalId`）、定義が T を含む型の閉包。
- 範囲: `core`・`secret`・`db-tests`・`client`・`plugin-oidc`・`backend` の `src/`（本番）。試験専用メンバーは規則ごとの件数だけを参考に出す。

### 今の木の結果

- `scripts/check-audit-ids.sh`: 終了コード 0。R1a〜R3d はすべて 0 件、検査不能 0。
- T は 9 名（上の基本 3 つと、閉包で入った `InvitationRedemption`・`NewAuditEntry`・`NewCredential`・`PresentedRecoveryCode`・`ReadBackAuditEntry`・`SessionOriginRevocation`）。
- X2 は 2 件（db-tests の `AuditReadBack` と `read_back_audit_entries`。試験専用で、合否に入れていない）。
- 対象の数: View・Export の型 4、Cursor の型 0。0 件の規則は「対象が無い」ことを表すだけで、満たした証明ではない。
- 手で違反を入れた確認（worktree の中で一時的に足して戻した）: 境界の外の `pub fn` が T を返す形で R1a・R1c、`AuditStore` に `list_audit_entries` で R2、`pub struct ExportCursor { pub pos: u64 }` で R3a。いずれも終了コード 1。
- 自己試験（陰性対照・規則ごとの陽性対照・番兵の欠け・括弧の不対応）は毎回先に流れ、期待を変えると終了コード 1 になることを確かめた。

### 限界

マクロが作る項目・`include!`・`#[path]`・`mod x;` で分けたファイル・where 句の中・`dyn Trait` の先で T を返す形・行頭にない `cfg(test)` の別形は見えない。
秘密値（`AAUD-32`）と他の sector の値は範囲外。BSD awk は未検証。

### 人が決めること（判定は人）

- 境界 B の線引き、T の名前の形、規則 ID とターゲット名（判定: 人）。
- `AuditReadBack`（試験専用）を合否に入れるか（判定: 人）。
- `plugin-oidc`・`backend` を本番として数えたこと（`check-crypto-primitives.sh` の分類に合わせた。判定: 人）。
- `AuditRecordView`・カーソルの型の追跡先と、`AuthEvent` に内部 ID の欄を足すとき（`TASK-752`）の扱い（判定: 人）。

## 3/4 走査の負の試験（#5588）

- 基準: `origin/main` の `5208928e`。
- 置き場: `scripts/hooks/test-hooks-19.sh`（part 19）。`make test-hooks`・CI の test-hooks ジョブで流れる。
- 方法: `scripts/check-audit-ids.sh` を使い捨ての git の木へ複製し、本物の入口を流す（`git init` と `git add` が要る）。
- ケース（期待は終了コードと規則の件数。当たらない規則は 0、`scan errors: 0`）:
  - P0 基準の木は 0。
  - N1〜N10 は違反を入れた木で、すべて 1。N1 R1a（戻り値）・N2 R1a（認証イベント ID の名前の形）・N3 R1a（境界の中の型）・N4 R1b・N5 R1c・N6 R2・N7 R3a・N8 R3c・N9 R3d・N10 R3b。
  - N1 では出力にソースの行の中身と絶対パスが出ないことも確かめる。
  - C1 番兵の欠け・C2 分類漏れ・C3 引数は、いずれも 2（検査不能。負の試験の件数に数えない）。
- 限界: 合成した最小の木での試験。実 repo の木での結果と `make check`・CI への結線は 4/4（#5589）。発見的な走査で、人のレビュー（TASK-83）の代わりにならず、`AAUD-42` を確定にしない（`ACPT-7`）。BSD awk は未検証。
- 人が決めること: 2/4 の節のとおり。新しい判定は足していない。

## 4/4 検査への結線と結果（#5589）

- 基準: `origin/main` の `dc5f9bfa`（2026-12-15 に足した節）。
- 結線: `scripts/check.sh` の末尾（db-contract の後）から `scripts/check-audit-ids.sh` を呼ぶ。外す引数・環境変数・例外の許可リストは無い。CI の `check` ジョブは `make check` を流すので CI でも流れる。`.github/workflows/` とジョブ名は変えていない（required の登録名は人が決める）。説明は `Makefile`・`scripts/help.sh`・`README.md`・`.claude/rules/makefile.md`・`.claude/rules/verification.md` を追随させた。
- 結線後の `make check` の結果（終了コード 0。出力は規則 ID・件数・相対パスだけ）:
  - T の名前 10 件。R1a・R1b・R1c・R2・R3a・R3b・R3c・R3d はすべて 0、`scan errors: 0`。
  - 参考（合否に数えない）: X2 は 2 件（`crates/db-tests/src/contract/audit.rs` の `AuditReadBack` と `read_back_audit_entries`）。
  - 検査した型: 閲覧・エクスポートの型 4、カーソルの型 0（0 は対象が無いことで、満たしていることの証明ではない）。
  - 試験専用メンバー（75 ファイル）の参考の件数はすべて 0。
- 結線が効くことの確認: 作業木で一時的に `crates/client/src/lib.rs` に `PrincipalId` を返す公開関数を足すと、`make check` は終了コード 2（make のレシピ失敗）で落ち、`R1a: 1` が出た。戻した後に `git status` で意図しない差分が無いことと、`make check` が終了コード 0 に戻ることを確かめた。
- `make test-hooks`: part 19 は passed 16・failed 0、全体は passed 2041・failed 0。
- 照会・エクスポートの口は組込み先が持ち、本体は持たない（`TASK-785` の内容）。本体に照会の口が現れれば R2 が、カーソルを外へ見せる形が現れれば R3 が検出する。`AuditReadBack` は試験専用の確認の口で、照会の契約の操作ではない（X2 の参考）。
- 限界: 発見的な走査で人のレビュー（`TASK-83`）の代わりにならず、`AAUD-42` を確定にしない（`ACPT-7`・`CG-2`）。BSD awk・macOS での `make check` は未検証（CI の `check` ジョブは ubuntu のみ）。PR の head が走査や `check.sh` を書き換えて検査を外しうる点は、既存の走査と同じ構造の限界。head の CI の結果は PR で確かめる（未検証）。
- 人が決めること: 載せ先（check か lint か）・ターゲット名・規則 ID・境界 B・T の判定、`AuditReadBack` を合否に入れるか、`AuthEvent` に内部 ID の欄を足すとき（`TASK-752`）の扱い。

2026-12-15 の追記（上の表 B は記録した時点の文で、書き換えない）: `TASK-478` で内部の認証イベント ID の型（`AuditAuthnEventId`）ができ、4/4（#1365）で走査の T に固定の名前で足した。詳細は `task-478-dual-auth-event.md` の 4/4 の節。

2026-12-22 の追記（上の文は記録した時点のもので、書き換えない）: `TASK-499` の 3/6（#576）で、内部 ID を運ぶ保存の側の口が増えた。
`NewAuditEntry::canonical_bytes()`・`AuditRecordFields::canonical_bytes()` と `AuditCanonicalBytes::as_bytes()`（監査の写しの保存先へ渡す正規のバイト列。置き場は境界 B の `db_contract`）。
`make audit-ids` は型名で見るため、バイト列の中の内部 ID は検出しない。この口の扱いは人のレビュー（`TASK-83`）の対象で、判定は（人）のまま。
