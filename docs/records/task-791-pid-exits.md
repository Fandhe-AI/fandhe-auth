# TASK-791 公開 API の戻り値・ログ・誤りに内部の本人 ID が出ないことの走査の記録

`TASK-791`（親 Issue #5335）の記録の置き場。対象のビヘイビアは `CLM-42`（Must・検討中）。関連は `CLM-5`・`AAUD-42`。
1/4（Issue #5336）・2/4（#5337。ログ・イベント・誤り）・3/4（#5338。負の試験）の節を書いた。4/4（#5339。`make check` への結線と結果）は後から節を足す。

この文書は作業の記録で、判定・値の決定・「確定」への変更は人が行う（`ACPT-7`）。`CLM-42` は検討中のままで、規則 1 の確認の記録でもない。
spec の本文は写さず ID で引く。

## 1/4 戻り値の走査（#5336）

- 基準: 件数は `origin/main`（`5eb8d72d`）を取り込み、下の「レビューの指摘の直し」を入れた後の値。`docs/spec` の pin は `282746f2`（gitlink の値。この worktree では submodule を取得していない）。
- 仕組み: `scripts/check-principal-exits.sh`（`make pid-exits`。名前は暫定）。規則・範囲・境界・限界は `docs/rules/makefile/pid-exits-contract.md`。

### 結果（直接実行。終了コード 0）

| 項目 | 件数 |
| --- | --- |
| 本番の範囲のファイル | 303 |
| P1・P2・P3・S1 | 0・0・0・0 |
| 検査不能 | 0 |
| X1（境界の中で `PrincipalId` を直接返す公開の口・欄・列挙子） | 32（getter・契約の操作 28、`PrincipalId::new` 1、欄・列挙子 3） |
| X2（境界の外の公開 trait が P を引数に受ける） | 0 |
| X3（試験専用メンバー） | P1=70・P2=1・S1=16・読めない 0 |

- M（4）: `ObtainedSid`・`ObtainedSub`・`PairwiseSid`・`PairwiseSub`。
- P（58）: `AdminRevokeRequest` `ApiKeyPrincipal` `ApiKeyRecord` `ApiKeyRevocation` `AuditActor` `AuditEvent` `AuditRecordFields` `AuditTarget` `AuditedBusiness` `AuthenticatedSession` `Change` `CheckedFinishState` `CompletedLogin` `ContactRegistration` `CredentialRevocation` `CurrentScope` `DecodedState` `ExternalIdentityLink` `ExternalIdentityUnlink` `FinishExpectation` `FirstPasskeyGrantRedemption` `GrantedScope` `Ids` `InvitationRedemption` `NewApiKey` `NewAuditEntry` `NewCredential` `NewFirstPasskeyGrant` `NewIssuance` `NotEnrolledPrincipal` `NoticeFixture` `Old` `PairwiseKey` `PairwiseSubKey` `Parts` `PresentedRecoveryCode` `PrincipalClientIssuance` `PrincipalId` `PrincipalRevocation` `PrincipalScopeFixture` `PrincipalSessionsRevocation` `ReadBackAuditEntry` `RecoveryCodeReissue` `RecoveryCodeRevocation` `RecoveryCompletion` `RecoverySeedPlan` `RecoveryStart` `RegistrationAttempt` `ReinvFuture` `Rewrite` `RoleAssignment` `SessionHolder` `SessionOriginRevocation` `SessionRecord` `StateBinding` `StoredIdentityLink` `Subject` `Who`

### 検出力の確認（一時的に足して戻した）

- `crates/core/src/return_to.rs` に `PrincipalId` を返す `pub fn` を足すと P1 が 1 件で終了コード 1。
- `crates/core/src/db_contract/principal.rs` に `PrincipalId` の `Display` の実装を足すと P3 が 1 件で終了コード 1。
- 戻した後は終了コード 0。引数を付けた実行は終了コード 2。

### レビューの指摘の直し

- 総称引数の既定値（`struct`・`enum`・`union`・`trait`・`type`）を P・M の閉包に含めた。直す前は、合成した入力の `pub struct W<T = PrincipalId>` と `pub fn f() -> W` が当たらなかった。
- `PrincipalId` の固有の impl の `pub` の `const`・`static` を P3 にした。固有の impl の `static` は文字の形としての陽性対照で、rustc が受け付ける形ではないと Claude は理解している（コンパイルは未検証。ほかの合成の入力もコンパイルしていない）。
- P3 の欄の判定は変えず、契約の文を実装（`pub(crate)` などの欄も当たる）に揃えた。
- 自己試験に陽性対照と陰性対照を足した。残る見えない形は契約の「限界」に足した。検査不能の 4 件（`lib-path`・`binary-target`・`not-a-workspace-member`・`outside-members`）も足し、対応する検査を 1 つずつ無効にすると自己試験が失敗することを確かめて戻した。
- 直す前の版（`01b4c04d`）と比べた。直す前の自己試験の入力 61 件、直した後の自己試験の入力 80 件、語の組み合わせの入力 20,160 件を両方の版に流し、「前は非 0 で今は 0」は各 0 件。「前は 0 で今は非 0」は順に 0・9・332 件で、ほかの終了コードの変化は 0 件。
- 契約の「限界」に足した見えない形（モジュール直下の公開の `fn` と `const`、既定値だけの `struct`、公開の trait の既定値の総称引数を返す形、既定値つきの別名への `impl`）の 5 件は、合成した入力で終了コード 0 になることを流して確かめた。
- 境界の中には、本人 ID のバイト列を含む値を返す既存の口（`crates/core/src/db_contract/audit_copy.rs` の `AuditCanonicalBytes::as_bytes`）がある。X1 は型の名前で数えるので入らない（`TASK-785` の記録）。
- 本番の件数は、ファイル数が 302 から 303 に変わり、P 型 58・M 型 4・X1〜X3 と違反 0 件は変わらなかった。

### 人が決めること

- 境界の線引き。境界の中には `PrincipalId` を返す口がある（X1）。「保存の契約の口は不透明な型の受け渡しなので数えない」は `TASK-785` の整理に合わせた Claude の読みで、決定ではない。`CLM-42` の期待との照らし合わせは人が行う。
- P・M の起点、規則 ID、`pid-exits` の名前、member の分類（`plugin-oidc`・`backend`・`db-tests` を本番に数えること）、`audit-ids` との重なりを残すか。
- X1・X2 を合否に入れるか。
- P3 を P の型全体へ広げるか（#5337 と合わせて伺う）。
- 固有の impl の外で中身を取り出す公開の `fn`・`const`（境界の中）を P3 に入れるか。
- 厳しい側に数えている形（総称引数の既定値を持つ trait の名前を P に入れる、既定値を使わない指定も P に数える、固有の `pub` の `const`・`static` は名前の許可を置かず全て P3）を残すか。

### 後の段への引き継ぎ

- #5337: ログ・イベント・誤りの規則を同じスクリプトに足す。項目の抽出（`parse_file`）と判定（`judge_rules`）は分けてある。
- #5338: `scripts/hooks/test-hooks-N.sh` の負の試験。
- #5339: `scripts/check.sh` への結線と結果の記録。
- `TASK-708` が `sub`・`sid` を発行の経路へ結線するとき、S1 や `pairwise_id_exit_scan.rs` の表に当たりうる。緩めず、その PR で人が見る。

## 2/4 ログ・イベント・エラーの走査（#5337）

- 基準: `origin/main`（`3bd5f72a`）。`docs/spec` の pin は `282746f2`（gitlink の値。この worktree では submodule を取得していない）。
- 仕組み: 1/4 と同じ `make pid-exits` に L1・D1・V1・E1（合否）と X4・X5（参考）を足し、番兵に `AuthEvent`・`AuthEventSink` を足した。spec の仮称 `SubjectMapStore` は、コードでは `PairwiseIdStore`（`crates/core/src/db_contract/pairwise_id.rs`）で、保存する値の型は `PairwiseSub`・`PairwiseSid`・`ObtainedSub`・`ObtainedSid`。

### 結果（直接実行。終了コード 0）

| 項目 | 件数 |
| --- | --- |
| 本番の範囲のファイル | 303 |
| P1・P2・P3・S1・L1・D1・V1・E1 | 全て 0 |
| 検査不能 | 0 |
| X4・X5 | 0・0 |

- P の 58 型・M の 4 型の一覧と X1〜X3 は、変更前の出力と一致した。値を返すメソッドは `principal`・`into_principal`・`owner`・`sub`・`sid`・`into_sub`・`into_sid`。
- 本番のログ系マクロは 0 件で、L1 は対象が無いまま通っている。本番メンバーの `src/` を別に grep した当たりは、試験のファイルと `cfg(test)` 側の文字列だけだった。

### 検出力と変異の確認（一時的に足して戻した）

- 本人 ID と保存値の両方で、L1（引数の直接の出力・`let` 経由）、V1（`AuthEvent` の欄）、E1（`Result` の E・`impl Error for`）が終了コード 1。D1 は `PairwiseSub` の `Display` の実装と、`PairwiseSid` の `Debug` が `self.0` を書く形で終了コード 1。戻すと 0。引数を付けると 2。
- L1・D1・V1・E1 の判定、番兵 2 つ、`let` の追跡、マクロの別名、`Debug` の本体の判定を 1 つずつ無効にすると、自己試験が失敗した。
- 契約の「限界」に足した見えない形は、合成した入力で違反 0 件になることを流して確かめた（自作のマクロなど）。コンパイルはしていない。
- セキュリティの確認は、実装した Claude の OWASP の観点の見直しだけで、`security-auditor` の監査は流していない（この実行では別の agent を起動できない）。

### レビューの指摘の直し

- 値を返すメソッドの判定は、戻り値の型のパスの区切りと `mut` を除いて見る。直す前は `-> &crate::db_contract::PrincipalId`・`-> &mut PrincipalId` の呼び出しを出すログが当たらなかった。
- 引数の型の `Self` を impl の型に読み替えた（`o: &Self`・`self: &Self`）。
- D1 の手書きの実装と `Debug` の本体の判定を `ObtainedSub`・`ObtainedSid` に広げた。今の型が持つ `Debug` の derive は当たらない（陰性対照）。
- 直した 4 点（上の 3 項。D1 は実装と `Debug` の 2 点）の陽性対照は、直す前の判定では自己試験が失敗し、直した後に 1 つずつ戻しても失敗することを確かめた。
- 直した後の直接実行は終了コード 0、本番の範囲は 303 ファイルで違反 0 件・検査不能 0 件。値を返すメソッドの一覧と X1〜X5 の件数は上の表と同じ。
- L1 の書式の取り込みは、名前と `}`・`:` の間に空白がある形（`{p }`・`{p :?}`・escape で書いた `{p\t}`）を見逃していた。この形は rustc 1.100.0（edition 2024）がコンパイルし、値を出力する。判定を直し、陽性対照は直す前の判定で自己試験が失敗することを確かめた。`crates/core/src/lib.rs` に一時的に足すと 3 形とも L1 で終了コード 1（戻した）。直した後の直接実行の出力は直す前と一致した。
- 構造体パターンの改名束縛（`let W { p: id } = w`・`fn f(W { p: id }: &W)`）は、パターンの中の `:` を型注記と取り違え、`id` が束縛にならなかった。括弧の外の `:` を探すように直した。陽性対照 4 件（`let`・引数 × 本人 ID・保存値）は、直す前の判定で自己試験が失敗した。
- `#[tracing::instrument]` は検出を足さず、契約の「限界」に書いた。合成した入力で違反 0 件になることを流して確かめた。保存値を包むほかの型の書式の実装と、trait の既定の実装の中の `Self` も同じ。

### 残り

- 本人 ID を包む型への `Display`・`Serialize` の実装など（`serialize_with`・`[u8]` への `Deref` を含む）の検出は、この段では足していない。#5337 の 2026-12-25 の追記により #7845 で足す。自己試験の `wrapper-display` は今は当たらないことを固定しており、#7845 で期待を変える。

### 人が決めること

- `#[instrument]` の検出と、保存値を包むほかの型の D1 の検出を足すか。足す場合の追跡先は未定（#7845 は本人 ID を包む型の範囲）。
- ログ・イベント・エラーに境界の例外を当てない読み、L1・D1・V1・E1 の規則 ID と名前、X4・X5 を合否に入れるか、送出の口を名前の末尾（`Sink`・`NoticePort`）で決めること。
- `AuthEvent` の欄の `TODO`（`TASK-752`・#7175）には本人の内部 ID を足す予定が書かれており、足すと V1（公開の欄なので P2 も）が失敗する。`HOST-13`・`IDLK-7` と `CLM-42` の読み合わせは人が行い、規則は緩めない。

### 後の段への引き継ぎ

- #5338: `scripts/hooks/test-hooks-N.sh` の負の試験。入力の候補は上の検出力の確認の形。
- #5339: `scripts/check.sh` への結線。

## 3/4 走査の負の試験（#5338）

- 基準: `origin/main`（`b0a29bee`）。
- 仕組み: `scripts/hooks/test-hooks-39.sh`（`make test-hooks`）。使い捨ての git の木で `check-principal-exits.sh` を入口から流す。
- 件数: 25 件。違反の負の試験 11 件（P1・P2・P3・S1・L1・D1・V1・E1、別の本番メンバー、境界の中のログ）、N1 の出力の内容 1 件、陰性対照 4 件、検査不能 6 件、X1 の出力の内容 1 件、member の分類の一致 2 件。全て通った。
- 1/4 からの引き継ぎの 2 点を直した。
  - 走査中の想定外の例外は、終了コード 1 でなく 2 にした（例: ルートの `Cargo.toml` の `workspace` が表でない形）。直す前のスクリプトでは、この例外の 2 件の試験だけが失敗した。
  - 自己試験の検査不能の表に `bin-target`（`[[bin]]`）を足した。この検査を無効にした複製では自己試験が失敗した。

### 検出力の確認（一時の複製を 1 つずつ壊した）

| 壊す所 | 失敗した件数 |
| --- | --- |
| 例外を受ける `try` を外す | 2 |
| 終了コードの式で違反を無視する | 11 |
| 終了コードの式で検査不能を無視する | 4 |
| 違反の行の表示を消す | 12 |
| シンボリックリンクの検査を外す | 1 |
| 読めないファイルの記録を外す | 1 |
| bash の最後の `exit "${rc}"` を `exit 0` にする | 16 |

- `make pid-exits` の出力は変更の前後で一致した（終了コード 0）。
- セキュリティの確認は、実装した Claude の OWASP の観点の見直しだけで、`security-auditor` の監査は流していない（この実行では別の agent を起動できない）。
- macOS（bash 3.2）では流していない（未検証）。

### 残り

- 本人 ID を包む型の書式・直列化の検出は #7845。
- `make check` への結線とその試験は #5339。
- `CLM-42` は検討中のまま。この試験は発見的な走査の回帰で、人のレビュー（`TASK-83`）の代わりにならない。
