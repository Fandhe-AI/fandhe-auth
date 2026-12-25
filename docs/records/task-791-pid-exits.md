# TASK-791 公開 API の戻り値・ログ・誤りに内部の本人 ID が出ないことの走査の記録

`TASK-791`（親 Issue #5335）の記録の置き場。対象のビヘイビアは `CLM-42`（Must・検討中）。関連は `CLM-5`・`AAUD-42`。
1/4（Issue #5336）の節を書いた。2/4（#5337。ログ・イベント・誤り）〜4/4（#5339。`make check` への結線と結果）は後から節を足す。

この文書は作業の記録で、判定・値の決定・「確定」への変更は人が行う（`ACPT-7`）。`CLM-42` は検討中のままで、規則 1 の確認の記録でもない。
spec の本文は写さず ID で引く。

## 1/4 戻り値の走査（#5336）

- 基準: `origin/main` は `d2fa54fd`、`docs/spec` の pin は `09d2bfa4`（gitlink の値。この worktree では submodule を取得していない）。
- 仕組み: `scripts/check-principal-exits.sh`（`make pid-exits`。名前は暫定）。規則・範囲・境界・限界は `docs/rules/makefile/pid-exits-contract.md`。

### 結果（直接実行。終了コード 0）

| 項目 | 件数 |
| --- | --- |
| 本番の範囲のファイル | 302 |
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

### 人が決めること

- 境界の線引き。境界の中には `PrincipalId` を返す口がある（X1）。「保存の契約の口は不透明な型の受け渡しなので数えない」は `TASK-785` の整理に合わせた Claude の読みで、決定ではない。`CLM-42` の期待との照らし合わせは人が行う。
- P・M の起点、規則 ID、`pid-exits` の名前、member の分類（`plugin-oidc`・`backend`・`db-tests` を本番に数えること）、`audit-ids` との重なりを残すか。
- X1・X2 を合否に入れるか。

### 後の段への引き継ぎ

- #5337: ログ・イベント・誤りの規則を同じスクリプトに足す。項目の抽出（`parse_file`）と判定（`judge_rules`）は分けてある。
- #5338: `scripts/hooks/test-hooks-N.sh` の負の試験。
- #5339: `scripts/check.sh` への結線と結果の記録。
- `TASK-708` が `sub`・`sid` を発行の経路へ結線するとき、S1 や `pairwise_id_exit_scan.rs` の表に当たりうる。緩めず、その PR で人が見る。
