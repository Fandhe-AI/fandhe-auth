//! 認証 DB の永続化の契約 trait を、領域ごとに置く場所の骨組み（TASK-584 1/8）。
//!
//! 置き場は core の module とする案（2026-12-01 に利用者から委任を受けた主エージェントの案。決定ではなく、spec に記録なし）。
//! DPOL-38 は core に置く案を〔提案〕として許す（検討中）。module 名（仮称 `db_contract`）は人の確認待ち。
//! 独立 crate `fandhe-auth-db-contract` への切り出しは、人が LIB-15 の基準で判定して記録するまで行わない（DPOL-38）。
//!
//! 呼び出し元は組込み先の DB 実装と契約テスト（`fandhe-auth-db-tests`）。
//! DB ごとの実装・migration は組込み先の担当で、ここには置かない（LIB-1・LIB-14）。
//!
//! 後続の段で守る規則（本文は spec を正とし、ここでは ID で引く）:
//! - 全領域を受ける汎用 CRUD の trait は 0 個（AUDB-1。`scripts/check-db-contract.sh` の G1〜G3 が見る）。
//! - 書き込みの操作の名前は領域の意味を持つ動詞＋対象にする（例: 登録・消費・回転・失効。名前は仮称）。
//!   汎用の動詞だけの名前・汎用の動詞＋汎用の名詞の名前・表や列を引数で選ぶ形は使わない（AUDB-1）。
//! - 書き込みの操作 1 つは、1 文の条件付き更新か 1 つのトランザクションで完結する（AUDB-2）。
//!   「読んでから書く」の 2 呼び出しに割らず、トランザクション・接続・ロックの開始と終了を操作として外に出さない（AUDB-3・DPOL-37）。
//!   一度だけの性質は DB の条件で守り（AUDB-15）、期限は引数で受けた時刻で判定する（AUDB-16）。領域ごとの単位は各 trait の doc を見る。
//! - `HOST-11` が挙げる状態を変える操作は [`Recorded`] を引数に取り、状態と記録を同じ単位で書く。
//!   契約の外の記録（`AuthEventSink`）で代えない。
//! - 具体的な問い合わせ文・ロック・DB の誤りコード・DB の具象型を、引数・戻り値・誤り型に出さない
//!   （AUDB-3・AUDB-5・DPOL-37・LIB-3）。
//! - 契約の誤りの 3 分類は [`StoreError`]、拒否の種類は [`Rejection`]（AUDB-5・AUDB-30。TASK-586 1/6・2/6）。
//! - DB ドライバ・非同期ランタイムに依存しない（DPOL-1・LIB-2）。時刻は引数で受ける（AUDB-16・DPOL-3）。
//!
//! 運用・検査用の口は、組込み先が本番の依存から外せる別の crate か feature に置く（DPOL-38）。読み取り専用で書き込みを持たない（AUDB-1）。
//! 領域の trait はその口を上位 trait に求めない。混ざらないことは `tests/db_contract_write_ops.rs` の R3 が見る。
//!
//! [`AuditCopyReconciler`] は監査の写しの照合を差し込む受け口（AAUD-29）で、領域の trait でも運用の口（`Ops`）でもなく、
//! 領域の trait の数に入れない（この区分は人の確認待ち）。
//!
//! [`IssuanceRecordTransfer`] は発行の記録の後送りの受け口（AAUD-11）で、同じ区分である。
//!
//! 置かないもの: 運用・検査用の口（置き場は組込み先。DPOL-38）、メモリの代替アダプター（LIB-6）、契約テスト本体。
//! Plugin の登録簿を引く口（[`crate::external_login`]）は AUDB の契約ではないので、ここへ移さない。領域ごとの trait（14 個。TASK-758 1/6 で `IDLK-21`・`AUDB-79` の `EnrollmentStore` を 19 個目〔TASK-796 2/6 で許可の発行・消費・読み取りの操作を既定の実装つきで足した〕、TASK-751 4/8 で `IDLK-2`・`AUDB-74` の `IdentityLinkStore` を 18 個目として足した。TASK-707 1/8 で `AUDB-72` の `PairwiseIdStore` を 20 個目として足した。以下は 17 個目までの経緯。TASK-800 2/6 で `AUDB-83` の `ExternalStore` を 15 個目、TASK-609 3/8 で `OPRV-17`・`OPRV-24` の `PendingAuthzStore` を 16 個目、TASK-621 2/6 で復旧の開始と完了の `RecoveryFlowStore` を 17 個目として足した）を置いた。操作は後続の段で足す（credential の登録は TASK-587 1/4、passkey 管理の追加操作は TASK-606 1/6、WebAuthn の state は TASK-588 1/4、認可コードの発行と交換は TASK-589 1/8、復旧コードの消費は TASK-590 1/4、デバイスコードの遷移は TASK-591 2/4、招待の消費は TASK-592 1/4、再招待の消費と連絡先・role の保存は TASK-610 2/8、登録の冪等の記録は TASK-610 4/8、認証セッションの延長と失効は TASK-598 1/4（接続 ID による失効は TASK-795 3/6）、再認証の時刻とセッションのスコープは TASK-610 3/8、outbox の貸出と完了は TASK-599 1/8、失効と通知の記録は TASK-602 1/6、本人の全セッションの失効と一覧は TASK-608 2/8、署名鍵の登録と切替は TASK-600 1/6、冪等な発行は TASK-604 1/6、refresh の回転は TASK-594 1/6、監査の追記は TASK-611 1/4 で足した。`IdentityLinkStore` の一覧の要約は TASK-757 1/6。招待の発行は TASK-245 1/8）。
//! 墓標の台帳の `TombstoneLedger`（保存先は業務の DB の外）と `LedgerApplicationStore`（業務の DB の側）を足して 22 個（`AUDB-68`）。本人の状態の `PrincipalStateStore`（`LIFE-49`）を足して 23 個。
//! 復元の世代の `GenerationStore`（保存先は業務の DB の外）と `AppliedGenerationStore`（業務の DB の側）を足して 25 個（`ORST-1`）。
//! 認証セッションの行の型（`SessionRecord`。TASK-213 1/8）は型で、作成・保存の操作（`SessionStore::insert_session`。TASK-213 3/8）は既存の trait に足したので、領域の trait の数は変わらない。
//! 将来の非同期の操作は既存の port と同じ `fn …(…) -> impl Future<Output = …> + Send` の形で足す想定（申し送り。形の決定ではない）。
//!
//! 25 の trait を crate の外から名指しでき、`Send + Sync` の型が実装できる（AUDB-1）。
//!
//! ```
//! use fandhe_auth_core::db_contract::*;
//! struct Unit;
//! impl PrincipalStore for Unit {
//!     fn register_principal_contact(&self, _: Recorded<ContactRegistration>) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn assign_principal_role(&self, _: Recorded<RoleAssignment>) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//! }
//! impl CredentialStore for Unit {
//!     fn register_credential(&self, _: &NewCredential) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn register_additional_credential(&self, _: &CredentialAddition) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn list_credentials(&self, _: &PrincipalId) -> impl std::future::Future<Output = Result<Vec<StoredCredential>, StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn update_sign_count(&self, _: &PrincipalId, _: &CredentialId, _: u32) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn find_principal_by_handle(&self, _: &PrincipalHandle) -> impl std::future::Future<Output = Result<Option<PrincipalId>, StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn rename_credential(&self, _: &PrincipalId, _: &CredentialId, _: &CredentialName) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//! }
//! impl WebauthnStateStore for Unit {
//!     fn issue_webauthn_state(&self, _: &WebauthnState) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn consume_webauthn_state(&self, _: &WebauthnStateId, _: i64) -> impl std::future::Future<Output = Result<Option<WebauthnState>, StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//! }
//! impl AuthCodeStore for Unit {
//!     fn issue_auth_code(&self, _: &NewAuthCode) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn exchange_auth_code(&self, _: &AuthCodeValue, _: &AuthCodeBinding, _: i64, _: Recorded<&IssuedTokenSet>) -> impl std::future::Future<Output = Result<AuthCodeGrant, StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//! }
//! impl TokenStore for Unit {
//!     fn rotate_refresh(&self, _: Recorded<RefreshRotation>) -> impl std::future::Future<Output = Result<RefreshRotationOutcome, StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn revoke_refresh_lineage(&self, _: Recorded<RefreshLineageRevocation>) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//! }
//! impl SessionStore for Unit {
//!     fn insert_session(&self, _: Recorded<SessionRecord>) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn authenticate_session(&self, _: &PresentedSession, _: i64) -> impl std::future::Future<Output = Result<Option<AuthenticatedSession>, StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn touch_session(&self, _: &SessionId, _: i64, _: fandhe_auth_core::db_contract::SessionTouchInterval) -> impl std::future::Future<Output = Result<fandhe_auth_core::db_contract::SessionTouchOutcome, StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn revoke_session(&self, _: Recorded<SessionRevocation>) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn revoke_sessions_by_connection(&self, _: Recorded<SessionOriginRevocation>) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn record_session_reauthentication(&self, _: Recorded<SessionReauthentication>) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn session_authentication(&self, _: &SessionId, _: i64) -> impl std::future::Future<Output = Result<Option<SessionAuthentication>, StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn assign_session_scope(&self, _: Recorded<SessionScopeAssignment>) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn list_principal_sessions(&self, _: &PrincipalId, _: Option<&SessionId>, _: i64) -> impl std::future::Future<Output = Result<Vec<PrincipalSessionSummary>, StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//! }
//! impl DeviceRequestStore for Unit {
//!     fn start_device_request(&self, _: &NewDeviceRequest) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn insert_unique_user_code(&self, _: &NewDeviceRequest, _: &fandhe_auth_core::db_contract::UserCodeHmac, _: i64) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn approve_device_request(&self, _: &DeviceRequestId, _: i64) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn deny_device_request(&self, _: &DeviceRequestId, _: i64) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn exchange_device_request(&self, _: &DeviceRequestId, _: i64) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn device_request_state(&self, _: &DeviceRequestId, _: i64) -> impl std::future::Future<Output = Result<Option<DeviceRequestState>, StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//! }
//! impl InvitationStore for Unit {
//!     fn redeem_invitation(&self, _: Recorded<InvitationRedemption>, _: i64) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn redeem_reinvitation(&self, _: Recorded<ReinvitationRedemption>, _: i64) -> impl std::future::Future<Output = Result<PrincipalId, StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn record_registration_attempt(&self, _: Recorded<RegistrationAttempt>) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn match_registration_attempt(&self, _: &RegistrationReplay) -> impl std::future::Future<Output = Result<Option<PrincipalId>, StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn find_invitation(&self, _: &PresentedInvitation) -> impl std::future::Future<Output = Result<fandhe_auth_core::invitation::InviteRecord, StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//! }
//! impl RecoveryCodeStore for Unit {
//!     fn consume_recovery_code(&self, _: &PresentedRecoveryCode) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn find_recovery_code_owner(&self, _: &RecoveryCodeId, _: &fandhe_auth_secret::SecretString) -> impl std::future::Future<Output = Result<Option<PrincipalId>, StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn revoke_unused_recovery_codes(&self, _: Recorded<RecoveryCodeRevocation>) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn reissue_recovery_codes(&self, _: Recorded<RecoveryCodeReissue>) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//! }
//! impl SigningKeyStore for Unit {
//!     fn register_signing_key(&self, _: &NewSigningKey) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn switch_active_signing_key(&self, _: &NewSigningKey, _: i64) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn active_signing_keys(&self, _: fandhe_auth_core::signing_alg::SigningAlg) -> impl std::future::Future<Output = Result<Vec<SigningKeyId>, StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//! }
//! impl AuditStore for Unit {
//!     fn append_audit_entry(&self, _: &NewAuditEntry) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//! }
//! impl RevocationStore for Unit {
//!     fn lease_outbox_notice(&self, _: &OutboxSenderId, _: i64, _: std::num::NonZeroU32) -> impl std::future::Future<Output = Result<Option<LeasedOutboxNotice>, StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn complete_outbox_notice(&self, _: &OutboxEntryId, _: i64) -> impl std::future::Future<Output = Result<bool, StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn revoke_session_with_notice(&self, _: Recorded<SessionRevocation>) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn revoke_principal_with_notice(&self, _: Recorded<PrincipalRevocation>) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn revoke_principal_sessions_with_notice(&self, _: Recorded<PrincipalSessionsRevocation>) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn revoke_credential_with_notice(&self, _: Recorded<CredentialRevocation>) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn revoke_agent_registration_with_notice(&self, _: Recorded<AgentRegistrationRevocation>) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//! }
//! impl RateLimitStore for Unit {}
//! impl ExternalStore for Unit {
//!     fn put_connection_registration(&self, _: &ExternalRegistration) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn list_connection_registrations(&self) -> impl std::future::Future<Output = Result<Vec<ExternalRegistration>, StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//! }
//! impl IssuanceStore for Unit {
//!     fn issue_with_request_id(&self, _: &NewIssuance) -> impl std::future::Future<Output = Result<IssuanceOutcome, StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn issuance_exists(&self, _: &fandhe_auth_core::db_contract::IssuanceRequestId) -> impl std::future::Future<Output = Result<bool, StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn issued_clients_of_principal(&self, _: &PrincipalId) -> impl std::future::Future<Output = Result<Vec<fandhe_auth_core::db_contract::IssuedClientId>, StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//! }
//! impl RecoveryFlowStore for Unit {
//!     fn start_recovery(&self, _: Recorded<RecoveryStart>) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn complete_recovery(&self, _: Recorded<RecoveryCompletion>) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//! }
//! impl PendingAuthzStore for Unit {
//!     fn hold_pending_authz(&self, _: &NewPendingAuthz, _: PendingAuthzCapacity) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn find_pending_authz(&self, _: &PendingAuthzKey, _: i64) -> impl std::future::Future<Output = Result<Option<HeldPendingAuthz>, StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn resume_pending_authz(&self, _: &PendingAuthzKey, _: i64) -> impl std::future::Future<Output = Result<Option<HeldPendingAuthz>, StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn purge_expired_pending_authz(&self, _: i64) -> impl std::future::Future<Output = Result<u64, StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//! }
//! impl IdentityLinkStore for Unit {
//!     fn link_external_identity(&self, _: Recorded<ExternalIdentityLink>) -> impl std::future::Future<Output = Result<IdentityLinkOutcome, StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn find_linked_principal(&self, _: &ExternalIdentityKey) -> impl std::future::Future<Output = Result<Option<PrincipalId>, StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn list_external_identities(&self, _: &PrincipalId) -> impl std::future::Future<Output = Result<Vec<ExternalIdentityKey>, StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn list_linked_identity_summaries(&self, _: &PrincipalId) -> impl std::future::Future<Output = Result<Vec<LinkedIdentitySummary>, StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn unlink_external_identity(&self, _: Recorded<ExternalIdentityUnlink>) -> impl std::future::Future<Output = Result<IdentityUnlinkOutcome, StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//! }
//! impl EnrollmentStore for Unit {
//!     fn credential_enrollment(&self, _: &PrincipalId) -> impl std::future::Future<Output = Result<Option<CredentialEnrollment>, StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//! }
//! impl PairwiseIdStore for Unit {
//!     fn obtain_pairwise_sub(&self, _: &PairwiseSubKey, _: &PairwiseSub, _: i64) -> impl std::future::Future<Output = Result<ObtainedSub, StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn find_pairwise_sub(&self, _: &PairwiseSubKey) -> impl std::future::Future<Output = Result<Option<PairwiseSub>, StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn obtain_pairwise_sid(&self, _: &PairwiseSidKey, _: &PairwiseSid, _: i64) -> impl std::future::Future<Output = Result<ObtainedSid, StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn find_pairwise_sid(&self, _: &PairwiseSidKey) -> impl std::future::Future<Output = Result<Option<PairwiseSid>, StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//! }
//! impl TombstoneLedger for Unit {
//!     fn append_ledger_entry(&self, _: &NewLedgerEntry) -> impl std::future::Future<Output = Result<LedgerReceipt, StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn ledger_head(&self) -> impl std::future::Future<Output = Result<LedgerHead, StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn read_ledger_records_after(&self, _: Option<LedgerSeq>, _: std::num::NonZeroU32) -> impl std::future::Future<Output = Result<LedgerPage, StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//! }
//! impl LedgerApplicationStore for Unit {
//!     fn register_ledger_id(&self, _: LedgerId) -> impl std::future::Future<Output = Result<LedgerIdRegistration, StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn registered_ledger_id(&self) -> impl std::future::Future<Output = Result<Option<LedgerId>, StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn apply_ledger_mark(&self, _: &LedgerRecord) -> impl std::future::Future<Output = Result<(), LedgerApplyError>> + Send {
//!         std::future::ready(Err(LedgerApplyError::UnregisteredLedger))
//!     }
//!     fn settle_ledger_gaps(&self, _: &LedgerGapSettlement) -> impl std::future::Future<Output = Result<(), LedgerApplyError>> + Send {
//!         std::future::ready(Err(LedgerApplyError::UnregisteredLedger))
//!     }
//!     fn confirmed_ledger_seq(&self) -> impl std::future::Future<Output = Result<Option<LedgerSeq>, StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn advance_confirmed_ledger_seq(&self, _: LedgerTip) -> impl std::future::Future<Output = Result<LedgerSeqMatch, StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn applied_ledger_seq(&self) -> impl std::future::Future<Output = Result<Option<LedgerSeq>, StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn reapply_ledger_records(&self, _: &LedgerReapplyBatch) -> impl std::future::Future<Output = Result<LedgerReapplyReport, LedgerApplyError>> + Send {
//!         std::future::ready(Err(LedgerApplyError::UnregisteredLedger))
//!     }
//! }
//! impl PrincipalStateStore for Unit {
//!     fn principal_state(&self, _: &PrincipalId) -> impl std::future::Future<Output = Result<Option<PrincipalStateSnapshot>, StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn suspend_principal(&self, _: Recorded<PrincipalSuspension>) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn resume_principal(&self, _: Recorded<PrincipalResumption>) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn delete_principal(&self, _: Recorded<PrincipalDeletion>) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//! }
//! impl GenerationStore for Unit {
//!     fn current_generation(&self) -> impl std::future::Future<Output = Result<RestoreGeneration, StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn advance_generation(&self, _: RestoreGeneration) -> impl std::future::Future<Output = Result<GenerationAdvance, StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//! }
//! impl AppliedGenerationStore for Unit {
//!     fn applied_generation(&self) -> impl std::future::Future<Output = Result<Option<RestoreGeneration>, StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//! }
//! fn assert_all<T: PrincipalStore + CredentialStore + WebauthnStateStore + AuthCodeStore + TokenStore + SessionStore + DeviceRequestStore + InvitationStore + RecoveryCodeStore + SigningKeyStore + AuditStore + RevocationStore + RateLimitStore + IssuanceStore + ExternalStore + RecoveryFlowStore + PendingAuthzStore + IdentityLinkStore + EnrollmentStore + PairwiseIdStore + TombstoneLedger + LedgerApplicationStore + PrincipalStateStore + GenerationStore + AppliedGenerationStore>() {}
//! assert_all::<Unit>();
//! ```
//!
//! `Send` でない型は実装できない（上位 trait の確認）。
//!
//! ```compile_fail
//! use fandhe_auth_core::db_contract::PrincipalStore;
//! use fandhe_auth_core::db_contract::{ContactRegistration, Recorded, RoleAssignment, StoreError};
//! struct NotSend(std::rc::Rc<()>);
//! impl PrincipalStore for NotSend {
//!     fn register_principal_contact(&self, _: Recorded<ContactRegistration>) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//!     fn assign_principal_role(&self, _: Recorded<RoleAssignment>) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
//!         std::future::ready(Err(StoreError::Unknown))
//!     }
//! }
//! ```

// 独立 crate へ切り出すかの判定の記録は人が行う（LIB-15・DPOL-38）。LIB-15 の 4 基準を満たすと人が記録したときだけ切り出す。
// DPOL-37 の検査: `scripts/check-db-contract.sh` の W2（SQL・ロック・誤りコード）と `make lib-deps`・`make core-deps`（依存）。

mod audit;
mod audit_copy;
mod audit_failure;
mod auth_code;
mod credential;
mod device_request;
mod enrollment;
mod external;
mod first_passkey_grant;
mod generation;
mod hex32;
mod identity_link;
mod invitation;
mod invitation_handle;
mod invitation_list;
mod issuance;
mod issuance_transfer;
mod ledger_entry;
mod ledger_settlement;
mod pairwise_id;
mod pending_authz;
mod principal;
mod principal_state;
mod rate_limit;
mod recorded_change;
mod recovery_code;
mod recovery_flow;
mod revocation;
mod session;
mod session_auth;
mod session_condition;
pub(crate) mod session_handle;
mod session_origin;
mod session_record;
mod session_touch;
mod signing_key;
mod store_error;
mod token;
mod tombstone_ledger;
mod webauthn_state;

pub use crate::external_assertion::ExternalIdentityKey;
pub use crate::external_login::ExternalRegistration;
pub(crate) use audit::valid_confirmation_id;
pub use audit::{
    AuditActor, AuditAuthnEventId, AuditAuthnEventPair, AuditClientId, AuditConfirmation,
    AuditConfirmationId, AuditConfirmationMethod, AuditDetail, AuditIssuance, AuditKind,
    AuditSectorAuthnEventId, AuditSid, AuditSource, AuditStore, AuditTarget, NewAuditEntry,
};
pub use audit_copy::{
    AuditCanonicalBytes, AuditCopyDifference, AuditCopyFinding, AuditCopyKey,
    AuditCopyReconcileError, AuditCopyReconciler, AuditCopyReport, AuditRecordFields,
};
pub use audit_failure::{FailureAudited, append_failure_audit_after};
pub use auth_code::{
    AuthCodeBinding, AuthCodeClientId, AuthCodeGrant, AuthCodeGrantId, AuthCodeRedirectUri,
    AuthCodeScope, AuthCodeStore, AuthCodeValue, NewAuthCode, PkceS256Challenge,
};
pub use credential::{
    CredentialAddition, CredentialId, CredentialName, CredentialStore, NewCredential,
    PrincipalHandle, StoredCredential,
};
pub use device_request::{
    DeviceRequestId, DeviceRequestState, DeviceRequestStep, DeviceRequestStore, NewDeviceRequest,
    UserCodeHmac,
};
pub use enrollment::{CredentialEnrollment, EnrollmentStore};
pub use external::ExternalStore;
/// 復旧コードの秘密部の型。実装する側（secret を直接の依存にしない試験用の参照実装）が名前を引くための再公開で、新しい型ではない（SECR-31）。
pub use fandhe_auth_secret::SecretString;
pub use first_passkey_grant::{
    FirstPasskeyGrantId, FirstPasskeyGrantRedemption, FirstPasskeyGrantRoute, NewFirstPasskeyGrant,
    PendingFirstPasskeyGrant,
};
pub use generation::{
    AppliedGenerationStore, GenerationAdvance, GenerationStore, RestoreGeneration,
};
pub use identity_link::{
    ExternalIdentityLink, ExternalIdentityUnlink, IdentityLinkOutcome, IdentityLinkStore,
    IdentityUnlinkOutcome, LinkedIdentitySummary, StoredIdentityLink,
};
pub use invitation::{
    InvitationIssuance, InvitationRedemption, InvitationRevocation, InvitationStore,
    OpenInvitation, PhoneOnlyInvitation, PresentedInvitation, PresentedReinvitation,
    RegistrationAttempt, RegistrationBinding, RegistrationReplay, ReinvitationIssuance,
    ReinvitationRedemption,
};
pub use invitation_handle::InvitationHandle;
pub use invitation_list::{InvitationListLimit, InvitationListPosition, OpenInvitationList};
pub use issuance::{
    IssuanceOutcome, IssuanceRequestId, IssuanceStore, IssuedClientId, NewIssuance,
    PrincipalClientIssuance,
};
pub use issuance_transfer::IssuanceRecordTransfer;
pub use ledger_entry::{
    LedgerActor, LedgerChange, LedgerEntryError, LedgerId, LedgerOperatorId, LedgerTarget,
    LedgerWriterId,
};
pub use ledger_settlement::{LedgerEvidenceError, LedgerGapSettlement, LedgerGaps};
pub use pairwise_id::{
    ObtainOutcome, ObtainedSid, ObtainedSub, PairwiseIdStore, PairwiseSector, PairwiseSectorKind,
    PairwiseSid, PairwiseSidKey, PairwiseSub, PairwiseSubKey, SidClientId, SidLineage,
    SidLineageKind,
};
pub use pending_authz::{
    HeldPendingAuthz, NewPendingAuthz, PENDING_AUTHZ_KEY_MIN_CHARS, PendingAuthzCapacity,
    PendingAuthzKey, PendingAuthzNonce, PendingAuthzPrompt, PendingAuthzRequest, PendingAuthzState,
    PendingAuthzStore,
};
pub use principal::{
    Contact, ContactRegistration, PrincipalId, PrincipalRole, PrincipalStore, RoleAssignment,
};
pub use principal_state::{
    PrincipalDeletion, PrincipalResumption, PrincipalState, PrincipalStateSnapshot,
    PrincipalStateStore, PrincipalSuspension, is_listed_transition,
};
pub use rate_limit::RateLimitStore;
pub use recorded_change::{ChangeKind, ChangeRecord, Recorded};
pub use recovery_code::{
    NewRecoveryCode, PresentedRecoveryCode, RecoveryCodeId, RecoveryCodeReissue,
    RecoveryCodeRevocation, RecoveryCodeStore,
};
pub use recovery_flow::{RecoveryCompletion, RecoveryFlowStore, RecoveryStart};
pub use revocation::{
    ActingSessionAfter, AgentRegistrationId, AgentRegistrationRevocation, CredentialRevocation,
    LeasedOutboxNotice, OutboxEntryId, OutboxJti, OutboxSenderId, OwnSessionRevocation,
    OwnSessionRevoked, PrincipalRevocation, PrincipalSessionsRevocation, RevocationStore,
    outbox_lease_expires_at_ms,
};
pub(crate) use revocation::{OutboxLeaseError, outbox_lease_ms};
pub use session::{
    AuthenticatedSession, PresentedSession, PrincipalSessionSummary, SessionId, SessionRevocation,
    SessionStore,
};
pub use session_auth::{
    SessionAuthentication, SessionReauthentication, SessionRenewal, SessionScope,
    SessionScopeAssignment,
};
pub use session_condition::ActingSessionCondition;
pub use session_handle::SessionHandle;
pub use session_origin::{SessionOrigin, SessionOriginRevocation};
pub use session_record::{SessionLineageId, SessionRecord, SessionRecordError, SessionValueHash};
pub use session_touch::{SessionTouchInterval, SessionTouchOutcome};
pub use signing_key::{NewSigningKey, SigningKeyId, SigningKeyStore};
pub use store_error::{Rejection, StoreError};
pub use token::{
    AccessTokenJti, IssuedTokenSet, NewRefresh, PresentedRefresh, RefreshJti,
    RefreshLineageRevocation, RefreshRotation, RefreshRotationOutcome, TokenStore,
};
pub use tombstone_ledger::{
    LedgerApplicationStore, LedgerApplyError, LedgerEntryKind, LedgerHead, LedgerIdRegistration,
    LedgerPage, LedgerReapplyBatch, LedgerReapplyReport, LedgerReceipt, LedgerRecord, LedgerSeq,
    LedgerSeqMatch, LedgerTip, NewLedgerEntry, TombstoneLedger,
};
pub use webauthn_state::{
    WebauthnState, WebauthnStateId, WebauthnStatePayload, WebauthnStateStore,
};
