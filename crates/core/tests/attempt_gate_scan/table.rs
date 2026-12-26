//! G1 の固定の表: 口を取らない公開の候補。区分と理由は `docs/records/attempt-gate-scan-task-815.md` と揃える。

#[derive(Clone, Copy)]
pub enum Kind {
    /// 利用者の判定待ち。「0 件」に数えない。
    Pending,
    /// 値を型に入れるだけ（戻り値が型そのものの `new` は表に要らない）。
    Constructor,
    /// `self` を受けて持っている値を返すだけ。
    Accessor,
    /// `HOST-26` が引く行の検証に当たらないという読み。
    OutOfScope,
    /// 契約テストの部品（`db-tests`）。
    Contract,
}

/// 判定待ちの行の数。
pub const PENDING: usize = 16;

const DECIDE: &str = "口を取らない第 2 段。1 つにまとめるのは #7982（`D-2026-12-26-1` の (3)(c)）";
const STORE: &str = "公開の保存の操作。検証の関数に数えるかは判定待ち（3/8 の記録の伺い 4）";
const PKCE: &str = "交換の束縛の照合（`THRT-22` の提出の部品と読めるかは判定待ち。Claude の読み）";
const EXTERNAL: &str =
    "外部 IdP へのコードの交換。ログインの上限の行に当たるかは判定待ち（Claude の読み）";
const HOLD: &str = "値を要求に入れるだけで、照合しない（Claude の読み）";
const SHAPE: &str =
    "値の形（空・長さ・時刻の順）を見て型に入れるだけで、照合しない（Claude の読み）";
const WRITE: &str = "発行した値の書き込みで、提示の検証でない（Claude の読み）";
const SESSION: &str = "セッションの値の操作（3/8 の記録の (d)）";
const GRANT: &str = "許可の ID を受け取る操作（3/8 の記録の (d)）";
const SENDER: &str = "利用側が更新の要求を送る口で、照合しない（Claude の読み）";
const RULE: &str = "`HOST-26` が引く行の検証に当たらない設定・規則の判定（Claude の読み）";
const ACCESSOR: &str = "持っている値を読み出すだけで、照合しない（本体を読んだ Claude の読み）";
const OUTBOX: &str = "失効の通知の送出の完了の記録で、提示の検証でない（Claude の読み）";
const CONTRACT: &str = "契約テストの部品（試験の準備・読み戻し・結果の判定）";

/// (ファイル, 所属する型か trait, 関数名, 区分, 理由)。
#[rustfmt::skip]
pub const TABLE: [(&str, &str, &str, Kind, &str); 120] = [
    ("core/src/invitation.rs", "", "decide_invite_start", Kind::Pending, DECIDE),
    ("core/src/db_contract/recovery_code.rs", "RecoveryCodeStore", "consume_recovery_code", Kind::Pending, STORE),
    ("core/src/db_contract/recovery_code.rs", "RecoveryCodeStore", "find_recovery_code_owner", Kind::Pending, STORE),
    ("core/src/db_contract/recovery_flow.rs", "RecoveryFlowStore", "start_recovery", Kind::Pending, STORE),
    ("core/src/db_contract/recovery_flow.rs", "RecoveryFlowStore", "complete_recovery", Kind::Pending, STORE),
    ("core/src/db_contract/invitation.rs", "InvitationStore", "redeem_invitation", Kind::Pending, STORE),
    ("core/src/db_contract/invitation.rs", "InvitationStore", "redeem_reinvitation", Kind::Pending, STORE),
    ("core/src/db_contract/invitation.rs", "InvitationStore", "record_registration_attempt", Kind::Pending, STORE),
    ("core/src/db_contract/invitation.rs", "InvitationStore", "match_registration_attempt", Kind::Pending, STORE),
    ("core/src/db_contract/auth_code.rs", "AuthCodeStore", "exchange_auth_code", Kind::Pending, STORE),
    ("core/src/db_contract/token.rs", "TokenStore", "rotate_refresh", Kind::Pending, STORE),
    ("core/src/db_contract/token.rs", "TokenStore", "revoke_refresh_lineage", Kind::Pending, STORE),
    ("core/src/db_contract/device_request.rs", "DeviceRequestStore", "exchange_device_request", Kind::Pending, STORE),
    ("core/src/db_contract/webauthn_state.rs", "WebauthnStateStore", "consume_webauthn_state", Kind::Pending, STORE),
    ("core/src/db_contract/auth_code.rs", "AuthCodeGrant", "matches", Kind::Pending, PKCE),
    ("plugin-oidc/src/token_exchange.rs", "", "exchange_code", Kind::Pending, EXTERNAL),
    ("core/src/outbound_http.rs", "OutboundRequest", "with_header", Kind::Constructor, HOLD),
    ("core/src/outbound_http.rs", "OutboundRequest", "with_body", Kind::Constructor, HOLD),
    ("core/src/db_contract/auth_code.rs", "AuthCodeValue", "new", Kind::Constructor, SHAPE),
    ("core/src/db_contract/invitation.rs", "PresentedInvitation", "new", Kind::Constructor, SHAPE),
    ("core/src/db_contract/invitation.rs", "PresentedReinvitation", "new", Kind::Constructor, SHAPE),
    ("core/src/db_contract/invitation.rs", "RegistrationBinding", "new", Kind::Constructor, SHAPE),
    ("core/src/db_contract/pending_authz.rs", "PendingAuthzKey", "new", Kind::Constructor, SHAPE),
    ("core/src/db_contract/pending_authz.rs", "name", "new", Kind::Constructor, SHAPE),
    ("core/src/db_contract/recovery_code.rs", "NewRecoveryCode", "new", Kind::Constructor, SHAPE),
    ("core/src/db_contract/recovery_code.rs", "PresentedRecoveryCode", "new", Kind::Constructor, SHAPE),
    ("core/src/db_contract/recovery_flow.rs", "RecoveryStart", "new", Kind::Constructor, SHAPE),
    ("core/src/db_contract/session.rs", "PresentedSession", "new", Kind::Constructor, SHAPE),
    ("core/src/db_contract/session_handle.rs", "SessionHandle", "new", Kind::Constructor, SHAPE),
    ("core/src/db_contract/token.rs", "IssuedTokenSet", "new", Kind::Constructor, SHAPE),
    ("core/src/db_contract/token.rs", "NewRefresh", "new", Kind::Constructor, SHAPE),
    ("core/src/db_contract/token.rs", "PresentedRefresh", "new", Kind::Constructor, SHAPE),
    ("core/src/db_contract/token.rs", "RefreshRotation", "new", Kind::Constructor, SHAPE),
    ("plugin-oidc/src/id_token.rs", "IdToken", "new", Kind::Constructor, SHAPE),
    ("core/src/db_contract/auth_code.rs", "AuthCodeValue", "secret", Kind::Accessor, ACCESSOR),
    ("core/src/db_contract/auth_code.rs", "NewAuthCode", "expires_at_ms", Kind::Accessor, ACCESSOR),
    ("core/src/db_contract/auth_code.rs", "NewAuthCode", "grant", Kind::Accessor, ACCESSOR),
    ("core/src/db_contract/auth_code.rs", "NewAuthCode", "session", Kind::Accessor, ACCESSOR),
    ("core/src/db_contract/auth_code.rs", "NewAuthCode", "value", Kind::Accessor, ACCESSOR),
    ("core/src/db_contract/device_request.rs", "UserCodeHmac", "expose", Kind::Accessor, ACCESSOR),
    ("core/src/db_contract/invitation.rs", "InvitationRedemption", "binding", Kind::Accessor, ACCESSOR),
    ("core/src/db_contract/invitation.rs", "InvitationRedemption", "first_credential", Kind::Accessor, ACCESSOR),
    ("core/src/db_contract/invitation.rs", "InvitationRedemption", "invitation", Kind::Accessor, ACCESSOR),
    ("core/src/db_contract/invitation.rs", "InvitationRedemption", "principal", Kind::Accessor, ACCESSOR),
    ("core/src/db_contract/invitation.rs", "InvitationRedemption", "state", Kind::Accessor, ACCESSOR),
    ("core/src/db_contract/invitation.rs", "PresentedInvitation", "secret", Kind::Accessor, ACCESSOR),
    ("core/src/db_contract/invitation.rs", "PresentedReinvitation", "secret", Kind::Accessor, ACCESSOR),
    ("core/src/db_contract/invitation.rs", "RegistrationAttempt", "at_ms", Kind::Accessor, ACCESSOR),
    ("core/src/db_contract/invitation.rs", "RegistrationAttempt", "binding", Kind::Accessor, ACCESSOR),
    ("core/src/db_contract/invitation.rs", "RegistrationAttempt", "credential", Kind::Accessor, ACCESSOR),
    ("core/src/db_contract/invitation.rs", "RegistrationAttempt", "invitation", Kind::Accessor, ACCESSOR),
    ("core/src/db_contract/invitation.rs", "RegistrationAttempt", "principal", Kind::Accessor, ACCESSOR),
    ("core/src/db_contract/invitation.rs", "RegistrationAttempt", "state", Kind::Accessor, ACCESSOR),
    ("core/src/db_contract/invitation.rs", "RegistrationReplay", "binding", Kind::Accessor, ACCESSOR),
    ("core/src/db_contract/invitation.rs", "RegistrationReplay", "credential", Kind::Accessor, ACCESSOR),
    ("core/src/db_contract/invitation.rs", "RegistrationReplay", "invitation", Kind::Accessor, ACCESSOR),
    ("core/src/db_contract/invitation.rs", "RegistrationReplay", "state", Kind::Accessor, ACCESSOR),
    ("core/src/db_contract/invitation.rs", "ReinvitationRedemption", "new_credential", Kind::Accessor, ACCESSOR),
    ("core/src/db_contract/invitation.rs", "ReinvitationRedemption", "reinvitation", Kind::Accessor, ACCESSOR),
    ("core/src/db_contract/recovery_code.rs", "PresentedRecoveryCode", "id", Kind::Accessor, ACCESSOR),
    ("core/src/db_contract/recovery_code.rs", "PresentedRecoveryCode", "principal", Kind::Accessor, ACCESSOR),
    ("core/src/db_contract/recovery_code.rs", "PresentedRecoveryCode", "secret", Kind::Accessor, ACCESSOR),
    ("core/src/db_contract/recovery_flow.rs", "RecoveryStart", "at_ms", Kind::Accessor, ACCESSOR),
    ("core/src/db_contract/recovery_flow.rs", "RecoveryStart", "code", Kind::Accessor, ACCESSOR),
    ("core/src/db_contract/recovery_flow.rs", "RecoveryStart", "expires_at_ms", Kind::Accessor, ACCESSOR),
    ("core/src/db_contract/recovery_flow.rs", "RecoveryStart", "session", Kind::Accessor, ACCESSOR),
    ("core/src/db_contract/token.rs", "PresentedRefresh", "secret", Kind::Accessor, ACCESSOR),
    ("core/src/db_contract/token.rs", "RefreshLineageRevocation", "at_ms", Kind::Accessor, ACCESSOR),
    ("core/src/db_contract/token.rs", "RefreshLineageRevocation", "presented", Kind::Accessor, ACCESSOR),
    ("core/src/db_contract/token.rs", "RefreshRotation", "next", Kind::Accessor, ACCESSOR),
    ("core/src/db_contract/token.rs", "RefreshRotation", "now_ms", Kind::Accessor, ACCESSOR),
    ("core/src/db_contract/token.rs", "RefreshRotation", "presented", Kind::Accessor, ACCESSOR),
    ("secret/src/lib.rs", "SecretString", "expose", Kind::Accessor, ACCESSOR),
    ("core/src/db_contract/auth_code.rs", "AuthCodeStore", "issue_auth_code", Kind::OutOfScope, WRITE),
    ("core/src/db_contract/device_request.rs", "DeviceRequestStore", "insert_unique_user_code", Kind::OutOfScope, WRITE),
    ("core/src/db_contract/session.rs", "SessionStore", "authenticate_session", Kind::OutOfScope, SESSION),
    ("core/src/db_contract/enrollment.rs", "EnrollmentStore", "consume_first_passkey_grant", Kind::OutOfScope, GRANT),
    ("client/src/refresh_coalesce/session_refresh.rs", "RefreshRequestPort", "request_refresh", Kind::OutOfScope, SENDER),
    ("core/src/db_contract/revocation.rs", "RevocationStore", "complete_outbox_notice", Kind::OutOfScope, OUTBOX),
    ("core/src/auth_config/validate.rs", "AuthConfig", "validate", Kind::OutOfScope, RULE),
    ("core/src/csrf_gate.rs", "", "decide", Kind::OutOfScope, RULE),
    ("core/src/db_contract/tombstone_ledger.rs", "LedgerEntryKind", "accepts_actor", Kind::OutOfScope, RULE),
    ("core/src/outbound_http/allowlist.rs", "OutboundAllowlist", "check", Kind::OutOfScope, RULE),
    ("core/src/outbound_http/resolution.rs", "", "check_plugin_resolution", Kind::OutOfScope, RULE),
    ("core/src/recovery_input.rs", "RecoveryInputField", "check_placement", Kind::OutOfScope, RULE),
    ("core/src/recovery_screen.rs", "RecoveryScreen", "check_field", Kind::OutOfScope, RULE),
    ("core/src/return_to.rs", "", "validate_return_to", Kind::OutOfScope, RULE),
    ("core/src/screen_access.rs", "ScreenAccessRule", "decide", Kind::OutOfScope, RULE),
    ("core/src/screen_access.rs", "RegistrationEntryRule", "decide", Kind::OutOfScope, RULE),
    ("core/src/security_headers/response_check.rs", "SecurityHeaders", "check_response", Kind::OutOfScope, RULE),
    ("plugin-oidc/src/discovery.rs", "", "verify_connection_discovery", Kind::OutOfScope, RULE),
    ("db-tests/src/contract/auth_code.rs", "AuthCodeIssuedReadBack", "count_issued", Kind::Contract, CONTRACT),
    ("db-tests/src/contract/auth_code.rs", "AuthCodePausedExchange", "exchange_auth_code_paused", Kind::Contract, CONTRACT),
    ("db-tests/src/contract/auth_code/injection.rs", "AuthCodeInterruptedExchange", "exchange_auth_code_interrupted", Kind::Contract, CONTRACT),
    ("db-tests/src/contract/auth_code/injection.rs", "AuthCodeRecordReadBack", "count_records", Kind::Contract, CONTRACT),
    ("db-tests/src/contract/consume_once.rs", "", "judge_exactly_one", Kind::Contract, CONTRACT),
    ("db-tests/src/contract/enrollment/grant/injection.rs", "FirstPasskeyGrantInterrupted", "consume_first_passkey_grant_interrupted", Kind::Contract, CONTRACT),
    ("db-tests/src/contract/expiry_boundary.rs", "TimePlacement", "check_against", Kind::Contract, CONTRACT),
    ("db-tests/src/contract/expiry_boundary.rs", "", "judge_boundary", Kind::Contract, CONTRACT),
    ("db-tests/src/contract/invitation.rs", "InvitationSeed", "seed_invitation", Kind::Contract, CONTRACT),
    ("db-tests/src/contract/invitation.rs", "InvitationContactSeed", "seed_invitation_with_contact", Kind::Contract, CONTRACT),
    ("db-tests/src/contract/invitation.rs", "InvitationInterruptedRedeem", "redeem_invitation_interrupted", Kind::Contract, CONTRACT),
    ("db-tests/src/contract/invitation.rs", "ReinvitationSeed", "seed_reinvitation", Kind::Contract, CONTRACT),
    ("db-tests/src/contract/pairwise_id/race.rs", "", "judge_single_insert", Kind::Contract, CONTRACT),
    ("db-tests/src/contract/pairwise_id/race.rs", "", "judge_processes", Kind::Contract, CONTRACT),
    ("db-tests/src/contract/recovery_code.rs", "RecoveryCodeSeed", "seed_recovery_code", Kind::Contract, CONTRACT),
    ("db-tests/src/contract/recovery_code.rs", "RecoveryCodeDelayedConsume", "consume_recovery_code_after_delay", Kind::Contract, CONTRACT),
    ("db-tests/src/contract/recovery_flow.rs", "RecoveryFlowSeed", "seed_recovery_flow", Kind::Contract, CONTRACT),
    ("db-tests/src/contract/recovery_flow/start.rs", "RecoveryFlowInterruptedStart", "start_recovery_interrupted", Kind::Contract, CONTRACT),
    ("db-tests/src/contract/token.rs", "RefreshInterruptedRotate", "rotate_refresh_interrupted", Kind::Contract, CONTRACT),
    ("db-tests/src/contract/token/agent_reuse/injection.rs", "AgentReuseInterrupted", "rotate_refresh_reuse_interrupted", Kind::Contract, CONTRACT),
    ("db-tests/src/contract/token/concurrent.rs", "", "check_revocation_records", Kind::Contract, CONTRACT),
    ("db-tests/src/contract/token/concurrent.rs", "", "judge_exactly_one_rotation", Kind::Contract, CONTRACT),
    ("db-tests/src/contract/token/concurrent.rs", "", "check_relogin_required", Kind::Contract, CONTRACT),
    ("db-tests/src/contract/token/concurrent/ratio.rs", "", "judge_run_time_ratio", Kind::Contract, CONTRACT),
    ("db-tests/src/contract/type_roundtrip.rs", "", "judge_kind", Kind::Contract, CONTRACT),
    ("db-tests/src/contract/type_roundtrip.rs", "", "judge_roundtrip", Kind::Contract, CONTRACT),
    ("db-tests/src/contract/recovery_flow.rs", "RecoveryFlowInterruptedComplete", "complete_recovery_interrupted", Kind::Contract, CONTRACT),
    ("db-tests/src/contract/revocation.rs", "OutboxSendTally", "complete_false", Kind::Contract, CONTRACT),
    ("db-tests/src/contract/revocation.rs", "OutboxSenderOutcome", "complete_false", Kind::Contract, CONTRACT),
];
