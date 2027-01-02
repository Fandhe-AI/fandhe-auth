//! 窓を過ぎたセッションでは 5 操作が 1 件も成功せず、状態が変わらないことの試験（`SESS-38`・`SESS-45`）。
//!
//! 本番の完了の入口で作ったセッションを時間の経過で古くする。保存先・検証の口・認可は〔モック〕で、
//! 合格を充足や確定の根拠にしない（`ACPT-7`）。時刻と窓は試験の値で、要件の値ではない。
//! 経過がちょうど窓の拒否は厳しい側の読み（`SESS-39` はちょうどを書いていない）。
//! 失敗の表示には操作の名前・起点・件数だけを出す（`SECR-23`）。

use std::future::{Future, ready};
use std::num::NonZeroU32;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use fandhe_auth_secret::SecretString;

use super::ReauthGateRefusal;
use super::rejection::ReauthGateRejection;
use crate::auth_event_sink::fake::{FakeAuthEventSink, Injected as SinkInjected};
use crate::authenticated_principal::{AuthenticatedPrincipal, CallerCredential};
use crate::contact_change::{
    ContactChange, ContactChangeEffect, ContactChangeError, ContactChangeRequest,
    change_contact_with_session,
};
use crate::db_contract::{
    ActingSessionCondition, AgentRegistrationRevocation, AuthenticatedSession, Contact,
    CredentialAddition, CredentialId, CredentialName, CredentialRevocation, CredentialStore,
    LeasedOutboxNotice, LedgerWriterId, NewCredential, NewRecoveryCode, OutboxEntryId,
    OutboxSenderId, PresentedRecoveryCode, PresentedSession, PrincipalHandle, PrincipalId,
    PrincipalRevocation, PrincipalRole, PrincipalSessionsRevocation, Recorded, RecoveryCodeId,
    RecoveryCodeReissue, RecoveryCodeRevocation, RecoveryCodeStore, RevocationStore,
    SessionRevocation, SessionScope, SessionStore, StoreError, StoredCredential,
};
use crate::host_authorizer::audit::AdminAuditDeps;
use crate::host_authorizer::fake::{FakeHostAuthorizer, Injected as HostInjected};
use crate::host_authorizer::{Decision, HostAuthorized, ResourceId};
use crate::invitation::{RegistrationResponseRejection, RegistrationVerifyPort};
use crate::invitation_issue::{
    InvitationIssueEffect, InvitationIssueRequest, issue_invitation_with_session,
};
use crate::ledger_append::{
    EntranceRefusal, LedgerWrite, LedgerWriteError, complete_recovery_ledger_first,
};
use crate::ledger_append_tests::{CountingLedger, REGISTERED};
use crate::passkey_add::{
    PasskeyAddFinishError, PasskeyAddFinishRequest, PasskeyAddStartError, PasskeyAddStartRequest,
    finish_passkey_add, start_passkey_add,
};
use crate::passkey_delete::{
    PasskeyDeleteError, PasskeyDeleteRequest, delete_passkey_with_session,
};
use crate::passkey_state::StateId;
use crate::passkey_state::consume_tests::MemStore;
use crate::ports::Clock;
use crate::ports::fixed::FixedRng;
use crate::recovery_code_issue::generate_recovery_codes;
use crate::recovery_code_reissue::{RecoveryCodeReissueError, reissue_recovery_codes_with_session};
use crate::session_value::completion_tests::{
    EXPIRY, Model, attempt_reauthentication, authenticated_at, authentication_of, begin_recovery,
    block_on, foreign_value, grant_standard, person, presented,
};
use crate::session_value::rejection_tests::{TRIALS, finish};

const WHO: u8 = 1;
const WINDOW_MS: i64 = 1_000;
const WINDOW: Option<Duration> = Some(Duration::from_millis(1_000));
/// ログインの完了の時刻（`finish` が使う時刻と同じ）。
const DONE: i64 = 100;
/// 窓の内で再認証する時刻。
const REAUTHENTICATED_AT: i64 = 500;
/// 起点: ログインの完了だけと、その後の再認証。
const ORIGINS: [i64; 2] = [DONE, REAUTHENTICATED_AT];
/// state の有効期間。どの判定の時刻でも期限内。
const TTL: i64 = EXPIRY;
/// 準備で発行する state の乱数の seed。試行の seed と重ねない。
const SETUP_SEED: u64 = 50_000;

/// 削除する passkey・残る passkey・追加される passkey の番号。
const TARGET: u8 = 1;
const SPARE: u8 = 2;
const ADDED: u8 = 7;

/// 再発行に使う乱数の seed。
const CODE_SEED: u64 = 100;
/// 復旧セッションの値の乱数の seed。
const RECOVERY_SEED: u64 = 40_000;
/// 復旧の完了に渡す新しい復旧コードの秘密部を作る乱数の seed。秘密部は直書きせず実行時に作る。
const COMPLETION_CODE_SEED: u64 = 60_000;

/// `CODE_SEED` で発行される識別部の先頭バイトの並び。
fn reissued_ids() -> Vec<u8> {
    let generated = generate_recovery_codes(&FixedRng::new(CODE_SEED)).expect("generated");
    let (codes, _) = generated.into_parts();
    codes.iter().map(|c| c.id().as_bytes()[0]).collect()
}

/// 保存された資源。秘密値は持たない。
#[derive(Clone, PartialEq)]
struct Account {
    passkeys: Vec<u8>,
    recovery_codes: Vec<u8>,
    contact: Option<String>,
    invitations: u32,
}

/// 5 操作の入口が書く先をまとめた模擬。
struct World {
    model: Model,
    states: MemStore,
    /// passkey の削除が先に書く台帳。
    ledger: CountingLedger,
    account: Mutex<Account>,
    verifications: AtomicUsize,
    /// この試験で使わない保存先の操作の呼び出し数。
    other_operations: AtomicUsize,
    /// 操作に渡す再認証の窓。
    window: Option<Duration>,
    /// 状態を変える側が受けた条件。
    conditions: Mutex<Vec<ActingSessionCondition>>,
}

/// 拒否の前後で比べる状態。`Debug` は実装しない。
#[derive(Clone, PartialEq)]
struct Snapshot {
    account: Account,
    /// state の発行数と消費数。
    states: (usize, usize),
    ledger_appends: u32,
    verifications: usize,
    other_operations: usize,
    /// セッションが有効なときの認証の時刻とスコープ。
    session: Option<(Option<i64>, Option<SessionScope>)>,
}

impl World {
    /// セッションを持たない、操作の前の資源だけの模擬。
    fn empty() -> Self {
        Self {
            model: Model::default(),
            states: MemStore::default(),
            ledger: CountingLedger::default(),
            account: Mutex::new(Account {
                passkeys: vec![TARGET, SPARE],
                recovery_codes: vec![TARGET],
                contact: None,
                invitations: 0,
            }),
            verifications: AtomicUsize::new(0),
            other_operations: AtomicUsize::new(0),
            window: WINDOW,
            conditions: Mutex::default(),
        }
    }

    /// `origin` を鮮度の起点にした有効なセッションと、窓の内で発行した追加の state を作る。
    fn new(origin: i64) -> (Self, SecretString, StateId) {
        Self::empty().prepared(origin)
    }

    /// [`World::new`] の準備を、保存先を差し替えた模擬にも使う。
    fn prepared(self, origin: i64) -> (Self, SecretString, StateId) {
        let world = self;
        let value = finish(&world.model, None, 1, 1, WHO);
        grant_standard(&world.model, &value, DONE);
        if origin != DONE {
            attempt_reauthentication(&world.model, &value, origin).expect("reauthenticated");
        }
        let state_id = world
            .start_add(&value, origin, SETUP_SEED)
            .expect("state issued inside the window");
        (world, value, state_id)
    }

    fn start_add(
        &self,
        value: &SecretString,
        now_ms: i64,
        seed: u64,
    ) -> Result<StateId, PasskeyAddStartError> {
        let presented = presented(value);
        let body = SecretString::new("tst-body");
        let request = PasskeyAddStartRequest {
            principal: AuthenticatedPrincipal::from_credential(CallerCredential::Session(
                &presented,
            ))
            .expect("session principal"),
            body: &body,
            now_ms,
            ttl_ms: TTL,
            window: self.window,
        };
        block_on(start_passkey_add(
            &self.model,
            &self.states,
            &FixedRng::new(seed),
            request,
        ))
    }

    fn snapshot(&self, value: &SecretString, now_ms: i64) -> Snapshot {
        self.model.keep_active(now_ms);
        let live = authenticated_at(&self.model, value, now_ms) == Ok(person(WHO));
        Snapshot {
            account: self.account.lock().unwrap().clone(),
            states: self.states.counts(),
            ledger_appends: self.ledger.calls(),
            verifications: self.verifications.load(Ordering::SeqCst),
            other_operations: self.other_operations.load(Ordering::SeqCst),
            session: live.then(|| {
                let auth = authentication_of(&self.model, value, now_ms);
                (auth.auth_time_ms(), auth.scope())
            }),
        }
    }

    fn unused<T>(&self) -> impl Future<Output = Result<T, StoreError>> + Send + use<T>
    where
        T: Send,
    {
        self.other_operations.fetch_add(1, Ordering::SeqCst);
        ready(Err(StoreError::Unknown))
    }
}

#[cfg(test)]
impl CredentialStore for World {
    fn register_credential(
        &self,
        _: &NewCredential,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.unused()
    }

    fn register_additional_credential(
        &self,
        addition: &CredentialAddition,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let id = addition.credential_id().as_bytes()[0];
        self.account.lock().unwrap().passkeys.push(id);
        let acting = addition.acting();
        let copy = ActingSessionCondition::new(
            AuthenticatedSession::new(acting.session().clone(), acting.principal().clone()),
            acting.at_ms(),
        );
        self.conditions.lock().unwrap().push(copy);
        ready(Ok(()))
    }

    fn list_credentials(
        &self,
        _: &PrincipalId,
    ) -> impl Future<Output = Result<Vec<StoredCredential>, StoreError>> + Send {
        // 削除の入口が持ち主の照合に読む。
        let account = self.account.lock().unwrap();
        ready(Ok(account
            .passkeys
            .iter()
            .map(|p| {
                let id = CredentialId::new(vec![*p; 8]).expect("credential id");
                StoredCredential::new(id, None, 0)
            })
            .collect()))
    }

    fn update_sign_count(
        &self,
        _: &PrincipalId,
        _: &CredentialId,
        _: u32,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.unused()
    }

    fn find_principal_by_handle(
        &self,
        _: &PrincipalHandle,
    ) -> impl Future<Output = Result<Option<PrincipalId>, StoreError>> + Send {
        self.unused()
    }

    fn rename_credential(
        &self,
        _: &PrincipalId,
        _: &CredentialId,
        _: &CredentialName,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.unused()
    }
}

#[cfg(test)]
impl RevocationStore for World {
    // 削除は本人の操作中以外のセッションの失効と 1 操作。
    fn revoke_credential_with_notice(
        &self,
        revocation: Recorded<CredentialRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (target, _) = revocation.into_parts();
        let id = target.credential_id().as_bytes()[0];
        self.account.lock().unwrap().passkeys.retain(|p| *p != id);
        ready(self.model.end_other_sessions(
            target.principal(),
            target.keep_session(),
            target.at_ms(),
        ))
    }

    fn lease_outbox_notice(
        &self,
        _: &OutboxSenderId,
        _: i64,
        _: NonZeroU32,
    ) -> impl Future<Output = Result<Option<LeasedOutboxNotice>, StoreError>> + Send {
        self.unused()
    }

    fn complete_outbox_notice(
        &self,
        _: &OutboxEntryId,
        _: i64,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        self.unused()
    }

    fn revoke_session_with_notice(
        &self,
        _: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.unused()
    }

    fn revoke_principal_with_notice(
        &self,
        _: Recorded<PrincipalRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.unused()
    }

    fn revoke_principal_sessions_with_notice(
        &self,
        _: Recorded<PrincipalSessionsRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.unused()
    }

    fn revoke_agent_registration_with_notice(
        &self,
        _: Recorded<AgentRegistrationRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.unused()
    }
}

#[cfg(test)]
impl RecoveryCodeStore for World {
    fn reissue_recovery_codes(
        &self,
        reissue: Recorded<RecoveryCodeReissue>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (reissue, _) = reissue.into_parts();
        let acting = reissue.acting_session();
        let copy = ActingSessionCondition::new(
            AuthenticatedSession::new(acting.session().clone(), acting.principal().clone()),
            acting.at_ms(),
        );
        self.conditions.lock().unwrap().push(copy);
        self.account.lock().unwrap().recovery_codes = reissue
            .codes()
            .iter()
            .map(|c| c.id().as_bytes()[0])
            .collect();
        ready(Ok(()))
    }

    fn consume_recovery_code(
        &self,
        _: &PresentedRecoveryCode,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.unused()
    }

    fn find_recovery_code_owner(
        &self,
        _: &RecoveryCodeId,
        _: &SecretString,
    ) -> impl Future<Output = Result<Option<PrincipalId>, StoreError>> + Send {
        self.unused()
    }

    fn revoke_unused_recovery_codes(
        &self,
        _: Recorded<RecoveryCodeRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.unused()
    }
}

impl RegistrationVerifyPort for World {
    fn verify_registration(
        &self,
        _: &SecretString,
    ) -> Result<CredentialId, RegistrationResponseRejection> {
        self.verifications.fetch_add(1, Ordering::SeqCst);
        Ok(CredentialId::new(vec![ADDED; 8]).expect("credential id"))
    }
}

/// 連絡先の変更と招待の発行の、状態を変える側。
struct Effect<'a>(&'a World);

impl ContactChangeEffect for Effect<'_> {
    type Output = ();

    fn apply(self, change: ContactChange) -> impl Future<Output = ()> + Send {
        self.0.account.lock().unwrap().contact = Some(change.contact().as_str().to_owned());
        let acting = change.acting_session();
        let copy = ActingSessionCondition::new(
            AuthenticatedSession::new(acting.session().clone(), acting.principal().clone()),
            acting.at_ms(),
        );
        self.0.conditions.lock().unwrap().push(copy);
        ready(())
    }
}

impl InvitationIssueEffect for Effect<'_> {
    type Output = ();

    fn apply(
        self,
        _: &HostAuthorized<'_>,
        acting: ActingSessionCondition,
        _: PrincipalRole,
    ) -> impl Future<Output = ()> + Send {
        self.0.account.lock().unwrap().invitations += 1;
        self.0.conditions.lock().unwrap().push(acting);
        ready(())
    }
}

struct At(i64);

impl Clock for At {
    fn now(&self) -> i64 {
        self.0
    }
}

/// 5 操作の 6 つの入口。
#[derive(Debug, Clone, Copy)]
enum Operation {
    AddStart,
    AddFinish,
    Delete,
    Reissue,
    ChangeContact,
    Invite,
}

const ALL: [Operation; 6] = [
    Operation::AddStart,
    Operation::AddFinish,
    Operation::Delete,
    Operation::Reissue,
    Operation::ChangeContact,
    Operation::Invite,
];

/// 本番の入口を 1 回呼ぶ。関門以外の失敗は拒否に数えず、`panic` にする。
fn attempt(
    world: &World,
    operation: Operation,
    value: &SecretString,
    state_id: &StateId,
    now_ms: i64,
    trial: u64,
) -> Result<(), ReauthGateRefusal> {
    let presented = presented(value);
    match operation {
        Operation::AddStart => match world.start_add(value, now_ms, trial + 1) {
            Ok(_) => Ok(()),
            Err(PasskeyAddStartError::Gate(refusal)) => Err(refusal),
            Err(PasskeyAddStartError::State(_)) => panic!("{operation:?}: not the gate"),
        },
        Operation::AddFinish => {
            let request = PasskeyAddFinishRequest {
                principal: AuthenticatedPrincipal::from_credential(CallerCredential::Session(
                    &presented,
                ))
                .expect("session principal"),
                state_id,
                now_ms,
                window: world.window,
            };
            match block_on(finish_passkey_add(
                &world.model,
                &world.states,
                world,
                world,
                request,
            )) {
                Ok(()) => Ok(()),
                Err(PasskeyAddFinishError::Gate(refusal)) => Err(refusal),
                Err(
                    PasskeyAddFinishError::State(_)
                    | PasskeyAddFinishError::ResponseInvalid
                    | PasskeyAddFinishError::Register(_),
                ) => panic!("{operation:?}: not the gate"),
            }
        }
        Operation::Delete => {
            let request = PasskeyDeleteRequest {
                principal: AuthenticatedPrincipal::from_credential(CallerCredential::Session(
                    &presented,
                ))
                .expect("session principal"),
                credential_id: CredentialId::new(vec![TARGET; 8]).expect("credential id"),
                now_ms,
                window: world.window,
                writer: LedgerWriterId::new([7; 16]),
            };
            match block_on(delete_passkey_with_session(
                &world.ledger,
                &REGISTERED,
                &world.model,
                world,
                world,
                request,
            )) {
                Ok(()) => Ok(()),
                Err(PasskeyDeleteError::Gate(refusal)) => Err(refusal),
                Err(
                    PasskeyDeleteError::Denied
                    | PasskeyDeleteError::Read(_)
                    | PasskeyDeleteError::Ledger(_)
                    | PasskeyDeleteError::Unconfirmed(_),
                ) => panic!("{operation:?}: not the gate"),
            }
        }
        Operation::Reissue => {
            match block_on(reissue_recovery_codes_with_session(
                &world.model,
                world,
                &presented,
                &FixedRng::new(CODE_SEED),
                now_ms,
                world.window,
            )) {
                Ok(_) => Ok(()),
                Err(RecoveryCodeReissueError::Gate(refusal)) => Err(refusal),
                Err(
                    RecoveryCodeReissueError::Random(_)
                    | RecoveryCodeReissueError::InvalidCodes
                    | RecoveryCodeReissueError::Reissue(_),
                ) => panic!("{operation:?}: not the gate"),
            }
        }
        Operation::ChangeContact => change_contact(world, &presented, now_ms),
        Operation::Invite => {
            // 認可の問い合わせと拒否の監査は起きてよい（`HOST-15`）ので、状態に数えない。
            let host = FakeHostAuthorizer::always(HostInjected::Respond(Decision::Allow));
            let sink = FakeAuthEventSink::always(SinkInjected::Accept);
            let clock = At(now_ms);
            let deps = AdminAuditDeps {
                host: &host,
                sink: &sink,
                clock: &clock,
            };
            let resource = ResourceId::new("tst-resource").expect("resource");
            let request = InvitationIssueRequest {
                presented: &presented,
                resource: &resource,
                role: PrincipalRole::Member,
                human_confirmed: true,
                now_ms,
                window: world.window,
            };
            block_on(issue_invitation_with_session(
                &world.model,
                &deps,
                request,
                Effect(world),
            ))
            .map_err(|e| match e.gate_refusal() {
                Some(refusal) => refusal,
                None => panic!("{operation:?}: not the gate"),
            })
        }
    }
}

/// 提示された値で連絡先の変更の入口を 1 回呼ぶ。
fn change_contact(
    world: &World,
    presented: &PresentedSession,
    now_ms: i64,
) -> Result<(), ReauthGateRefusal> {
    let request = ContactChangeRequest {
        presented,
        contact: Contact::new("tst@example.invalid".to_owned()).expect("contact"),
        now_ms,
        window: world.window,
    };
    match block_on(change_contact_with_session(
        &world.model,
        request,
        Effect(world),
    )) {
        Ok(()) => Ok(()),
        Err(ContactChangeError::Gate(refusal)) => Err(refusal),
    }
}

/// `world` の本人の復旧セッションを開始して値を返す。
fn recovery_session(world: &World) -> SecretString {
    let value = foreign_value(RECOVERY_SEED);
    begin_recovery(&world.model, &value, WHO, DONE);
    value
}

/// 復旧の完了の入口を 1 回呼ぶ。拒否の理由が `holder` だけになるよう、他の入力は正当にする。
fn recover(
    world: &World,
    holder: &AuthenticatedSession,
    now_ms: i64,
) -> Result<(), LedgerWriteError<EntranceRefusal>> {
    let credential = NewCredential::new(
        person(WHO),
        CredentialId::new(vec![ADDED; 8]).expect("credential id"),
    );
    let code = NewRecoveryCode::new(
        RecoveryCodeId::new(vec![ADDED]).expect("code id"),
        foreign_value(COMPLETION_CODE_SEED),
    )
    .expect("code");
    block_on(complete_recovery_ledger_first(
        LedgerWrite {
            ledger: &world.ledger,
            application: &REGISTERED,
            at_ms: now_ms,
            writer: LedgerWriterId::new([7; 16]),
        },
        &world.model,
        world,
        &world.model,
        holder,
        credential,
        vec![code],
    ))
}

/// 操作が 1 回成功したときの、`before` からの期待の状態。
fn expected_after(operation: Operation, before: Snapshot) -> Snapshot {
    let mut want = before;
    match operation {
        Operation::AddStart => want.states.0 += 1,
        Operation::AddFinish => {
            want.account.passkeys.push(ADDED);
            want.states.1 += 1;
            want.verifications += 1;
        }
        // 操作中のセッションは認証時刻とスコープを含めて変わらない（`SESS-34`）。
        Operation::Delete => {
            want.account.passkeys = vec![SPARE];
            want.ledger_appends += 1;
        }
        Operation::Reissue => want.account.recovery_codes = reissued_ids(),
        Operation::ChangeContact => {
            want.account.contact = Some("tst@example.invalid".to_owned());
        }
        Operation::Invite => want.account.invitations += 1,
    }
    want
}

/// 専用のエラー（再認証が要る）になる拒否か。
fn needs_reauthentication(got: Result<(), ReauthGateRefusal>) -> bool {
    got.is_err_and(|refusal| {
        refusal == ReauthGateRefusal::ReauthRequired
            && matches!(refusal.fold(), ReauthGateRejection::ReauthRequired(_))
    })
}

// SESS-38・SESS-45: 窓を過ぎたセッションの成功は 0 件で、拒否のたびに状態は変わらない。
#[test]
fn sess_38_a_stale_session_never_succeeds() {
    for origin in ORIGINS {
        for now_ms in [origin + WINDOW_MS, origin + WINDOW_MS + 1, EXPIRY - 1] {
            for operation in ALL {
                let (world, value, state_id) = World::new(origin);
                let before = world.snapshot(&value, now_ms);
                let label = format!("{operation:?} origin={origin} now={now_ms}");
                assert!(
                    before.session.is_some_and(|(at, _)| at == Some(origin)),
                    "{label}: the session is live"
                );
                let (mut succeeded, mut reauth_required, mut changed) = (0, 0, 0);
                for trial in 0..TRIALS {
                    let got = attempt(&world, operation, &value, &state_id, now_ms, trial);
                    succeeded += u64::from(got.is_ok());
                    reauth_required += u64::from(needs_reauthentication(got));
                    changed += u64::from(world.snapshot(&value, now_ms) != before);
                }
                assert!(succeeded == 0, "{label}: succeeded {succeeded}");
                assert!(
                    reauth_required == TRIALS,
                    "{label}: reauth required {reauth_required}"
                );
                assert!(changed == 0, "{label}: changed {changed}");
            }
        }
    }
}

// SESS-45: 拒否の後も同じセッションは有効で、本人の再認証の後は同じ要求が成功する。上の試験の空振りの防止。
#[test]
fn sess_45_the_same_session_works_after_reauthentication() {
    let now_ms = DONE + WINDOW_MS;
    for operation in ALL {
        let (world, value, state_id) = World::new(DONE);
        let before = world.snapshot(&value, now_ms);
        let refused = attempt(&world, operation, &value, &state_id, now_ms, 0);
        assert!(
            refused == Err(ReauthGateRefusal::ReauthRequired),
            "{operation:?}: refused first"
        );
        assert!(
            world.snapshot(&value, now_ms) == before,
            "{operation:?}: unchanged by the refusal"
        );

        attempt_reauthentication(&world.model, &value, now_ms).expect("reauthenticated");
        let want = expected_after(operation, world.snapshot(&value, now_ms));
        let got = attempt(&world, operation, &value, &state_id, now_ms, 1);
        assert!(
            got.is_ok(),
            "{operation:?}: succeeds after reauthentication"
        );
        assert!(
            world.snapshot(&value, now_ms) == want,
            "{operation:?}: only the expected change"
        );
    }
}

// SESS-38: 本番の完了の入口で作ったセッションでも、条件はそのセッションと本人を指す。
#[test]
fn sess_38_the_condition_points_at_the_issued_session() {
    let now_ms = DONE + 1;
    for operation in [
        Operation::AddFinish,
        Operation::Reissue,
        Operation::ChangeContact,
        Operation::Invite,
    ] {
        let (world, value, state_id) = World::new(DONE);
        let current = block_on(world.model.authenticate_session(&presented(&value), now_ms))
            .expect("store")
            .expect("live");
        let got = attempt(&world, operation, &value, &state_id, now_ms, 0);
        assert!(got.is_ok(), "{operation:?}");
        let conditions = world.conditions.lock().unwrap();
        assert!(conditions.len() == 1, "{operation:?}");
        let acting = &conditions[0];
        assert!(
            acting.session().expose() == current.session().expose()
                && acting.principal() == current.principal()
                && acting.principal() == &person(WHO)
                && acting.at_ms() == now_ms,
            "{operation:?}: another session"
        );
    }
}

#[cfg(test)]
mod credential_kind_contract_tests;
#[cfg(test)]
mod external_recovery_tests;
#[cfg(test)]
mod login_expiry_tests;
#[cfg(test)]
mod login_freshness_tests;
#[cfg(test)]
mod no_origin_tests;
#[cfg(test)]
mod recovery_use_tests;
#[cfg(test)]
mod window_boundary_tests;
#[cfg(test)]
mod window_change_tests;
