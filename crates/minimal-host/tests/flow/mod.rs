//! 判定の流れの共有部（`judgement_flow.rs` と `placement.rs` が同じ関数を呼ぶ。`LIB-5`・`LIB-7`）。
//! 呼び出し元は `mod support;` を持つ試験のバイナリ。結果は〔仮想〕〔モック〕（`ACPT-7`）。

use std::fmt;
use std::future::{Future, ready};
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::support::{FAR, NOW, pending, pending_key, plain, principal, run, secret};
use fandhe_auth_core::attempt_gate::{AttemptDecision, AttemptGate, AttemptKind};
use fandhe_auth_core::db_contract::{
    AuthenticatedSession, ChangeKind, Contact, HeldPendingAuthz, NewPendingAuthz,
    PendingAuthzCapacity, PendingAuthzKey, PendingAuthzStore, PresentedInvitation,
    PresentedSession, PrincipalId, Recorded, SessionLineageId, SessionRecord, SessionRevocation,
    SessionStore, SessionValueHash, StoreError,
};
use fandhe_auth_core::external_assertion::{AssertionIssuer, ExternalSubject};
use fandhe_auth_core::external_login::{
    ConnectionId, PluginError, PluginId, ReauthRequirement, RegisteredConnection,
};
use fandhe_auth_core::host_authorizer::{
    ActorId, AdminAction, AuthorizeError, Decision, ResourceId, authorize_admin_action,
};
use fandhe_auth_core::invitation::{InviteValueFormat, verify_invitation};
use fandhe_auth_core::outbound_http::{ConnectionOutbound, OutboundAllowlist, OutboundError};
use fandhe_auth_core::pending_authz_display::{PendingAuthzDisplay, pending_authz_display};
use fandhe_auth_core::ports::{Rng, RngError};
use fandhe_auth_core::screen_access::{AccessDecision, Screen, SessionState};
use fandhe_auth_core::secret_provider::{SecretError, SecretProvider};
use fandhe_auth_minimal_host::{
    FixedAuthorizer, FixedClock, FixedHttp, FixedRng, HostError, HostPorts, MemorySink,
    MinimalHost, MockPlugin, StubSecrets,
};

pub const CONNECTION: &str = "registered";
pub const PLUGIN: &str = "mock";

#[derive(Debug, Clone, Copy)]
pub enum Method {
    Oidc,
    OAuth,
}

/// host の組み立て。[`Setup::normal`] は全て正常で、失敗の試験は 1 項目だけを替える。
#[derive(Debug, Clone, Copy)]
pub struct Setup {
    pub method: Method,
    pub now_ms: i64,
    pub seed: u64,
    pub rng_failure: Option<RngError>,
    pub http: Result<u16, OutboundError>,
    pub secret_failure: Option<SecretError>,
    pub authz: Result<Decision, AuthorizeError>,
}

impl Setup {
    pub fn normal() -> Self {
        Self {
            method: Method::Oidc,
            now_ms: NOW,
            seed: 1,
            rng_failure: None,
            http: Ok(200),
            secret_failure: None,
            authz: Ok(Decision::Allow),
        }
    }

    /// Plugin を登録した、起動前の host。
    pub fn built(self) -> MinimalHost {
        let rng = self
            .rng_failure
            .map_or_else(|| FixedRng::seeded(self.seed), FixedRng::failing);
        let secrets = self.secret_failure.map_or_else(
            || StubSecrets::new(vec![ConnectionId::new(CONNECTION).unwrap()]),
            StubSecrets::failing,
        );
        let ports = HostPorts::new(
            FixedClock::new(self.now_ms),
            rng,
            FixedHttp::new(self.http),
            secrets,
            MemorySink::new(Ok(())),
            FixedAuthorizer::new(self.authz),
        );
        let mut host =
            MinimalHost::new(&crate::host_config::config(), ports).expect("test config is valid");
        let id = PluginId::new(PLUGIN).unwrap();
        let issuer = AssertionIssuer::new("https://idp.example").unwrap();
        let subject = ExternalSubject::new("subject").unwrap();
        let plugin = match self.method {
            Method::Oidc => MockPlugin::oidc(id, issuer, subject, Ok(())),
            Method::OAuth => MockPlugin::oauth(id, issuer, subject, Ok(())),
        };
        host.register_plugin(plugin).unwrap();
        host
    }

    pub fn started(self) -> MinimalHost {
        let mut host = self.built();
        host.start().unwrap();
        host
    }
}

/// 流れが止まった段と種別。値は持たない（`SECR-23`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stop {
    Accept(HostError),
    /// 外向きの文言。
    Authz(String),
    Invite,
    PendingHold(StoreError),
    PendingInvalid,
    PendingUnavailable,
    Rng(RngError),
    Plugin,
    Begin(PluginError),
    Secret(SecretError),
    Complete(PluginError),
    Session(StoreError),
    NotRendered,
    Revoke(StoreError),
}

/// 通り切った流れの結果。
#[derive(PartialEq, Eq)]
pub struct Trace {
    pub before_revoke: AccessDecision,
    pub after_revoke: AccessDecision,
    pub value_hash: [u8; 32],
}

/// 失敗の表示にセッションの値のハッシュを出さない（`SECR-23`）。
impl fmt::Debug for Trace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Trace")
            .field("before_revoke", &self.before_revoke)
            .field("after_revoke", &self.after_revoke)
            .finish_non_exhaustive()
    }
}

/// 保留して読み返し、表示の判定が `Shown` のときだけ進む。
pub fn pending_step<S: PendingAuthzStore>(store: &S, now_ms: i64) -> Result<(), Stop> {
    let key = plain();
    let capacity = PendingAuthzCapacity::new(NonZeroU32::MIN);
    run(store.hold_pending_authz(&pending(&key), capacity)).map_err(Stop::PendingHold)?;
    let found = run(store.find_pending_authz(&pending_key(&key), now_ms));
    match pending_authz_display(found, now_ms) {
        PendingAuthzDisplay::Shown(_) => Ok(()),
        PendingAuthzDisplay::Unavailable => Err(Stop::PendingUnavailable),
        _ => Err(Stop::PendingInvalid),
    }
}

/// 保存先の答えから画面の到達を決め、認証できたセッションと一緒に返す。
///
/// 写しは試験の接着部で、正式な形は未決（`TASK-217`）。保存先の失敗は 5 状態に丸めず止める（`AVLB-22`）。
/// `None` は理由を区別できないので、有効でない状態の 1 つに写す。
fn screen_step(
    host: &MinimalHost,
    presented: &PresentedSession,
    now_ms: i64,
) -> Result<(Option<AuthenticatedSession>, AccessDecision), Stop> {
    let found = run(host.store().authenticate_session(presented, now_ms)).map_err(Stop::Session)?;
    let state = if found.is_some() {
        SessionState::Valid
    } else {
        SessionState::Revoked
    };
    Ok((found, Screen::Home.access_rule().decide(state)))
}

/// 要求ごとに作り、`admit` 1 回だけ決めた答えを返す試験用の口（`HOST-26`）。2 回目以降は拒否する。
/// 前段の試行の制限そのものではない（実物は `admit` の中で前段に問い、前段がその 1 回を数える）。
pub struct OnceGate {
    answer: AttemptDecision,
    asked: AtomicBool,
}

impl OnceGate {
    pub fn new(answer: AttemptDecision) -> Self {
        Self {
            answer,
            asked: AtomicBool::new(false),
        }
    }
}

impl AttemptGate for OnceGate {
    async fn admit(&self, _: AttemptKind, _: Option<&PrincipalId>) -> AttemptDecision {
        if self.asked.swap(true, Ordering::SeqCst) {
            return AttemptDecision::Deny;
        }
        self.answer
    }
}

/// 前段が許可する [`flow_with_gate`]。
pub fn flow(host: &MinimalHost, invite_expires_at_ms: i64) -> Result<Trace, Stop> {
    let gate = OnceGate::new(AttemptDecision::Allow);
    flow_with_gate(host, &gate, invite_expires_at_ms)
}

/// 各段は本体の公開 API の結果だけで進み、失敗した段で止まる。
///
/// `invite_expires_at_ms` は、この段で保存先に置く招待の期限。
pub fn flow_with_gate(
    host: &MinimalHost,
    gate: &OnceGate,
    invite_expires_at_ms: i64,
) -> Result<Trace, Stop> {
    let flow = host.accept().map_err(Stop::Accept)?;
    let host: &MinimalHost = &flow;
    let ports = host.ports();
    let now_ms = ports.clock().now();

    let actor = ActorId::new("admin").unwrap();
    let resource = ResourceId::new("invitation").unwrap();
    let _authorized = run(authorize_admin_action(
        ports.authorizer(),
        &actor,
        AdminAction::Invite,
        &resource,
    ))
    .map_err(|denied| Stop::Authz(denied.to_string()))?;

    // 招待の検証。招待は試験の準備として保存先に置く。
    let invite = plain();
    let presented = || PresentedInvitation::new(secret(&invite));
    let contact = Contact::new("invitee@example.invalid".to_owned()).expect("contact");
    let seeded = presented().expect("invitation");
    run(host
        .store()
        .seed_invitation_with_contact(&seeded, &contact, invite_expires_at_ms))
    .expect("seed");
    let format = InviteValueFormat::new(1, 128).unwrap();
    let _verified = run(verify_invitation(
        gate,
        host.store(),
        presented(),
        &format,
        now_ms,
    ))
    .map_err(|_| Stop::Invite)?;

    pending_step(host.store(), now_ms)?;

    // セッションの値と系譜 ID は乱数の口から作る。作れなければ始めない。
    let mut bytes = [0; 32];
    ports.rng().fill(&mut bytes).map_err(Stop::Rng)?;
    let value: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    let mut lineage = [0; 16];
    ports.rng().fill(&mut lineage).map_err(Stop::Rng)?;
    let mut value_hash = [0; 32];
    value_hash
        .copy_from_slice(ring::digest::digest(&ring::digest::SHA256, value.as_bytes()).as_ref());

    plugin_step(host)?;

    // 模擬の完了は検証済みの印ではないので、本人は試験の固定値で対応付ける（`TASK-743` 待ち）。
    let record = SessionRecord::at_login(
        SessionLineageId::new(lineage.to_vec()).unwrap(),
        principal(1),
        SessionValueHash::new(value_hash),
        now_ms,
        FAR,
        fandhe_auth_core::auth_config::AuthConfig::new().session_idle_timeout(),
        // 行を作る直前に時計の口から取り直す（作成時刻を使い回さない）。
        ports.clock().now(),
    )
    .expect("row");
    run(host
        .store()
        .insert_session(Recorded::new(record, ChangeKind::Issuance)))
    .map_err(Stop::Session)?;
    let presented = PresentedSession::new(secret(&value)).unwrap();
    let (Some(authenticated), before_revoke @ AccessDecision::Render) =
        screen_step(host, &presented, now_ms)?
    else {
        return Err(Stop::NotRendered);
    };

    let revocation = SessionRevocation::new(authenticated.session().clone(), now_ms);
    run(host
        .store()
        .revoke_session(Recorded::new(revocation, ChangeKind::Revocation)))
    .map_err(Stop::Revoke)?;
    let (_, after_revoke) = screen_step(host, &presented, now_ms)?;

    Ok(Trace {
        before_revoke,
        after_revoke,
        value_hash,
    })
}

/// 模擬 Plugin の開始と完了を、秘密の提供と接続に絞った通信の口で流す。
fn plugin_step(host: &MinimalHost) -> Result<(), Stop> {
    let id = PluginId::new(PLUGIN).unwrap();
    let plugin = host.plugin(&id).ok_or(Stop::Plugin)?;
    let connection_id = ConnectionId::new(CONNECTION).unwrap();
    let connection = RegisteredConnection::new(connection_id.clone(), id);
    plugin
        .begin(&connection, ReauthRequirement::NotRequired)
        .map_err(Stop::Begin)?;
    let secrets =
        run(host.ports().secrets().connection_secrets(&connection_id)).map_err(Stop::Secret)?;
    let allowlist = OutboundAllowlist::new(connection_id.clone(), [MockPlugin::TOKEN_URL]).unwrap();
    let outbound = ConnectionOutbound::new(&allowlist, host.ports().http());
    let completion =
        run(plugin.complete(&connection, &secrets, &outbound)).map_err(Stop::Complete)?;
    if completion.identity_key().connection_id() != &connection_id {
        return Err(Stop::Plugin);
    }
    Ok(())
}

pub fn session_count(host: &MinimalHost) -> usize {
    run(host
        .store()
        .list_principal_sessions(&principal(1), None, NOW))
    .unwrap()
    .len()
}

/// 指定の誤りを返す保留の保存先。`hold` が `Ok` なら保存だけ成功させ、他の 3 操作は `error` を返す。
pub struct FailingPending {
    pub hold: Result<(), StoreError>,
    pub error: StoreError,
}

impl PendingAuthzStore for FailingPending {
    fn hold_pending_authz(
        &self,
        _: &NewPendingAuthz,
        _: PendingAuthzCapacity,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(self.hold)
    }

    fn find_pending_authz(
        &self,
        _: &PendingAuthzKey,
        _: i64,
    ) -> impl Future<Output = Result<Option<HeldPendingAuthz>, StoreError>> + Send {
        ready(Err(self.error))
    }

    fn resume_pending_authz(
        &self,
        _: &PendingAuthzKey,
        _: i64,
    ) -> impl Future<Output = Result<Option<HeldPendingAuthz>, StoreError>> + Send {
        ready(Err(self.error))
    }

    fn purge_expired_pending_authz(
        &self,
        _: i64,
    ) -> impl Future<Output = Result<u64, StoreError>> + Send {
        ready(Err(self.error))
    }
}

/// ポートごとの失敗と、止まる段（`LIB-7`）。
pub fn port_failure_cases() -> Vec<(Setup, Stop)> {
    let normal = Setup::normal();
    let mut cases = Vec::new();

    // HOST-15: 理由が違っても外向きは同じ拒否。
    for authz in [
        Ok(Decision::Deny),
        Err(AuthorizeError::Unavailable),
        Err(AuthorizeError::Timeout),
        Err(AuthorizeError::Failed),
    ] {
        let setup = Setup { authz, ..normal };
        cases.push((setup, Stop::Authz("admin action not permitted".to_owned())));
    }
    // HOST-2
    for e in [RngError::Unavailable, RngError::Timeout] {
        let setup = Setup {
            rng_failure: Some(e),
            ..normal
        };
        cases.push((setup, Stop::Rng(e)));
    }
    // HOST-5
    for e in [
        SecretError::Missing,
        SecretError::Unavailable,
        SecretError::Timeout,
        SecretError::PermissionDenied,
    ] {
        let setup = Setup {
            secret_failure: Some(e),
            ..normal
        };
        cases.push((setup, Stop::Secret(e)));
    }
    // HOST-7
    for (http, e) in [
        (Err(OutboundError::Denied), PluginError::IdpUnavailable),
        (Err(OutboundError::Tls), PluginError::IdpUnavailable),
        (Err(OutboundError::Timeout), PluginError::IdpUnavailable),
        (Err(OutboundError::Unavailable), PluginError::IdpUnavailable),
        (
            Err(OutboundError::InvalidResponse),
            PluginError::InvalidResponse,
        ),
        (Ok(302), PluginError::InvalidResponse),
        (Ok(500), PluginError::IdpUnavailable),
    ] {
        cases.push((Setup { http, ..normal }, Stop::Complete(e)));
    }
    cases
}
