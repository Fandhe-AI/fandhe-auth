//! 契約の型と行の相互変換。欄は空白区切りで、可変長の値は 16 進。
//!
//! 行は秘密値を含みうるので `SecretString` で持ち、表示しない（`SECR-6`・`SECR-23`・`SECR-26`）。
//! 組み直せない入力と知らない列挙の値は `None` にして、別の値へ丸めない。

use std::collections::BTreeMap;
use std::fmt::{Display, Write as _};
use std::num::NonZeroU32;
use std::str::{FromStr, SplitAsciiWhitespace};

use fandhe_auth_core::db_contract::*;
use fandhe_auth_core::external_login::{
    ClientSecretMethod, ConnectionConfig, ConnectionId, OAuthConnectionConfig,
    OidcConnectionConfig, PluginId, SamlConnectionConfig,
};
use fandhe_auth_core::outbound_http::OutboundAllowlist;
use fandhe_auth_core::plugin_registry::SubjectSource;
use fandhe_auth_core::signing_alg::SigningAlg;
use fandhe_auth_secret::SecretString;

/// 行の組み立て。
pub struct W(Vec<SecretString>);

// SECR-11・SECR-13: 中の値を出さない固定の文字列にする。
impl std::fmt::Debug for W {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("W").finish_non_exhaustive()
    }
}

impl W {
    pub fn new(word: &str) -> Self {
        Self(vec![SecretString::new(word)])
    }

    pub fn word(mut self, word: &str) -> Self {
        self.0.push(SecretString::new(word));
        self
    }

    pub fn bytes(mut self, bytes: &[u8]) -> Self {
        let mut s = String::from("h");
        for b in bytes {
            let _ = write!(s, "{b:02x}");
        }
        self.0.push(SecretString::new(s));
        self
    }

    pub fn text(self, text: &str) -> Self {
        self.bytes(text.as_bytes())
    }

    pub fn num(mut self, n: impl Display) -> Self {
        self.0.push(SecretString::new(n.to_string()));
        self
    }

    pub fn opt<T>(self, value: Option<T>, put: impl FnOnce(Self, T) -> Self) -> Self {
        match value {
            Some(v) => put(self.word("some"), v),
            None => self.word("none"),
        }
    }

    pub fn finish(self) -> SecretString {
        let parts: Vec<&str> = self.0.iter().map(SecretString::expose).collect();
        SecretString::new(parts.join(" "))
    }
}

/// 行の読み取り。
pub struct R<'a>(SplitAsciiWhitespace<'a>);

// SECR-11・SECR-13: 中の値を出さない固定の文字列にする。
impl std::fmt::Debug for R<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("R").finish_non_exhaustive()
    }
}

impl<'a> R<'a> {
    pub fn new(line: &'a str) -> Self {
        Self(line.split_ascii_whitespace())
    }

    pub fn word(&mut self) -> Option<&'a str> {
        self.0.next()
    }

    pub fn bytes(&mut self) -> Option<Vec<u8>> {
        let hex = self.word()?.strip_prefix('h')?;
        if !hex.len().is_multiple_of(2) || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
            .collect()
    }

    pub fn array32(&mut self) -> Option<[u8; 32]> {
        self.bytes()?.try_into().ok()
    }

    pub fn text(&mut self) -> Option<String> {
        String::from_utf8(self.bytes()?).ok()
    }

    pub fn secret(&mut self) -> Option<SecretString> {
        self.text().map(SecretString::new)
    }

    pub fn num<T: FromStr>(&mut self) -> Option<T> {
        self.word()?.parse().ok()
    }

    /// 外側の `None` は読めない行、内側の `None` は値が無いこと。
    pub fn opt<T>(&mut self, get: impl FnOnce(&mut Self) -> Option<T>) -> Option<Option<T>> {
        match self.word()? {
            "some" => get(self).map(Some),
            "none" => Some(None),
            _ => None,
        }
    }

    pub fn list<T>(&mut self, mut get: impl FnMut(&mut Self) -> Option<T>) -> Option<Vec<T>> {
        let n: usize = self.num()?;
        (0..n).map(|_| get(self)).collect()
    }
}

pub fn put_list<T>(w: W, items: &[T], put: impl Fn(W, &T) -> W) -> W {
    items.iter().fold(w.num(items.len()), put)
}

/// 知らない値は `None`。
pub fn error_name(e: StoreError) -> Option<&'static str> {
    Some(match e {
        StoreError::Retryable => "retryable",
        StoreError::Unknown => "unknown",
        StoreError::Rejected(r) => match r {
            Rejection::AlreadyRegistered => "rejected:already_registered",
            Rejection::AlreadyConsumed => "rejected:already_consumed",
            Rejection::Expired => "rejected:expired",
            Rejection::Reused => "rejected:reused",
            Rejection::CapacityReached => "rejected:capacity_reached",
            Rejection::AlreadyLinked => "rejected:already_linked",
            Rejection::LastLoginMethod => "rejected:last_login_method",
            Rejection::Collision => "rejected:collision",
            Rejection::ActorNotAccepted => "rejected:actor_not_accepted",
            _ => return None,
        },
        _ => return None,
    })
}

pub fn error_from(name: &str) -> Option<StoreError> {
    let rejected = |r| Some(StoreError::Rejected(r));
    match name {
        "retryable" => Some(StoreError::Retryable),
        "unknown" => Some(StoreError::Unknown),
        "rejected:already_registered" => rejected(Rejection::AlreadyRegistered),
        "rejected:already_consumed" => rejected(Rejection::AlreadyConsumed),
        "rejected:expired" => rejected(Rejection::Expired),
        "rejected:reused" => rejected(Rejection::Reused),
        "rejected:capacity_reached" => rejected(Rejection::CapacityReached),
        "rejected:already_linked" => rejected(Rejection::AlreadyLinked),
        "rejected:last_login_method" => rejected(Rejection::LastLoginMethod),
        "rejected:collision" => rejected(Rejection::Collision),
        "rejected:actor_not_accepted" => rejected(Rejection::ActorNotAccepted),
        _ => None,
    }
}

const KINDS: [(&str, ChangeKind); 10] = [
    ("issuance", ChangeKind::Issuance),
    ("revocation", ChangeKind::Revocation),
    ("link", ChangeKind::Link),
    ("unlink", ChangeKind::Unlink),
    ("principal_creation", ChangeKind::PrincipalCreation),
    ("grant_issuance", ChangeKind::FirstPasskeyGrantIssuance),
    (
        "grant_consumption",
        ChangeKind::FirstPasskeyGrantConsumption,
    ),
    ("reauthentication", ChangeKind::Reauthentication),
    (
        "administrator_invitation_issuance",
        ChangeKind::AdministratorInvitationIssuance,
    ),
    (
        "administrator_reinvitation_issuance",
        ChangeKind::AdministratorReinvitationIssuance,
    ),
];

/// 記録の種別の列を全部送る。知らない種別は読めない語にする（子が拒否する）。
pub fn put_recorded<C>(w: W, recorded: Recorded<C>, put: impl FnOnce(W, C) -> W) -> W {
    let (change, records) = recorded.into_parts();
    let w = put_list(w, &records, |w, r| {
        let name = KINDS.iter().find(|(_, k)| *k == r.kind());
        w.word(name.map_or("uncodable", |(n, _)| n))
    });
    put(w, change)
}

pub fn get_kinds(r: &mut R) -> Option<Vec<ChangeKind>> {
    r.list(|r| {
        let word = r.word()?;
        KINDS.iter().find(|(n, _)| *n == word).map(|(_, k)| *k)
    })
}

pub fn recorded<C>(change: C, kinds: &[ChangeKind]) -> Option<Recorded<C>> {
    let (first, rest) = kinds.split_first()?;
    Some(
        rest.iter()
            .fold(Recorded::new(change, *first), |c, k| c.with_kind(*k)),
    )
}

pub fn put_principal(w: W, p: &PrincipalId) -> W {
    w.bytes(p.as_bytes())
}

pub fn get_principal(r: &mut R) -> Option<PrincipalId> {
    PrincipalId::new(r.bytes()?)
}

pub fn get_session_id(r: &mut R) -> Option<SessionId> {
    SessionId::new(r.text()?)
}

/// 知らないスコープは読めない語にする（子が拒否する）。
pub fn put_session_scope(w: W, scope: SessionScope) -> W {
    w.word(match scope {
        SessionScope::Standard => "standard",
        SessionScope::RecoveryPasskeyRegistration => "recovery",
        _ => "uncodable",
    })
}

pub fn get_session_scope(r: &mut R) -> Option<SessionScope> {
    match r.word()? {
        "standard" => Some(SessionScope::Standard),
        "recovery" => Some(SessionScope::RecoveryPasskeyRegistration),
        _ => None,
    }
}

pub fn put_session_record(w: W, s: &SessionRecord) -> W {
    w.bytes(s.lineage().as_bytes())
        .bytes(s.principal().as_bytes())
        .bytes(&s.value_hash().expose())
        .num(s.created_at_ms())
        .opt(s.auth_time_ms(), W::num)
        .num(s.last_active_at_ms())
        .num(s.expires_at_ms())
        .num(s.idle_timeout_ms())
        .opt(s.revoked_at_ms(), W::num)
        .opt(s.handle().map(SessionHandle::as_str), W::text)
}

/// 公開の構築子はログイン時の形だけなので、それ以外の値は組み直せない。
pub fn get_session_record(r: &mut R) -> Option<SessionRecord> {
    let lineage = SessionLineageId::new(r.bytes()?)?;
    let principal = get_principal(r)?;
    let hash = SessionValueHash::new(r.array32()?);
    let created: i64 = r.num()?;
    let auth: Option<i64> = r.opt(R::num)?;
    let [active, expires]: [i64; 2] = [r.num()?, r.num()?];
    let idle: i64 = r.num()?;
    let idle = std::time::Duration::from_millis(u64::try_from(idle).ok()?);
    let revoked: Option<i64> = r.opt(R::num)?;
    let handle = r.opt(R::text)?;
    if active != created || revoked.is_some() {
        return None;
    }
    let construct = match auth {
        Some(t) if t == created => SessionRecord::at_login,
        None => SessionRecord::at_login_without_active_auth,
        Some(_) => return None,
    };
    // 電文に現在の時刻は無い。未来の作成時刻の検査は送り手で済み、復号では期限の検査だけが効く。
    let record = construct(lineage, principal, hash, created, expires, idle, created).ok()?;
    match handle {
        Some(h) => Some(record.with_handle(SessionHandle::new(h)?)),
        None => Some(record),
    }
}

pub fn put_summary(w: W, s: &PrincipalSessionSummary) -> W {
    w.num(s.created_at_ms())
        .opt(s.auth_time_ms(), W::num)
        .num(s.last_active_at_ms())
        .num(s.expires_at_ms())
        .num(s.is_current())
        .opt(s.handle().map(SessionHandle::as_str), W::text)
}

pub fn get_summary(r: &mut R) -> Option<PrincipalSessionSummary> {
    let summary =
        PrincipalSessionSummary::new(r.num()?, r.opt(R::num)?, r.num()?, r.num()?, r.num()?);
    match r.opt(R::text)? {
        Some(h) => Some(summary.with_handle(SessionHandle::new(h)?)),
        None => Some(summary),
    }
}

fn put_scope(w: W, scope: &AuthCodeScope) -> W {
    let tokens: Vec<&str> = scope.iter().collect();
    put_list(w, &tokens, |w, t| w.text(t))
}

fn get_scope(r: &mut R) -> Option<AuthCodeScope> {
    AuthCodeScope::new(r.list(R::text)?)
}

pub fn get_client(r: &mut R) -> Option<AuthCodeClientId> {
    AuthCodeClientId::new(r.bytes()?)
}

fn get_redirect(r: &mut R) -> Option<AuthCodeRedirectUri> {
    AuthCodeRedirectUri::new(r.text()?)
}

fn get_pkce(r: &mut R) -> Option<PkceS256Challenge> {
    PkceS256Challenge::new(&r.bytes()?)
}

pub fn put_grant(w: W, g: &AuthCodeGrant) -> W {
    let w = w
        .bytes(g.id().as_bytes())
        .bytes(g.client().as_bytes())
        .text(g.redirect_uri().as_str())
        .bytes(g.pkce().as_bytes());
    put_scope(w, g.scope()).num(g.auth_time_ms())
}

pub fn get_grant(r: &mut R) -> Option<AuthCodeGrant> {
    Some(AuthCodeGrant::new(
        AuthCodeGrantId::new(r.bytes()?)?,
        get_client(r)?,
        get_redirect(r)?,
        get_pkce(r)?,
        get_scope(r)?,
        r.num()?,
    ))
}

pub fn get_code_value(r: &mut R) -> Option<AuthCodeValue> {
    AuthCodeValue::new(r.secret()?)
}

pub fn put_new_code(w: W, c: &NewAuthCode) -> W {
    let w = w.text(c.value().secret().expose());
    put_grant(w, c.grant())
        .text(c.session().expose())
        .num(c.expires_at_ms())
}

pub fn get_new_code(r: &mut R) -> Option<NewAuthCode> {
    Some(NewAuthCode::new(
        get_code_value(r)?,
        get_grant(r)?,
        get_session_id(r)?,
        r.num()?,
    ))
}

pub fn put_binding(w: W, b: &AuthCodeBinding) -> W {
    w.bytes(b.client().as_bytes())
        .opt(b.redirect_uri(), |w, u| w.text(u.as_str()))
        .opt(b.pkce(), |w, p| w.bytes(p.as_bytes()))
}

pub fn get_binding(r: &mut R) -> Option<AuthCodeBinding> {
    Some(AuthCodeBinding::new(
        get_client(r)?,
        r.opt(get_redirect)?,
        r.opt(get_pkce)?,
    ))
}

pub fn put_token_set(w: W, t: &IssuedTokenSet) -> W {
    put_refresh(w, t.refresh())
        .bytes(t.access_jti().as_bytes())
        .num(t.access_expires_at_ms())
}

pub fn get_token_set(r: &mut R) -> Option<IssuedTokenSet> {
    Some(IssuedTokenSet::new(
        get_refresh(r)?,
        AccessTokenJti::new(r.bytes()?)?,
        r.num()?,
    ))
}

pub fn put_refresh(w: W, n: &NewRefresh) -> W {
    w.bytes(n.jti().as_bytes())
        .text(n.secret().expose())
        .num(n.expires_at_ms())
}

pub fn get_refresh(r: &mut R) -> Option<NewRefresh> {
    NewRefresh::new(RefreshJti::new(r.bytes()?)?, r.secret()?, r.num()?)
}

pub fn put_rotation(w: W, c: &RefreshRotation) -> W {
    let w = w
        .text(c.presented().secret().expose())
        .bytes(c.client().as_bytes());
    put_refresh(w, c.next()).num(c.now_ms())
}

pub fn get_rotation(r: &mut R) -> Option<RefreshRotation> {
    RefreshRotation::new(
        PresentedRefresh::new(r.secret()?)?,
        get_client(r)?,
        get_refresh(r)?,
        r.num()?,
    )
}

fn put_request(w: W, q: &PendingAuthzRequest) -> W {
    let w = w
        .bytes(q.client().as_bytes())
        .text(q.redirect_uri().as_str())
        .bytes(q.pkce().as_bytes());
    put_scope(w, q.scope())
        .opt(q.nonce(), |w, v| w.text(v.expose()))
        .opt(q.state(), |w, v| w.text(v.expose()))
        .opt(q.max_age_s(), W::num)
        .opt(q.prompt(), |w, p| {
            let tokens: Vec<&str> = p.iter().collect();
            put_list(w, &tokens, |w, t| w.text(t))
        })
}

fn get_request(r: &mut R) -> Option<PendingAuthzRequest> {
    Some(PendingAuthzRequest::new(
        get_client(r)?,
        get_redirect(r)?,
        get_pkce(r)?,
        get_scope(r)?,
        r.opt(|r| PendingAuthzNonce::new(r.secret()?))?,
        r.opt(|r| PendingAuthzState::new(r.secret()?))?,
        r.opt(R::num)?,
        r.opt(|r| PendingAuthzPrompt::new(r.list(R::text)?))?,
    ))
}

pub fn put_new_pending(w: W, p: &NewPendingAuthz, capacity: PendingAuthzCapacity) -> W {
    let w = w.text(p.key().secret().expose());
    put_request(w, p.request())
        .num(p.created_at_ms())
        .num(p.expires_at_ms())
        .num(capacity.get())
}

pub fn get_new_pending(r: &mut R) -> Option<(NewPendingAuthz, PendingAuthzCapacity)> {
    let key = PendingAuthzKey::new(r.secret()?)?;
    let pending = NewPendingAuthz::new(key, get_request(r)?, r.num()?, r.num()?)?;
    let capacity = PendingAuthzCapacity::new(r.num::<NonZeroU32>()?);
    Some((pending, capacity))
}

pub fn put_held(w: W, h: &HeldPendingAuthz) -> W {
    put_request(w, h.request())
        .num(h.created_at_ms())
        .num(h.expires_at_ms())
}

pub fn get_held(r: &mut R) -> Option<HeldPendingAuthz> {
    HeldPendingAuthz::new(get_request(r)?, r.num()?, r.num()?)
}

pub fn put_webauthn(w: W, s: &WebauthnState) -> W {
    w.bytes(s.id().as_bytes())
        .num(s.expires_at_ms())
        .bytes(&s.payload().expose())
}

pub fn get_webauthn(r: &mut R) -> Option<WebauthnState> {
    let id = WebauthnStateId::new(r.bytes()?)?;
    let expires = r.num()?;
    Some(WebauthnState::new(
        id,
        expires,
        WebauthnStatePayload::new(r.bytes()?)?,
    ))
}

pub fn put_device(w: W, d: &NewDeviceRequest) -> W {
    w.bytes(d.id().as_bytes()).num(d.expires_at_ms())
}

pub fn get_device_id(r: &mut R) -> Option<DeviceRequestId> {
    DeviceRequestId::new(r.bytes()?)
}

pub fn get_device(r: &mut R) -> Option<NewDeviceRequest> {
    Some(NewDeviceRequest::new(get_device_id(r)?, r.num()?))
}

pub const DEVICE_STATES: [(&str, DeviceRequestState); 5] = [
    ("pending", DeviceRequestState::Pending),
    ("approved", DeviceRequestState::Approved),
    ("denied", DeviceRequestState::Denied),
    ("exchanged", DeviceRequestState::Exchanged),
    ("expired", DeviceRequestState::Expired),
];

pub fn device_state_name(s: DeviceRequestState) -> &'static str {
    match s {
        DeviceRequestState::Pending => "pending",
        DeviceRequestState::Approved => "approved",
        DeviceRequestState::Denied => "denied",
        DeviceRequestState::Exchanged => "exchanged",
        DeviceRequestState::Expired => "expired",
    }
}

pub fn get_device_state(r: &mut R) -> Option<DeviceRequestState> {
    let word = r.word()?;
    DEVICE_STATES
        .iter()
        .find(|(n, _)| *n == word)
        .map(|(_, s)| *s)
}

pub fn put_signing_alg(w: W, alg: SigningAlg) -> W {
    w.word(alg.header_name())
}

pub fn get_signing_alg(r: &mut R) -> Option<SigningAlg> {
    let word = r.word()?;
    SigningAlg::ALL
        .into_iter()
        .find(|a| a.header_name() == word)
}

pub fn put_signing_key(w: W, k: &NewSigningKey) -> W {
    put_signing_alg(w.text(k.kid().as_str()), k.alg())
}

pub fn get_signing_key(r: &mut R) -> Option<NewSigningKey> {
    Some(NewSigningKey::new(
        SigningKeyId::new(r.text()?)?,
        get_signing_alg(r)?,
    ))
}

pub fn put_issuance(w: W, i: &NewIssuance) -> W {
    w.bytes(i.request_id().as_bytes())
        .bytes(i.record().principal().as_bytes())
        .bytes(i.record().client().as_bytes())
        .num(i.record().at_ms())
}

pub fn get_issuance_id(r: &mut R) -> Option<IssuanceRequestId> {
    IssuanceRequestId::new(r.bytes()?)
}

pub fn get_issuance(r: &mut R) -> Option<NewIssuance> {
    let id = get_issuance_id(r)?;
    let record = PrincipalClientIssuance::new(
        get_principal(r)?,
        IssuedClientId::new(r.bytes()?)?,
        r.num()?,
    );
    Some(NewIssuance::new(id, record))
}

// 接続の設定は欄を 1 つも落とさずに運ぶ。読めない方式・値は `None` にする。
pub fn put_registration(w: W, g: &ExternalRegistration) -> W {
    let c = g.config();
    let w = w
        .text(c.connection_id().as_str())
        .text(c.plugin_id().as_str());
    let w = if let Some(s) = c.oidc_config() {
        let w = w.word("oidc");
        let w = w.opt(s.issuer(), W::text).opt(s.client_id(), W::text);
        let w = w
            .opt(s.id_token_signing_alg(), W::text)
            .opt(s.jwks_uri(), W::text)
            .opt(s.token_endpoint(), W::text);
        let w = put_texts(w, s.code_challenge_methods())
            .opt(s.client_secret_method(), put_send)
            .opt(s.authorization_endpoint(), W::text)
            .opt(s.redirect_uri(), W::text);
        put_texts(w, s.allowed_scopes())
    } else if let Some(s) = c.oauth_config() {
        let w = w.word("oauth");
        let w = w
            .opt(s.client_id(), W::text)
            .opt(s.authorization_endpoint(), W::text)
            .opt(s.token_endpoint(), W::text)
            .opt(s.userinfo_endpoint(), W::text);
        let w = put_texts(w, s.code_challenge_methods())
            .opt(s.subject_source(), put_source)
            .opt(s.client_secret_method(), put_send)
            .opt(s.redirect_uri(), W::text)
            .opt(s.identity_namespace(), W::text);
        put_texts(w, s.allowed_scopes())
    } else if let Some(s) = c.saml_config() {
        let w = w.word("saml");
        let w = w
            .opt(s.idp_entity_id(), W::text)
            .opt(s.idp_verification_key(), W::text)
            .opt(s.signing_alg(), W::text)
            .opt(s.sp_audience(), W::text)
            .opt(s.acs_url(), W::text);
        let pairs: Vec<(&String, &String)> = s.authn_context_map().iter().collect();
        put_list(w, &pairs, |w, (k, v)| w.text(k).text(v))
    } else {
        w.word("uncodable")
    };
    w.opt(c.allowlist(), |w, list| {
        let w = w.text(list.connection_id().as_str());
        put_texts(w, &list.destination_urls())
    })
}

fn put_texts(w: W, texts: &[String]) -> W {
    put_list(w, texts, |w, t| w.text(t))
}

fn put_send(w: W, m: ClientSecretMethod) -> W {
    w.word(match m {
        ClientSecretMethod::ClientSecretBasic => "client_secret_basic",
        ClientSecretMethod::ClientSecretPost => "client_secret_post",
    })
}

fn put_source(w: W, s: SubjectSource) -> W {
    w.word(match s {
        SubjectSource::OidcSub => "oidc_sub",
        SubjectSource::OauthStableId => "oauth_stable_id",
        _ => "uncodable",
    })
}

// 外側の `None` は読めない行、内側は未設定。
fn get_opt<T>(r: &mut R, get: impl FnOnce(&mut R) -> Option<T>) -> Option<Option<T>> {
    match r.word()? {
        "none" => Some(None),
        "some" => get(r).map(Some),
        _ => None,
    }
}

fn get_text(r: &mut R) -> Option<Option<String>> {
    get_opt(r, |r| r.text())
}

fn get_texts(r: &mut R) -> Option<Vec<String>> {
    r.list(|r| r.text())
}

fn get_send(r: &mut R) -> Option<Option<ClientSecretMethod>> {
    get_opt(r, |r| ClientSecretMethod::from_name(r.word()?))
}

// 未設定の欄は設定しない。
fn set<C>(config: C, value: Option<String>, with: fn(C, String) -> C) -> C {
    match value {
        Some(v) => with(config, v),
        None => config,
    }
}

enum Settings {
    Oidc(OidcConnectionConfig),
    OAuth(OAuthConnectionConfig),
    Saml(SamlConnectionConfig),
}

fn get_oidc(r: &mut R) -> Option<OidcConnectionConfig> {
    let mut c = OidcConnectionConfig::new();
    c = set(c, get_text(r)?, |c, v| c.with_issuer(v));
    c = set(c, get_text(r)?, |c, v| c.with_client_id(v));
    c = set(c, get_text(r)?, |c, v| c.with_id_token_signing_alg(v));
    c = set(c, get_text(r)?, |c, v| c.with_jwks_uri(v));
    c = set(c, get_text(r)?, |c, v| c.with_token_endpoint(v));
    c = c.with_code_challenge_methods(get_texts(r)?);
    if let Some(m) = get_send(r)? {
        c = c.with_client_secret_method(m);
    }
    c = set(c, get_text(r)?, |c, v| c.with_authorization_endpoint(v));
    c = set(c, get_text(r)?, |c, v| c.with_redirect_uri(v));
    Some(c.with_allowed_scopes(get_texts(r)?))
}

fn get_oauth(r: &mut R) -> Option<OAuthConnectionConfig> {
    let mut c = OAuthConnectionConfig::new();
    c = set(c, get_text(r)?, |c, v| c.with_client_id(v));
    c = set(c, get_text(r)?, |c, v| c.with_authorization_endpoint(v));
    c = set(c, get_text(r)?, |c, v| c.with_token_endpoint(v));
    c = set(c, get_text(r)?, |c, v| c.with_userinfo_endpoint(v));
    c = c.with_code_challenge_methods(get_texts(r)?);
    let source = get_opt(r, |r| match r.word()? {
        "oidc_sub" => Some(SubjectSource::OidcSub),
        "oauth_stable_id" => Some(SubjectSource::OauthStableId),
        _ => None,
    })?;
    if let Some(s) = source {
        c = c.with_subject_source(s);
    }
    if let Some(m) = get_send(r)? {
        c = c.with_client_secret_method(m);
    }
    c = set(c, get_text(r)?, |c, v| c.with_redirect_uri(v));
    c = set(c, get_text(r)?, |c, v| c.with_identity_namespace(v));
    Some(c.with_allowed_scopes(get_texts(r)?))
}

fn get_saml(r: &mut R) -> Option<SamlConnectionConfig> {
    let mut c = SamlConnectionConfig::new();
    c = set(c, get_text(r)?, |c, v| c.with_idp_entity_id(v));
    c = set(c, get_text(r)?, |c, v| c.with_idp_verification_key(v));
    c = set(c, get_text(r)?, |c, v| c.with_signing_alg(v));
    c = set(c, get_text(r)?, |c, v| c.with_sp_audience(v));
    c = set(c, get_text(r)?, |c, v| c.with_acs_url(v));
    let map: BTreeMap<String, String> = r
        .list(|r| Some((r.text()?, r.text()?)))?
        .into_iter()
        .collect();
    Some(c.with_authn_context_map(map))
}

pub fn get_registration(r: &mut R) -> Option<ExternalRegistration> {
    let connection = ConnectionId::new(r.text()?).ok()?;
    let plugin = PluginId::new(r.text()?).ok()?;
    let settings = match r.word()? {
        "oidc" => Settings::Oidc(get_oidc(r)?),
        "oauth" => Settings::OAuth(get_oauth(r)?),
        "saml" => Settings::Saml(get_saml(r)?),
        _ => return None,
    };
    let allowlist = get_opt(r, |r| {
        let id = ConnectionId::new(r.text()?).ok()?;
        OutboundAllowlist::new(id, get_texts(r)?).ok()
    })?;
    let config = match (settings, allowlist) {
        (Settings::Oidc(s), Some(list)) => ConnectionConfig::oidc(connection, plugin, s, list),
        (Settings::OAuth(s), Some(list)) => ConnectionConfig::oauth(connection, plugin, s, list),
        (Settings::Saml(s), None) => ConnectionConfig::saml(connection, plugin, s),
        _ => return None,
    };
    Some(ExternalRegistration::from_stored(config))
}

pub fn get_recovery_id(r: &mut R) -> Option<RecoveryCodeId> {
    RecoveryCodeId::new(r.bytes()?)
}

pub fn put_presented_recovery(w: W, c: &PresentedRecoveryCode) -> W {
    w.bytes(c.principal().as_bytes())
        .bytes(c.id().as_bytes())
        .text(c.secret().expose())
}

pub fn get_presented_recovery(r: &mut R) -> Option<PresentedRecoveryCode> {
    PresentedRecoveryCode::new(get_principal(r)?, get_recovery_id(r)?, r.secret()?)
}

pub fn put_reissue(w: W, c: &RecoveryCodeReissue) -> W {
    let acting = c.acting_session();
    let w = w
        .bytes(acting.principal().as_bytes())
        .text(acting.session().expose())
        .num(acting.at_ms());
    put_list(w, c.codes(), |w, n| {
        w.bytes(n.id().as_bytes()).text(n.secret().expose())
    })
}

pub fn get_reissue(r: &mut R) -> Option<RecoveryCodeReissue> {
    let principal = get_principal(r)?;
    let current = AuthenticatedSession::new(get_session_id(r)?, principal);
    let acting = ActingSessionCondition::new(current, r.num()?);
    let codes = r.list(|r| NewRecoveryCode::new(get_recovery_id(r)?, r.secret()?))?;
    RecoveryCodeReissue::new(acting, codes)
}
