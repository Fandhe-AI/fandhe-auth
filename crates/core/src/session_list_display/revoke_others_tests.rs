//! 他の全セッションの失効の前後の一覧と、結果にセッション値が出ないことの試験（`UISF-21`・`SESS-36`・`CSRF-26`）。
//! 模擬の store は〔モック〕で、契約の充足や確定の根拠にしない（契約の確かめは `db-tests`）。

use std::future::{Future, ready};
use std::num::NonZeroU32;
use std::sync::Mutex;

use fandhe_auth_secret::SecretString;

use super::tests::{block_on, principal, session, shown, viewer};
use super::{SessionListDisplay, session_list_display};
use crate::db_contract::{
    AgentRegistrationRevocation, AuthenticatedSession, ChangeKind, CredentialRevocation,
    LeasedOutboxNotice, OutboxEntryId, OutboxSenderId, PresentedSession, PrincipalId,
    PrincipalRevocation, PrincipalSessionSummary, PrincipalSessionsRevocation, Recorded,
    RevocationStore, SessionAuthentication, SessionId, SessionOriginRevocation,
    SessionReauthentication, SessionRevocation, SessionScope, SessionScopeAssignment, SessionStore,
    StoreError,
};
use crate::dpop::base64url;
use crate::dpop::thumbprint::Sha256Port;
use crate::ports::fixed::FixedRng;
use crate::session_value::issue_session_value;

const NOW: i64 = 1_000;
const MIN_NEEDLE: usize = 8;

pub(super) struct RingSha;

impl Sha256Port for RingSha {
    fn digest(&self, input: &[u8]) -> [u8; 32] {
        let d = ring::digest::digest(&ring::digest::SHA256, input);
        let mut out = [0u8; 32];
        out.copy_from_slice(d.as_ref());
        out
    }
}

pub(super) fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// 形の名前と、結果に出てはいけない文字列。
pub(super) type Needles = Vec<(&'static str, SecretString)>;

/// 値を 1 つ発行し、平文と探す形を返す。
pub(super) fn issue(seed: u64) -> (SecretString, Needles) {
    let mut issued =
        issue_session_value(&FixedRng::new(seed), &RingSha).expect("session value is issued");
    let hash_base64url = base64url::encode(&issued.hash().expose());
    let hash = hex(&issued.hash().expose());
    let plain = issued.take_plaintext().expect("plaintext once");
    let raw = plain.expose().as_bytes();
    let decoded = base64url::decode(raw).expect("session value is base64url");
    // 符号器は書かない。base64 は base64url の 2 文字を置き換え、パディング付きは前方一致で拾う。
    let url = base64url::encode(raw);
    let needles: Needles = vec![
        ("raw", SecretString::new(plain.expose().to_owned())),
        (
            "base64",
            SecretString::new(url.replace('-', "+").replace('_', "/")),
        ),
        ("base64url", SecretString::new(url)),
        ("hex", SecretString::new(hex(raw))),
        ("stored hash hex", SecretString::new(hash)),
        (
            "hex upper",
            SecretString::new(hex(raw).to_ascii_uppercase()),
        ),
        (
            "standard alphabet",
            SecretString::new(plain.expose().replace('-', "+").replace('_', "/")),
        ),
        ("decoded hex", SecretString::new(hex(&decoded))),
        ("stored hash base64url", SecretString::new(hash_base64url)),
    ];
    assert!(
        needles.iter().all(|(_, n)| n.expose().len() >= MIN_NEEDLE),
        "needle too short to scan"
    );
    (plain, needles)
}

pub(super) fn found(text: &str, needles: &Needles) -> Vec<&'static str> {
    needles
        .iter()
        .filter(|(_, n)| text.contains(n.expose()))
        .map(|(form, _)| *form)
        .collect()
}

struct Row {
    id: SessionId,
    principal: u8,
    created_at_ms: i64,
    revoked: bool,
}

#[derive(Default)]
pub(super) struct Model {
    rows: Mutex<Vec<Row>>,
    /// 失効を無視する（陰性対照）。
    ignores_revocation: bool,
    /// 一覧の照会を失敗させる。
    pub(super) list_fails: bool,
    /// 認証の照会を失敗させる。
    pub(super) auth_fails: bool,
}

impl Model {
    fn add(&self, value: &SecretString, principal: u8, created_at_ms: i64) {
        self.rows.lock().unwrap().push(Row {
            // 値と `SessionId` の関係は未決（TASK-213）。走査が空振りしないよう、値そのものという最も厳しい仮定を置く。
            id: session(value.expose()),
            principal,
            created_at_ms,
            revoked: false,
        });
    }
}

#[cfg(test)]
impl SessionStore for Model {
    fn list_principal_sessions(
        &self,
        who: &PrincipalId,
        current: Option<&SessionId>,
        now_ms: i64,
    ) -> impl Future<Output = Result<Vec<PrincipalSessionSummary>, StoreError>> + Send {
        let rows = self.rows.lock().unwrap();
        let out = rows
            .iter()
            .filter(|r| principal(r.principal) == *who && !r.revoked && now_ms < 2_000)
            .map(|r| {
                let is_current = current.is_some_and(|c| c.expose() == r.id.expose());
                let at = r.created_at_ms;
                PrincipalSessionSummary::new(at, at, at, 2_000, is_current)
            })
            .collect();
        ready(if self.list_fails {
            Err(StoreError::Unknown)
        } else {
            Ok(out)
        })
    }

    fn session_authentication(
        &self,
        _: &SessionId,
        _: i64,
    ) -> impl Future<Output = Result<Option<SessionAuthentication>, StoreError>> + Send {
        let standard = SessionAuthentication::new(0, Some(SessionScope::Standard));
        ready(Ok(Some(standard)))
    }

    fn authenticate_session(
        &self,
        presented: &PresentedSession,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<AuthenticatedSession>, StoreError>> + Send {
        let rows = self.rows.lock().unwrap();
        let hit = rows
            .iter()
            .find(|r| r.id.expose() == presented.secret().expose())
            .filter(|r| !r.revoked && now_ms < 2_000)
            .map(|r| AuthenticatedSession::new(session(r.id.expose()), principal(r.principal)));
        ready(if self.auth_fails {
            Err(StoreError::Unknown)
        } else {
            Ok(hit)
        })
    }

    fn touch_session(
        &self,
        _: &SessionId,
        _: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn revoke_session(
        &self,
        _: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn revoke_sessions_by_connection(
        &self,
        _: Recorded<SessionOriginRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn record_session_reauthentication(
        &self,
        _: Recorded<SessionReauthentication>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn assign_session_scope(
        &self,
        _: Recorded<SessionScopeAssignment>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }
}

impl RevocationStore for Model {
    fn revoke_principal_sessions_with_notice(
        &self,
        revocation: Recorded<PrincipalSessionsRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (change, _) = revocation.into_parts();
        if !self.ignores_revocation {
            let keep = change.keep_session();
            for r in self.rows.lock().unwrap().iter_mut() {
                let kept = keep.is_some_and(|k| k.expose() == r.id.expose());
                if principal(r.principal) == *change.principal() && !kept {
                    r.revoked = true;
                }
            }
        }
        ready(Ok(()))
    }

    fn lease_outbox_notice(
        &self,
        _: &OutboxSenderId,
        _: i64,
        _: NonZeroU32,
    ) -> impl Future<Output = Result<Option<LeasedOutboxNotice>, StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn complete_outbox_notice(
        &self,
        _: &OutboxEntryId,
        _: i64,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn revoke_session_with_notice(
        &self,
        _: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn revoke_principal_with_notice(
        &self,
        _: Recorded<PrincipalRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn revoke_credential_with_notice(
        &self,
        _: Recorded<CredentialRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn revoke_agent_registration_with_notice(
        &self,
        _: Recorded<AgentRegistrationRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }
}

/// 本人 1 に 2 件（操作中は 1 件目）、本人 2 に 1 件を置く。
pub(super) fn setup(model: &Model) -> ([SecretString; 3], Needles) {
    let mut needles = Needles::new();
    let values = [1, 2, 3].map(|seed| {
        let (value, found) = issue(seed);
        needles.extend(found);
        value
    });
    model.add(&values[0], 1, 10);
    model.add(&values[1], 1, 20);
    model.add(&values[2], 2, 30);
    (values, needles)
}

fn list(model: &Model, value: &SecretString, who: u8) -> SessionListDisplay {
    let viewer = viewer(value.expose(), who);
    block_on(session_list_display(model, &viewer, NOW))
}

pub(super) fn revoke_others(model: &Model, keep: Option<&SecretString>) {
    let keep = keep.map(|v| session(v.expose()));
    let change = PrincipalSessionsRevocation::new(principal(1), keep, NOW);
    let recorded = Recorded::new(change, ChangeKind::Revocation);
    block_on(model.revoke_principal_sessions_with_notice(recorded)).expect("revocation");
}

fn rows(display: SessionListDisplay) -> Vec<(i64, bool)> {
    shown(display)
        .rows()
        .iter()
        .map(|r| (r.created_at_ms(), r.is_current()))
        .collect()
}

/// 本人 1 の一覧が「前は 2 件、後は操作中の 1 件」でなければ `false`。
fn others_disappear(model: &Model) -> bool {
    let (values, _) = setup(model);
    let before = rows(list(model, &values[0], 1));
    revoke_others(model, Some(&values[0]));
    let after = rows(list(model, &values[0], 1));
    before == [(10, true), (20, false)] && after == [(10, true)]
}

#[test]
fn other_sessions_disappear_after_revocation() {
    assert!(others_disappear(&Model::default()), "2 rows, then 1");
}

// 陰性対照: 失効を無視する保存先では件数の検査が違反になる。
#[test]
fn ignored_revocation_is_detected() {
    let model = Model {
        ignores_revocation: true,
        ..Model::default()
    };
    assert!(!others_disappear(&model), "must be detected");
}

#[test]
fn other_principals_list_is_unchanged() {
    let model = Model::default();
    let (values, _) = setup(&model);
    revoke_others(&model, Some(&values[0]));
    assert!(
        rows(list(&model, &values[2], 2)) == [(30, true)],
        "untouched"
    );
}

#[test]
fn keeping_nothing_is_not_an_empty_list() {
    let model = Model::default();
    let (values, _) = setup(&model);
    revoke_others(&model, None);
    let got = list(&model, &values[0], 1);
    assert!(got == SessionListDisplay::Invalid, "not an empty list");
}

// UISF-21・SESS-36・SECR-23: どの結果にも、発行した値と保存用ハッシュのどの形も出ない。
#[test]
fn results_never_contain_a_session_value() {
    let mut model = Model::default();
    let (values, needles) = setup(&model);
    let before = list(&model, &values[0], 1);
    revoke_others(&model, Some(&values[0]));
    let after = list(&model, &values[0], 1);
    let invalid = list(&model, &values[1], 1);
    model.list_fails = true;
    let unavailable = list(&model, &values[0], 1);
    assert!(invalid == SessionListDisplay::Invalid, "invalid case");
    assert!(
        unavailable == SessionListDisplay::Unavailable,
        "unavailable case"
    );

    let mut text = String::new();
    for display in [&before, &after, &invalid, &unavailable] {
        text.push_str(&format!("{display:?}{display:#?}"));
    }
    for display in [before, after] {
        let view = shown(display);
        text.push_str(&format!("{view:?}{view:#?}"));
        for row in view.rows() {
            text.push_str(&format!("{row:?}{row:#?}"));
            let (c, a, now) = (
                row.created_at_ms(),
                row.last_active_at_ms(),
                row.is_current(),
            );
            text.push_str(&format!("{c} {a} {now}"));
        }
    }
    let hit = found(&text, &needles);
    assert!(hit.is_empty(), "leaked forms: {hit:?}");
}

// 陽性対照: 1 つの形だけを埋めた文字列で、その形が検出される。
// 値は base64url の文字だけなので base64 と base64url の針は同じになりうる。同じ針は一緒に検出される。
#[test]
fn every_form_is_detected_when_embedded() {
    let (_, needles) = issue(9);
    assert!(needles.len() == 9, "all forms");
    for (form, needle) in &needles {
        let text = format!("<{}>", needle.expose());
        let same: Vec<&str> = needles
            .iter()
            .filter(|(_, n)| n.expose() == needle.expose())
            .map(|(f, _)| *f)
            .collect();
        assert!(same.contains(form), "{form}");
        assert!(found(&text, &needles) == same, "{form}");
    }
}
