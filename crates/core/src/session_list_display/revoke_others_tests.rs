//! 他の全セッションの失効の前後の一覧と、結果にセッション値が出ないことの試験（`UISF-21`・`SESS-36`・`CSRF-26`）。
//! 失効の入口 `revoke_other_sessions` を通した前後の一覧も見る（`SESS-28`）。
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
    RevocationStore, SessionAuthentication, SessionHandle, SessionId, SessionOriginRevocation,
    SessionReauthentication, SessionRevocation, SessionScope, SessionScopeAssignment, SessionStore,
    SessionTouchInterval, SessionTouchOutcome, StoreError,
};
use crate::dpop::base64url;
use crate::dpop::thumbprint::Sha256Port;
use crate::ports::fixed::FixedRng;
use crate::session_logout::{RevokeOthersError, revoke_other_sessions};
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
fn issue(seed: u64) -> (SecretString, Needles) {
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

/// 模型の行の識別子（作成時刻で見分ける）。
pub(super) fn handle_text(created_at_ms: i64) -> String {
    format!("{created_at_ms:0>21}A")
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
    /// スコープの照会が復旧のスコープを返す。
    pub(super) recovery_scope: bool,
    /// 残すべき操作中の行も失効させる（陰性対照）。
    revokes_kept: bool,
    /// 他の本人の行も失効させる（陰性対照）。
    reaches_other_principals: bool,
    /// 本人単位の失効を失敗させ、行を変えない。
    revocation_fails: bool,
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
                PrincipalSessionSummary::new(at, Some(at), at, 2_000, is_current)
                    .with_handle(SessionHandle::new(handle_text(at)).expect("canonical handle"))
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
        let scope = if self.recovery_scope {
            SessionScope::RecoveryPasskeyRegistration
        } else {
            SessionScope::Standard
        };
        ready(Ok(Some(SessionAuthentication::new(Some(0), Some(scope)))))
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
        _: SessionTouchInterval,
    ) -> impl Future<Output = Result<SessionTouchOutcome, StoreError>> + Send {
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
        if self.revocation_fails {
            return ready(Err(StoreError::Unknown));
        }
        if !self.ignores_revocation {
            let keep = change.keep_session();
            for r in self.rows.lock().unwrap().iter_mut() {
                let kept = keep.is_some_and(|k| k.expose() == r.id.expose());
                let targeted =
                    self.reaches_other_principals || principal(r.principal) == *change.principal();
                if targeted && (!kept || self.revokes_kept) {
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

/// 作成時刻順の行。一覧が出ないときは、その表示の分類。
type ShownRows = Result<Vec<(i64, bool)>, SessionListDisplay>;

/// 並び順は契約に無いので、作成時刻で整列する。
fn listed(model: &Model, value: &SecretString, who: u8) -> ShownRows {
    match list(model, value, who) {
        shown_list @ SessionListDisplay::Shown(_) => {
            let mut got = rows(shown_list);
            got.sort_unstable();
            Ok(got)
        }
        refused => Err(refused),
    }
}

/// 本番の入口で、`current` を残して本人 1 の他の全セッションを失効させる。
fn revoke_through_entry(model: &Model, current: &SecretString) -> Result<(), RevokeOthersError> {
    let current = viewer(current.expose(), 1);
    block_on(revoke_other_sessions(model, model, &current, NOW))
}

/// 入口の結果と、その後の本人 1・本人 2 の一覧。
struct AfterEntry {
    result: Result<(), RevokeOthersError>,
    own: ShownRows,
    other: ShownRows,
}

fn run_entry(model: &Model) -> AfterEntry {
    let (values, _) = setup(model);
    // 前の件数も確かめ、空の一覧での合格を防ぐ（`AUDB-6`）。
    assert!(
        listed(model, &values[0], 1) == Ok(vec![(10, true), (20, false)]),
        "2 rows before"
    );
    assert!(
        listed(model, &values[2], 2) == Ok(vec![(30, true)]),
        "other principal before"
    );
    let result = revoke_through_entry(model, &values[0]);
    AfterEntry {
        result,
        own: listed(model, &values[0], 1),
        other: listed(model, &values[2], 2),
    }
}

// SESS-28: 入口の後、一覧は 2 件から操作中の 1 件になり、他の本人は変わらない。
#[test]
fn the_entry_leaves_only_the_current_session_in_the_list() {
    let got = run_entry(&Model::default());
    assert!(got.result == Ok(()), "revoked");
    assert!(got.own == Ok(vec![(10, true)]), "only the current one");
    assert!(got.other == Ok(vec![(30, true)]), "untouched");
}

// SESS-28: 失効した側の一覧の要求は拒否で、空の一覧にならない。
#[test]
fn a_revoked_viewer_gets_no_list_after_the_entry() {
    let model = Model::default();
    let (values, _) = setup(&model);
    assert!(
        revoke_through_entry(&model, &values[0]) == Ok(()),
        "revoked"
    );
    assert!(
        list(&model, &values[1], 1) == SessionListDisplay::Invalid,
        "not an empty list"
    );
}

#[test]
fn the_entry_with_a_store_that_ignores_revocation_is_detected() {
    let got = run_entry(&Model {
        ignores_revocation: true,
        ..Model::default()
    });
    assert!(got.result == Ok(()), "entry succeeds");
    assert!(got.own == Ok(vec![(10, true), (20, false)]), "still 2 rows");
    assert!(got.other == Ok(vec![(30, true)]), "untouched");
}

#[test]
fn the_entry_with_a_store_that_ends_the_kept_session_is_detected() {
    let got = run_entry(&Model {
        revokes_kept: true,
        ..Model::default()
    });
    assert!(got.result == Ok(()), "entry succeeds");
    assert!(got.own == Err(SessionListDisplay::Invalid), "current ended");
    assert!(got.other == Ok(vec![(30, true)]), "untouched");
}

#[test]
fn the_entry_with_a_store_that_reaches_other_principals_is_detected() {
    let got = run_entry(&Model {
        reaches_other_principals: true,
        ..Model::default()
    });
    assert!(got.result == Ok(()), "entry succeeds");
    assert!(got.own == Ok(vec![(10, true)]), "only the current one");
    assert!(got.other == Err(SessionListDisplay::Invalid), "other ended");
}

// AUDB-28: 失効の失敗は成功にせず、一覧は 2 件のまま。
#[test]
fn a_failed_revocation_leaves_both_sessions_listed() {
    let got = run_entry(&Model {
        revocation_fails: true,
        ..Model::default()
    });
    assert!(
        got.result == Err(RevokeOthersError::Store(StoreError::Unknown)),
        "failure is returned"
    );
    assert!(got.own == Ok(vec![(10, true), (20, false)]), "still 2 rows");
    assert!(got.other == Ok(vec![(30, true)]), "untouched");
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
