//! 変異 A-C1: 接続の無効化でセッションの失効と記録は行うが、系譜の資格情報を失効させない（TASK-795 5/6。AUDB-78）。
//!
//! 強化の前の表（`connection_revocation_cases` の 4 件）は検知しない。系譜の資格情報の印を直接読む
//! `AUDB-78/lineage`（`lineage_revocation_cases`）だけが捕まえる。変異は変えず、試験の側を強めた。
//! 〔モック〕の検知で、AUDB-78 の充足・確定の根拠にしない（ACPT-7）。PG の表への当ては対象外。
//! 不合格の理由には段の名前と件数だけを入れ、接続 ID・セッション ID を入れない（SECR-23〜27）。

use super::block_on;
use super::frame::{Detection, Mutant, MutationSummary, Shape, run_mutant};
use fandhe_auth_core::db_contract::{
    PrincipalId, Recorded, Rejection, SessionId, SessionOrigin, SessionOriginRevocation,
    SessionRevocation, SessionStore, SessionTouchInterval, SessionTouchOutcome, StoreError,
};
use fandhe_auth_db_tests::contract::session::{
    SessionLineageSeed, SessionSeed, connection_revocation_cases, lineage_revocation_cases,
};
use fandhe_auth_db_tests::runner::{Case, run_cases};
use std::future::Future;
use std::sync::Mutex;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Control,
    SkipsLineageRevocation,
}

struct Row {
    key: String,
    principal: PrincipalId,
    origin: SessionOrigin,
    revoked: bool,
    /// 系譜の資格情報の失効の印。外側 `None` は未設置。セッションの失効からは導かない。
    lineage_revoked: Option<bool>,
}

/// 対照と変異の差は `mode` だけ。ロックは各操作の間だけ持つ。
struct Sessions {
    rows: Mutex<Vec<Row>>,
    mode: Mode,
}

impl std::fmt::Debug for Sessions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Sessions(..)")
    }
}

impl SessionSeed for Sessions {
    fn seed_session(
        &self,
        id: &SessionId,
        principal: &PrincipalId,
        origin: &SessionOrigin,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut g = self.rows.lock().unwrap();
        let r = if g.iter().any(|r| r.key == id.expose()) {
            Err(StoreError::Rejected(Rejection::AlreadyRegistered))
        } else {
            g.push(Row {
                key: id.expose().to_owned(),
                principal: principal.clone(),
                origin: origin.clone(),
                revoked: false,
                lineage_revoked: None,
            });
            Ok(())
        };
        std::future::ready(r)
    }
}

impl SessionLineageSeed for Sessions {
    fn seed_lineage_credential(
        &self,
        session: &SessionId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut g = self.rows.lock().unwrap();
        let r = match g.iter_mut().find(|r| r.key == session.expose()) {
            Some(row) => {
                row.lineage_revoked = Some(false);
                Ok(())
            }
            None => Err(StoreError::Unknown),
        };
        std::future::ready(r)
    }

    fn lineage_credential_revoked(
        &self,
        session: &SessionId,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        let g = self.rows.lock().unwrap();
        let r = g
            .iter()
            .find(|r| r.key == session.expose())
            .and_then(|r| r.lineage_revoked)
            .ok_or(StoreError::Unknown);
        std::future::ready(r)
    }
}

impl SessionStore for Sessions {
    fn insert_session(
        &self,
        _record: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::SessionRecord,
        >,
    ) -> impl std::future::Future<Output = Result<(), fandhe_auth_core::db_contract::StoreError>> + Send
    {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    fn authenticate_session(
        &self,
        _presented: &fandhe_auth_core::db_contract::PresentedSession,
        _now_ms: i64,
    ) -> impl std::future::Future<
        Output = Result<
            Option<fandhe_auth_core::db_contract::AuthenticatedSession>,
            fandhe_auth_core::db_contract::StoreError,
        >,
    > + Send {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    fn list_principal_sessions(
        &self,
        _: &fandhe_auth_core::db_contract::PrincipalId,
        _: Option<&fandhe_auth_core::db_contract::SessionId>,
        _: i64,
    ) -> impl std::future::Future<
        Output = Result<
            Vec<fandhe_auth_core::db_contract::PrincipalSessionSummary>,
            fandhe_auth_core::db_contract::StoreError,
        >,
    > + Send {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    fn touch_session(
        &self,
        _id: &SessionId,
        _now_ms: i64,
        _interval: SessionTouchInterval,
    ) -> impl Future<Output = Result<SessionTouchOutcome, StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }

    fn revoke_session(
        &self,
        revocation: Recorded<SessionRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (rev, _) = revocation.into_parts();
        let mut g = self.rows.lock().unwrap();
        let r = match g
            .iter_mut()
            .find(|r| r.key == rev.id().expose() && !r.revoked)
        {
            Some(row) => {
                row.revoked = true;
                Ok(())
            }
            None => Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
        };
        std::future::ready(r)
    }

    fn revoke_sessions_by_connection(
        &self,
        revocation: Recorded<SessionOriginRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (rev, _) = revocation.into_parts();
        let mut g = self.rows.lock().unwrap();
        for row in g.iter_mut() {
            let principal_ok = rev.principal().is_none_or(|p| p == &row.principal);
            if !row.revoked && row.origin == *rev.origin() && principal_ok {
                row.revoked = true;
                // 変異: セッションは失効させるが、系譜の資格情報の印は立てない。
                if self.mode == Mode::Control
                    && let Some(l) = row.lineage_revoked.as_mut()
                {
                    *l = true;
                }
            }
        }
        std::future::ready(Ok(()))
    }

    fn record_session_reauthentication(
        &self,
        _reauthentication: Recorded<fandhe_auth_core::db_contract::SessionReauthentication>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }

    fn session_authentication(
        &self,
        _id: &SessionId,
        _now_ms: i64,
    ) -> impl Future<
        Output = Result<Option<fandhe_auth_core::db_contract::SessionAuthentication>, StoreError>,
    > + Send {
        std::future::ready(Err(StoreError::Unknown))
    }

    fn assign_session_scope(
        &self,
        _assignment: Recorded<fandhe_auth_core::db_contract::SessionScopeAssignment>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        std::future::ready(Err(StoreError::Unknown))
    }
}

const A_C1: Mutant = Mutant {
    id: "A-C1",
    shape: Shape::SkipsLineageRevocation,
    targets: &["AUDB-78/lineage"],
};

fn sessions(mode: Mode) -> Sessions {
    Sessions {
        rows: Mutex::new(Vec::new()),
        mode,
    }
}

fn control() -> Sessions {
    sessions(Mode::Control)
}

fn a_c1() -> Sessions {
    sessions(Mode::SkipsLineageRevocation)
}

/// 強化した後の表（接続 ID の 4 件と系譜の 1 件）。
fn strengthened<S: SessionStore + SessionSeed + SessionLineageSeed>() -> Vec<Case<S>> {
    let mut t = connection_revocation_cases();
    t.extend(lineage_revocation_cases());
    t
}

fn detect(make: fn() -> Sessions) -> Detection {
    block_on(run_mutant(
        ("control", control, &strengthened()),
        (&A_C1, make, &strengthened()),
    ))
}

#[test]
fn control_passes_strengthened_table() {
    let r = block_on(run_cases("control", control, &strengthened()));
    assert_eq!((r.executed(), r.failed()), (5, 0), "{:?}", r.outcomes());
}

#[test]
fn a_c1_is_detected_only_by_the_lineage_case() {
    assert_eq!(
        detect(a_c1),
        Detection::Detected {
            failed: vec!["AUDB-78/lineage"]
        }
    );
}

#[test]
fn control_as_mutant_is_undetected() {
    assert_eq!(detect(control), Detection::Undetected { failed: vec![] });
}

/// 強化の前の結果の再現: 接続 ID の 4 件だけの表では、A-C1 は未検知になる。
#[test]
fn a_c1_is_undetected_by_the_table_before_strengthening() {
    let before = Mutant {
        targets: &[
            "AUDB-78/connection",
            "AUDB-78/principal",
            "AUDB-78/repeat",
            "AUDB-78/concurrent",
        ],
        ..A_C1
    };
    let d = block_on(run_mutant(
        ("control", control, &connection_revocation_cases()),
        (&before, a_c1, &connection_revocation_cases()),
    ));
    assert_eq!(d, Detection::Undetected { failed: vec![] });
}

#[test]
fn summary_records_a_c1() {
    let mut summary = MutationSummary::default();
    summary.push(&A_C1, detect(a_c1));
    assert_eq!(summary.executed(), 1);
    assert_eq!(summary.undetected(), 0);
}
