//! 変異（仮称 idlk21-*）: 登録状態を壊した実装（TASK-758 5/6。`IDLK-21`・`IDLK-25`・AUDB-4）。
//!
//! 5 種を足す。件数から導く・最後の失効で戻す・登録で更新しない・拒否でも更新する・未知を未登録と読む。
//! 対照との差は `mode` だけ。再招待・復旧コードの経路で更新しない変異は `AUDB-79` の契約テスト（TASK-796）が持つ。
//! 限界: 失効済みの行も数える変異は、失効を印で表す実装では見えない。〔モック〕の検知で、
//! `IDLK-21`・`IDLK-25` の充足・確定の根拠にしない（ACPT-7）。不合格の理由に値を入れない（SECR-23〜27）。

use super::block_on;
use super::frame::{Detection, Mutant, MutationSummary, Shape, run_mutant};
use fandhe_auth_core::db_contract::{
    AgentRegistrationRevocation, CredentialEnrollment, CredentialId, CredentialName,
    CredentialRevocation, CredentialStore, EnrollmentStore, LeasedOutboxNotice, NewCredential,
    OutboxEntryId, OutboxSenderId, PrincipalHandle, PrincipalId, PrincipalRevocation,
    PrincipalSessionsRevocation, Recorded, Rejection, RevocationStore, SessionId,
    SessionRevocation, StoreError, StoredCredential,
};
use fandhe_auth_db_tests::contract::enrollment::{EnrollmentSeed, cases};
use fandhe_auth_db_tests::contract::session::ActingSessionSeed;
use fandhe_auth_db_tests::runner::run_cases;
use std::num::NonZeroU32;
use std::sync::Mutex;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Control,
    DeriveFromCount,
    RevertOnLastRevocation,
    SkipUpdate,
    UpdateOnRejection,
    UnknownAsNotEnrolled,
}

#[derive(Default)]
struct State {
    creds: Vec<(PrincipalId, CredentialId, bool)>,
    enrollments: Vec<(PrincipalId, CredentialEnrollment)>,
}

/// 対照と変異の差は `mode` だけ。ロックは `await` の向こうへ持ち越さない。
struct Store {
    state: Mutex<State>,
    mode: Mode,
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Store(..)")
    }
}

impl State {
    fn live(&self, p: &PrincipalId) -> usize {
        self.creds
            .iter()
            .filter(|(q, _, revoked)| q == p && !revoked)
            .count()
    }

    fn set(&mut self, p: &PrincipalId, to: CredentialEnrollment) {
        if let Some((_, e)) = self.enrollments.iter_mut().find(|(q, _)| q == p) {
            *e = to;
        }
    }
}

impl EnrollmentStore for Store {
    async fn credential_enrollment(
        &self,
        principal: &PrincipalId,
    ) -> Result<Option<CredentialEnrollment>, StoreError> {
        let g = self.state.lock().unwrap();
        let stored = g
            .enrollments
            .iter()
            .find(|(p, _)| p == principal)
            .map(|(_, e)| *e);
        Ok(match (self.mode, stored) {
            // 変異: 保存した状態を見ず、失効していない credential が 1 件以上かで返す。
            (Mode::DeriveFromCount, Some(_)) => Some(if g.live(principal) > 0 {
                CredentialEnrollment::Enrolled
            } else {
                CredentialEnrollment::NotEnrolled
            }),
            // 変異: 記録の無い本人を未登録と返す。
            (Mode::UnknownAsNotEnrolled, None) => Some(CredentialEnrollment::NotEnrolled),
            _ => stored,
        })
    }
}

/// セッションの表を持たないので、ID を返すだけ（この実装の削除は操作中の条件を見ない）。
impl ActingSessionSeed for Store {
    async fn seed_acting_session(
        &self,
        _who: &PrincipalId,
        _at_ms: i64,
    ) -> Result<SessionId, StoreError> {
        SessionId::new(format!(
            "{:016x}",
            std::hash::BuildHasher::hash_one(&std::hash::RandomState::new(), "enrollment")
        ))
        .ok_or(StoreError::Unknown)
    }
}

impl EnrollmentSeed for Store {
    async fn seed_not_enrolled(&self, principal: &PrincipalId) -> Result<(), StoreError> {
        let mut g = self.state.lock().unwrap();
        if g.enrollments.iter().any(|(p, _)| p == principal) {
            return Err(StoreError::Unknown);
        }
        g.enrollments
            .push((principal.clone(), CredentialEnrollment::NotEnrolled));
        Ok(())
    }
}

impl CredentialStore for Store {
    async fn register_additional_credential(
        &self,
        _: &fandhe_auth_core::db_contract::CredentialAddition,
    ) -> Result<(), fandhe_auth_core::db_contract::StoreError> {
        Err(fandhe_auth_core::db_contract::StoreError::Unknown)
    }

    async fn register_credential(&self, c: &NewCredential) -> Result<(), StoreError> {
        let mut g = self.state.lock().unwrap();
        if g.creds.iter().any(|(_, id, _)| id == c.credential_id()) {
            if self.mode == Mode::UpdateOnRejection {
                // 変異: 拒否でも状態を進める（別の単位で更新する形）。
                g.set(c.principal(), CredentialEnrollment::Enrolled);
            }
            return Err(StoreError::Rejected(Rejection::AlreadyRegistered));
        }
        g.creds
            .push((c.principal().clone(), c.credential_id().clone(), false));
        if self.mode != Mode::SkipUpdate {
            g.set(c.principal(), CredentialEnrollment::Enrolled);
        }
        Ok(())
    }

    async fn list_credentials(
        &self,
        principal: &PrincipalId,
    ) -> Result<Vec<StoredCredential>, StoreError> {
        let g = self.state.lock().unwrap();
        Ok(g.creds
            .iter()
            .filter(|(p, _, revoked)| p == principal && !revoked)
            .map(|(_, id, _)| StoredCredential::new(id.clone(), None, 0))
            .collect())
    }

    async fn update_sign_count(
        &self,
        _: &PrincipalId,
        _: &CredentialId,
        _: u32,
    ) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }

    async fn find_principal_by_handle(
        &self,
        _: &PrincipalHandle,
    ) -> Result<Option<PrincipalId>, StoreError> {
        Err(StoreError::Unknown)
    }

    async fn rename_credential(
        &self,
        _: &PrincipalId,
        _: &CredentialId,
        _: &CredentialName,
    ) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }
}

impl RevocationStore for Store {
    async fn revoke_principal_sessions_with_notice(
        &self,
        _: Recorded<PrincipalSessionsRevocation>,
    ) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }

    async fn lease_outbox_notice(
        &self,
        _: &OutboxSenderId,
        _: i64,
        _: NonZeroU32,
    ) -> Result<Option<LeasedOutboxNotice>, StoreError> {
        Err(StoreError::Unknown)
    }

    async fn complete_outbox_notice(&self, _: &OutboxEntryId, _: i64) -> Result<bool, StoreError> {
        Err(StoreError::Unknown)
    }

    async fn revoke_session_with_notice(
        &self,
        _: Recorded<SessionRevocation>,
    ) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }

    async fn revoke_principal_with_notice(
        &self,
        _: Recorded<PrincipalRevocation>,
    ) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }

    async fn revoke_credential_with_notice(
        &self,
        r: Recorded<CredentialRevocation>,
    ) -> Result<(), StoreError> {
        let (r, _) = r.into_parts();
        let mut g = self.state.lock().unwrap();
        for (p, id, revoked) in g.creds.iter_mut() {
            if p == r.principal() && id == r.credential_id() {
                *revoked = true;
            }
        }
        if self.mode == Mode::RevertOnLastRevocation && g.live(r.principal()) == 0 {
            // 変異: 最後の 1 件の失効で未登録へ戻す。
            g.set(r.principal(), CredentialEnrollment::NotEnrolled);
        }
        Ok(())
    }

    async fn revoke_agent_registration_with_notice(
        &self,
        _: Recorded<AgentRegistrationRevocation>,
    ) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }
}

fn store(mode: Mode) -> Store {
    Store {
        state: Mutex::new(State::default()),
        mode,
    }
}

fn control() -> Store {
    store(Mode::Control)
}

const DERIVE_FROM_COUNT: Mutant = Mutant {
    id: "idlk21-derive-from-count",
    shape: Shape::DerivesFromCredentialCount,
    targets: &["IDLK-25/zero-credentials-stays-enrolled"],
};
const REVERT_ON_LAST: Mutant = Mutant {
    id: "idlk21-revert-on-last-revocation",
    shape: Shape::RevertsOnLastRevocation,
    targets: &["IDLK-25/zero-credentials-stays-enrolled"],
};
const SKIP_UPDATE: Mutant = Mutant {
    id: "idlk21-skip-update",
    shape: Shape::SkipsEnrollmentUpdate,
    targets: &["IDLK-21/register-marks-enrolled"],
};
const UPDATE_ON_REJECTION: Mutant = Mutant {
    id: "idlk21-update-on-rejection",
    shape: Shape::SeparateAutocommit,
    targets: &["IDLK-21/rejected-registration-keeps-state"],
};
const UNKNOWN_AS_NOT_ENROLLED: Mutant = Mutant {
    id: "idlk21-unknown-as-not-enrolled",
    shape: Shape::ReadsUnknownAsNotEnrolled,
    targets: &["IDLK-21/unknown-principal"],
};

fn mode_of(m: &Mutant) -> Mode {
    match m.id {
        "idlk21-derive-from-count" => Mode::DeriveFromCount,
        "idlk21-revert-on-last-revocation" => Mode::RevertOnLastRevocation,
        "idlk21-skip-update" => Mode::SkipUpdate,
        "idlk21-update-on-rejection" => Mode::UpdateOnRejection,
        "idlk21-unknown-as-not-enrolled" => Mode::UnknownAsNotEnrolled,
        other => unreachable!("未知の変異 ID: {other}"),
    }
}

fn detect(m: &Mutant) -> Detection {
    let mode = mode_of(m);
    block_on(run_mutant(
        ("control", control, &cases()),
        (m, move || store(mode), &cases()),
    ))
}

const ALL: [&Mutant; 5] = [
    &DERIVE_FROM_COUNT,
    &REVERT_ON_LAST,
    &SKIP_UPDATE,
    &UPDATE_ON_REJECTION,
    &UNKNOWN_AS_NOT_ENROLLED,
];

#[test]
fn control_passes_contract_table() {
    let r = block_on(run_cases("control", control, &cases()));
    assert_eq!((r.executed(), r.failed()), (4, 0), "{:?}", r.outcomes());
}

#[test]
fn control_as_mutant_is_undetected() {
    let d = block_on(run_mutant(
        ("control", control, &cases()),
        (&DERIVE_FROM_COUNT, control, &cases()),
    ));
    assert_eq!(d, Detection::Undetected { failed: vec![] });
}

fn assert_detected(m: &Mutant) {
    match detect(m) {
        Detection::Detected { failed } => {
            for t in m.targets {
                assert!(
                    failed.contains(t),
                    "{}: target {t} not failed: {failed:?}",
                    m.id
                );
            }
        }
        other => panic!("{}: {other:?}", m.id),
    }
}

#[test]
fn derive_from_count_fails_only_the_zero_credentials_case() {
    // 件数から導く実装を落とすのは、件数 0 の登録済みを作るケースだけ（ほかの 3 件は通る）。
    assert_eq!(
        detect(&DERIVE_FROM_COUNT),
        Detection::Detected {
            failed: vec!["IDLK-25/zero-credentials-stays-enrolled"]
        }
    );
}

#[test]
fn revert_on_last_revocation_is_detected() {
    assert_detected(&REVERT_ON_LAST);
}

#[test]
fn skip_update_is_detected() {
    assert_detected(&SKIP_UPDATE);
}

#[test]
fn update_on_rejection_is_detected() {
    assert_detected(&UPDATE_ON_REJECTION);
}

#[test]
fn unknown_as_not_enrolled_is_detected() {
    assert_detected(&UNKNOWN_AS_NOT_ENROLLED);
}

#[test]
fn summary_records_enrollment_idlk21() {
    let mut summary = MutationSummary::default();
    for m in ALL {
        summary.push(m, detect(m));
    }
    assert_eq!(summary.executed(), 5);
    assert_eq!(summary.undetected(), 0);
}
