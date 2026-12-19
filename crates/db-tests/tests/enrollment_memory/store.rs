//! 本人の登録状態の試験専用のメモリ実装（TASK-758 5/6。`IDLK-21`・`IDLK-25`）。
//!
//! TASK-716 のメモリ実装ではなく、移しは人の判断を待つ（LIB-6・LIB-15）。本番の代わりに使わない。
//! credential の行と登録状態を 1 つのロックで持ち、登録と状態の更新を同じ単位にする。
//! 読み取りは保存した状態だけを見て、件数から導かない。〔モック〕の確認で、充足の根拠にしない（ACPT-7）。名前は仮称。

use fandhe_auth_core::db_contract::{
    CredentialEnrollment, CredentialId, CredentialName, CredentialRevocation, CredentialStore,
    EnrollmentStore, LeasedOutboxNotice, NewCredential, OutboxEntryId, OutboxSenderId,
    PrincipalHandle, PrincipalId, PrincipalRevocation, Recorded, Rejection, RevocationStore,
    SessionRevocation, StoreError, StoredCredential,
};
use fandhe_auth_db_tests::contract::enrollment::EnrollmentSeed;
use std::future::{Future, ready};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Mutex;

#[derive(Default)]
struct State {
    /// （本人, credential ID, 失効済みか）。
    creds: Vec<(PrincipalId, CredentialId, bool)>,
    enrollments: Vec<(PrincipalId, CredentialEnrollment)>,
}

/// 登録と登録状態の更新を同じロックの中で行うメモリ実装。
#[derive(Default)]
pub struct MemoryEnrollmentStore {
    state: Mutex<State>,
}

impl MemoryEnrollmentStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// ロックを毒にする（AUDB-28 の試験用）。
    pub fn poison_for_test(&self) {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            let _guard = self.state.lock().unwrap();
            panic!("poison for test");
        }));
    }

    fn register_now(&self, c: &NewCredential) -> Result<(), StoreError> {
        let mut g = self.state.lock().map_err(|_| StoreError::Unknown)?;
        if g.creds.iter().any(|(_, id, _)| id == c.credential_id()) {
            return Err(StoreError::Rejected(Rejection::AlreadyRegistered));
        }
        g.creds
            .push((c.principal().clone(), c.credential_id().clone(), false));
        // 未登録のときだけ登録済みへ進める。行の無い本人は作らない。
        if let Some((_, e)) = g.enrollments.iter_mut().find(|(p, _)| p == c.principal()) {
            *e = CredentialEnrollment::Enrolled;
        }
        Ok(())
    }

    fn revoke_now(&self, r: &CredentialRevocation) -> Result<(), StoreError> {
        let mut g = self.state.lock().map_err(|_| StoreError::Unknown)?;
        for (p, id, revoked) in g.creds.iter_mut() {
            if p == r.principal() && id == r.credential_id() {
                *revoked = true;
            }
        }
        Ok(())
    }
}

impl std::fmt::Debug for MemoryEnrollmentStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MemoryEnrollmentStore(..)")
    }
}

impl EnrollmentStore for MemoryEnrollmentStore {
    fn credential_enrollment(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<Option<CredentialEnrollment>, StoreError>> + Send {
        ready(self.state.lock().map_err(|_| StoreError::Unknown).map(|g| {
            g.enrollments
                .iter()
                .find(|(p, _)| p == principal)
                .map(|(_, e)| *e)
        }))
    }
}

impl EnrollmentSeed for MemoryEnrollmentStore {
    fn seed_not_enrolled(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(
            self.state
                .lock()
                .map_err(|_| StoreError::Unknown)
                .and_then(|mut g| {
                    // 挿入だけ。記録がある本人には失敗し、登録済みを戻さない。
                    if g.enrollments.iter().any(|(p, _)| p == principal) {
                        return Err(StoreError::Unknown);
                    }
                    g.enrollments
                        .push((principal.clone(), CredentialEnrollment::NotEnrolled));
                    Ok(())
                }),
        )
    }
}

impl CredentialStore for MemoryEnrollmentStore {
    fn register_credential(
        &self,
        credential: &NewCredential,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(self.register_now(credential))
    }

    // 失効済みを含めない（AUDB-54）。
    fn list_credentials(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<Vec<StoredCredential>, StoreError>> + Send {
        ready(self.state.lock().map_err(|_| StoreError::Unknown).map(|g| {
            g.creds
                .iter()
                .filter(|(p, _, revoked)| p == principal && !revoked)
                .map(|(_, id, _)| StoredCredential::new(id.clone(), None, 0))
                .collect()
        }))
    }

    fn update_sign_count(
        &self,
        _: &PrincipalId,
        _: &CredentialId,
        _: u32,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn find_principal_by_handle(
        &self,
        _: &PrincipalHandle,
    ) -> impl Future<Output = Result<Option<PrincipalId>, StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn rename_credential(
        &self,
        _: &PrincipalId,
        _: &CredentialId,
        _: &CredentialName,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }
}

impl RevocationStore for MemoryEnrollmentStore {
    fn revoke_principal_sessions_with_notice(
        &self,
        _: Recorded<fandhe_auth_core::db_contract::PrincipalSessionsRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn lease_outbox_notice(
        &self,
        _: &OutboxSenderId,
        _: i64,
        _: std::num::NonZeroU32,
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
        r: Recorded<CredentialRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (r, _) = r.into_parts();
        ready(self.revoke_now(&r))
    }

    fn revoke_agent_registration_with_notice(
        &self,
        _: Recorded<fandhe_auth_core::db_contract::AgentRegistrationRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }
}
