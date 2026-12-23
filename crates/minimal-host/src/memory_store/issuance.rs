//! 要求 ID つきの冪等な発行と、本人とクライアントの記録（`AUDB-28`・`AUDB-67`）。

use fandhe_auth_core::db_contract::{
    IssuanceOutcome, IssuanceRequestId, IssuedClientId, NewIssuance, PrincipalId, StoreError,
};

use super::{MemoryStore, fail_at};

/// 冪等な発行の失敗の注入点（試験専用。仮称）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssuanceInjection {
    /// 要求 ID の保存の後。
    AfterRequestId,
    /// 記録を書いた後、確定の直前。
    BeforeCommit,
}

impl MemoryStore {
    /// 同じ要求 ID があれば何も書かない。要求 ID と記録は同じ単位で書く。
    pub(super) fn put_issuance(
        &self,
        issuance: &NewIssuance,
        stop: Option<IssuanceInjection>,
    ) -> Result<IssuanceOutcome, StoreError> {
        let record = issuance.record();
        self.atomically(|s| {
            if !s.issuance_requests.insert(issuance.request_id().clone()) {
                return Ok(IssuanceOutcome::AlreadyIssued);
            }
            fail_at(stop, IssuanceInjection::AfterRequestId)?;
            s.issued_clients
                .insert((record.principal().clone(), record.client().clone()));
            fail_at(stop, IssuanceInjection::BeforeCommit)?;
            Ok(IssuanceOutcome::Issued)
        })
    }

    pub(super) fn has_issuance(&self, id: &IssuanceRequestId) -> Result<bool, StoreError> {
        Ok(self.lock()?.issuance_requests.contains(id))
    }

    pub(super) fn clients_of(
        &self,
        principal: &PrincipalId,
    ) -> Result<Vec<IssuedClientId>, StoreError> {
        Ok(self
            .lock()?
            .issued_clients
            .iter()
            .filter(|(p, _)| p == principal)
            .map(|(_, c)| c.clone())
            .collect())
    }

    /// 試験専用: `at` で失敗させる発行。契約の操作と同じ経路を通る。
    ///
    /// # Errors
    /// 注入点で [`StoreError::Unknown`]。
    pub async fn issue_with_request_id_interrupted(
        &self,
        issuance: &NewIssuance,
        at: IssuanceInjection,
    ) -> Result<IssuanceOutcome, StoreError> {
        self.put_issuance(issuance, Some(at))
    }
}
