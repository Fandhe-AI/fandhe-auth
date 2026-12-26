//! 認証手段の登録・一覧・署名カウンタ・命名・ハンドルの引き当て（`AUDB-8`・`AUDB-45`・`IDLK-21`）。
//!
//! ハンドルを書き込む契約の操作は無い（core の未決）。本番の呼び出しでは引き当ては常に `None` になる。

use fandhe_auth_core::db_contract::{
    CredentialAddition, CredentialEnrollment, CredentialId, CredentialName, CredentialStore,
    NewCredential, PrincipalHandle, PrincipalId, Rejection, StoreError, StoredCredential,
};

use super::digest::sha256_session;
use super::own_session::require_acting_session;
use super::{MemoryStore, State, rejected};

#[derive(Clone, PartialEq, Eq)]
pub(super) struct CredentialRow {
    pub(super) principal: PrincipalId,
    pub(super) id: CredentialId,
    pub(super) name: Option<CredentialName>,
    pub(super) sign_count: u32,
    pub(super) revoked_at_ms: Option<i64>,
}

/// 認証手段を足し、登録状態を登録済みにする。招待・再招待の消費と登録が同じ単位で呼ぶ。
pub(super) fn add_credential(
    state: &mut State,
    principal: &PrincipalId,
    id: &CredentialId,
) -> Result<(), StoreError> {
    insert_credential(state, principal, id)?;
    mark_enrolled(state, principal);
    Ok(())
}

/// 追加の条件: 本人の登録状態が登録済みであること（`IDLK-17`）。未登録・記録なしは、セッションの条件の不成立と同じ拒否。
fn require_enrolled(state: &State, principal: &PrincipalId) -> Result<(), StoreError> {
    match enrollment_of(state, principal) {
        Some(CredentialEnrollment::Enrolled) => Ok(()),
        _ => Err(rejected(Rejection::AlreadyConsumed)),
    }
}

/// 認証手段の行を足す。ID は失効済みの行も含めて全ての本人で一意（`AUDB-8`）。
pub(super) fn insert_credential(
    state: &mut State,
    principal: &PrincipalId,
    id: &CredentialId,
) -> Result<(), StoreError> {
    if state.credentials.iter().any(|c| c.id == *id) {
        return Err(rejected(Rejection::AlreadyRegistered));
    }
    state.credentials.push(CredentialRow {
        principal: principal.clone(),
        id: id.clone(),
        name: None,
        sign_count: 0,
        revoked_at_ms: None,
    });
    Ok(())
}

/// 登録状態を登録済みにする。戻す操作は無い。
pub(super) fn mark_enrolled(state: &mut State, principal: &PrincipalId) {
    state
        .enrollments
        .insert(principal.clone(), CredentialEnrollment::Enrolled);
}

/// 本人の登録状態。本人の行が無ければ `None` で、未登録とも登録済みとも読まない。
pub(super) fn enrollment_of(
    state: &State,
    principal: &PrincipalId,
) -> Option<CredentialEnrollment> {
    state.principals.get(principal)?;
    state.enrollments.get(principal).copied()
}

/// 本人のもので失効していない認証手段。未知・他の本人のもの・失効済みは区別しない（`THRT-25`）。
pub(super) fn live_credential<'a>(
    state: &'a mut State,
    principal: &PrincipalId,
    id: &CredentialId,
) -> Option<&'a mut CredentialRow> {
    state
        .credentials
        .iter_mut()
        .find(|c| c.principal == *principal && c.id == *id && c.revoked_at_ms.is_none())
}

impl CredentialStore for MemoryStore {
    async fn register_credential(&self, credential: &NewCredential) -> Result<(), StoreError> {
        self.atomically(|s| add_credential(s, credential.principal(), credential.credential_id()))
    }

    /// 操作中のセッションと登録済みの条件の確認と保存を 1 回のロックで行う（`SESS-38`・`IDLK-17`・`AUDB-2`）。
    /// 登録状態は変えない。
    async fn register_additional_credential(
        &self,
        addition: &CredentialAddition,
    ) -> Result<(), StoreError> {
        let acting = addition.acting();
        let session = sha256_session(acting.session());
        self.atomically(|s| {
            require_acting_session(s, addition.principal(), &session, acting.at_ms())?;
            require_enrolled(s, addition.principal())?;
            insert_credential(s, addition.principal(), addition.credential_id())
        })
    }

    async fn list_credentials(
        &self,
        principal: &PrincipalId,
    ) -> Result<Vec<StoredCredential>, StoreError> {
        let state = self.lock()?;
        let own = state
            .credentials
            .iter()
            .filter(|c| c.principal == *principal && c.revoked_at_ms.is_none());
        Ok(own
            .map(|c| StoredCredential::new(c.id.clone(), c.name.clone(), c.sign_count))
            .collect())
    }

    /// 進むときだけ書く。保存値も新しい値も 0 なら変えずに成功（`PKEY-31`）。
    async fn update_sign_count(
        &self,
        principal: &PrincipalId,
        credential_id: &CredentialId,
        sign_count: u32,
    ) -> Result<(), StoreError> {
        self.atomically(|s| {
            let row = live_credential(s, principal, credential_id)
                .filter(|c| c.sign_count < sign_count || (c.sign_count == 0 && sign_count == 0))
                .ok_or_else(|| rejected(Rejection::Reused))?;
            row.sign_count = sign_count;
            Ok(())
        })
    }

    /// 一致がちょうど 1 件のときだけ本人を返す（`THRT-25`）。
    async fn find_principal_by_handle(
        &self,
        handle: &PrincipalHandle,
    ) -> Result<Option<PrincipalId>, StoreError> {
        let state = self.lock()?;
        let mut found = state.handles.iter().filter(|(h, _)| h == handle);
        Ok(match (found.next(), found.next()) {
            (Some((_, p)), None) => Some(p.clone()),
            _ => None,
        })
    }

    async fn rename_credential(
        &self,
        principal: &PrincipalId,
        credential_id: &CredentialId,
        name: &CredentialName,
    ) -> Result<(), StoreError> {
        self.atomically(|s| {
            let row = live_credential(s, principal, credential_id)
                .ok_or_else(|| rejected(Rejection::AlreadyConsumed))?;
            row.name = Some(name.clone());
            Ok(())
        })
    }
}
