//! 第三者の組込み先に見立てた、小さな保存の実装（`LIB-11`。名前は仮称で人の確認待ち）。
//!
//! - 本体の公開 API だけを使う。`minimal-host` とは別に書き、std だけで持つ。
//! - 対象は外部接続の登録・本人・WebAuthn の state の 3 契約。未実装の操作は `Unknown`（fail-closed）。
//! - 依存は path なので、公開した crate の取得の形は確かめていない（#7818）。`plugin-oidc` を使う形は確かめられない。
//! - 移行（`Contact` の受ける形。`TASK-253`）: 連絡先はメールアドレスか電話番号（E.164）の 2 つの形だけになる（`Contact::new`）。
//!   形は仮の案で人の確認待ち。保存済みの値が合わなければ、組込み先の人が扱う（自動で削除・統合しない。`LIFE-19`）。
//!   電話番号を登録できることは SMS のコードを有効にすることではない（`AMTH-28`〜`32` は変わらない）。SMS を有効にしない構成で
//!   電話番号だけを登録した本人は、確認コードを受け取れない。
//! - 同じプロセスのロックで守るだけの〔仮想〕で、`LIB-11` を確定にしない（`ACPT-7`）。

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::fmt;
use std::sync::{Mutex, MutexGuard};

use fandhe_auth_core::db_contract::{
    ChangeRecord, Contact, ContactRegistration, ExternalRegistration, ExternalStore, PrincipalId,
    PrincipalStore, Recorded, Rejection, RoleAssignment, StoreError, WebauthnState,
    WebauthnStateId, WebauthnStateStore,
};

#[derive(Default)]
struct Tables {
    connections: Vec<ExternalRegistration>,
    principals: HashMap<PrincipalId, Option<Contact>>,
    /// 値は state と消費済みの印。
    states: HashMap<WebauthnStateId, (WebauthnState, bool)>,
    records: Vec<ChangeRecord>,
}

/// 1 つのロックで守る保存先。
#[derive(Default)]
pub struct HostStore {
    tables: Mutex<Tables>,
}

/// 中身を出さない（`SECR-23`）。
impl fmt::Debug for HostStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HostStore(..)")
    }
}

impl HostStore {
    fn tables(&self) -> Result<MutexGuard<'_, Tables>, StoreError> {
        self.tables.lock().map_err(|_| StoreError::Unknown)
    }

    /// 組込み先の管理の操作に当たる準備（契約の操作ではない）。連絡先の無い本人を置く。
    ///
    /// # Errors
    /// 同じ本人があれば `AlreadyRegistered`。
    pub fn add_principal(&self, principal: &PrincipalId) -> Result<(), StoreError> {
        let mut tables = self.tables()?;
        if tables.principals.contains_key(principal) {
            return Err(StoreError::Rejected(Rejection::AlreadyRegistered));
        }
        tables.principals.insert(principal.clone(), None);
        Ok(())
    }

    /// 本人の連絡先の保存された値（無ければ `None`）。
    ///
    /// # Errors
    /// ロックが毒されていれば `Unknown`。
    pub fn stored_contact(&self, principal: &PrincipalId) -> Result<Option<String>, StoreError> {
        let tables = self.tables()?;
        let stored = tables.principals.get(principal).and_then(Option::as_ref);
        Ok(stored.map(|c| c.as_str().to_owned()))
    }

    /// `principals` のうち `contact` を持つ本人の数。
    ///
    /// # Errors
    /// ロックが毒されていれば `Unknown`。
    pub fn contact_holders(
        &self,
        contact: &Contact,
        principals: &[PrincipalId],
    ) -> Result<usize, StoreError> {
        let tables = self.tables()?;
        Ok(principals
            .iter()
            .filter(|p| {
                let stored = tables.principals.get(p).and_then(Option::as_ref);
                stored.map(Contact::as_str) == Some(contact.as_str())
            })
            .count())
    }
}

impl ExternalStore for HostStore {
    async fn put_connection_registration(
        &self,
        registration: &ExternalRegistration,
    ) -> Result<(), StoreError> {
        let mut tables = self.tables()?;
        let stored = tables
            .connections
            .iter()
            .find(|r| r.connection_id() == registration.connection_id());
        match stored {
            None => tables.connections.push(registration.clone()),
            Some(same) if same == registration => {}
            // 同じ ID で内容が違う保存は契約に無い。
            Some(_) => return Err(StoreError::Unknown),
        }
        Ok(())
    }

    async fn list_connection_registrations(&self) -> Result<Vec<ExternalRegistration>, StoreError> {
        Ok(self.tables()?.connections.clone())
    }
}

impl PrincipalStore for HostStore {
    /// 本人の有無・上書き・一意の確認と、保存と記録を 1 回のロックで行う（`LIFE-5`・`AUDB-49`）。
    async fn register_principal_contact(
        &self,
        registration: Recorded<ContactRegistration>,
    ) -> Result<(), StoreError> {
        let (change, records) = registration.into_parts();
        let mut tables = self.tables()?;
        let contact = change.contact();
        match tables.principals.get(change.principal()) {
            // 本人を作る経路にしない。
            None => return Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
            Some(Some(_)) => return Err(StoreError::Rejected(Rejection::AlreadyRegistered)),
            Some(None) => {}
        }
        if tables
            .principals
            .values()
            .flatten()
            .any(|c| c.comparison_key() == contact.comparison_key())
        {
            return Err(StoreError::Rejected(Rejection::AlreadyRegistered));
        }
        tables
            .principals
            .insert(change.principal().clone(), Some(contact.clone()));
        tables.records.extend(records);
        Ok(())
    }

    async fn assign_principal_role(&self, _: Recorded<RoleAssignment>) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }
}

impl WebauthnStateStore for HostStore {
    async fn issue_webauthn_state(&self, state: &WebauthnState) -> Result<(), StoreError> {
        let mut tables = self.tables()?;
        if tables.states.contains_key(state.id()) {
            return Err(StoreError::Rejected(Rejection::AlreadyRegistered));
        }
        tables
            .states
            .insert(state.id().clone(), (state.clone(), false));
        Ok(())
    }

    /// 判定と消費の印付けを 1 回のロックで行う（`AUDB-9`）。期限切れは状態を変えない。
    async fn consume_webauthn_state(
        &self,
        id: &WebauthnStateId,
        now_ms: i64,
    ) -> Result<Option<WebauthnState>, StoreError> {
        let mut tables = self.tables()?;
        let Some((state, used)) = tables.states.get_mut(id) else {
            return Ok(None);
        };
        if *used {
            return Err(StoreError::Rejected(Rejection::AlreadyConsumed));
        }
        if now_ms >= state.expires_at_ms() {
            return Err(StoreError::Rejected(Rejection::Expired));
        }
        *used = true;
        Ok(Some(state.clone()))
    }
}
