//! 第三者の組込み先に見立てた、小さな保存の実装（`LIB-11`。名前は仮称で人の確認待ち）。
//!
//! - 本体の公開 API だけを使う。`minimal-host` とは別に書き、std だけで持つ。
//! - 対象は外部接続の登録・本人・WebAuthn の state の 3 契約。未実装の操作は `Unknown`（fail-closed）。
//! - 外部ログイン Plugin の見立ては [`plugin`]。
//! - 保存の口（`SessionTokenStore`）の見立ては `tests/session_token_store.rs`。`client` は試験だけの依存なので `src/` に置かない。
//! - 依存は path なので、公開した crate の取得の形は確かめていない（#7818）。`plugin-oidc` は試験だけの依存（`tests/oidc_plugin/`）で、
//!   公開した crate の取得で使う形は確かめられない。
//! - 移行（`Contact` の受ける形。`TASK-253`）: 連絡先はメールアドレスか電話番号（E.164）の 2 つの形だけになる（`Contact::new`）。
//!   形は利用者の答え（#1733。spec の `D-2026-12-27-1` の (3)(e)）。保存済みの値が合わなければ、組込み先の人が扱う（自動で削除・統合しない。`LIFE-19`）。
//!   電話番号を登録できることは SMS のコードを有効にすることではない（`AMTH-28`〜`32` は変わらない）。SMS を有効にしない構成で
//!   電話番号だけを登録した本人は、確認コードを受け取れない。
//! - 同じプロセスのロックで守るだけの〔仮想〕で、`LIB-11` を確定にしない（`ACPT-7`）。

#![forbid(unsafe_code)]

pub mod plugin;

use std::collections::HashMap;
use std::fmt;
use std::sync::{Mutex, MutexGuard};

use fandhe_auth_core::db_contract::{
    ChangeKind, ChangeRecord, Contact, ContactRegistration, ExternalRegistration, ExternalStore,
    PrincipalId, PrincipalRole, PrincipalStore, Recorded, Rejection, RoleAssignment, StoreError,
    WebauthnState, WebauthnStateId, WebauthnStateStore,
};

#[derive(Default)]
struct Tables {
    connections: Vec<ExternalRegistration>,
    principals: HashMap<PrincipalId, Principal>,
    /// 値は state と消費済みの印。
    states: HashMap<WebauthnStateId, (WebauthnState, bool)>,
}

/// 本人 1 人の行。記録も同じ行に持ち、状態と一緒に差し替える。
#[derive(Default, Clone)]
struct Principal {
    contact: Option<Contact>,
    role: Option<PrincipalRole>,
    records: Vec<ChangeKind>,
}

/// 本人 1 人の保存内容（読み返し用。連絡先の値は載せない。`SECR-23`）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PrincipalRows {
    /// 本人の行があるか。
    pub exists: bool,
    /// 連絡先があるか。
    pub has_contact: bool,
    /// role。
    pub role: Option<PrincipalRole>,
    /// 変更記録の種別。
    pub records: Vec<ChangeKind>,
}

/// 本人の保存を途中で失敗させる位置（試験専用）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrincipalStop {
    /// 状態の更新の後。
    AfterState,
    /// 記録の後。
    AfterRecord,
    /// 記録の保存だけが失敗する。追記に誤りの経路が無いので、追記の直前で止める。
    RecordWrite,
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
        tables
            .principals
            .insert(principal.clone(), Principal::default());
        Ok(())
    }

    /// 本人の連絡先の保存された値（無ければ `None`）。
    ///
    /// # Errors
    /// ロックが毒されていれば `Unknown`。
    pub fn stored_contact(&self, principal: &PrincipalId) -> Result<Option<String>, StoreError> {
        let tables = self.tables()?;
        let stored = tables
            .principals
            .get(principal)
            .and_then(|row| row.contact.as_ref());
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
                let stored = tables
                    .principals
                    .get(p)
                    .and_then(|row| row.contact.as_ref());
                stored.map(Contact::as_str) == Some(contact.as_str())
            })
            .count())
    }

    /// 本人 1 人の保存内容。
    ///
    /// # Errors
    /// ロックが毒されていれば `Unknown`。
    pub fn principal_rows(&self, principal: &PrincipalId) -> Result<PrincipalRows, StoreError> {
        let tables = self.tables()?;
        Ok(tables
            .principals
            .get(principal)
            .map(|row| PrincipalRows {
                exists: true,
                has_contact: row.contact.is_some(),
                role: row.role,
                records: row.records.clone(),
            })
            .unwrap_or_default())
    }

    /// 連絡先の保存。`stop` があれば、その位置で失敗させて確定しない（試験専用。契約の操作は `None`）。
    ///
    /// # Errors
    /// 本人が無ければ `AlreadyConsumed`、上書きと重複は `AlreadyRegistered`（`LIFE-5`・`AUDB-49`）。注入は `Unknown`。
    pub fn put_contact(
        &self,
        registration: Recorded<ContactRegistration>,
        stop: Option<PrincipalStop>,
    ) -> Result<(), StoreError> {
        let (change, records) = registration.into_parts();
        let mut tables = self.tables()?;
        let contact = change.contact();
        // 本人を作る経路にしない。
        let Some(row) = tables.principals.get(change.principal()) else {
            return Err(StoreError::Rejected(Rejection::AlreadyConsumed));
        };
        if row.contact.is_some()
            || tables
                .principals
                .values()
                .filter_map(|p| p.contact.as_ref())
                .any(|c| c.comparison_key() == contact.comparison_key())
        {
            return Err(StoreError::Rejected(Rejection::AlreadyRegistered));
        }
        let mut staged = row.clone();
        staged.contact = Some(contact.clone());
        commit(&mut tables, change.principal(), staged, records, stop)
    }

    /// role の保存。`stop` は [`Self::put_contact`] と同じ。
    ///
    /// # Errors
    /// 本人が無ければ `AlreadyConsumed`、role が既にあれば `AlreadyRegistered`。注入は `Unknown`。
    pub fn put_role(
        &self,
        assignment: Recorded<RoleAssignment>,
        stop: Option<PrincipalStop>,
    ) -> Result<(), StoreError> {
        let (change, records) = assignment.into_parts();
        let mut tables = self.tables()?;
        let Some(row) = tables.principals.get(change.principal()) else {
            return Err(StoreError::Rejected(Rejection::AlreadyConsumed));
        };
        if row.role.is_some() {
            return Err(StoreError::Rejected(Rejection::AlreadyRegistered));
        }
        let mut staged = row.clone();
        staged.role = Some(change.role());
        commit(&mut tables, change.principal(), staged, records, stop)
    }
}

/// 写しに記録を足して差し替える。注入があれば差し替えずに `Unknown`。
fn commit(
    tables: &mut Tables,
    principal: &PrincipalId,
    mut staged: Principal,
    records: Vec<ChangeRecord>,
    stop: Option<PrincipalStop>,
) -> Result<(), StoreError> {
    if matches!(
        stop,
        Some(PrincipalStop::AfterState | PrincipalStop::RecordWrite)
    ) {
        return Err(StoreError::Unknown);
    }
    staged
        .records
        .extend(records.iter().map(ChangeRecord::kind));
    if stop == Some(PrincipalStop::AfterRecord) {
        return Err(StoreError::Unknown);
    }
    tables.principals.insert(principal.clone(), staged);
    Ok(())
}

impl ExternalStore for HostStore {
    async fn put_connection_registration(
        &self,
        registration: &ExternalRegistration,
    ) -> Result<(), StoreError> {
        let mut tables = self.tables()?;
        let stored = tables
            .connections
            .iter_mut()
            .find(|r| r.connection_id() == registration.connection_id());
        match stored {
            None => tables.connections.push(registration.clone()),
            // 同じ ID は、1 回の操作で全体を置き換える。
            Some(same) => same.clone_from(registration),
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
        self.put_contact(registration, None)
    }

    async fn assign_principal_role(
        &self,
        assignment: Recorded<RoleAssignment>,
    ) -> Result<(), StoreError> {
        self.put_role(assignment, None)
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
