//! `PrincipalStore` の PostgreSQL 実装（TASK-610 5/8。AUDB-49）。試験専用で、本番の DB 実装ではない。
//!
//! 連絡先と role を 1 度だけ保存する。本人は作らない（LIFE-5）。連絡先は個人情報なので値を誤りにも
//! `Debug` にも出さない（SECR-23）。参照実装の合格は組込み先の合格に数えず、AUDB-49（検討中）を確定にしない（ACPT-7）。

use std::fmt;

use fandhe_auth_core::db_contract::{
    ContactRegistration, PrincipalId, PrincipalRole, PrincipalStore, Recorded, Rejection,
    RoleAssignment, StoreError,
};
use sqlx::PgPool;

use crate::invitation::{CHANGE_RECORDS_SCHEMA, PRINCIPALS_SCHEMA};
use crate::session::kind_name;

/// `contact` 列の形の CHECK の式。`Contact::new` が受ける 2 つの形（メールアドレス・E.164 の電話番号）と同じ集合にする。
macro_rules! contact_form {
    () => {
        "(length(contact) <= 254 AND contact ~ \
        '^[a-zA-Z0-9.!#$%&''*+/=?^_`{|}~-]+@[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\
        ([.][a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$') \
        OR contact ~ '^[+][1-9][0-9]{0,14}$'"
    };
}
pub(crate) use contact_form;

pub(crate) const CONTACT_PK: &str = "principal_contacts_principal_id_key";
pub(crate) const CONTACT_UNIQUE: &str = "principal_contacts_contact_key";
pub(crate) const ROLE_PK: &str = "principal_roles_principal_id_key";

/// 連絡先は元の値を保存し、一意は比較用キーの列で守る。列には `Contact::comparison_key` を書き、CHECK で元の値との食い違いを拒否する
/// （仮の案・人の確認待ち。TASK-253）。元の値の CHECK は `Contact::new` が受ける形と長さに合わせる（食い違いは
/// `principal_contract_pg` の境界の値で確かめる）。
/// 時刻は UTC ミリ秒の整数（AUDB-16）。
pub(crate) const CONTACTS_SCHEMA: &str = concat!(
    "CREATE TABLE IF NOT EXISTS principal_contacts (\
    principal_id bytea NOT NULL REFERENCES principals (principal_id), \
    contact text COLLATE \"C\" NOT NULL \
    CONSTRAINT principal_contacts_contact_form CHECK (",
    contact_form!(),
    "), \
    contact_key text COLLATE \"C\" NOT NULL CHECK (contact_key = lower(contact)), \
    at_ms bigint NOT NULL, \
    CONSTRAINT principal_contacts_principal_id_key PRIMARY KEY (principal_id), \
    CONSTRAINT principal_contacts_contact_key UNIQUE (contact_key))"
);

pub(crate) const ROLES_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS principal_roles (\
    principal_id bytea NOT NULL REFERENCES principals (principal_id), \
    role text NOT NULL CHECK (role IN ('member','administrator')), \
    at_ms bigint NOT NULL, \
    CONSTRAINT principal_roles_principal_id_key PRIMARY KEY (principal_id))";

const SEED_PRINCIPAL: &str = "INSERT INTO principals (principal_id) VALUES ($1)";

/// 状態の挿入と記録を 1 文で書く。本人が居なければ 0 行（本人を作らず、上書きもしない）。
const REGISTER_CONTACT: &str = "WITH ins AS (\
    INSERT INTO principal_contacts (principal_id, contact, at_ms, contact_key) \
    SELECT $1, $2, $3, $5 WHERE EXISTS (SELECT 1 FROM principals WHERE principal_id = $1) \
    RETURNING principal_id) \
    INSERT INTO change_records (principal_id, kind) \
    SELECT ins.principal_id, k FROM ins CROSS JOIN unnest($4::text[]) AS k";

const ASSIGN_ROLE: &str = "WITH ins AS (\
    INSERT INTO principal_roles (principal_id, role, at_ms) \
    SELECT $1, $2, $3 WHERE EXISTS (SELECT 1 FROM principals WHERE principal_id = $1) \
    RETURNING principal_id) \
    INSERT INTO change_records (principal_id, kind) \
    SELECT ins.principal_id, k FROM ins CROSS JOIN unnest($4::text[]) AS k";

/// 表を作る。試験の準備専用で migration ではない（本番の migration は組込み先）。
pub async fn install_principal_schema(pool: &PgPool) -> Result<(), sqlx::Error> {
    for ddl in [
        PRINCIPALS_SCHEMA,
        CHANGE_RECORDS_SCHEMA,
        CONTACTS_SCHEMA,
        ROLES_SCHEMA,
    ] {
        sqlx::query(ddl).execute(pool).await?;
    }
    Ok(())
}

/// role の文字列名。未知の値は `None`（`PrincipalRole` は `non_exhaustive`。HOST-12）。
pub(crate) fn role_name(role: PrincipalRole) -> Option<&'static str> {
    match role {
        PrincipalRole::Member => Some("member"),
        PrincipalRole::Administrator => Some("administrator"),
        _ => None,
    }
}

/// 書き込みの行数（書いた記録の件数）から契約の結果へ。0 行は本人が居ないので `AlreadyConsumed`（AUDB-49・LIFE-5。分類は未決）。
/// 一意の衝突（連絡先・role）は行数を返さず `classify` が `AlreadyRegistered` にする。
fn from_rows(rows: u64, kinds_len: usize) -> Result<(), StoreError> {
    if kinds_len == 0 {
        Err(StoreError::Unknown)
    } else if rows == 0 {
        Err(StoreError::Rejected(Rejection::AlreadyConsumed))
    } else if rows == kinds_len as u64 {
        Ok(())
    } else {
        Err(StoreError::Unknown)
    }
}

/// SQLSTATE と制約名から契約の分類へ。外部キー違反（`23503`）を含め既定は `Unknown`（AUDB-28）。
fn classify(code: Option<&str>, constraint: Option<&str>) -> StoreError {
    match (code, constraint) {
        (Some("23505"), Some(CONTACT_PK | CONTACT_UNIQUE | ROLE_PK)) => {
            StoreError::Rejected(Rejection::AlreadyRegistered)
        }
        (Some("40001" | "40P01"), _) => StoreError::Retryable,
        _ => StoreError::Unknown,
    }
}

fn classify_sqlx(e: &sqlx::Error) -> StoreError {
    match e {
        sqlx::Error::PoolTimedOut => StoreError::Retryable,
        sqlx::Error::Database(db) => classify(db.code().as_deref(), db.constraint()),
        _ => StoreError::Unknown,
    }
}

/// `PrincipalStore` の参照実装。
///
/// DB の誤りコード・文・制約名・連絡先の値は外へ出さない（AUDB-5・SECR-23）。時刻は引数だけを使う（AUDB-16）。
pub struct PgPrincipalStore {
    pool: PgPool,
}

impl PgPrincipalStore {
    /// 接続プールから作る。
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// 本人を 1 件入れる。試験の準備専用で、本人を作る契約の操作ではない（本人は招待の消費で作る）。
    pub async fn seed_principal(&self, principal: &PrincipalId) -> Result<(), StoreError> {
        sqlx::query(SEED_PRINCIPAL)
            .bind(principal.as_bytes().to_vec())
            .execute(&self.pool)
            .await
            .map(|_| ())
            .map_err(|e| classify_sqlx(&e))
    }
}

impl fmt::Debug for PgPrincipalStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PgPrincipalStore(..)")
    }
}

impl PrincipalStore for PgPrincipalStore {
    fn register_principal_contact(
        &self,
        registration: Recorded<ContactRegistration>,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        let pool = self.pool.clone();
        let (change, records) = registration.into_parts();
        let principal = change.principal().as_bytes().to_vec();
        let contact = change.contact().as_str().to_owned();
        let contact_key = change.contact().comparison_key().to_owned();
        let at_ms = change.at_ms();
        let kinds: Option<Vec<String>> = records
            .iter()
            .map(|r| kind_name(r.kind()).map(str::to_owned))
            .collect();
        async move {
            // HOST-12・HOST-11: 未知の種別・記録 0 件は DB に触れず失敗にする。
            let kinds = kinds.ok_or(StoreError::Unknown)?;
            let n = kinds.len();
            if n == 0 {
                return Err(StoreError::Unknown);
            }
            sqlx::query(REGISTER_CONTACT)
                .bind(principal)
                .bind(contact)
                .bind(at_ms)
                .bind(kinds)
                .bind(contact_key)
                .execute(&pool)
                .await
                .map_err(|e| classify_sqlx(&e))
                // AUDB-49・LIFE-5: 本人が居ない 0 行は契約どおり `AlreadyConsumed`。連絡先の一意の衝突は
                // 一意違反として `classify_sqlx` が `AlreadyRegistered` にする。
                .and_then(|r| from_rows(r.rows_affected(), n))
        }
    }

    fn assign_principal_role(
        &self,
        assignment: Recorded<RoleAssignment>,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        let pool = self.pool.clone();
        let (change, records) = assignment.into_parts();
        let principal = change.principal().as_bytes().to_vec();
        let role = role_name(change.role());
        let at_ms = change.at_ms();
        let kinds: Option<Vec<String>> = records
            .iter()
            .map(|r| kind_name(r.kind()).map(str::to_owned))
            .collect();
        async move {
            let role = role.ok_or(StoreError::Unknown)?;
            let kinds = kinds.ok_or(StoreError::Unknown)?;
            let n = kinds.len();
            if n == 0 {
                return Err(StoreError::Unknown);
            }
            sqlx::query(ASSIGN_ROLE)
                .bind(principal)
                .bind(role)
                .bind(at_ms)
                .bind(kinds)
                .execute(&pool)
                .await
                .map_err(|e| classify_sqlx(&e))
                .and_then(|r| from_rows(r.rows_affected(), n))
        }
    }
}

#[cfg(test)]
mod tests {
    use fandhe_auth_core::db_contract::{ChangeKind, Contact};

    use super::*;

    #[test]
    fn unique_violations_are_already_registered() {
        for c in [CONTACT_PK, CONTACT_UNIQUE, ROLE_PK] {
            assert_eq!(
                classify(Some("23505"), Some(c)),
                StoreError::Rejected(Rejection::AlreadyRegistered)
            );
        }
        assert_eq!(classify(Some("23505"), Some("other")), StoreError::Unknown);
        assert_eq!(classify(Some("23503"), None), StoreError::Unknown);
        assert_eq!(classify(Some("40001"), None), StoreError::Retryable);
        assert_eq!(classify(Some("40P01"), None), StoreError::Retryable);
        assert_eq!(classify(None, None), StoreError::Unknown);
    }

    #[test]
    fn row_mapping() {
        assert_eq!(from_rows(1, 1), Ok(()));
        assert_eq!(
            from_rows(0, 1),
            Err(StoreError::Rejected(Rejection::AlreadyConsumed))
        );
        assert_eq!(from_rows(2, 1), Err(StoreError::Unknown));
        assert_eq!(from_rows(0, 0), Err(StoreError::Unknown));
    }

    #[test]
    fn role_names_match_check() {
        for r in [PrincipalRole::Member, PrincipalRole::Administrator] {
            let n = role_name(r).expect("known");
            assert!(ROLES_SCHEMA.contains(&format!("'{n}'")), "{n}");
        }
    }

    #[test]
    fn debug_hides_contact() {
        let c = Contact::new("someone@example.invalid".to_owned()).expect("contact");
        assert!(!format!("{c:?}").contains("someone"));
        let _ = ChangeKind::Issuance;
    }
}
