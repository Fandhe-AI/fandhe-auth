//! `AuditStore` の PostgreSQL 実装（AUDB-50。TASK-611 2/4）。

use std::fmt;

use fandhe_auth_core::db_contract::{
    AuditActor, AuditConfirmation, AuditConfirmationMethod, AuditStore, AuditTarget, NewAuditEntry,
    StoreError,
};
use sqlx::PgPool;

/// 表の定義（試験の準備専用で migration ではない）。
/// 時刻は引数の UTC ミリ秒の整数で、既定値・DB の時計を持たない（AUDB-16・DPOL-3）。
/// 一意制約・外部キーは置かない。同じ事象の 2 回の追記は 2 行になる。
pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS audit_entries (\
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, \
    kind text COLLATE \"C\" NOT NULL CHECK (kind ~ '^[a-z][a-z0-9_:]{0,63}$'), \
    actor_kind text CHECK (actor_kind IN ('principal')), \
    actor_id bytea CHECK (actor_id IS NULL OR octet_length(actor_id) > 0), \
    target_kind text CHECK (target_kind IN ('principal', 'credential', 'signing_key', 'device_request')), \
    target_id bytea CHECK (target_id IS NULL OR octet_length(target_id) > 0), \
    detail text COLLATE \"C\" CHECK (detail IS NULL OR detail ~ '^[a-z][a-z0-9_:]{0,63}$'), \
    source_peer inet, \
    source_client inet, \
    issuance_client bytea CHECK (issuance_client IS NULL OR octet_length(issuance_client) > 0), \
    issuance_sid bytea CHECK (issuance_sid IS NULL OR octet_length(issuance_sid) > 0), \
    issuance_auth_event_internal bytea CHECK (issuance_auth_event_internal IS NULL OR octet_length(issuance_auth_event_internal) > 0), \
    issuance_auth_event_sector bytea CHECK (issuance_auth_event_sector IS NULL OR octet_length(issuance_auth_event_sector) > 0), \
    confirmation_confirmed boolean, \
    confirmation_method text CHECK (confirmation_method IN ('in_person', 'phone', 'video_call')), \
    confirmation_id text COLLATE \"C\" CHECK (confirmation_id ~ '^[A-Za-z0-9_-]{1,64}$'), \
    at_ms bigint NOT NULL, \
    CONSTRAINT audit_entries_actor_check CHECK ((actor_kind IS NULL) = (actor_id IS NULL)), \
    CONSTRAINT audit_entries_target_check CHECK ((target_kind IS NULL) = (target_id IS NULL)), \
    CONSTRAINT audit_entries_source_check CHECK (source_client IS NULL OR source_peer IS NOT NULL), \
    CONSTRAINT audit_entries_issuance_check CHECK (\
        (issuance_client IS NULL) = (issuance_sid IS NULL) \
        AND (issuance_sid IS NULL) = (issuance_auth_event_internal IS NULL) \
        AND (issuance_sid IS NULL) = (issuance_auth_event_sector IS NULL)), \
    CONSTRAINT audit_entries_confirmation_check CHECK (\
        (confirmation_confirmed IS NULL) = (confirmation_method IS NULL) \
        AND (confirmation_method IS NULL) = (confirmation_id IS NULL)))";

/// 追記の 1 文。値は `$n` だけで渡し、IP は text で受けて `inet` に直す。
const INSERT: &str = "INSERT INTO audit_entries \
    (kind, actor_kind, actor_id, target_kind, target_id, detail, source_peer, source_client, \
    issuance_client, issuance_sid, issuance_auth_event_internal, issuance_auth_event_sector, \
    confirmation_confirmed, confirmation_method, confirmation_id, at_ms) \
    VALUES ($1, $2, $3, $4, $5, $6, $7::text::inet, $8::text::inet, $9, $10, $11, $12, $13, $14, $15, $16)";

/// 表を作る。試験の準備専用で migration ではない（本番の migration は組込み先）。
pub async fn install_audit_schema(pool: &PgPool) -> Result<(), sqlx::Error> {
    sqlx::query(SCHEMA).execute(pool).await.map(|_| ())
}

/// `AuditStore` の参照実装。
///
/// 追記だけで、更新・削除の文を持たない（AUDB-2・AUDB-50）。時刻は引数の値をそのまま書く（AUDB-16）。
/// 追記だけの DB 権限の分離は組込み先の担当で、`docs/records/task-611-append-only.md` が結び付ける。DB の誤りコード・文・値は外へ出さない（AUDB-5・SECR-23）。
pub struct PgAuditStore {
    pool: PgPool,
}

impl PgAuditStore {
    /// 接続プールから作る。
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl fmt::Debug for PgAuditStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PgAuditStore(..)")
    }
}

/// SQLSTATE から契約の分類へ。既定は `Unknown` で、成功に倒さない（AUDB-28）。
fn classify(code: Option<&str>) -> StoreError {
    match code {
        Some("40001" | "40P01") => StoreError::Retryable,
        _ => StoreError::Unknown,
    }
}

fn classify_sqlx(e: &sqlx::Error) -> StoreError {
    match e {
        sqlx::Error::PoolTimedOut => StoreError::Retryable,
        sqlx::Error::Database(db) => classify(db.code().as_deref()),
        _ => StoreError::Unknown,
    }
}

type Pair = (Option<&'static str>, Option<Vec<u8>>);

/// 未知の列挙子は書かずに `Err(Unknown)` にする（欄を落とした行を作らない。誤りの値は仮で人の確認待ち）。
fn actor_columns(actor: Option<&AuditActor>) -> Result<Pair, StoreError> {
    match actor {
        None => Ok((None, None)),
        Some(AuditActor::Principal(p)) => Ok((Some("principal"), Some(p.as_bytes().to_vec()))),
        Some(_) => Err(StoreError::Unknown),
    }
}

fn target_columns(target: Option<&AuditTarget>) -> Result<Pair, StoreError> {
    match target {
        None => Ok((None, None)),
        Some(AuditTarget::Principal(i)) => Ok((Some("principal"), Some(i.as_bytes().to_vec()))),
        Some(AuditTarget::Credential(i)) => Ok((Some("credential"), Some(i.as_bytes().to_vec()))),
        Some(AuditTarget::SigningKey(i)) => {
            Ok((Some("signing_key"), Some(i.as_str().as_bytes().to_vec())))
        }
        Some(AuditTarget::DeviceRequest(i)) => {
            Ok((Some("device_request"), Some(i.as_bytes().to_vec())))
        }
        Some(_) => Err(StoreError::Unknown),
    }
}

type Confirmation = (Option<bool>, Option<&'static str>, Option<String>);

/// 未知の方法は書かずに `Err(Unknown)` にする（3 項目の一部だけの行を作らない）。
fn confirmation_columns(c: Option<&AuditConfirmation>) -> Result<Confirmation, StoreError> {
    let Some(c) = c else {
        return Ok((None, None, None));
    };
    let method = match c.method() {
        AuditConfirmationMethod::InPerson => "in_person",
        AuditConfirmationMethod::Phone => "phone",
        AuditConfirmationMethod::VideoCall => "video_call",
        _ => return Err(StoreError::Unknown),
    };
    Ok((
        Some(c.confirmed()),
        Some(method),
        Some(c.id().as_str().to_owned()),
    ))
}

impl AuditStore for PgAuditStore {
    fn append_audit_entry(
        &self,
        entry: &NewAuditEntry,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        let pool = self.pool.clone();
        let columns = actor_columns(entry.actor()).and_then(|a| {
            Ok((
                a,
                target_columns(entry.target())?,
                confirmation_columns(entry.confirmation())?,
            ))
        });
        let kind = entry.kind().as_str();
        let detail = entry.detail().map(|d| d.as_str());
        let peer = entry.source().map(|s| s.peer().to_string());
        let client = entry
            .source()
            .and_then(|s| s.client())
            .map(|c| c.to_string());
        let issuance = entry.issuance();
        let iss_client = issuance.map(|i| i.client().as_bytes().to_vec());
        let iss_sid = issuance.map(|i| i.sid().as_bytes().to_vec());
        let iss_event = issuance.map(|i| i.auth_event().internal().as_bytes().to_vec());
        let iss_sector = issuance.map(|i| i.auth_event().sector().as_bytes().to_vec());
        let at_ms = entry.at_ms();
        async move {
            let ((actor_kind, actor_id), (target_kind, target_id), (conf_ok, conf_method, conf_id)) =
                columns?;
            sqlx::query(INSERT)
                .bind(kind)
                .bind(actor_kind)
                .bind(actor_id)
                .bind(target_kind)
                .bind(target_id)
                .bind(detail)
                .bind(peer)
                .bind(client)
                .bind(iss_client)
                .bind(iss_sid)
                .bind(iss_event)
                .bind(iss_sector)
                .bind(conf_ok)
                .bind(conf_method)
                .bind(conf_id)
                .bind(at_ms)
                .execute(&pool)
                .await
                .map(|_| ())
                .map_err(|e| classify_sqlx(&e))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fandhe_auth_core::db_contract::{PrincipalId, SigningKeyId};

    #[test]
    fn serialization_and_deadlock_are_retryable() {
        assert_eq!(classify(Some("40001")), StoreError::Retryable);
        assert_eq!(classify(Some("40P01")), StoreError::Retryable);
    }

    #[test]
    fn other_codes_are_unknown() {
        for c in [Some("23514"), Some("23505"), Some("XX000"), None] {
            assert_eq!(classify(c), StoreError::Unknown);
        }
    }

    #[test]
    fn statements_only_append_and_use_no_db_clock() {
        for s in [SCHEMA, INSERT] {
            let u = s.to_ascii_uppercase();
            for w in [
                "NOW()",
                "CURRENT_TIMESTAMP",
                "TIMESTAMP",
                "DEFAULT",
                "UPDATE",
                "DELETE",
            ] {
                assert!(!u.contains(w), "{w}");
            }
        }
    }

    #[test]
    fn columns_map_each_kind() {
        let p = PrincipalId::new(vec![1, 2]).unwrap();
        assert_eq!(
            actor_columns(Some(&AuditActor::Principal(p.clone()))),
            Ok((Some("principal"), Some(vec![1, 2])))
        );
        assert_eq!(actor_columns(None), Ok((None, None)));
        let k = SigningKeyId::new("kid".to_owned()).unwrap();
        assert_eq!(
            target_columns(Some(&AuditTarget::SigningKey(k))),
            Ok((Some("signing_key"), Some(b"kid".to_vec())))
        );
        assert_eq!(
            target_columns(Some(&AuditTarget::Principal(p))),
            Ok((Some("principal"), Some(vec![1, 2])))
        );
    }
}
