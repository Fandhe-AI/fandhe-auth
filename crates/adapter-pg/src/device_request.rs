//! `DeviceRequestStore` の PostgreSQL 実装（AUDB-13）。

use std::fmt;
use std::future::Future;

use fandhe_auth_core::db_contract::{
    DeviceRequestId, DeviceRequestState, DeviceRequestStep, DeviceRequestStore, NewDeviceRequest,
    Rejection, StoreError, UserCodeHmac,
};
use sqlx::{PgPool, Row};

const UNIQUE_CONSTRAINT: &str = "device_requests_request_id_key";
const USER_CODE_INDEX: &str = "device_requests_user_code_hmac_active";

/// 表の定義。一意は名前付きの一意制約で守る（AUDB-2）。期限は UTC ミリ秒の整数で持つ（AUDB-16）。
/// 期限切れは状態として保存せず、時刻から導く。
pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS device_requests (\
    request_id bytea NOT NULL CHECK (octet_length(request_id) > 0), \
    state text NOT NULL CHECK (state IN ('pending', 'approved', 'denied', 'exchanged')), \
    expires_at bigint NOT NULL, \
    user_code_hmac bytea CHECK (user_code_hmac IS NULL OR octet_length(user_code_hmac) = 32), \
    CONSTRAINT device_requests_request_id_key UNIQUE (request_id))";

/// 列を足す前の表で作られた試験用の DB のための補い（試験の準備専用で migration ではない）。索引の作成より前に流す。
pub(crate) const USER_CODE_COLUMN_SCHEMA: &str = "ALTER TABLE device_requests \
    ADD COLUMN IF NOT EXISTS user_code_hmac bytea \
    CHECK (user_code_hmac IS NULL OR octet_length(user_code_hmac) = 32)";

/// 有効な要求（待機・承認）の間でユーザーコードの HMAC を一意にする部分一意索引（DGRT-23・AUDB-2）。
/// 終端の状態は索引から外れる。
pub(crate) const USER_CODE_INDEX_SCHEMA: &str = "CREATE UNIQUE INDEX IF NOT EXISTS \
    device_requests_user_code_hmac_active ON device_requests (user_code_hmac) \
    WHERE user_code_hmac IS NOT NULL AND state IN ('pending', 'approved')";

/// 期限切れの保持を外す。期限切れは遷移せず読む口でも `Expired` なので、観測できる振る舞いは変わらない。
const RELEASE_EXPIRED: &str = "UPDATE device_requests SET user_code_hmac = NULL \
    WHERE user_code_hmac = $1 AND state IN ('pending', 'approved') AND expires_at <= $2";

const INSERT_WITH_USER_CODE: &str = "INSERT INTO device_requests (request_id, state, expires_at, user_code_hmac) \
    VALUES ($1, 'pending', $2, $3)";

const INSERT: &str =
    "INSERT INTO device_requests (request_id, state, expires_at) VALUES ($1, 'pending', $2)";

/// 遷移は 1 文の条件付き更新。成否は更新の行数だけで決める。
const TRANSITION: &str = "UPDATE device_requests SET state = $2 \
    WHERE request_id = $1 AND state = $3 AND $4 < expires_at";

const SELECT: &str = "SELECT state, expires_at FROM device_requests WHERE request_id = $1";

/// 表を作る。試験の準備専用で migration ではない（本番の migration は組込み先）。
pub async fn install_device_request_schema(pool: &PgPool) -> Result<(), sqlx::Error> {
    sqlx::query(SCHEMA).execute(pool).await?;
    sqlx::query(USER_CODE_COLUMN_SCHEMA).execute(pool).await?;
    sqlx::query(USER_CODE_INDEX_SCHEMA)
        .execute(pool)
        .await
        .map(|_| ())
}

/// `DeviceRequestStore` の参照実装。
///
/// 遷移は自動 commit の条件付き更新 1 文で、読んでから書かない（AUDB-2・AUDB-15）。
/// 更新が 0 行のときの読み取りは拒否の種類を分けるためだけで、成否には使わない。
/// DB の誤りコード・文・値は外へ出さない（AUDB-5・SECR-23）。
pub struct PgDeviceRequestStore {
    pool: PgPool,
}

impl PgDeviceRequestStore {
    /// 接続プールから作る。
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl fmt::Debug for PgDeviceRequestStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PgDeviceRequestStore(..)")
    }
}

const fn name_of(s: DeviceRequestState) -> &'static str {
    match s {
        DeviceRequestState::Pending => "pending",
        DeviceRequestState::Approved => "approved",
        DeviceRequestState::Denied => "denied",
        DeviceRequestState::Exchanged => "exchanged",
        DeviceRequestState::Expired => "expired",
    }
}

fn state_of(name: &str) -> Option<DeviceRequestState> {
    DeviceRequestState::ALL
        .into_iter()
        .filter(|s| *s != DeviceRequestState::Expired)
        .find(|s| name_of(*s) == name)
}

/// 遷移表（`after`）から、種類ごとの元の状態と次の状態を導く。
fn edge(step: DeviceRequestStep) -> Option<(DeviceRequestState, DeviceRequestState)> {
    DeviceRequestState::ALL
        .into_iter()
        .filter(|s| *s != DeviceRequestState::Expired)
        .find_map(|s| s.after(step).map(|n| (s, n)))
}

/// SQLSTATE と制約名から契約の分類へ。既定は `Unknown`で、成功・拒否に倒さない（AUDB-28）。
fn classify(code: Option<&str>, constraint: Option<&str>) -> StoreError {
    match (code, constraint) {
        (Some("23505"), Some(UNIQUE_CONSTRAINT)) => {
            StoreError::Rejected(Rejection::AlreadyRegistered)
        }
        (Some("23505"), Some(USER_CODE_INDEX)) => StoreError::Rejected(Rejection::Collision),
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

/// 保存された（状態, 期限）を、`now_ms` で見た状態へ。期限に達した非終端は `Expired`（DGRT-34）。
fn observe(state: DeviceRequestState, expires_at: i64, now_ms: i64) -> DeviceRequestState {
    if !state.is_terminal() && now_ms >= expires_at {
        DeviceRequestState::Expired
    } else {
        state
    }
}

async fn read_row(
    pool: &PgPool,
    id: &[u8],
) -> Result<Option<(DeviceRequestState, i64)>, StoreError> {
    let row = sqlx::query(SELECT)
        .bind(id)
        .fetch_optional(pool)
        .await
        .map_err(|e| classify_sqlx(&e))?;
    let Some(row) = row else { return Ok(None) };
    let name: String = row.try_get("state").map_err(|_| StoreError::Unknown)?;
    let exp: i64 = row.try_get("expires_at").map_err(|_| StoreError::Unknown)?;
    let state = state_of(&name).ok_or(StoreError::Unknown)?;
    Ok(Some((state, exp)))
}

async fn transition(
    pool: PgPool,
    id: Vec<u8>,
    now_ms: i64,
    step: DeviceRequestStep,
) -> Result<(), StoreError> {
    let (from, to) = edge(step).ok_or(StoreError::Unknown)?;
    let done = sqlx::query(TRANSITION)
        .bind(&id)
        .bind(name_of(to))
        .bind(name_of(from))
        .bind(now_ms)
        .execute(&pool)
        .await
        .map_err(|e| classify_sqlx(&e))?;
    if done.rows_affected() == 1 {
        return Ok(());
    }
    // 0 行: 拒否の種類を分けるためだけに読む。成否はここで変わらない。
    let kind = match read_row(&pool, &id).await? {
        Some((s, exp)) if observe(s, exp, now_ms) == DeviceRequestState::Expired => {
            Rejection::Expired
        }
        _ => Rejection::AlreadyConsumed,
    };
    Err(StoreError::Rejected(kind))
}

impl DeviceRequestStore for PgDeviceRequestStore {
    fn start_device_request(
        &self,
        request: &NewDeviceRequest,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let pool = self.pool.clone();
        let id = request.id().as_bytes().to_vec();
        let exp = request.expires_at_ms();
        async move {
            sqlx::query(INSERT)
                .bind(id)
                .bind(exp)
                .execute(&pool)
                .await
                .map(|_| ())
                .map_err(|e| classify_sqlx(&e))
        }
    }

    fn insert_unique_user_code(
        &self,
        request: &NewDeviceRequest,
        user_code: &UserCodeHmac,
        now_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let pool = self.pool.clone();
        let id = request.id().as_bytes().to_vec();
        let exp = request.expires_at_ms();
        let hmac = user_code.as_bytes().to_vec();
        async move {
            // 読んでから判定せず、書き込み 2 文を 1 つのトランザクションで流す。重複は部分一意索引が弾く。
            let mut tx = pool.begin().await.map_err(|e| classify_sqlx(&e))?;
            let released = sqlx::query(RELEASE_EXPIRED)
                .bind(&hmac)
                .bind(now_ms)
                .execute(&mut *tx)
                .await;
            if let Err(e) = released {
                let _ = tx.rollback().await;
                return Err(classify_sqlx(&e));
            }
            let inserted = sqlx::query(INSERT_WITH_USER_CODE)
                .bind(id)
                .bind(exp)
                .bind(hmac)
                .execute(&mut *tx)
                .await;
            match inserted {
                Ok(_) => tx.commit().await.map_err(|e| classify_sqlx(&e)),
                Err(e) => {
                    let _ = tx.rollback().await;
                    Err(classify_sqlx(&e))
                }
            }
        }
    }

    fn approve_device_request(
        &self,
        id: &DeviceRequestId,
        now_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        transition(
            self.pool.clone(),
            id.as_bytes().to_vec(),
            now_ms,
            DeviceRequestStep::Approve,
        )
    }

    fn deny_device_request(
        &self,
        id: &DeviceRequestId,
        now_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        transition(
            self.pool.clone(),
            id.as_bytes().to_vec(),
            now_ms,
            DeviceRequestStep::Deny,
        )
    }

    fn exchange_device_request(
        &self,
        id: &DeviceRequestId,
        now_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        transition(
            self.pool.clone(),
            id.as_bytes().to_vec(),
            now_ms,
            DeviceRequestStep::Exchange,
        )
    }

    fn device_request_state(
        &self,
        id: &DeviceRequestId,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<DeviceRequestState>, StoreError>> + Send {
        let pool = self.pool.clone();
        let id = id.as_bytes().to_vec();
        async move {
            Ok(read_row(&pool, &id)
                .await?
                .map(|(s, exp)| observe(s, exp, now_ms)))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_on_own_constraint_is_already_registered() {
        assert_eq!(
            classify(Some("23505"), Some(UNIQUE_CONSTRAINT)),
            StoreError::Rejected(Rejection::AlreadyRegistered)
        );
        assert_eq!(classify(Some("23505"), Some("other")), StoreError::Unknown);
        assert_eq!(
            classify(Some("23505"), Some(USER_CODE_INDEX)),
            StoreError::Rejected(Rejection::Collision)
        );
    }

    #[test]
    fn serialization_and_deadlock_are_retryable_and_rest_unknown() {
        assert_eq!(classify(Some("40001"), None), StoreError::Retryable);
        assert_eq!(classify(Some("40P01"), None), StoreError::Retryable);
        assert_eq!(classify(Some("XX000"), None), StoreError::Unknown);
        assert_eq!(classify(None, None), StoreError::Unknown);
    }

    #[test]
    fn edges_follow_the_transition_table() {
        use DeviceRequestState as S;
        use DeviceRequestStep as T;
        assert_eq!(edge(T::Approve), Some((S::Pending, S::Approved)));
        assert_eq!(edge(T::Deny), Some((S::Pending, S::Denied)));
        assert_eq!(edge(T::Exchange), Some((S::Approved, S::Exchanged)));
    }

    #[test]
    fn names_round_trip_and_expired_is_never_stored() {
        for s in DeviceRequestState::ALL {
            if s == DeviceRequestState::Expired {
                assert_eq!(state_of(name_of(s)), None);
            } else {
                assert_eq!(state_of(name_of(s)), Some(s));
            }
        }
    }

    #[test]
    fn observe_derives_expiry_only_for_non_terminal() {
        use DeviceRequestState as S;
        assert_eq!(observe(S::Pending, 10, 9), S::Pending);
        assert_eq!(observe(S::Pending, 10, 10), S::Expired);
        assert_eq!(observe(S::Approved, 10, 11), S::Expired);
        assert_eq!(observe(S::Denied, 10, 11), S::Denied);
        assert_eq!(observe(S::Exchanged, 10, 11), S::Exchanged);
    }
}
