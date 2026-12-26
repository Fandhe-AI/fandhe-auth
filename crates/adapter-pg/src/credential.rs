//! `CredentialStore` の PostgreSQL 実装（AUDB-8・AUDB-45）。

use std::fmt;

use fandhe_auth_core::db_contract::{
    CredentialAddition, CredentialId, CredentialName, CredentialStore, NewCredential,
    PrincipalHandle, PrincipalId, Rejection, StoreError, StoredCredential,
};
use sqlx::PgPool;

use crate::recovery_code::{finish, lock_principal};
use crate::session::session_id_sha256;

pub(crate) const UNIQUE_CONSTRAINT: &str = "credentials_credential_id_key";

/// 表の定義。一意は名前付きの一意制約で守る（AUDB-2）。時刻の列は持たない（AUDB-16）。
///
/// `name`・`sign_count` は登録の時点で既定値（名前なし・0）。初期値は仮置きで未決（決める人は利用者）。
/// `sign_count` は `u32` が入るよう `bigint` にし、範囲を CHECK で縛る。
pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS credentials (\
    credential_id bytea NOT NULL CHECK (octet_length(credential_id) > 0), \
    principal_id bytea NOT NULL CHECK (octet_length(principal_id) > 0), \
    name text NULL CHECK (name IS NULL OR length(name) > 0), \
    sign_count bigint NOT NULL DEFAULT 0 CHECK (sign_count >= 0 AND sign_count <= 4294967295), \
    CONSTRAINT credentials_credential_id_key UNIQUE (credential_id))";

/// ハンドルの表（参照実装だけ。表名・列名は仮称で未決）。比較はバイト列の完全一致（`COLLATE "C"`）で、
/// 正規化はしない。1 本人が複数のハンドルを持てるかは未決なので、`principal_id` に一意は掛けない。
pub(crate) const HANDLES_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS principal_handles (\
    handle text COLLATE \"C\" NOT NULL CHECK (length(handle) > 0), \
    principal_id bytea NOT NULL CHECK (octet_length(principal_id) > 0), \
    CONSTRAINT principal_handles_handle_key UNIQUE (handle))";

const SEED_HANDLE: &str = "INSERT INTO principal_handles (handle, principal_id) VALUES ($1, $2)";

/// 並びは決めておくが、契約としては約束しない。失効の印のある認証手段は返さない（AUDB-54。復旧の完了は全削除を印で表す）。
const LIST: &str = "SELECT c.credential_id, c.name, c.sign_count FROM credentials c \
    WHERE c.principal_id = $1 \
    AND NOT EXISTS (SELECT 1 FROM credential_revocations r WHERE r.credential_id = c.credential_id) \
    ORDER BY c.credential_id";

/// 2 件以上の一致を見分けるため 2 件まで読む。
const FIND_BY_HANDLE: &str = "SELECT principal_id FROM principal_handles WHERE handle = $1 LIMIT 2";

/// カウンタの更新。本人と ID の一致と「保存値 < 新しい値」を WHERE で 1 文にする。
/// 失効の印のある認証手段は更新に当たらない（AUDB-54。拒否の理由は区別しない）。
/// 0 と 0 だけは行の版を書くが値は変わらない。同時の更新は再評価され、保存値は減らない（PKEY-31）。
const UPDATE_SIGN_COUNT: &str = "UPDATE credentials SET sign_count = $3 \
    WHERE credential_id = $1 AND principal_id = $2 \
    AND (sign_count < $3 OR (sign_count = 0 AND $3 = 0)) \
    AND NOT EXISTS (SELECT 1 FROM credential_revocations r WHERE r.credential_id = credentials.credential_id)";

/// 名前の変更。本人と ID の一致と失効の印が無いことを条件にし、同じ名前への変更も 1 行に当たる。
const RENAME: &str = "UPDATE credentials SET name = $3 \
    WHERE credential_id = $1 AND principal_id = $2 \
    AND NOT EXISTS (SELECT 1 FROM credential_revocations r WHERE r.credential_id = credentials.credential_id)";

/// credential の保存と登録状態の更新を 1 文にする（`AUDB-79`・`IDLK-21`）。登録状態を進める保存はこの文だけを使う。
/// 登録状態は未登録のときだけ登録済みへ進め、戻す文は無い。ID の重複なら文全体が失敗し、状態も変わらない。
/// 影響行数は主文の 1 行。TODO(TASK-759): 許可の消費の操作も同じ文を使う（#5573）。
pub(crate) const INSERT: &str = "WITH enrolled AS (\
    INSERT INTO principal_enrollments (principal_id, enrolled) VALUES ($2, TRUE) \
    ON CONFLICT (principal_id) DO UPDATE SET enrolled = TRUE \
    WHERE NOT principal_enrollments.enrolled) \
    INSERT INTO credentials (credential_id, principal_id) VALUES ($1, $2)";

/// セッションのある追加の保存の文。登録状態が登録済みの本人にだけ 1 行を書き、登録状態は変えない（`IDLK-17`）。
/// 条件と書き込みは 1 文で、登録済みでなければ 0 行（ID の重複より先に拒否になる）。登録状態は戻らないので行はロックしない。
const INSERT_ADDITIONAL: &str = "INSERT INTO credentials (credential_id, principal_id) \
    SELECT $1, $2 WHERE EXISTS (SELECT 1 FROM principal_enrollments e \
    WHERE e.principal_id = $2 AND e.enrolled)";

/// 追加の条件にする操作中の行を、本人（`$1`）とセッション ID の SHA-256（`$2`）で絞ってロックし、条件を判定する。
/// ロックの後の最新の値を読むので、先に commit した失効・値の入れ替えは条件を満たさない。
/// `FOR KEY SHARE` は失効の更新と競合しないので使わない。
const LOCK_ACTING_SESSION: &str = "SELECT \
    s.revoked_at_ms IS NULL AND $3 < s.expires_at_ms AND COALESCE(s.scope = 'standard', false) \
    FROM auth_sessions s JOIN session_principals p ON p.session_row_id = s.row_id \
    WHERE p.principal_id = $1 AND s.session_id_sha256 = $2 FOR UPDATE OF s";

/// 表を作る。試験の準備専用で migration ではない（本番の migration は組込み先）。
pub async fn install_schema(pool: &PgPool) -> Result<(), sqlx::Error> {
    // 一覧が失効の印を参照するため、印の表も同じ定義で先に作る。
    for ddl in [
        SCHEMA,
        HANDLES_SCHEMA,
        crate::revocation::SCHEMA_CREDENTIAL_REVOCATIONS,
        crate::enrollment::SCHEMA,
    ] {
        sqlx::query(ddl).execute(pool).await?;
    }
    Ok(())
}

/// 行を契約の型へ。範囲外のカウンタ・空の名前・空の ID は黙って直さず `Unknown`（AUDB-28 と同じ向き）。
fn to_stored(
    cid: Vec<u8>,
    name: Option<String>,
    count: i64,
) -> Result<StoredCredential, StoreError> {
    let cid = CredentialId::new(cid).ok_or(StoreError::Unknown)?;
    let name = match name {
        Some(n) => Some(CredentialName::new(n).ok_or(StoreError::Unknown)?),
        None => None,
    };
    let count = u32::try_from(count).map_err(|_| StoreError::Unknown)?;
    Ok(StoredCredential::new(cid, name, count))
}

/// 一致がちょうど 1 件のときだけ本人を返す。0 件・複数件は区別せず `None`（THRT-25）。
fn single_principal(mut rows: Vec<Vec<u8>>) -> Result<Option<PrincipalId>, StoreError> {
    if rows.len() != 1 {
        return Ok(None);
    }
    let pid = rows.pop().and_then(PrincipalId::new);
    pid.map(Some).ok_or(StoreError::Unknown)
}

/// 更新の影響行数を契約の結果へ。0 は拒否（理由は区別しない。THRT-25）、想定外の件数は成功に倒さない。
fn update_outcome(rows: u64, rejection: Rejection) -> Result<(), StoreError> {
    match rows {
        1 => Ok(()),
        0 => Err(StoreError::Rejected(rejection)),
        _ => Err(StoreError::Unknown),
    }
}

/// `CredentialStore` の参照実装。
///
/// 登録は自動 commit の 1 文で、読んでから書かず、`ON CONFLICT` で握りつぶさない（AUDB-2・AUDB-15）。
/// セッションのある追加は、操作中の行をロックする 1 トランザクションで行う（`SESS-38`）。セッションの表が要る。
/// 本人が登録済みでなければ、セッションの条件の不成立と同じ拒否にする（`IDLK-17`）。
/// 重複は `Rejected(AlreadyRegistered)`（AUDB-30）、分類できない失敗は `Unknown`（AUDB-28）。
/// カウンタの更新と名前の変更も自動 commit の条件付きの 1 文で、state には触れない（AUDB-45・AUDB-9）。
/// DB の誤りコード・文・値は外へ出さない（AUDB-5・SECR-23）。
pub struct PgCredentialStore {
    pool: PgPool,
}

impl PgCredentialStore {
    /// 接続プールから作る。
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// ハンドルを 1 件入れる。試験の準備専用で、契約の操作ではない
    /// （ハンドルを書き込む契約の操作は未決で、一連の試験の準備に使う。TODO(TASK-620)）。
    pub async fn seed_handle(
        &self,
        handle: &PrincipalHandle,
        principal: &PrincipalId,
    ) -> Result<(), StoreError> {
        sqlx::query(SEED_HANDLE)
            .bind(handle.as_str())
            .bind(principal.as_bytes())
            .execute(&self.pool)
            .await
            .map(|_| ())
            .map_err(|e| classify_sqlx(&e))
    }
}

impl fmt::Debug for PgCredentialStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PgCredentialStore(..)")
    }
}

/// SQLSTATE と制約名から契約の分類へ。既定は `Unknown` で、成功・拒否に倒さない（AUDB-28）。
fn classify(code: Option<&str>, constraint: Option<&str>) -> StoreError {
    match (code, constraint) {
        (Some("23505"), Some(UNIQUE_CONSTRAINT)) => {
            StoreError::Rejected(Rejection::AlreadyRegistered)
        }
        (Some("40001" | "40P01"), _) => StoreError::Retryable,
        _ => StoreError::Unknown,
    }
}

pub(crate) fn classify_sqlx(e: &sqlx::Error) -> StoreError {
    match e {
        sqlx::Error::PoolTimedOut => StoreError::Retryable,
        sqlx::Error::Database(db) => classify(db.code().as_deref(), db.constraint()),
        _ => StoreError::Unknown,
    }
}

/// セッションのある追加の文の列。ロックの順は復旧の完了と同じ「本人 → セッション → 登録状態」。
async fn add_statements(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    pid: &[u8],
    session: Vec<u8>,
    at_ms: i64,
    cid: Vec<u8>,
) -> Result<(), StoreError> {
    lock_principal(tx, pid).await?;
    let holds: Option<bool> = sqlx::query_scalar(LOCK_ACTING_SESSION)
        .bind(pid)
        .bind(session)
        .bind(at_ms)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| classify_sqlx(&e))?;
    if holds != Some(true) {
        return Err(StoreError::Rejected(Rejection::AlreadyConsumed));
    }
    let r = sqlx::query(INSERT_ADDITIONAL)
        .bind(cid)
        .bind(pid)
        .execute(&mut **tx)
        .await
        .map_err(|e| classify_sqlx(&e))?;
    update_outcome(r.rows_affected(), Rejection::AlreadyConsumed)
}

impl CredentialStore for PgCredentialStore {
    fn list_credentials(
        &self,
        principal: &PrincipalId,
    ) -> impl std::future::Future<Output = Result<Vec<StoredCredential>, StoreError>> + Send {
        // 自動 commit の読み取り 1 文。行を変えず、state に触れない（AUDB-9）。未知の本人は空（THRT-25）。
        let pool = self.pool.clone();
        let pid = principal.as_bytes().to_vec();
        async move {
            let rows: Vec<(Vec<u8>, Option<String>, i64)> = sqlx::query_as(LIST)
                .bind(pid)
                .fetch_all(&pool)
                .await
                .map_err(|e| classify_sqlx(&e))?;
            rows.into_iter()
                .map(|(cid, name, count)| to_stored(cid, name, count))
                .collect()
        }
    }
    fn update_sign_count(
        &self,
        principal: &PrincipalId,
        credential_id: &CredentialId,
        sign_count: u32,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        // 未知の ID・ほかの本人・進まない値は区別せず `Reused`（THRT-25・PKEY-31）。
        let pool = self.pool.clone();
        let cid = credential_id.as_bytes().to_vec();
        let pid = principal.as_bytes().to_vec();
        async move {
            let r = sqlx::query(UPDATE_SIGN_COUNT)
                .bind(cid)
                .bind(pid)
                .bind(i64::from(sign_count))
                .execute(&pool)
                .await
                .map_err(|e| classify_sqlx(&e))?;
            update_outcome(r.rows_affected(), Rejection::Reused)
        }
    }
    fn find_principal_by_handle(
        &self,
        handle: &PrincipalHandle,
    ) -> impl std::future::Future<Output = Result<Option<PrincipalId>, StoreError>> + Send {
        // ハンドルは束縛だけで渡し、ログ・誤りに出さない（SECR-23）。
        let pool = self.pool.clone();
        let handle = handle.as_str().to_owned();
        async move {
            let rows: Vec<(Vec<u8>,)> = sqlx::query_as(FIND_BY_HANDLE)
                .bind(handle)
                .fetch_all(&pool)
                .await
                .map_err(|e| classify_sqlx(&e))?;
            single_principal(rows.into_iter().map(|r| r.0).collect())
        }
    }
    fn rename_credential(
        &self,
        principal: &PrincipalId,
        credential_id: &CredentialId,
        name: &CredentialName,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        // 名前は束縛だけで渡し、誤り・ログに出さない（SECR-23）。拒否の種別 `AlreadyConsumed` は契約（`rename_credential` の rustdoc。AUDB-45・TASK-606）が定めた仮置きで、
        // 意味は「条件に合わない」。専用の種別は未定（決める人は利用者）で、呼び出し側は消費の失敗と読まず区別しない（THRT-25）。
        let pool = self.pool.clone();
        let cid = credential_id.as_bytes().to_vec();
        let pid = principal.as_bytes().to_vec();
        let name = name.as_str().to_owned();
        async move {
            let r = sqlx::query(RENAME)
                .bind(cid)
                .bind(pid)
                .bind(name)
                .execute(&pool)
                .await
                .map_err(|e| classify_sqlx(&e))?;
            update_outcome(r.rows_affected(), Rejection::AlreadyConsumed)
        }
    }
    fn register_additional_credential(
        &self,
        addition: &CredentialAddition,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        let pool = self.pool.clone();
        let acting = addition.acting();
        let pid = addition.principal().as_bytes().to_vec();
        let session = session_id_sha256(acting.session());
        let at_ms = acting.at_ms();
        let cid = addition.credential_id().as_bytes().to_vec();
        async move {
            let mut tx = pool.begin().await.map_err(|e| classify_sqlx(&e))?;
            let result = add_statements(&mut tx, &pid, session, at_ms, cid).await;
            // 失敗は rollback の完了を待ってから返す。
            finish(tx, result).await
        }
    }
    fn register_credential(
        &self,
        credential: &NewCredential,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        let pool = self.pool.clone();
        let cid = credential.credential_id().as_bytes().to_vec();
        let pid = credential.principal().as_bytes().to_vec();
        async move {
            sqlx::query(INSERT)
                .bind(cid)
                .bind(pid)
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

    #[test]
    fn row_converts_and_rejects_out_of_range() {
        let ok = to_stored(vec![1; 4], Some("k".into()), 4_294_967_295).expect("max");
        assert_eq!(ok.sign_count(), u32::MAX);
        assert!(
            to_stored(vec![1; 4], None, 0)
                .expect("none")
                .name()
                .is_none()
        );
        assert_eq!(
            to_stored(vec![1; 4], Some(String::new()), 0),
            Err(StoreError::Unknown)
        );
        assert_eq!(to_stored(vec![1; 4], None, -1), Err(StoreError::Unknown));
        assert_eq!(
            to_stored(vec![1; 4], None, 4_294_967_296),
            Err(StoreError::Unknown)
        );
        assert_eq!(to_stored(vec![], None, 0), Err(StoreError::Unknown));
    }

    #[test]
    fn handle_lookup_returns_only_a_single_match() {
        assert_eq!(single_principal(vec![]), Ok(None));
        assert_eq!(single_principal(vec![vec![1], vec![2]]), Ok(None));
        assert_eq!(
            single_principal(vec![vec![1; 16]]),
            Ok(PrincipalId::new(vec![1; 16]))
        );
        assert_eq!(single_principal(vec![vec![]]), Err(StoreError::Unknown));
    }

    #[test]
    fn update_rows_map_to_outcome() {
        assert_eq!(update_outcome(1, Rejection::Reused), Ok(()));
        assert_eq!(
            update_outcome(0, Rejection::Reused),
            Err(StoreError::Rejected(Rejection::Reused))
        );
        assert_eq!(
            update_outcome(0, Rejection::AlreadyConsumed),
            Err(StoreError::Rejected(Rejection::AlreadyConsumed))
        );
        assert_eq!(
            update_outcome(2, Rejection::Reused),
            Err(StoreError::Unknown)
        );
    }

    #[test]
    fn duplicate_on_own_constraint_is_already_registered() {
        assert_eq!(
            classify(Some("23505"), Some(UNIQUE_CONSTRAINT)),
            StoreError::Rejected(Rejection::AlreadyRegistered)
        );
    }

    #[test]
    fn other_unique_violation_is_unknown() {
        assert_eq!(classify(Some("23505"), Some("other")), StoreError::Unknown);
        assert_eq!(classify(Some("23505"), None), StoreError::Unknown);
    }

    #[test]
    fn serialization_and_deadlock_are_retryable() {
        assert_eq!(classify(Some("40001"), None), StoreError::Retryable);
        assert_eq!(classify(Some("40P01"), None), StoreError::Retryable);
    }

    #[test]
    fn unknown_codes_default_to_unknown() {
        assert_eq!(classify(Some("XX000"), None), StoreError::Unknown);
        assert_eq!(classify(None, None), StoreError::Unknown);
    }
}
