//! `AuthCodeStore` の PostgreSQL 実装のうち、認可コードの発行と交換（AUDB-10・AUDB-11）。試験専用で、本番の DB 実装ではない。
//!
//! コードは鍵なしの SHA-256 だけで保存する（SECR-1・SECR-2・SECR-34）。発行の条件と有効期間は Provider の側のもので、ここでは持たない。
//! 交換は消費と発行物の保存と発行の記録を 1 トランザクションで行い、再提示は失効と失効の記録を確定させてから拒否する（AUDB-52・HOST-11）。
//! 交換は発行物の refresh で新しい系列を同じトランザクションで始め、再提示はその系列も失効させる（AUDB-10・AUDB-18）。
//! 途中失敗の注入は `fault-injection` feature 限定（既定で無効。TASK-619 3/4）。
//! 参照実装の合格は組込み先の合格に数えず、AUDB-10・AUDB-11 を確定にしない（ACPT-7）。

use std::fmt;

use crate::issuance_transfer::{IssuanceRecordCopy, IssuanceRoute, read_copy};
use fandhe_auth_core::db_contract::{
    AuthCodeBinding, AuthCodeClientId, AuthCodeGrant, AuthCodeGrantId, AuthCodeRedirectUri,
    AuthCodeScope, AuthCodeStore, AuthCodeValue, IssuedTokenSet, NewAuthCode, PkceS256Challenge,
    Recorded, Rejection, StoreError,
};
use sqlx::{PgPool, Postgres, Transaction};

use crate::token::issuance_kinds;

/// 試験専用の交換の失敗の注入点（仮称）。`fault-injection` feature（既定で無効）の build だけに現れ、
/// 既定の build の公開面にも本番の操作経路にも入らない。検証を外さず、止めた誤りは必ず rollback して
/// `Unknown` で返す（DPOL-30〜32・CSRF-7 の対象外）。
#[cfg(feature = "fault-injection")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthCodeFault {
    /// 成功の経路: コードの消費の後。
    AfterConsume,
    /// 成功の経路: 系列と refresh を置いた後、発行物の保存の前。
    AfterLineageStart,
    /// 成功の経路: 発行物の保存の後、発行の記録の前。
    AfterIssue,
    /// 成功の経路: 発行の記録の後、commit の直前。
    AfterIssueRecord,
    /// 再提示の経路: 発行物の失効の後、系列の失効の前。
    AfterRevoke,
    /// 再提示の経路: 系列の失効・jti の記録・通知の後、発行物の失効の記録の前。
    AfterLineageRevoke,
    /// 再提示の経路: 失効の記録の後、commit の直前。
    AfterRevocationRecord,
}

/// 注入の指定。既定の build では常に何も止めない（値を持たない型）。
#[cfg(feature = "fault-injection")]
type Stop = Option<AuthCodeFault>;
#[cfg(not(feature = "fault-injection"))]
#[derive(Clone, Copy)]
struct Stop;

/// 契約の操作が使う、何も止めない指定。
#[cfg(feature = "fault-injection")]
const NO_STOP: Stop = None;
#[cfg(not(feature = "fault-injection"))]
const NO_STOP: Stop = Stop;

#[derive(Clone, Copy)]
enum Point {
    Consumed,
    LineageStarted,
    Issued,
    IssueRecorded,
    Revoked,
    LineageRevoked,
    RevocationRecorded,
}

/// 注入点に当たったら `Unknown` で止める（`fault-injection` の build だけ）。
#[cfg(feature = "fault-injection")]
fn inject(stop: Stop, at: Point) -> Result<(), StoreError> {
    let here = match at {
        Point::Consumed => AuthCodeFault::AfterConsume,
        Point::LineageStarted => AuthCodeFault::AfterLineageStart,
        Point::Issued => AuthCodeFault::AfterIssue,
        Point::IssueRecorded => AuthCodeFault::AfterIssueRecord,
        Point::Revoked => AuthCodeFault::AfterRevoke,
        Point::LineageRevoked => AuthCodeFault::AfterLineageRevoke,
        Point::RevocationRecorded => AuthCodeFault::AfterRevocationRecord,
    };
    if stop == Some(here) {
        Err(StoreError::Unknown)
    } else {
        Ok(())
    }
}

#[cfg(not(feature = "fault-injection"))]
fn inject(_: Stop, _: Point) -> Result<(), StoreError> {
    Ok(())
}

const PRIMARY_KEY: &str = "auth_codes_code_sha256_key";

/// 1 コード 1 行。平文・可逆な形の列と、Provider の側の条件・DB の時計の列は持たない（SECR-1・AUDB-16）。
/// セッションの外部キーは張らない: 発行の時点ではセッションの有効性を条件にせず、交換の文で判定する（AUDB-11）。
pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS auth_codes (\
    code_sha256 bytea NOT NULL CHECK (octet_length(code_sha256) = 32), \
    grant_id bytea NOT NULL CHECK (octet_length(grant_id) > 0), \
    client_id bytea NOT NULL CHECK (octet_length(client_id) > 0), \
    redirect_uri text NOT NULL CHECK (length(redirect_uri) > 0), \
    pkce_s256 bytea NOT NULL CHECK (octet_length(pkce_s256) = 32), \
    scope text[] NOT NULL, \
    auth_time_ms bigint NOT NULL, \
    session_id_sha256 bytea NOT NULL CHECK (octet_length(session_id_sha256) = 32), \
    expires_at_ms bigint NOT NULL, \
    consumed boolean NOT NULL DEFAULT FALSE, \
    binding_mismatch boolean NOT NULL DEFAULT FALSE, \
    CONSTRAINT auth_codes_code_sha256_key PRIMARY KEY (code_sha256))";

/// 素の 1 文の INSERT。重複は上書きせず主キー違反にする（AUDB-2・AUDB-30）。
const INSERT: &str = "INSERT INTO auth_codes (code_sha256, grant_id, client_id, redirect_uri, \
    pkce_s256, scope, auth_time_ms, session_id_sha256, expires_at_ms) \
    VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)";

/// 交換: 未消費・期限内・セッション有効・通常のスコープを 1 文で判定して消費する（AUDB-10・AUDB-11・AUDB-2）。
/// 一致する提示は通常のスコープだけを通し、復旧（LIFE-29）と未保存（NULL）は不成立で何も変えない。
/// 不一致の提示はスコープによらず消費だけを確定し、そのコードを無効にする（OPRV-32）。
/// セッションは未失効・絶対期限の内・無操作の期限の内（ちょうどは期限切れ。`SESS-19`）を見る。`FOR SHARE` により評価から書き込みまでの失効を待たせる。
/// 提示（`$3` クライアント・`$4` `redirect_uri`・`$5` PKCE。省略は NULL）との照合も同じ文の中で行い、不一致でも消費は確定させる（AUDB-48・OPRV-32）。
/// NULL との比較は NULL なので、`COALESCE` で不一致に倒す。時刻は `$2` だけで判定し DB の時計は使わない（AUDB-16）。
const EXCHANGE: &str = "UPDATE auth_codes c SET consumed = TRUE, \
    binding_mismatch = NOT COALESCE(c.client_id = $3 AND c.redirect_uri = $4 AND c.pkce_s256 = $5, FALSE) \
    WHERE c.code_sha256 = $1 AND c.consumed = FALSE AND $2 < c.expires_at_ms \
    AND EXISTS (SELECT 1 FROM auth_sessions s \
    WHERE s.session_id_sha256 = c.session_id_sha256 \
    AND s.revoked_at_ms IS NULL AND $2 < s.expires_at_ms \
    AND CASE WHEN s.last_active_at_ms <= 9223372036854775807 - s.idle_timeout_ms \
    THEN $2 < s.last_active_at_ms + s.idle_timeout_ms ELSE false END \
    AND (s.scope = 'standard' \
    OR NOT COALESCE(c.client_id = $3 AND c.redirect_uri = $4 AND c.pkce_s256 = $5, FALSE)) \
    FOR SHARE OF s) \
    RETURNING c.grant_id, c.client_id, c.redirect_uri, c.pkce_s256, c.scope, c.auth_time_ms, \
    c.binding_mismatch";

/// 消費が 0 行だったときだけ、拒否の種類を決めるために読む。成否の判定には使わない。
/// 3 列目は、期限内で持ち主が有効だが通常のスコープでない（`$2` は `now_ms`。LIFE-29）。
const CLASSIFY: &str = "SELECT c.consumed, c.binding_mismatch, \
    ($2 < c.expires_at_ms AND EXISTS (SELECT 1 FROM auth_sessions s \
    WHERE s.session_id_sha256 = c.session_id_sha256 AND s.revoked_at_ms IS NULL \
    AND $2 < s.expires_at_ms \
    AND CASE WHEN s.last_active_at_ms <= 9223372036854775807 - s.idle_timeout_ms \
    THEN $2 < s.last_active_at_ms + s.idle_timeout_ms ELSE false END \
    AND s.scope IS DISTINCT FROM 'standard')) \
    FROM auth_codes c WHERE c.code_sha256 = $1";

/// 最初の交換の発行物。refresh は SHA-256 だけを持つ（SECR-1）。`revoked_at_ms` は refresh と `jti` の失効の時刻（`now_ms`）。
/// 表の名前・列・`jti` を一意にしないことは仮置き（人の確認待ち）。
pub(crate) const ISSUED_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS auth_code_issued_tokens (\
    code_sha256 bytea NOT NULL REFERENCES auth_codes (code_sha256), \
    refresh_sha256 bytea NOT NULL CHECK (octet_length(refresh_sha256) = 32), \
    access_jti bytea NOT NULL CHECK (octet_length(access_jti) > 0), \
    refresh_expires_at_ms bigint NOT NULL, \
    access_expires_at_ms bigint NOT NULL, \
    revoked_at_ms bigint, \
    lineage_id bigint NOT NULL UNIQUE REFERENCES refresh_lineages (lineage_id), \
    CONSTRAINT auth_code_issued_tokens_pkey PRIMARY KEY (code_sha256), \
    CONSTRAINT auth_code_issued_tokens_refresh_key UNIQUE (refresh_sha256))";

const INSERT_ISSUED: &str = "INSERT INTO auth_code_issued_tokens \
    (code_sha256, refresh_sha256, access_jti, refresh_expires_at_ms, access_expires_at_ms, lineage_id) \
    VALUES ($1, $2, $3, $4, $5, $6)";

/// 系列の持ち主は、コードに結び付いたセッションだけ。呼び出し側から持ち主を受けない。
const INSERT_OWNER: &str = "INSERT INTO refresh_lineage_owners (lineage_id, session_row_id) \
    SELECT $1, s.row_id FROM auth_codes c \
    JOIN auth_sessions s ON s.session_id_sha256 = c.session_id_sha256 WHERE c.code_sha256 = $2";

/// 失効の通知の宛先は、保存済みのコードのクライアントとセッション（提示の値は使わない。SESS-31・RVPG-1）。同じ組は 1 行。
const INSERT_SESSION_CLIENT: &str = "INSERT INTO session_token_clients (session_row_id, client_id) \
    SELECT s.row_id, c.client_id FROM auth_codes c \
    JOIN auth_sessions s ON s.session_id_sha256 = c.session_id_sha256 WHERE c.code_sha256 = $1 \
    ON CONFLICT (session_row_id, (sha256(client_id))) DO NOTHING";

/// 消費済みのコードの発行物を失効させる。冪等で、最初の失効の時刻を保つ。時刻は `$2` だけ（AUDB-16）。
const REVOKE_ISSUED: &str = "UPDATE auth_code_issued_tokens i \
    SET revoked_at_ms = COALESCE(i.revoked_at_ms, $2) \
    FROM auth_codes c WHERE i.code_sha256 = $1 AND c.code_sha256 = i.code_sha256 \
    AND c.consumed = TRUE RETURNING i.lineage_id";

/// 記録の観測用の表（仮置き。人の確認待ち）。コード 1 つにつき種別ごとに最大 1 行。
/// 文字列・秘密値の自由な欄を持たず、時刻は引数の `now_ms` だけ（HOST-10・SECR-23・AUDB-16）。
pub(crate) const RECORDS_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS auth_code_change_records (\
    code_sha256 bytea NOT NULL REFERENCES auth_codes (code_sha256), \
    kind text NOT NULL CHECK (kind IN ('issuance', 'revocation')), \
    at_ms bigint NOT NULL, \
    record_id uuid NOT NULL DEFAULT gen_random_uuid() UNIQUE, \
    CONSTRAINT auth_code_change_records_key UNIQUE (code_sha256, kind))";

/// 返す ID は、記録の写しを保存先と照らす印（`AAUD-11`）。
const INSERT_ISSUANCE_RECORD: &str = "INSERT INTO auth_code_change_records (code_sha256, kind, at_ms) \
    VALUES ($1, $2, $3) RETURNING record_id::text";

/// 再提示は繰り返し起こりうるので、最初の記録を保つ（発行物の失効の冪等に合わせる）。
const INSERT_REVOCATION_RECORD: &str = "INSERT INTO auth_code_change_records (code_sha256, kind, at_ms) \
    VALUES ($1, $2, $3) ON CONFLICT (code_sha256, kind) DO NOTHING";

/// 表を作る。試験の準備専用で migration ではない（本番の migration は組込み先）。
/// 発行物が系列を参照するので、系列・セッションの側の表を先に作る。
pub async fn install_auth_code_schema(pool: &PgPool) -> Result<(), sqlx::Error> {
    crate::token::install_token_schema(pool).await?;
    sqlx::query(SCHEMA).execute(pool).await?;
    sqlx::query(ISSUED_SCHEMA).execute(pool).await?;
    sqlx::query(RECORDS_SCHEMA).execute(pool).await.map(|_| ())
}

/// refresh の SHA-256（鍵なし）。
fn refresh_sha256(issued: &IssuedTokenSet) -> Vec<u8> {
    // SECR-16: expose はハッシュ化の直前だけ。
    ring::digest::digest(
        &ring::digest::SHA256,
        issued.refresh().secret().expose().as_bytes(),
    )
    .as_ref()
    .to_vec()
}

/// 発行物の挿入の行数。1 以外は成功に倒さない（AUDB-28）。
fn issued_from_rows(rows_affected: u64) -> Result<(), StoreError> {
    inserted_from_rows(rows_affected)
}

/// 通知の宛先の挿入の行数。0 は登録済み（セッションの行は持ち主の挿入で確認済み）、1 は追加。
fn session_client_rows(rows_affected: u64) -> Result<(), StoreError> {
    match rows_affected {
        0 | 1 => Ok(()),
        _ => Err(StoreError::Unknown),
    }
}

/// 失効の行数。0 は未失効（分類へ）、1 は失効済み、2 以上は不変条件の破れで `Unknown`。
fn revoked_from_rows(n: usize) -> Result<bool, StoreError> {
    match n {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(StoreError::Unknown),
    }
}

/// 書き込み・commit の誤りを拒否に見せない（AUDB-28）。
fn not_rejection(e: StoreError) -> StoreError {
    match e {
        StoreError::Rejected(_) => StoreError::Unknown,
        other => other,
    }
}

fn db_err(e: &sqlx::Error) -> StoreError {
    not_rejection(classify_sqlx(e))
}

/// コードの SHA-256（鍵なし）。平文は DB へ送らない（SECR-23）。
fn code_sha256(value: &AuthCodeValue) -> Vec<u8> {
    // SECR-16: expose はハッシュ化の直前だけ。
    ring::digest::digest(&ring::digest::SHA256, value.secret().expose().as_bytes())
        .as_ref()
        .to_vec()
}

/// 挿入の行数から契約の結果へ。1 以外は成功に倒さない（AUDB-28）。
fn inserted_from_rows(rows_affected: u64) -> Result<(), StoreError> {
    match rows_affected {
        1 => Ok(()),
        _ => Err(StoreError::Unknown),
    }
}

/// 0 行かつ失効 0 行のときの結果（行は 消費済み・不一致の印・通常のスコープでない）。行なし・通常のスコープでない持ち主の
/// 未消費（LIFE-29）・不一致で消費済みは `AlreadyConsumed`、ほかの未消費は `Expired`（契約の仮置き。THRT-25）。
/// 消費済みで不一致の印も発行物も無いのは不変条件の破れで、拒否に見せず `Unknown`（fail closed）。
fn unclaimed_outcome(state: Option<(bool, bool, bool)>) -> StoreError {
    match state {
        Some((false, _, false)) => StoreError::Rejected(Rejection::Expired),
        None | Some((false, _, true) | (true, true, _)) => {
            StoreError::Rejected(Rejection::AlreadyConsumed)
        }
        Some((true, false, _)) => StoreError::Unknown,
    }
}

/// 消費の結果の行（付与の ID・クライアント・`redirect_uri`・PKCE・scope・認証時刻・不一致の印）。
type ExchangedRow = (Vec<u8>, Vec<u8>, String, Vec<u8>, Vec<String>, i64, bool);

/// 消費した行から付与と不一致の印へ。0 行は呼び出し側で分類し、2 行以上と型の検査に通らない値は成功に倒さない（AUDB-28）。
fn exchanged_from_rows(
    mut rows: Vec<ExchangedRow>,
) -> Result<Option<(AuthCodeGrant, bool)>, StoreError> {
    match (rows.len(), rows.pop()) {
        (0, _) => Ok(None),
        (1, Some((id, client, uri, pkce, scope, auth_time_ms, mismatch))) => {
            let grant = AuthCodeGrant::new(
                AuthCodeGrantId::new(id).ok_or(StoreError::Unknown)?,
                AuthCodeClientId::new(client).ok_or(StoreError::Unknown)?,
                AuthCodeRedirectUri::new(uri).ok_or(StoreError::Unknown)?,
                PkceS256Challenge::new(&pkce).ok_or(StoreError::Unknown)?,
                AuthCodeScope::new(scope).ok_or(StoreError::Unknown)?,
                auth_time_ms,
            );
            Ok(Some((grant, mismatch)))
        }
        _ => Err(StoreError::Unknown),
    }
}

/// SQLSTATE と制約名から契約の分類へ。既定は `Unknown`（AUDB-28）。
fn classify(code: Option<&str>, constraint: Option<&str>) -> StoreError {
    match (code, constraint) {
        (Some("23505"), Some(PRIMARY_KEY)) => StoreError::Rejected(Rejection::AlreadyRegistered),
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

/// `AuthCodeStore` の参照実装。DB の誤りコード・文・値は外へ出さない（AUDB-5・SECR-23）。
pub struct PgAuthCodeStore {
    pool: PgPool,
}

impl PgAuthCodeStore {
    /// 接続プールから作る。
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl fmt::Debug for PgAuthCodeStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PgAuthCodeStore(..)")
    }
}

impl AuthCodeStore for PgAuthCodeStore {
    fn issue_auth_code(
        &self,
        code: &NewAuthCode,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        let pool = self.pool.clone();
        // 平文は future に持ち込まない（SECR-16・SECR-23）。
        let code_hash = code_sha256(code.value());
        let g = code.grant();
        let grant = g.id().as_bytes().to_vec();
        let client = g.client().as_bytes().to_vec();
        let redirect_uri = g.redirect_uri().as_str().to_owned();
        let pkce = g.pkce().as_bytes().to_vec();
        let scope: Vec<String> = g.scope().iter().map(str::to_owned).collect();
        let auth_time = g.auth_time_ms();
        let session_hash = super::session::session_id_sha256(code.session());
        let expires = code.expires_at_ms();
        async move {
            sqlx::query(INSERT)
                .bind(code_hash)
                .bind(grant)
                .bind(client)
                .bind(redirect_uri)
                .bind(pkce)
                .bind(scope)
                .bind(auth_time)
                .bind(session_hash)
                .bind(expires)
                .execute(&pool)
                .await
                .map_err(|e| classify_sqlx(&e))
                .and_then(|r| inserted_from_rows(r.rows_affected()))
        }
    }

    /// 成功は消費・系列の開始・発行物の保存・発行の記録を 1 トランザクションで確定する。
    /// 消費済みの再提示は系列と発行物の失効・失効の記録を確定させてから `AlreadyConsumed`（AUDB-10・AUDB-52）。書き込みの失敗は拒否に見せない（AUDB-28）。
    fn exchange_auth_code(
        &self,
        code: &AuthCodeValue,
        presented: &AuthCodeBinding,
        now_ms: i64,
        issued: Recorded<&IssuedTokenSet>,
    ) -> impl std::future::Future<Output = Result<AuthCodeGrant, StoreError>> + Send {
        let exchange = self.exchange_with(code, presented, now_ms, issued, false, NO_STOP);
        async move { exchange.await.map(|(grant, _)| grant) }
    }
}

impl PgAuthCodeStore {
    /// 試験専用（`fault-injection` feature）: `at` の位置で失敗させ、rollback の完了を待ってから `Unknown` を返す。
    /// 契約の `exchange_auth_code` と同じ文の並びを通る。
    #[cfg(feature = "fault-injection")]
    pub fn exchange_auth_code_interrupted(
        &self,
        code: &AuthCodeValue,
        presented: &AuthCodeBinding,
        now_ms: i64,
        issued: Recorded<&IssuedTokenSet>,
        at: AuthCodeFault,
    ) -> impl std::future::Future<Output = Result<AuthCodeGrant, StoreError>> + Send {
        let exchange = self.exchange_with(code, presented, now_ms, issued, false, Some(at));
        async move { exchange.await.map(|(grant, _)| grant) }
    }

    /// 交換し、成立したら commit 済みの発行の記録の写しも返す。
    /// 写しを作れない発行（持ち主の本人が引けない）は `Unknown` で巻き戻す。
    pub(crate) fn exchange_recorded(
        &self,
        code: &AuthCodeValue,
        presented: &AuthCodeBinding,
        now_ms: i64,
        issued: Recorded<&IssuedTokenSet>,
    ) -> impl std::future::Future<Output = Result<ExchangedWithRecords, StoreError>> + Send {
        self.exchange_with(code, presented, now_ms, issued, true, NO_STOP)
    }

    fn exchange_with(
        &self,
        code: &AuthCodeValue,
        presented: &AuthCodeBinding,
        now_ms: i64,
        issued: Recorded<&IssuedTokenSet>,
        want_copy: bool,
        stop: Stop,
    ) -> impl std::future::Future<Output = Result<ExchangedWithRecords, StoreError>> + Send {
        let pool = self.pool.clone();
        let (issued, records) = issued.into_parts();
        let p_client = presented.client().as_bytes().to_vec();
        let p_uri = presented.redirect_uri().map(|u| u.as_str().to_owned());
        let p_pkce = presented.pkce().map(|c| c.as_bytes().to_vec());
        // 平文は future に持ち込まない（SECR-16・SECR-23）。
        let code_hash = code_sha256(code);
        let refresh_hash = refresh_sha256(issued);
        let refresh_jti = issued.refresh().jti().as_bytes().to_vec();
        let jti = issued.access_jti().as_bytes().to_vec();
        let (refresh_exp, access_exp) = (
            issued.refresh().expires_at_ms(),
            issued.access_expires_at_ms(),
        );
        // 成功は発行、再提示は失効の記録を要る。経路は DB を読むまで分からないので、両方が無い入力は DB に触れず拒む（AUDB-52）。
        let kinds =
            issuance_kinds(records.iter().map(|r| r.kind())).filter(|k| k.contains(&"revocation"));
        async move {
            kinds.ok_or(StoreError::Unknown)?;
            let args = ExchangeArgs {
                code_hash: &code_hash,
                now_ms,
                refresh_hash: &refresh_hash,
                refresh_jti: &refresh_jti,
                jti: &jti,
                refresh_exp,
                access_exp,
                p_client: &p_client,
                p_uri: p_uri.as_deref(),
                p_pkce: p_pkce.as_deref(),
                want_copy,
                stop,
            };
            let mut tx = pool.begin().await.map_err(|e| db_err(&e))?;
            // どの誤りでも rollback の完了を待ってから返す。
            let outcome = match exchange_statements(&mut tx, &args).await {
                Ok(o) => o,
                Err(e) => {
                    let _ = tx.rollback().await;
                    return Err(e);
                }
            };
            match outcome {
                Exchanged::Granted(grant, records) => {
                    tx.commit().await.map_err(|e| db_err(&e))?;
                    Ok((grant, records))
                }
                Exchanged::Replayed => {
                    tx.commit().await.map_err(|e| db_err(&e))?;
                    Err(StoreError::Rejected(Rejection::AlreadyConsumed))
                }
                Exchanged::Unclaimed(e) => {
                    let _ = tx.rollback().await;
                    Err(e)
                }
            }
        }
    }
}

type ExchangedWithRecords = (AuthCodeGrant, Vec<IssuanceRecordCopy>);

struct ExchangeArgs<'a> {
    code_hash: &'a [u8],
    now_ms: i64,
    refresh_hash: &'a [u8],
    refresh_jti: &'a [u8],
    jti: &'a [u8],
    refresh_exp: i64,
    access_exp: i64,
    p_client: &'a [u8],
    p_uri: Option<&'a str>,
    p_pkce: Option<&'a [u8]>,
    /// 転送する写しを読み返すか。
    want_copy: bool,
    stop: Stop,
}

enum Exchanged {
    Granted(AuthCodeGrant, Vec<IssuanceRecordCopy>),
    /// 再提示、または提示の不一致（消費だけ確定して拒否する）。
    Replayed,
    Unclaimed(StoreError),
}

/// 交換のトランザクションの中の文。commit・rollback は呼び出し側が行う。
/// ロックの順は、交換が「コード、セッション、新しい系列」、再提示が「発行物、系列」で、失効の経路の「セッション、系列」と逆順にならない。
/// 成功では発行の記録、再提示の失効では失効の記録を、状態の変更と同じ単位で書く（AUDB-52）。
async fn exchange_statements(
    tx: &mut Transaction<'_, Postgres>,
    a: &ExchangeArgs<'_>,
) -> Result<Exchanged, StoreError> {
    let rows: Vec<ExchangedRow> = sqlx::query_as(EXCHANGE)
        .bind(a.code_hash)
        .bind(a.now_ms)
        .bind(a.p_client)
        .bind(a.p_uri)
        .bind(a.p_pkce)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| db_err(&e))?;
    let claimed = exchanged_from_rows(rows)?;
    if let Some((grant, mismatch)) = claimed {
        if mismatch {
            // 消費だけを確定し、発行物と記録は書かない（AUDB-48・OPRV-32）。注入の対象外。
            return Ok(Exchanged::Replayed);
        }
        inject(a.stop, Point::Consumed)?;
        // 発行先は保存済みのコードのクライアント。提示の値は使わない。
        let lineage = start_lineage(tx, a, grant.client().as_bytes()).await?;
        inject(a.stop, Point::LineageStarted)?;
        let r = sqlx::query(INSERT_ISSUED)
            .bind(a.code_hash)
            .bind(a.refresh_hash)
            .bind(a.jti)
            .bind(a.refresh_exp)
            .bind(a.access_exp)
            .bind(lineage)
            .execute(&mut **tx)
            .await
            .map_err(|e| db_err(&e))?;
        issued_from_rows(r.rows_affected())?;
        let r = sqlx::query(INSERT_SESSION_CLIENT)
            .bind(a.code_hash)
            .execute(&mut **tx)
            .await
            .map_err(|e| db_err(&e))?;
        session_client_rows(r.rows_affected())?;
        inject(a.stop, Point::Issued)?;
        let id = write_issuance_record(tx, a).await?;
        inject(a.stop, Point::IssueRecorded)?;
        let records = if a.want_copy {
            vec![read_copy(tx, IssuanceRoute::Exchange, &id).await?]
        } else {
            Vec::new()
        };
        return Ok(Exchanged::Granted(grant, records));
    }
    // 分類の読み取りの前に、消費済みの発行物を条件付きで失効させる（AUDB-2）。
    let revoked: Vec<(i64,)> = sqlx::query_as(REVOKE_ISSUED)
        .bind(a.code_hash)
        .bind(a.now_ms)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| db_err(&e))?;
    if revoked_from_rows(revoked.len())? {
        inject(a.stop, Point::Revoked)?;
        // 失効済みの系列は何も書かれない（最初の時刻を保ち、記録も通知も重ねない）。
        for (lineage,) in revoked {
            crate::token::revoke_lineage_tx(
                tx,
                lineage,
                a.now_ms,
                #[cfg(feature = "fault-injection")]
                None,
            )
            .await
            .map_err(not_rejection)?;
        }
        inject(a.stop, Point::LineageRevoked)?;
        // 入口で `Revocation` を要求済みなので、失効と記録は必ず同じトランザクションで確定する（AUDB-52）。
        write_record(tx, a, INSERT_REVOCATION_RECORD, "revocation").await?;
        inject(a.stop, Point::RevocationRecorded)?;
        return Ok(Exchanged::Replayed);
    }
    let state: Option<(bool, bool, bool)> = sqlx::query_as(CLASSIFY)
        .bind(a.code_hash)
        .bind(a.now_ms)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| db_err(&e))?;
    Ok(Exchanged::Unclaimed(unclaimed_outcome(state)))
}

/// コードのセッションを持ち主にする系列を始める。値・jti の重複を含むどの失敗も拒否にしない（AUDB-28）。
async fn start_lineage(
    tx: &mut Transaction<'_, Postgres>,
    a: &ExchangeArgs<'_>,
    client: &[u8],
) -> Result<i64, StoreError> {
    let lineage =
        crate::token::insert_lineage(tx, client, a.refresh_hash, a.refresh_jti, a.refresh_exp)
            .await
            .map_err(not_rejection)?;
    let r = sqlx::query(INSERT_OWNER)
        .bind(lineage)
        .bind(a.code_hash)
        .execute(&mut **tx)
        .await
        .map_err(|e| db_err(&e))?;
    inserted_from_rows(r.rows_affected())?;
    Ok(lineage)
}

/// 発行の記録を 1 行書き、記録の ID を返す。
async fn write_issuance_record(
    tx: &mut Transaction<'_, Postgres>,
    a: &ExchangeArgs<'_>,
) -> Result<String, StoreError> {
    let ids: Vec<String> = sqlx::query_scalar(INSERT_ISSUANCE_RECORD)
        .bind(a.code_hash)
        .bind("issuance")
        .bind(a.now_ms)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| db_err(&e))?;
    let [id] = <[String; 1]>::try_from(ids).map_err(|_| StoreError::Unknown)?;
    Ok(id)
}

/// 記録を 1 行書く。失敗は拒否に見せない（AUDB-28）。
async fn write_record(
    tx: &mut Transaction<'_, Postgres>,
    a: &ExchangeArgs<'_>,
    sql: &'static str,
    kind: &'static str,
) -> Result<(), StoreError> {
    let r = sqlx::query(sql)
        .bind(a.code_hash)
        .bind(kind)
        .bind(a.now_ms)
        .execute(&mut **tx)
        .await
        .map_err(|e| db_err(&e))?;
    // 再提示の記録は既に在れば 0 行（冪等）。発行の記録は必ず 1 行。
    match (kind, r.rows_affected()) {
        (_, 1) | ("revocation", 0) => Ok(()),
        _ => Err(StoreError::Unknown),
    }
}

#[cfg(test)]
mod tests {
    use fandhe_auth_secret::SecretString;

    use super::*;
    use crate::test_util::rand_secret;

    fn value(s: &str) -> AuthCodeValue {
        AuthCodeValue::new(SecretString::new(s.to_owned())).expect("value")
    }

    #[test]
    fn primary_key_violation_is_already_registered() {
        assert_eq!(
            classify(Some("23505"), Some(PRIMARY_KEY)),
            StoreError::Rejected(Rejection::AlreadyRegistered)
        );
        assert_eq!(classify(Some("23505"), Some("other")), StoreError::Unknown);
        assert_eq!(classify(Some("23505"), None), StoreError::Unknown);
    }

    #[test]
    fn serialization_and_deadlock_are_retryable() {
        assert_eq!(classify(Some("40001"), None), StoreError::Retryable);
        assert_eq!(classify(Some("40P01"), None), StoreError::Retryable);
        assert_eq!(classify(Some("XX000"), None), StoreError::Unknown);
        assert_eq!(classify(None, None), StoreError::Unknown);
    }

    #[test]
    fn inserted_rows_other_than_one_is_unknown() {
        assert_eq!(inserted_from_rows(1), Ok(()));
        assert_eq!(inserted_from_rows(0), Err(StoreError::Unknown));
        assert_eq!(inserted_from_rows(2), Err(StoreError::Unknown));
    }

    #[test]
    fn exchange_is_one_conditional_update_with_session_condition() {
        assert!(EXCHANGE.starts_with("UPDATE auth_codes"));
        for needle in [
            "c.consumed = FALSE",
            "$2 < c.expires_at_ms",
            "s.revoked_at_ms IS NULL",
            "$2 < s.expires_at_ms",
            "THEN $2 < s.last_active_at_ms + s.idle_timeout_ms ELSE false END",
            "s.scope = 'standard' OR NOT COALESCE(c.client_id = $3",
            "FOR SHARE",
            "binding_mismatch = NOT COALESCE(",
            "c.client_id = $3",
            "c.redirect_uri = $4",
            "c.pkce_s256 = $5",
        ] {
            assert!(EXCHANGE.contains(needle), "{needle}");
        }
        for sql in [EXCHANGE, CLASSIFY] {
            let l = sql.to_lowercase();
            for clock in ["now(", "current_timestamp", "clock_timestamp"] {
                assert!(!l.contains(clock));
            }
        }
    }

    #[test]
    fn unclaimed_kinds() {
        assert_eq!(
            unclaimed_outcome(None),
            StoreError::Rejected(Rejection::AlreadyConsumed)
        );
        assert_eq!(
            unclaimed_outcome(Some((false, false, false))),
            StoreError::Rejected(Rejection::Expired)
        );
        assert_eq!(
            unclaimed_outcome(Some((false, false, true))),
            StoreError::Rejected(Rejection::AlreadyConsumed)
        );
        assert_eq!(
            unclaimed_outcome(Some((true, true, false))),
            StoreError::Rejected(Rejection::AlreadyConsumed)
        );
        assert_eq!(
            unclaimed_outcome(Some((true, false, false))),
            StoreError::Unknown
        );
    }

    #[test]
    fn record_statements_are_clockless_and_schema_is_constrained() {
        for sql in [
            INSERT_ISSUANCE_RECORD,
            INSERT_REVOCATION_RECORD,
            RECORDS_SCHEMA,
        ] {
            let l = sql.to_lowercase();
            for clock in ["now(", "current_timestamp", "clock_timestamp"] {
                assert!(!l.contains(clock));
            }
        }
        assert!(RECORDS_SCHEMA.contains("CHECK (kind IN"));
        assert!(RECORDS_SCHEMA.contains("UNIQUE (code_sha256, kind)"));
        assert!(INSERT_REVOCATION_RECORD.contains("ON CONFLICT (code_sha256, kind) DO NOTHING"));
    }

    #[test]
    fn issued_and_revoked_rows() {
        assert_eq!(issued_from_rows(1), Ok(()));
        assert_eq!(issued_from_rows(0), Err(StoreError::Unknown));
        assert_eq!(revoked_from_rows(0), Ok(false));
        assert_eq!(revoked_from_rows(1), Ok(true));
        assert_eq!(revoked_from_rows(2), Err(StoreError::Unknown));
    }

    #[test]
    fn write_errors_are_never_rejections() {
        let r = StoreError::Rejected(Rejection::AlreadyConsumed);
        assert_eq!(not_rejection(r), StoreError::Unknown);
        assert_eq!(not_rejection(StoreError::Retryable), StoreError::Retryable);
        assert_eq!(not_rejection(StoreError::Unknown), StoreError::Unknown);
    }

    #[test]
    fn revoke_is_conditional_idempotent_and_clockless() {
        assert!(REVOKE_ISSUED.starts_with("UPDATE auth_code_issued_tokens"));
        for needle in ["c.consumed = TRUE", "COALESCE(", "RETURNING"] {
            assert!(REVOKE_ISSUED.contains(needle), "{needle}");
        }
        assert!(INSERT_ISSUED.starts_with("INSERT INTO auth_code_issued_tokens"));
        for sql in [
            EXCHANGE,
            CLASSIFY,
            INSERT_ISSUED,
            REVOKE_ISSUED,
            ISSUED_SCHEMA,
            INSERT_OWNER,
            INSERT_SESSION_CLIENT,
        ] {
            let l = sql.to_lowercase();
            for clock in ["now(", "current_timestamp", "clock_timestamp"] {
                assert!(!l.contains(clock));
            }
        }
    }

    #[test]
    fn issued_schema_has_no_plaintext_column() {
        assert!(
            ISSUED_SCHEMA.contains(
                "refresh_sha256 bytea NOT NULL CHECK (octet_length(refresh_sha256) = 32)"
            )
        );
        assert!(
            !ISSUED_SCHEMA.contains("refresh bytea") && !ISSUED_SCHEMA.contains("refresh text")
        );
    }

    #[test]
    fn refresh_hash_is_32_bytes_and_distinct() {
        use fandhe_auth_core::db_contract::{AccessTokenJti, NewRefresh, RefreshJti};
        let mk = |s: String| {
            IssuedTokenSet::new(
                NewRefresh::new(RefreshJti::new(vec![1]).unwrap(), SecretString::new(s), 1)
                    .unwrap(),
                AccessTokenJti::new(vec![1]).unwrap(),
                1,
            )
        };
        let s = rand_secret();
        let h = refresh_sha256(&mk(s.clone()));
        assert_eq!(h.len(), 32);
        assert_eq!(h, refresh_sha256(&mk(s)));
        assert_ne!(h, refresh_sha256(&mk(rand_secret())));
    }

    fn row(pkce_len: usize, scope: &[&str]) -> ExchangedRow {
        (
            vec![1; 16],
            vec![2; 8],
            "https://rp.example/cb".to_owned(),
            vec![3; pkce_len],
            scope.iter().map(|s| (*s).to_owned()).collect(),
            1_234,
            false,
        )
    }

    #[test]
    fn exchanged_rows_zero_one_many() {
        assert_eq!(exchanged_from_rows(vec![]), Ok(None));
        let one = exchanged_from_rows(vec![row(32, &["openid"])]);
        assert!(matches!(one, Ok(Some((_, false)))));
        assert_eq!(
            exchanged_from_rows(vec![row(32, &["openid"]), row(32, &["openid"])]),
            Err(StoreError::Unknown)
        );
    }

    #[test]
    fn exchanged_row_failing_type_checks_is_unknown() {
        assert_eq!(
            exchanged_from_rows(vec![row(31, &["openid"])]),
            Err(StoreError::Unknown)
        );
        assert_eq!(
            exchanged_from_rows(vec![row(32, &[])]),
            Err(StoreError::Unknown)
        );
        assert_eq!(
            exchanged_from_rows(vec![row(32, &["a b"])]),
            Err(StoreError::Unknown)
        );
    }

    #[test]
    fn all_sql_is_clockless_and_parameterised() {
        for sql in [INSERT, EXCHANGE, CLASSIFY, SCHEMA] {
            let l = sql.to_lowercase();
            for clock in ["now(", "current_timestamp", "clock_timestamp"] {
                assert!(!l.contains(clock));
            }
        }
        assert!(INSERT.contains("$9"));
    }

    #[test]
    fn hash_is_32_bytes_deterministic_and_not_plaintext() {
        let s = rand_secret();
        let h = code_sha256(&value(&s));
        assert_eq!(h.len(), 32);
        assert_eq!(h, code_sha256(&value(&s)));
        assert_ne!(h, code_sha256(&value(&rand_secret())));
    }
}
