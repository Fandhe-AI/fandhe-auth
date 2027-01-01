//! `RevocationStore` の PostgreSQL 実装（TASK-599 2/8・TASK-602 2/6。AUDB-22・AUDB-62）。試験専用で、合格は確定の根拠にしない（ACPT-7）。
//!
//! 失効 4 口と個別失効（`revoke_own_session_with_notice`。SESS-29）は、失効の確定・`Recorded` の記録・outbox への通知を 1 つの明示トランザクションに置く（原子性の失敗注入は `tests/revocation_notice_contract_pg.rs`、変異 M13-1 は db-tests の `tests/mutation/revocation_notice_m13_1.rs`。PG に当てる全数は TASK-627）。
//! 表の名前・ID の付け方・拒否の形・記録を 0 件の対象でも書くことは仮置きで、人の確認待ち。
//! 系列（refresh）の失効は本人単位の 2 口が持つ（TASK-608 3/8。持ち主の結び付けは仮置きの (i) の形で、決める人は利用者）。アクセストークンの `jti` は未充足。
//! 配送・再送の実行は組込み先の担当で、ここでは作らない。

use std::fmt;
use std::num::NonZeroU32;

use fandhe_auth_core::db_contract::{
    AgentRegistrationId, AgentRegistrationRevocation, AuthCodeClientId, ChangeKind, ChangeRecord,
    CredentialRevocation, LeasedOutboxNotice, LedgerRecord, NewRefresh, OutboxEntryId, OutboxJti,
    OutboxSenderId, OwnSessionRevocation, OwnSessionRevoked, PrincipalId, PrincipalRevocation,
    PrincipalSessionsRevocation, Recorded, Rejection, RevocationStore, SessionId,
    SessionRevocation, StoreError, outbox_lease_expires_at_ms,
};
use ring::rand::{SecureRandom, SystemRandom};
use sqlx::{PgPool, Postgres, Row, Transaction};

use crate::ledger_application::{
    advance_applied, begin_ledger_backed, check_record_ledgers, mark_applied, refuse_unrecorded,
};
use crate::session::RotationStop;
use crate::{credential, invitation, session, token};

/// 表の定義。時刻は UTC ミリ秒の整数で、時刻の関数は使わない（AUDB-16・AUDB-36）。
pub(crate) const OUTBOX_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS outbox_notices (\
    entry_id bytea NOT NULL CHECK (octet_length(entry_id) > 0), \
    jti bytea NOT NULL CHECK (octet_length(jti) > 0), \
    leased_by bytea NULL CHECK (leased_by IS NULL OR octet_length(leased_by) > 0), \
    lease_expires_at_ms bigint NULL, \
    completed_at_ms bigint NULL, \
    CONSTRAINT outbox_notices_entry_id_key PRIMARY KEY (entry_id), \
    CONSTRAINT outbox_notices_jti_key UNIQUE (jti), \
    CONSTRAINT outbox_notices_lease_pair CHECK ((leased_by IS NULL) = (lease_expires_at_ms IS NULL)))";

const SEED: &str = "INSERT INTO outbox_notices (entry_id, jti) VALUES ($1, $2)";

/// 貸出。1 文で選んで更新する（AUDB-2・AUDB-3）。外側の条件は、先に commit した別の貸出と二重にしないための重ね。
const LEASE: &str = "WITH pick AS (\
    SELECT entry_id FROM outbox_notices \
    WHERE completed_at_ms IS NULL AND (lease_expires_at_ms IS NULL OR lease_expires_at_ms <= $1) \
    LIMIT 1 FOR UPDATE SKIP LOCKED\
) \
UPDATE outbox_notices o SET lease_expires_at_ms = $2, leased_by = $3 \
FROM pick \
WHERE o.entry_id = pick.entry_id AND o.completed_at_ms IS NULL \
    AND (o.lease_expires_at_ms IS NULL OR o.lease_expires_at_ms <= $1) \
RETURNING o.entry_id, o.jti, o.lease_expires_at_ms";

const COMPLETE: &str = "UPDATE outbox_notices SET completed_at_ms = $2 WHERE entry_id = $1 AND completed_at_ms IS NULL";

/// その `sid` でトークンを交換したクライアント。通知 1 件の単位（SESS-31・RVPG-1）。
pub(crate) const SCHEMA_SESSION_CLIENTS: &str = "CREATE TABLE IF NOT EXISTS session_token_clients (\
    session_row_id bigint NOT NULL REFERENCES auth_sessions (row_id), \
    client_id bytea NOT NULL CHECK (octet_length(client_id) > 0))";

/// 同じ組は 1 行。一意性は `client_id` の SHA-256 で持つ（長い ID は btree の索引に入らず、交換が失敗するため）。
pub(crate) const SCHEMA_SESSION_CLIENTS_KEY: &str = "CREATE UNIQUE INDEX IF NOT EXISTS \
    session_token_clients_session_client_sha256_key \
    ON session_token_clients (session_row_id, (sha256(client_id)))";

/// 一意性は hash の排他制約で持つ。長い ID は btree の主キーに入らず、台帳の再適用が失敗するため（AUDB-68）。
/// 排他制約は列の指定で競合の対象にできないので、書く側は名前で指定する（`ON CONFLICT ON CONSTRAINT`。`DO NOTHING` だけ）。
pub(crate) const SCHEMA_CREDENTIAL_REVOCATIONS: &str = "CREATE TABLE IF NOT EXISTS credential_revocations (\
    credential_id bytea NOT NULL, \
    revoked_at_ms bigint NOT NULL, \
    CONSTRAINT credential_revocations_credential_id_excl EXCLUDE USING hash (credential_id WITH =))";

pub(crate) const SCHEMA_AGENT_REGISTRATIONS: &str = "CREATE TABLE IF NOT EXISTS agent_registrations (\
    registration_id bytea PRIMARY KEY CHECK (octet_length(registration_id) > 0), \
    principal_id bytea NOT NULL CHECK (octet_length(principal_id) > 0), \
    client_id bytea NOT NULL CHECK (octet_length(client_id) > 0), \
    revoked_at_ms bigint NULL)";

/// 失効の記録。自由な文字列・JSON・秘密値の欄を持たない（HOST-10・SECR-23）。
pub(crate) const SCHEMA_CHANGE_RECORDS: &str = "CREATE TABLE IF NOT EXISTS revocation_change_records (\
    operation text NOT NULL CHECK (operation IN ('session','principal','principal_sessions','credential','agent_registration')), \
    kind text NOT NULL CHECK (kind IN ('issuance','revocation','link','unlink',\
'principal_creation','first_passkey_grant_issuance','first_passkey_grant_consumption',\
'reauthentication')), \
    at_ms bigint NOT NULL)";

/// 通知 1 件がどの失効のどの宛先の分かを表す（`outbox_notices` の列は変えない）。
pub(crate) const SCHEMA_NOTICE_TARGETS: &str = "CREATE TABLE IF NOT EXISTS revocation_notice_targets (\
    entry_id bytea PRIMARY KEY REFERENCES outbox_notices (entry_id), \
    session_row_id bigint NULL REFERENCES auth_sessions (row_id), \
    agent_registration_id bytea NULL REFERENCES agent_registrations (registration_id), \
    client_id bytea NOT NULL CHECK (octet_length(client_id) > 0), \
    CHECK ((session_row_id IS NULL) <> (agent_registration_id IS NULL)))";

/// 系列の持ち主（仮置き。TASK-608 3/8 の (i) の形。決める人は利用者）。系列はセッションか登録のどちらか 1 つに属し、
/// 本人へはそれを経由して辿る。自由な文字列・秘密値の欄を持たない（HOST-10・SECR-23）。
pub(crate) const SCHEMA_LINEAGE_OWNERS: &str = "CREATE TABLE IF NOT EXISTS refresh_lineage_owners (\
    lineage_id bigint PRIMARY KEY REFERENCES refresh_lineages (lineage_id), \
    session_row_id bigint NULL REFERENCES auth_sessions (row_id), \
    agent_registration_id bytea NULL REFERENCES agent_registrations (registration_id), \
    CHECK ((session_row_id IS NULL) <> (agent_registration_id IS NULL)))";

/// 本人に属する未失効の系列の失効（本人の全セッションと登録の分。AUDB-47）。本人で絞った後にだけ対象を決める。
const REVOKE_PRINCIPAL_LINEAGES: &str = "UPDATE refresh_lineages l SET revoked_at_ms = $2 \
    FROM refresh_lineage_owners o \
    WHERE o.lineage_id = l.lineage_id AND l.revoked_at_ms IS NULL AND (\
    o.session_row_id IN (SELECT session_row_id FROM session_principals WHERE principal_id = $1) \
    OR o.agent_registration_id IN (SELECT registration_id FROM agent_registrations WHERE principal_id = $1)) \
    RETURNING l.lineage_id";
/// 本人の未失効の `keep` のセッション以外のセッションに属する未失効の系列だけ（登録の系列は変えない）。
/// 失効済みの `keep` は残す対象にならず、その系列も失効させる。
const REVOKE_OTHER_SESSION_LINEAGES: &str = "UPDATE refresh_lineages l SET revoked_at_ms = $2 \
    FROM refresh_lineage_owners o \
    WHERE o.lineage_id = l.lineage_id AND l.revoked_at_ms IS NULL AND o.session_row_id IN (\
    SELECT p.session_row_id FROM session_principals p JOIN auth_sessions s ON s.row_id = p.session_row_id \
    WHERE p.principal_id = $1 AND ($3::bytea IS NULL \
    OR NOT (s.session_id_sha256 = $3::bytea AND s.revoked_at_ms IS NULL))) \
    RETURNING l.lineage_id";
/// セッション 1 件に属する未失効の系列の失効（セッションの失効と同じ操作。AUDB-47）。
const REVOKE_SESSION_LINEAGES: &str = "UPDATE refresh_lineages l SET revoked_at_ms = $2 \
    FROM refresh_lineage_owners o \
    WHERE o.lineage_id = l.lineage_id AND l.revoked_at_ms IS NULL AND o.session_row_id = $1 \
    RETURNING l.lineage_id";
/// 登録 1 件に属する未失効の系列の失効（登録の失効と同じ操作。AUDB-47）。
const REVOKE_AGENT_LINEAGES: &str = "UPDATE refresh_lineages l SET revoked_at_ms = $2 \
    FROM refresh_lineage_owners o \
    WHERE o.lineage_id = l.lineage_id AND l.revoked_at_ms IS NULL AND o.agent_registration_id = $1 \
    RETURNING l.lineage_id";
/// 失効した系列の jti の全件の記録（AUDB-18 と同じ単位）。
const INSERT_LINEAGE_REVOCATION_RECORDS: &str = "INSERT INTO refresh_change_records \
    (lineage_id, kind, at_ms, jti) \
    SELECT lineage_id, 'revocation', $2, jti FROM refresh_tokens WHERE lineage_id = ANY($1::bigint[])";
const INSERT_LINEAGE_TARGETS: &str = "INSERT INTO refresh_lineage_notice_targets (entry_id, lineage_id) \
    SELECT * FROM unnest($1::bytea[], $2::bigint[])";
const SEED_LINEAGE_OWNER_SESSION: &str = "INSERT INTO refresh_lineage_owners (lineage_id, session_row_id) \
    SELECT $1, row_id FROM auth_sessions WHERE session_id_sha256 = $2";
const SEED_LINEAGE_OWNER_AGENT: &str =
    "INSERT INTO refresh_lineage_owners (lineage_id, agent_registration_id) VALUES ($1, $2)";

const SEED_PRINCIPAL: &str = "INSERT INTO principals (principal_id) VALUES ($1)";
const SEED_SESSION_PRINCIPAL: &str = "INSERT INTO session_principals (session_row_id, principal_id) \
    SELECT row_id, $2 FROM auth_sessions WHERE session_id_sha256 = $1";
const SEED_SESSION_CLIENT: &str = "INSERT INTO session_token_clients (session_row_id, client_id) \
    SELECT row_id, $2 FROM auth_sessions WHERE session_id_sha256 = $1";
const SEED_AGENT: &str = "INSERT INTO agent_registrations (registration_id, principal_id, client_id) VALUES ($1, $2, $3)";

/// 失効の確定。最初の文は条件付き更新で、読んでから書かない（AUDB-2）。
const REVOKE_SESSION: &str = "UPDATE auth_sessions SET revoked_at_ms = $2 \
    WHERE session_id_sha256 = $1 AND revoked_at_ms IS NULL RETURNING row_id";
/// 個別失効の操作中の行（`$3`）と対象の行（`$2`）を、本人（`$1`）で絞ってロックする。順は `row_id` で、
/// 互いを指す 2 つの操作がロックを逆順に取らない。
const LOCK_OWN_SESSIONS: &str = "SELECT s.row_id, s.session_id_sha256 = $3::bytea, \
    COALESCE(s.session_handle = $2::text, false), s.revoked_at_ms IS NULL, $4 < s.expires_at_ms, \
    COALESCE(s.scope = 'standard', false), \
    CASE WHEN s.last_active_at_ms <= 9223372036854775807 - s.idle_timeout_ms \
    THEN $4 < s.last_active_at_ms + s.idle_timeout_ms ELSE false END \
    FROM auth_sessions s JOIN session_principals p ON p.session_row_id = s.row_id \
    WHERE p.principal_id = $1 AND (s.session_handle = $2::text OR s.session_id_sha256 = $3::bytea) \
    ORDER BY s.row_id FOR UPDATE OF s";
/// 他の端末の失効の前に、本人（`$1`）の未失効の全行を `row_id` の順でロックし、残す行（`$2`）の無操作の期限・絶対期限・
/// 通常のスコープを `$3` で見る。順を個別失効と揃える。条件は操作している側だけに求める（`SESS-19`・`SESS-28`）。
const LOCK_PRINCIPAL_SESSIONS: &str = "SELECT COALESCE(s.session_id_sha256 = $2::bytea, false), \
    CASE WHEN s.last_active_at_ms <= 9223372036854775807 - s.idle_timeout_ms \
    THEN $3 < s.last_active_at_ms + s.idle_timeout_ms ELSE false END, \
    $3 < s.expires_at_ms, COALESCE(s.scope = 'standard', false) \
    FROM auth_sessions s JOIN session_principals p ON p.session_row_id = s.row_id \
    WHERE p.principal_id = $1 AND s.revoked_at_ms IS NULL \
    ORDER BY s.row_id FOR UPDATE OF s";
const REVOKE_SESSION_ROW: &str = "UPDATE auth_sessions SET revoked_at_ms = $2 \
    WHERE row_id = $1 AND revoked_at_ms IS NULL";
/// 入れ替えで提示値の旧い行を失効させる。未失効で `$2`（新しい行の作成時刻）が期限より前の行だけ。先に読まない（AUDB-2）。
const REVOKE_PRESENTED_SESSION: &str = "UPDATE auth_sessions SET revoked_at_ms = $2 \
    WHERE session_id_sha256 = $1 AND revoked_at_ms IS NULL AND $2 < expires_at_ms RETURNING row_id";
const REVOKE_PRINCIPAL_SESSIONS: &str = "UPDATE auth_sessions s SET revoked_at_ms = $2 \
    FROM session_principals p \
    WHERE p.session_row_id = s.row_id AND p.principal_id = $1 AND s.revoked_at_ms IS NULL \
    RETURNING s.row_id";
const REVOKE_PRINCIPAL_AGENTS: &str = "UPDATE agent_registrations SET revoked_at_ms = $2 \
    WHERE principal_id = $1 AND revoked_at_ms IS NULL RETURNING registration_id, client_id";
const REVOKE_CREDENTIAL: &str = "INSERT INTO credential_revocations (credential_id, revoked_at_ms) \
    SELECT credential_id, $3 FROM credentials WHERE credential_id = $1 AND principal_id = $2 \
    ON CONFLICT ON CONSTRAINT credential_revocations_credential_id_excl DO NOTHING \
    RETURNING credential_id";
const REVOKE_OTHER_SESSIONS: &str = "UPDATE auth_sessions s SET revoked_at_ms = $2 \
    FROM session_principals p \
    WHERE p.session_row_id = s.row_id AND p.principal_id = $1 AND s.revoked_at_ms IS NULL \
    AND ($3::bytea IS NULL OR s.session_id_sha256 <> $3::bytea) RETURNING s.row_id";
/// 系列の持ち主の登録の失効（AUDB-55）。持ち主が登録で未失効のときだけ 1 行。読んでから書かない（AUDB-2）。
const REVOKE_AGENT_OF_LINEAGE: &str = "UPDATE agent_registrations a SET revoked_at_ms = $2 \
    FROM refresh_lineage_owners o \
    WHERE o.lineage_id = $1 AND o.agent_registration_id = a.registration_id AND a.revoked_at_ms IS NULL \
    RETURNING a.registration_id, a.client_id";
const REVOKE_AGENT: &str = "UPDATE agent_registrations SET revoked_at_ms = $2 \
    WHERE registration_id = $1 AND revoked_at_ms IS NULL RETURNING client_id";

/// 台帳の記録を伴う削除で、印が 0 行のときの持ち主の確かめ。本人の失効済みは成功にし、未知と他人は区別せず拒否する。
const CREDENTIAL_OWNED: &str = "SELECT EXISTS (SELECT 1 FROM credentials \
    WHERE credential_id = $1 AND principal_id = $2)";

/// 本人の判定専用の読み取り（書いた対象が 0 件のときだけ、同じトランザクションで行う。何も書かない）。
const PRINCIPAL_KNOWN: &str = "SELECT EXISTS (SELECT 1 FROM principals WHERE principal_id = $1) \
    OR EXISTS (SELECT 1 FROM session_principals WHERE principal_id = $1) \
    OR EXISTS (SELECT 1 FROM agent_registrations WHERE principal_id = $1) \
    OR EXISTS (SELECT 1 FROM credentials WHERE principal_id = $1)";

const INSERT_RECORDS: &str = "INSERT INTO revocation_change_records (operation, kind, at_ms) \
    SELECT $1, k, $2 FROM unnest($3::text[]) AS k";
const SESSION_CLIENTS: &str = "SELECT session_row_id, client_id FROM session_token_clients \
    WHERE session_row_id = ANY($1::bigint[]) ORDER BY session_row_id, client_id";
const INSERT_OUTBOX: &str = "INSERT INTO outbox_notices (entry_id, jti) \
    SELECT * FROM unnest($1::bytea[], $2::bytea[])";
const INSERT_SESSION_TARGETS: &str = "INSERT INTO revocation_notice_targets \
    (entry_id, session_row_id, client_id) \
    SELECT * FROM unnest($1::bytea[], $2::bigint[], $3::bytea[])";
const INSERT_AGENT_TARGETS: &str = "INSERT INTO revocation_notice_targets \
    (entry_id, agent_registration_id, client_id) \
    SELECT * FROM unnest($1::bytea[], $2::bytea[], $3::bytea[])";

/// 表を作る。試験の準備専用で migration ではない（本番の migration は組込み先）。
/// 失効 4 口が触れる既存の表（セッション・認証手段・本人）も、同じ定義で先に作る。
pub async fn install_revocation_schema(pool: &PgPool) -> Result<(), sqlx::Error> {
    for ddl in [
        session::SCHEMA_SESSIONS,
        session::SCHEMA_RECORDS,
        credential::SCHEMA,
        crate::enrollment::SCHEMA,
        invitation::PRINCIPALS_SCHEMA,
        OUTBOX_SCHEMA,
        session::SCHEMA_SESSION_PRINCIPALS,
        SCHEMA_SESSION_CLIENTS,
        SCHEMA_SESSION_CLIENTS_KEY,
        SCHEMA_CREDENTIAL_REVOCATIONS,
        SCHEMA_AGENT_REGISTRATIONS,
        SCHEMA_CHANGE_RECORDS,
        SCHEMA_NOTICE_TARGETS,
        token::LINEAGES_SCHEMA,
        token::TOKENS_SCHEMA,
        token::RECORDS_SCHEMA,
        token::NOTICE_TARGETS_SCHEMA,
        SCHEMA_LINEAGE_OWNERS,
    ] {
        sqlx::query(ddl).execute(pool).await?;
    }
    // 記録を示さない削除・復旧の完了が台帳の ID を読む表（複数の文）。行が残っていれば、流し直しても番号と ID は戻らない。
    // 行が消えていれば未登録で作り直すので、試験の準備だけで使う。
    sqlx::raw_sql(crate::ledger_application::STATE_SCHEMA)
        .execute(pool)
        .await?;
    Ok(())
}

/// `RevocationStore` の参照実装。貸出の順序は保証しない。
///
/// 失効 4 口は 1 つの明示トランザクションで、失効の確定 → 記録 → outbox の順に書く（TASK-602 2/6。AUDB-62）。
/// 拒否は `Rejected(AlreadyConsumed)`（仮置き）。系列の失効は本人単位の 2 口が持つ（TASK-608 3/8。結び付きは仮置き）。合格は `AUDB-62` の確定にも組込み先の合格にも数えない（ACPT-7）。
///
/// 完了は持ち主・期限を照合しない（trait の暫定）。DB の誤りコード・文・制約名・値は外へ出さない（AUDB-5・LIB-3）。
pub struct PgRevocationStore {
    pool: PgPool,
}

impl PgRevocationStore {
    /// 接続プールから作る。
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// 試験の準備専用: 未貸出・未完了の 1 件を入れる。契約の操作ではない（記録の操作は `TASK-602`）。
    pub async fn seed_outbox_notice(
        &self,
        entry_id: &OutboxEntryId,
        jti: &OutboxJti,
    ) -> Result<(), StoreError> {
        sqlx::query(SEED)
            .bind(entry_id.as_bytes().to_vec())
            .bind(jti.as_bytes().to_vec())
            .execute(&self.pool)
            .await
            .map(|_| ())
            .map_err(|e| classify_sqlx(&e))
    }

    /// 試験の準備専用: 本人を入れる。契約の操作ではない。
    pub async fn seed_principal(&self, principal: &PrincipalId) -> Result<(), StoreError> {
        self.exec_seed(sqlx::query(SEED_PRINCIPAL).bind(principal.as_bytes().to_vec()))
            .await
    }

    /// 試験の準備専用: 入れ済みのセッション（`PgSessionStore::seed_session`）の持ち主を入れる。契約の操作ではない。
    pub async fn seed_session_principal(
        &self,
        id: &SessionId,
        principal: &PrincipalId,
    ) -> Result<(), StoreError> {
        self.exec_seed(
            sqlx::query(SEED_SESSION_PRINCIPAL)
                .bind(session::session_id_sha256(id))
                .bind(principal.as_bytes().to_vec()),
        )
        .await
    }

    /// 試験の準備専用: セッションでトークンを交換したクライアントを入れる。契約の操作ではない。
    pub async fn seed_session_client(
        &self,
        id: &SessionId,
        client_id: &[u8],
    ) -> Result<(), StoreError> {
        self.exec_seed(
            sqlx::query(SEED_SESSION_CLIENT)
                .bind(session::session_id_sha256(id))
                .bind(client_id.to_vec()),
        )
        .await
    }

    /// 試験の準備専用: エージェントの登録を入れる。契約の操作ではない。
    pub async fn seed_agent_registration(
        &self,
        id: &AgentRegistrationId,
        principal: &PrincipalId,
        client_id: &[u8],
    ) -> Result<(), StoreError> {
        self.exec_seed(
            sqlx::query(SEED_AGENT)
                .bind(id.as_bytes().to_vec())
                .bind(principal.as_bytes().to_vec())
                .bind(client_id.to_vec()),
        )
        .await
    }

    /// 試験の準備専用: セッションに属する系列と最初の refresh を入れる。契約の操作ではない（TASK-608 3/8。結び付きは仮置き）。
    pub async fn seed_session_lineage(
        &self,
        id: &SessionId,
        first: &NewRefresh,
        client: &AuthCodeClientId,
    ) -> Result<(), StoreError> {
        let hash = session::session_id_sha256(id);
        self.seed_lineage(first, client, SEED_LINEAGE_OWNER_SESSION, &hash)
            .await
    }

    /// 試験の準備専用: エージェントの登録に属する系列と最初の refresh を入れる。契約の操作ではない。
    pub async fn seed_agent_lineage(
        &self,
        id: &AgentRegistrationId,
        first: &NewRefresh,
        client: &AuthCodeClientId,
    ) -> Result<(), StoreError> {
        self.seed_lineage(first, client, SEED_LINEAGE_OWNER_AGENT, id.as_bytes())
            .await
    }

    async fn seed_lineage(
        &self,
        first: &NewRefresh,
        client: &AuthCodeClientId,
        owner_sql: &'static str,
        owner: &[u8],
    ) -> Result<(), StoreError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| classify_revoke_sqlx(&e))?;
        let res = async {
            let lineage = token::seed_lineage_tx(&mut tx, first, client).await?;
            let r = sqlx::query(owner_sql)
                .bind(lineage)
                .bind(owner)
                .execute(&mut *tx)
                .await
                .map_err(|e| classify_revoke_sqlx(&e))?;
            expect_rows(r.rows_affected(), 1)
        }
        .await;
        settle(tx, res).await
    }

    // 操作中の行と対象の行のロック・判定・失効・系列・記録・通知を 1 つのトランザクションで行う（SESS-29・AUDB-2・AUDB-62）。
    fn revoke_own_session_with(
        &self,
        revocation: Recorded<OwnSessionRevocation>,
        stop: Stop,
    ) -> impl std::future::Future<Output = Result<OwnSessionRevoked, StoreError>> + Send {
        let pool = self.pool.clone();
        let (change, records) = revocation.into_parts();
        let kinds = revocation_kinds_of(&records);
        async move {
            let kinds = kinds.ok_or(StoreError::Unknown)?;
            let mut tx = pool.begin().await.map_err(|e| classify_revoke_sqlx(&e))?;
            match revoke_own_session_statements(&mut tx, &change, &kinds, stop).await {
                Ok(outcome) => settle(tx, Ok(())).await.map(|()| outcome),
                Err(e) => {
                    // rollback の完了を待つ。
                    let _ = tx.rollback().await;
                    Err(e)
                }
            }
        }
    }

    /// 試験専用（`fault-injection` feature）: `at` の位置で失敗させ、rollback の完了を待ってから `Unknown` を返す。
    #[cfg(feature = "fault-injection")]
    pub fn revoke_own_session_with_notice_interrupted(
        &self,
        revocation: Recorded<OwnSessionRevocation>,
        at: RevocationFault,
    ) -> impl std::future::Future<Output = Result<OwnSessionRevoked, StoreError>> + Send {
        self.revoke_own_session_with(revocation, Some(at))
    }

    /// 試験専用（`fault-injection` feature）: `at` の位置で失敗させ、rollback の完了を待ってから `Unknown` を返す。
    #[cfg(feature = "fault-injection")]
    pub fn revoke_session_with_notice_interrupted(
        &self,
        revocation: Recorded<SessionRevocation>,
        at: RevocationFault,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        self.revoke_session_with(revocation, Some(at))
    }

    /// 試験専用（`fault-injection` feature）: `at` の位置で失敗させ、rollback の完了を待ってから `Unknown` を返す。
    #[cfg(feature = "fault-injection")]
    pub fn revoke_principal_with_notice_interrupted(
        &self,
        revocation: Recorded<PrincipalRevocation>,
        at: RevocationFault,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        self.revoke_principal_with(revocation, Some(at))
    }

    /// 試験専用（`fault-injection` feature）: `at` の位置で失敗させ、rollback の完了を待ってから `Unknown` を返す。
    #[cfg(feature = "fault-injection")]
    pub fn revoke_principal_sessions_with_notice_interrupted(
        &self,
        revocation: Recorded<PrincipalSessionsRevocation>,
        at: RevocationFault,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        self.revoke_principal_sessions_with(revocation, Some(at))
    }

    /// 試験専用（`fault-injection` feature）: `at` の位置で失敗させ、rollback の完了を待ってから `Unknown` を返す。
    #[cfg(feature = "fault-injection")]
    pub fn revoke_credential_with_notice_interrupted(
        &self,
        revocation: Recorded<CredentialRevocation>,
        at: RevocationFault,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        self.revoke_credential_with(revocation, Some(at))
    }

    /// 試験専用（`fault-injection` feature）: `at` の位置で失敗させ、rollback の完了を待ってから `Unknown` を返す。
    #[cfg(feature = "fault-injection")]
    pub fn revoke_agent_registration_with_notice_interrupted(
        &self,
        revocation: Recorded<AgentRegistrationRevocation>,
        at: RevocationFault,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        self.revoke_agent_registration_with(revocation, Some(at))
    }

    // 失効 4 口の本体。契約の操作は `Stop` の既定（止めない）で、試験専用の口は注入点を渡す。同じ文の並びを通る。
    fn revoke_session_with(
        &self,
        revocation: Recorded<SessionRevocation>,
        stop: Stop,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        let pool = self.pool.clone();
        let (change, records) = revocation.into_parts();
        let hash = session::session_id_sha256(change.id());
        let at_ms = change.at_ms();
        let kinds = revocation_kinds_of(&records);
        async move {
            let kinds = kinds.ok_or(StoreError::Unknown)?;
            let mut tx = pool.begin().await.map_err(|e| classify_revoke_sqlx(&e))?;
            let res = revoke_session_statements(&mut tx, &hash, at_ms, &kinds, stop).await;
            settle(tx, res).await
        }
    }
    fn revoke_principal_with(
        &self,
        revocation: Recorded<PrincipalRevocation>,
        stop: Stop,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        let pool = self.pool.clone();
        let (change, records) = revocation.into_parts();
        let principal = change.principal().as_bytes().to_vec();
        let at_ms = change.at_ms();
        let kinds = revocation_kinds_of(&records);
        async move {
            let kinds = kinds.ok_or(StoreError::Unknown)?;
            let mut tx = pool.begin().await.map_err(|e| classify_revoke_sqlx(&e))?;
            let res = revoke_principal_statements(&mut tx, &principal, at_ms, &kinds, stop).await;
            settle(tx, res).await
        }
    }
    fn revoke_principal_sessions_with(
        &self,
        revocation: Recorded<PrincipalSessionsRevocation>,
        stop: Stop,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        let pool = self.pool.clone();
        let (change, records) = revocation.into_parts();
        let principal = change.principal().as_bytes().to_vec();
        let keep = change.keep_session().map(session::session_id_sha256);
        let at_ms = change.at_ms();
        let kinds = revocation_kinds_of(&records);
        async move {
            let kinds = kinds.ok_or(StoreError::Unknown)?;
            let mut tx = pool.begin().await.map_err(|e| classify_revoke_sqlx(&e))?;
            let a = PrincipalSessionsArgs {
                principal: &principal,
                keep: keep.as_deref(),
                at_ms,
                kinds: &kinds,
                stop,
            };
            let res = revoke_principal_sessions_statements(&mut tx, &a).await;
            settle(tx, res).await
        }
    }
    fn revoke_credential_with(
        &self,
        revocation: Recorded<CredentialRevocation>,
        stop: Stop,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        let pool = self.pool.clone();
        let (change, records) = revocation.into_parts();
        let principal = change.principal().as_bytes().to_vec();
        let credential = change.credential_id().as_bytes().to_vec();
        let acting = session::session_id_sha256(change.acting().session());
        let keep = change.keep_session().map(session::session_id_sha256);
        let at_ms = change.at_ms();
        let ledger_record = change.ledger_entry().cloned();
        let kinds = revocation_kinds_of(&records);
        async move {
            let kinds = kinds.ok_or(StoreError::Unknown)?;
            let mut tx = pool.begin().await.map_err(|e| classify_revoke_sqlx(&e))?;
            let a = CredentialArgs {
                principal: &principal,
                credential: &credential,
                acting: &acting,
                keep: keep.as_deref(),
                at_ms,
                ledger_record: ledger_record.as_ref(),
                kinds: &kinds,
                stop,
            };
            let res = revoke_credential_statements(&mut tx, &a).await;
            settle(tx, res).await
        }
    }
    fn revoke_agent_registration_with(
        &self,
        revocation: Recorded<AgentRegistrationRevocation>,
        stop: Stop,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        let pool = self.pool.clone();
        let (change, records) = revocation.into_parts();
        let id = change.id().as_bytes().to_vec();
        let at_ms = change.at_ms();
        let kinds = revocation_kinds_of(&records);
        async move {
            let kinds = kinds.ok_or(StoreError::Unknown)?;
            let mut tx = pool.begin().await.map_err(|e| classify_revoke_sqlx(&e))?;
            let res = revoke_agent_statements(&mut tx, &id, at_ms, &kinds, stop).await;
            settle(tx, res).await
        }
    }

    async fn exec_seed<'q>(
        &self,
        q: sqlx::query::Query<'q, Postgres, sqlx::postgres::PgArguments>,
    ) -> Result<(), StoreError> {
        let r = q
            .execute(&self.pool)
            .await
            .map_err(|e| classify_revoke_sqlx(&e))?;
        expect_rows(r.rows_affected(), 1)
    }
}

impl fmt::Debug for PgRevocationStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PgRevocationStore(..)")
    }
}

/// SQLSTATE から契約の分類へ。既定は `Unknown`（AUDB-28）。
fn classify(code: Option<&str>, constraint: Option<&str>) -> StoreError {
    match (code, constraint) {
        (Some("23505"), Some("outbox_notices_entry_id_key" | "outbox_notices_jti_key")) => {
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

/// 完了の更新行数の写し。1 行だけが成功で、0 行は完了済み・不在。
fn completed_from_rows(rows: u64) -> Result<bool, StoreError> {
    match rows {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(StoreError::Unknown),
    }
}

/// 貸出の返却の包み。空の値・期限の食い違いは `Unknown`。
fn wrap_leased(
    entry: Vec<u8>,
    jti: Vec<u8>,
    exp: Option<i64>,
    want_exp: i64,
) -> Result<LeasedOutboxNotice, StoreError> {
    let entry_id = OutboxEntryId::new(entry).ok_or(StoreError::Unknown)?;
    let jti = OutboxJti::new(jti).ok_or(StoreError::Unknown)?;
    match exp {
        Some(e) if e == want_exp => Ok(LeasedOutboxNotice::new(entry_id, jti, e)),
        _ => Err(StoreError::Unknown),
    }
}

/// 失効の経路の誤りの分類。乱数 ID の衝突などの一意違反は契約の拒否ではなく `Unknown`（AUDB-28）。
fn classify_revoke(code: Option<&str>) -> StoreError {
    match code {
        Some("40001" | "40P01") => StoreError::Retryable,
        _ => StoreError::Unknown,
    }
}

fn classify_revoke_sqlx(e: &sqlx::Error) -> StoreError {
    match e {
        sqlx::Error::PoolTimedOut => StoreError::Retryable,
        sqlx::Error::Database(db) => classify_revoke(db.code().as_deref()),
        _ => StoreError::Unknown,
    }
}

/// 行数が想定と一致したときだけ成功。食い違いは成功に倒さない（AUDB-28）。
fn expect_rows(actual: u64, want: usize) -> Result<(), StoreError> {
    if actual == want as u64 {
        Ok(())
    } else {
        Err(StoreError::Unknown)
    }
}

/// 失効の条件付き更新が 0 行のときの拒否。未知と失効済みは区別しない（THRT-25）。
fn rejected() -> StoreError {
    StoreError::Rejected(Rejection::AlreadyConsumed)
}

/// 通知の ID（16 バイト）。OS の乱数から作り、DB の関数・時計は使わない（RVPG-8。仮置き）。
pub(crate) fn new_id() -> Result<Vec<u8>, StoreError> {
    let mut b = [0u8; 16];
    SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| StoreError::Unknown)?;
    Ok(b.to_vec())
}

/// 記録の種別名を全部写す。未知か 0 件なら `None`（HOST-11・HOST-12。DB に触れず失敗にする）。
pub(crate) fn kinds_of(records: &[ChangeRecord]) -> Option<Vec<&'static str>> {
    if records.is_empty() {
        return None;
    }
    records
        .iter()
        .map(|r| session::kind_name(r.kind()))
        .collect()
}

/// 失効の操作の記録の種別名。`Revocation` が無い組も `None`（HOST-11・HOST-12。失効が別の種別だけで残らないようにする）。
fn revocation_kinds_of(records: &[ChangeRecord]) -> Option<Vec<&'static str>> {
    if !records.iter().any(|r| r.kind() == ChangeKind::Revocation) {
        return None;
    }
    kinds_of(records)
}

pub(crate) type Tx = Transaction<'static, Postgres>;

/// 試験専用の失敗の注入点（仮称）。`fault-injection` feature（既定で無効）の build だけに現れ、
/// 既定の build の公開面にも本番の操作経路にも入らない。この feature は検証を外さず、止めた誤りは
/// 必ず rollback して `Unknown` で返す（DPOL-30〜32・CSRF-7 の対象外）。
#[cfg(feature = "fault-injection")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationFault {
    /// 認証手段の失効の印の後（認証手段の口だけ）。
    AfterCredentialMark,
    /// セッションの失効の後。
    AfterSessions,
    /// 登録の失効の後（本人の口と再利用の経路）。
    AfterAgents,
    /// 系列の失効の印の後、系列の `jti` の記録の前。
    AfterLineages,
    /// 失効の確定の後（記録・通知の前）。系列の `jti` の記録の後。
    AfterRevoke,
    /// 失効の記録の後、outbox の前。
    AfterRecord,
    /// 通知の記録の後。
    AfterNotice,
    /// 全部を書いた後、commit の直前。
    BeforeCommit,
}

/// 注入の指定。既定の build では常に何も止めない（値を持たない型。`()` だと clippy::unit_arg に当たる）。
#[cfg(feature = "fault-injection")]
type Stop = Option<RevocationFault>;
#[cfg(not(feature = "fault-injection"))]
#[derive(Default, Clone, Copy)]
struct Stop;

#[derive(Clone, Copy)]
enum Point {
    AfterCredentialMark,
    AfterSessions,
    AfterAgents,
    AfterLineages,
    AfterRevoke,
    AfterRecord,
    AfterNotice,
    BeforeCommit,
}

/// 注入点に当たったら `Unknown` で止める（`fault-injection` の build だけ。`None` では何もしない）。
#[cfg(feature = "fault-injection")]
fn inject(stop: Stop, at: Point) -> Result<(), StoreError> {
    let here = match at {
        Point::AfterCredentialMark => RevocationFault::AfterCredentialMark,
        Point::AfterSessions => RevocationFault::AfterSessions,
        Point::AfterAgents => RevocationFault::AfterAgents,
        Point::AfterLineages => RevocationFault::AfterLineages,
        Point::AfterRevoke => RevocationFault::AfterRevoke,
        Point::AfterRecord => RevocationFault::AfterRecord,
        Point::AfterNotice => RevocationFault::AfterNotice,
        Point::BeforeCommit => RevocationFault::BeforeCommit,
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

/// どの誤りでも rollback の完了を待ってから返す（AUDB-62）。drop だけに任せない。
async fn settle(tx: Tx, res: Result<(), StoreError>) -> Result<(), StoreError> {
    match res {
        Ok(()) => tx.commit().await.map_err(|e| classify_revoke_sqlx(&e)),
        Err(e) => {
            let _ = tx.rollback().await;
            Err(e)
        }
    }
}

/// 失効の対象。通知の宛先になる。
struct Revoked {
    /// 失効したセッションの `row_id`。
    sessions: Vec<i64>,
    /// 失効した登録の（登録 ID, クライアント ID）。
    agents: Vec<(Vec<u8>, Vec<u8>)>,
    /// 新しく失効した系列の ID（系列ごとに通知 1 件。`D-2026-12-31-3` の (3)(s)）。
    lineages: Vec<i64>,
}

/// 本人の全系列を失効させる（`$1` 本人・`$2` 時刻）。失効した系列の jti の全件を記録する。
async fn revoke_principal_lineages(
    tx: &mut Tx,
    principal: &[u8],
    at_ms: i64,
    stop: Stop,
) -> Result<Vec<i64>, StoreError> {
    let q = sqlx::query_scalar(REVOKE_PRINCIPAL_LINEAGES)
        .bind(principal)
        .bind(at_ms);
    run_lineage_revoke(tx, q, at_ms, stop).await
}

/// `keep` 以外の本人のセッションの系列を失効させる（`$1` 本人・`$2` 時刻・`$3` keep）。
async fn revoke_other_session_lineages(
    tx: &mut Tx,
    principal: &[u8],
    keep: Option<&[u8]>,
    at_ms: i64,
    stop: Stop,
) -> Result<Vec<i64>, StoreError> {
    let q = sqlx::query_scalar(REVOKE_OTHER_SESSION_LINEAGES)
        .bind(principal)
        .bind(at_ms)
        .bind(keep);
    run_lineage_revoke(tx, q, at_ms, stop).await
}

/// セッション 1 件に属する系列を失効させる（`$1` セッションの `row_id`・`$2` 時刻）。
async fn revoke_session_lineages(
    tx: &mut Tx,
    row_id: i64,
    at_ms: i64,
    stop: Stop,
) -> Result<Vec<i64>, StoreError> {
    let q = sqlx::query_scalar(REVOKE_SESSION_LINEAGES)
        .bind(row_id)
        .bind(at_ms);
    run_lineage_revoke(tx, q, at_ms, stop).await
}

/// 登録 1 件に属する系列を失効させる（`$1` 登録・`$2` 時刻）。
async fn revoke_agent_lineages(
    tx: &mut Tx,
    id: &[u8],
    at_ms: i64,
    stop: Stop,
) -> Result<Vec<i64>, StoreError> {
    let q = sqlx::query_scalar(REVOKE_AGENT_LINEAGES)
        .bind(id)
        .bind(at_ms);
    run_lineage_revoke(tx, q, at_ms, stop).await
}

/// 束縛済みの失効の文を実行し、失効した系列の jti の全件を記録する。0 件なら記録しない。
async fn run_lineage_revoke<'q>(
    tx: &mut Tx,
    q: sqlx::query::QueryScalar<'q, sqlx::Postgres, i64, sqlx::postgres::PgArguments>,
    at_ms: i64,
    stop: Stop,
) -> Result<Vec<i64>, StoreError> {
    let lineages: Vec<i64> = q
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| classify_revoke_sqlx(&e))?;
    inject(stop, Point::AfterLineages)?;
    if !lineages.is_empty() {
        sqlx::query(INSERT_LINEAGE_REVOCATION_RECORDS)
            .bind(&lineages)
            .bind(at_ms)
            .execute(&mut **tx)
            .await
            .map_err(|e| classify_revoke_sqlx(&e))?;
    }
    Ok(lineages)
}

/// 記録の文と outbox の文（失効の確定の後）。
async fn record_and_notify(
    tx: &mut Tx,
    operation: &str,
    kinds: &[&'static str],
    at_ms: i64,
    revoked: &Revoked,
    stop: Stop,
) -> Result<(), StoreError> {
    write_records_and_notices(tx, operation, kinds, at_ms, revoked, stop).await?;
    inject(stop, Point::BeforeCommit)
}

/// [`record_and_notify`] の書き込み。commit の前に書く文が続く呼び出しは、こちらを使い `BeforeCommit` を最後に置く。
async fn write_records_and_notices(
    tx: &mut Tx,
    operation: &str,
    kinds: &[&'static str],
    at_ms: i64,
    revoked: &Revoked,
    stop: Stop,
) -> Result<(), StoreError> {
    inject(stop, Point::AfterRevoke)?;
    let r = sqlx::query(INSERT_RECORDS)
        .bind(operation)
        .bind(at_ms)
        .bind(
            kinds
                .iter()
                .map(|k| (*k).to_owned())
                .collect::<Vec<String>>(),
        )
        .execute(&mut **tx)
        .await
        .map_err(|e| classify_revoke_sqlx(&e))?;
    expect_rows(r.rows_affected(), kinds.len())?;
    inject(stop, Point::AfterRecord)?;

    let pairs: Vec<(i64, Vec<u8>)> = if revoked.sessions.is_empty() {
        Vec::new()
    } else {
        sqlx::query_as(SESSION_CLIENTS)
            .bind(&revoked.sessions)
            .fetch_all(&mut **tx)
            .await
            .map_err(|e| classify_revoke_sqlx(&e))?
    };
    let total = pairs.len() + revoked.agents.len() + revoked.lineages.len();
    if total == 0 {
        return inject(stop, Point::AfterNotice);
    }
    let mut entries = Vec::with_capacity(total);
    let mut jtis = Vec::with_capacity(total);
    for _ in 0..total {
        entries.push(new_id()?);
        jtis.push(new_id()?);
    }
    let r = sqlx::query(INSERT_OUTBOX)
        .bind(&entries)
        .bind(&jtis)
        .execute(&mut **tx)
        .await
        .map_err(|e| classify_revoke_sqlx(&e))?;
    expect_rows(r.rows_affected(), total)?;
    inject(stop, Point::AfterNotice)?;

    let n = pairs.len();
    if n > 0 {
        let rows: Vec<i64> = pairs.iter().map(|p| p.0).collect();
        let clients: Vec<Vec<u8>> = pairs.into_iter().map(|p| p.1).collect();
        let r = sqlx::query(INSERT_SESSION_TARGETS)
            .bind(&entries[..n])
            .bind(rows)
            .bind(clients)
            .execute(&mut **tx)
            .await
            .map_err(|e| classify_revoke_sqlx(&e))?;
        expect_rows(r.rows_affected(), n)?;
    }
    if !revoked.agents.is_empty() {
        let ids: Vec<Vec<u8>> = revoked.agents.iter().map(|a| a.0.clone()).collect();
        let clients: Vec<Vec<u8>> = revoked.agents.iter().map(|a| a.1.clone()).collect();
        let r = sqlx::query(INSERT_AGENT_TARGETS)
            .bind(&entries[n..n + revoked.agents.len()])
            .bind(ids)
            .bind(clients)
            .execute(&mut **tx)
            .await
            .map_err(|e| classify_revoke_sqlx(&e))?;
        expect_rows(r.rows_affected(), revoked.agents.len())?;
    }
    if !revoked.lineages.is_empty() {
        let r = sqlx::query(INSERT_LINEAGE_TARGETS)
            .bind(&entries[n + revoked.agents.len()..])
            .bind(&revoked.lineages)
            .execute(&mut **tx)
            .await
            .map_err(|e| classify_revoke_sqlx(&e))?;
        expect_rows(r.rows_affected(), revoked.lineages.len())?;
    }
    Ok(())
}

impl RevocationStore for PgRevocationStore {
    fn lease_outbox_notice(
        &self,
        sender: &OutboxSenderId,
        now_ms: i64,
        lease_ms: NonZeroU32,
    ) -> impl std::future::Future<Output = Result<Option<LeasedOutboxNotice>, StoreError>> + Send
    {
        let pool = self.pool.clone();
        let sender = sender.as_bytes().to_vec();
        async move {
            // あふれは状態を変えず None（取りこぼしにならない側）。
            let Some(exp) = outbox_lease_expires_at_ms(now_ms, lease_ms) else {
                return Ok(None);
            };
            let row = sqlx::query(LEASE)
                .bind(now_ms)
                .bind(exp)
                .bind(sender)
                .fetch_optional(&pool)
                .await
                .map_err(|e| classify_sqlx(&e))?;
            let Some(r) = row else { return Ok(None) };
            let col = |_| StoreError::Unknown;
            wrap_leased(
                r.try_get("entry_id").map_err(col)?,
                r.try_get("jti").map_err(col)?,
                r.try_get("lease_expires_at_ms").map_err(col)?,
                exp,
            )
            .map(Some)
        }
    }

    fn complete_outbox_notice(
        &self,
        entry_id: &OutboxEntryId,
        now_ms: i64,
    ) -> impl std::future::Future<Output = Result<bool, StoreError>> + Send {
        let pool = self.pool.clone();
        let id = entry_id.as_bytes().to_vec();
        async move {
            let r = sqlx::query(COMPLETE)
                .bind(id)
                .bind(now_ms)
                .execute(&pool)
                .await
                .map_err(|e| classify_sqlx(&e))?;
            completed_from_rows(r.rows_affected())
        }
    }
    fn revoke_own_session_with_notice(
        &self,
        revocation: Recorded<OwnSessionRevocation>,
    ) -> impl std::future::Future<Output = Result<OwnSessionRevoked, StoreError>> + Send {
        self.revoke_own_session_with(revocation, Default::default())
    }

    fn revoke_session_with_notice(
        &self,
        revocation: Recorded<SessionRevocation>,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        self.revoke_session_with(revocation, Default::default())
    }

    fn revoke_principal_with_notice(
        &self,
        revocation: Recorded<PrincipalRevocation>,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        self.revoke_principal_with(revocation, Default::default())
    }

    fn revoke_principal_sessions_with_notice(
        &self,
        revocation: Recorded<PrincipalSessionsRevocation>,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        self.revoke_principal_sessions_with(revocation, Default::default())
    }

    fn revoke_credential_with_notice(
        &self,
        revocation: Recorded<CredentialRevocation>,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        self.revoke_credential_with(revocation, Default::default())
    }

    fn revoke_agent_registration_with_notice(
        &self,
        revocation: Recorded<AgentRegistrationRevocation>,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        self.revoke_agent_registration_with(revocation, Default::default())
    }
}

/// 文 1: 失効の確定（0 行は拒否。1 行を超えたら `Unknown`）。文 2・3: 記録と outbox。commit・rollback は呼び出し側。
async fn revoke_session_statements(
    tx: &mut Tx,
    hash: &[u8],
    at_ms: i64,
    kinds: &[&'static str],
    stop: Stop,
) -> Result<(), StoreError> {
    let rows: Vec<i64> = sqlx::query_scalar(REVOKE_SESSION)
        .bind(hash)
        .bind(at_ms)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| classify_revoke_sqlx(&e))?;
    match rows.len() {
        0 => return Err(rejected()),
        1 => {}
        _ => return Err(StoreError::Unknown),
    }
    finish_session_revocation(tx, rows, at_ms, kinds, stop).await
}

/// 操作中の行と対象の行を `row_id` の順にロックしてから判定し、対象を失効させる。ロックの後の最新の値で判定するので、
/// 先に commit した失効・値の入れ替えの後の操作中の行は条件を満たさない。commit は呼び出し側。
async fn revoke_own_session_statements(
    tx: &mut Tx,
    change: &OwnSessionRevocation,
    kinds: &[&'static str],
    stop: Stop,
) -> Result<OwnSessionRevoked, StoreError> {
    let at_ms = change.at_ms();
    // (行, 操作中か, 対象か, 未失効か, 絶対期限内か, 通常のスコープか, 無操作の期限内か)
    let rows: Vec<(i64, bool, bool, bool, bool, bool, bool)> = sqlx::query_as(LOCK_OWN_SESSIONS)
        .bind(change.principal().as_bytes().to_vec())
        .bind(change.handle().as_str().to_owned())
        .bind(session::session_id_sha256(change.current()))
        .bind(at_ms)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| classify_revoke_sqlx(&e))?;
    let current_holds = rows.iter().any(|r| r.1 && r.3 && r.4 && r.5 && r.6);
    let Some(&(row_id, is_current, ..)) = rows.iter().find(|r| r.2 && r.3) else {
        return Err(rejected());
    };
    if !current_holds {
        return Err(rejected());
    }
    let r = sqlx::query(REVOKE_SESSION_ROW)
        .bind(row_id)
        .bind(at_ms)
        .execute(&mut **tx)
        .await
        .map_err(|e| classify_revoke_sqlx(&e))?;
    expect_rows(r.rows_affected(), 1)?;
    inject(stop, Point::AfterSessions)?;
    finish_session_revocation(tx, vec![row_id], at_ms, kinds, stop).await?;
    Ok(if is_current {
        OwnSessionRevoked::Current
    } else {
        OwnSessionRevoked::Other
    })
}

/// 失効した 1 行の系列の失効・記録・通知。`rows` は失効した行の `row_id` でちょうど 1 件。commit は呼び出し側。
async fn finish_session_revocation(
    tx: &mut Tx,
    rows: Vec<i64>,
    at_ms: i64,
    kinds: &[&'static str],
    stop: Stop,
) -> Result<(), StoreError> {
    // 失効したセッションの系列も同じトランザクションで失効させる（ロックの順: セッション → 系列）。
    let row_id = *rows.first().ok_or(StoreError::Unknown)?;
    let lineages = revoke_session_lineages(tx, row_id, at_ms, stop).await?;
    let revoked = Revoked {
        sessions: rows,
        agents: Vec::new(),
        lineages,
    };
    record_and_notify(tx, "session", kinds, at_ms, &revoked, stop).await
}

/// 入れ替えのトランザクションの中で、提示値の旧い行を失効させる（SESS-10・AUDB-62）。
///
/// - 前提: commit・rollback は呼び出し側。`hash` はセッション ID の SHA-256、`at_ms` は新しい行の作成時刻
/// - 戻り値: 一致する生きた行が無ければ何も書かず `Ok`（拒否しない。THRT-25）
/// - エラー: 2 行以上は `Unknown`
pub(crate) async fn revoke_presented_in(
    tx: &mut Tx,
    hash: &[u8],
    at_ms: i64,
    rotation_stop: RotationStop,
) -> Result<(), StoreError> {
    let stop = stop_of_rotation(rotation_stop);
    let rows: Vec<i64> = sqlx::query_scalar(REVOKE_PRESENTED_SESSION)
        .bind(hash)
        .bind(at_ms)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| classify_revoke_sqlx(&e))?;
    match rows.len() {
        0 => {
            // 一致なしでも注入の位置では止める。
            inject(stop, Point::AfterRevoke)?;
            inject(stop, Point::AfterNotice)
        }
        1 => {
            let kinds = ["revocation"];
            finish_session_revocation(tx, rows, at_ms, &kinds, stop).await
        }
        _ => Err(StoreError::Unknown),
    }
}

#[cfg(feature = "fault-injection")]
fn stop_of_rotation(at: RotationStop) -> Stop {
    use crate::SessionRotationFault as F;
    match at? {
        F::AfterRevoke => Some(RevocationFault::AfterRevoke),
        F::AfterNotice => Some(RevocationFault::AfterNotice),
        F::AfterSave => None,
    }
}

#[cfg(not(feature = "fault-injection"))]
fn stop_of_rotation(_: RotationStop) -> Stop {
    Stop
}

async fn revoke_principal_statements(
    tx: &mut Tx,
    principal: &[u8],
    at_ms: i64,
    kinds: &[&'static str],
    stop: Stop,
) -> Result<(), StoreError> {
    let sessions: Vec<i64> = sqlx::query_scalar(REVOKE_PRINCIPAL_SESSIONS)
        .bind(principal)
        .bind(at_ms)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| classify_revoke_sqlx(&e))?;
    inject(stop, Point::AfterSessions)?;
    let agents: Vec<(Vec<u8>, Vec<u8>)> = sqlx::query_as(REVOKE_PRINCIPAL_AGENTS)
        .bind(principal)
        .bind(at_ms)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| classify_revoke_sqlx(&e))?;
    inject(stop, Point::AfterAgents)?;
    // 系列は本人のセッションと登録の失効の後に、同じトランザクションで失効させる（ロックの順: セッション → 登録 → 系列）。
    let lineages = revoke_principal_lineages(tx, principal, at_ms, stop).await?;
    if sessions.is_empty() && agents.is_empty() && lineages.is_empty() {
        // 対象が 0 件のときだけ、未知の本人かを同じトランザクションで読む（何も書いていない）。
        let known: bool = sqlx::query_scalar(PRINCIPAL_KNOWN)
            .bind(principal)
            .fetch_one(&mut **tx)
            .await
            .map_err(|e| classify_revoke_sqlx(&e))?;
        if !known {
            return Err(rejected());
        }
    }
    let revoked = Revoked {
        sessions,
        agents,
        lineages,
    };
    record_and_notify(tx, "principal", kinds, at_ms, &revoked, stop).await
}

/// 本人の全セッション・登録・系列の失効と通知の記録を、呼び出し側のトランザクションの中で行う。自分では commit しない（TASK-621）。
pub(crate) async fn revoke_principal_in(
    tx: &mut Tx,
    principal: &[u8],
    at_ms: i64,
    kinds: &[&'static str],
) -> Result<(), StoreError> {
    revoke_principal_statements(tx, principal, at_ms, kinds, Default::default()).await
}

struct PrincipalSessionsArgs<'a> {
    principal: &'a [u8],
    keep: Option<&'a [u8]>,
    at_ms: i64,
    kinds: &'a [&'static str],
    stop: Stop,
}

/// 本人の未失効のセッションの行をロックし、`acting` の行が有効の条件を全部満たすことを確かめる。
///
/// 行は `row_id` の順にロックする。並行の削除が先に `acting` の行を失効させたら、行が出てこず拒否になる（`AUDB-2`）。
async fn require_acting_locked(
    tx: &mut Tx,
    principal: &[u8],
    acting: &[u8],
    at_ms: i64,
) -> Result<(), StoreError> {
    // (操作中の行か, 無操作の期限内か, 絶対期限内か, 通常のスコープか)
    let rows: Vec<(bool, bool, bool, bool)> = sqlx::query_as(LOCK_PRINCIPAL_SESSIONS)
        .bind(principal)
        .bind(acting)
        .bind(at_ms)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| classify_revoke_sqlx(&e))?;
    let valid = rows
        .iter()
        .any(|&(acting, idle, live, standard)| acting && idle && live && standard);
    if valid { Ok(()) } else { Err(rejected()) }
}

/// `keep` は本人で絞った後に除く（他の本人のセッションを残す手段にしない）。対象 0 件でも既知の本人なら成功。
async fn revoke_principal_sessions_statements(
    tx: &mut Tx,
    a: &PrincipalSessionsArgs<'_>,
) -> Result<(), StoreError> {
    if a.keep.is_some() {
        // (残す行か, 無操作の期限内か, 絶対期限内か, 通常のスコープか)
        let rows: Vec<(bool, bool, bool, bool)> = sqlx::query_as(LOCK_PRINCIPAL_SESSIONS)
            .bind(a.principal)
            .bind(a.keep)
            .bind(a.at_ms)
            .fetch_all(&mut **tx)
            .await
            .map_err(|e| classify_revoke_sqlx(&e))?;
        if rows
            .iter()
            .any(|&(keep, idle, live, standard)| keep && !(idle && live && standard))
        {
            return Err(rejected());
        }
    }
    let sessions: Vec<i64> = sqlx::query_scalar(REVOKE_OTHER_SESSIONS)
        .bind(a.principal)
        .bind(a.at_ms)
        .bind(a.keep)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| classify_revoke_sqlx(&e))?;
    inject(a.stop, Point::AfterSessions)?;
    let lineages = revoke_other_session_lineages(tx, a.principal, a.keep, a.at_ms, a.stop).await?;
    if sessions.is_empty() && lineages.is_empty() {
        let known: bool = sqlx::query_scalar(PRINCIPAL_KNOWN)
            .bind(a.principal)
            .fetch_one(&mut **tx)
            .await
            .map_err(|e| classify_revoke_sqlx(&e))?;
        if !known {
            return Err(rejected());
        }
    }
    let revoked = Revoked {
        sessions,
        agents: Vec::new(),
        lineages,
    };
    record_and_notify(tx, "principal_sessions", a.kinds, a.at_ms, &revoked, a.stop).await
}

struct CredentialArgs<'a> {
    principal: &'a [u8],
    credential: &'a [u8],
    /// 操作中のセッションのハッシュ（書き込みの条件）。
    acting: &'a [u8],
    keep: Option<&'a [u8]>,
    at_ms: i64,
    kinds: &'a [&'static str],
    stop: Stop,
    /// 台帳に先に書いた記録。あれば番号の記録と前進を同じトランザクションで行う。
    ledger_record: Option<&'a LedgerRecord>,
}

async fn revoke_credential_statements(
    tx: &mut Tx,
    a: &CredentialArgs<'_>,
) -> Result<(), StoreError> {
    if let Some(record) = a.ledger_record {
        begin_ledger_backed(tx).await?;
        // 同じ書き手で記録済み（`false`）でも続ける（再適用は印だけで、セッションを失効させない）。
        // 台帳の ID が違う・未登録・記録済みの書き手が違えば、何も書かずに誤りを返す。
        check_record_ledgers(tx, [record]).await?;
        mark_applied(tx, record).await?;
    } else {
        refuse_unrecorded(tx).await?;
    }
    // 未知・他人のもの・失効済みは同じ拒否（THRT-25）。
    let marked: Vec<Vec<u8>> = sqlx::query_scalar(REVOKE_CREDENTIAL)
        .bind(a.credential)
        .bind(a.principal)
        .bind(a.at_ms)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| classify_revoke_sqlx(&e))?;
    match marked.len() {
        // 台帳に書いた削除は、本人のものが失効済みでも残りの失効を続ける。
        0 if a.ledger_record.is_some() => {
            let owned: bool = sqlx::query_scalar(CREDENTIAL_OWNED)
                .bind(a.credential)
                .bind(a.principal)
                .fetch_one(&mut **tx)
                .await
                .map_err(|e| classify_revoke_sqlx(&e))?;
            if !owned {
                return Err(rejected());
            }
        }
        0 => return Err(rejected()),
        1 => {}
        _ => return Err(StoreError::Unknown),
    }
    require_acting_locked(tx, a.principal, a.acting, a.at_ms).await?;
    inject(a.stop, Point::AfterCredentialMark)?;
    let sessions: Vec<i64> = sqlx::query_scalar(REVOKE_OTHER_SESSIONS)
        .bind(a.principal)
        .bind(a.at_ms)
        .bind(a.keep)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| classify_revoke_sqlx(&e))?;
    inject(a.stop, Point::AfterSessions)?;
    // 失効させたセッションの系列も同じトランザクションで失効させる（`keep_session` の系列は変えない）。
    let lineages = revoke_other_session_lineages(tx, a.principal, a.keep, a.at_ms, a.stop).await?;
    let revoked = Revoked {
        sessions,
        agents: Vec::new(),
        lineages,
    };
    write_records_and_notices(tx, "credential", a.kinds, a.at_ms, &revoked, a.stop).await?;
    if a.ledger_record.is_some() {
        advance_applied(tx).await?;
    }
    inject(a.stop, Point::BeforeCommit)
}

async fn revoke_agent_statements(
    tx: &mut Tx,
    id: &[u8],
    at_ms: i64,
    kinds: &[&'static str],
    stop: Stop,
) -> Result<(), StoreError> {
    let clients: Vec<Vec<u8>> = sqlx::query_scalar(REVOKE_AGENT)
        .bind(id)
        .bind(at_ms)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| classify_revoke_sqlx(&e))?;
    let client = match clients.len() {
        0 => return Err(rejected()),
        1 => clients.into_iter().next().ok_or(StoreError::Unknown)?,
        _ => return Err(StoreError::Unknown),
    };
    let lineages = revoke_agent_lineages(tx, id, at_ms, stop).await?;
    let revoked = Revoked {
        sessions: Vec::new(),
        agents: vec![(id.to_vec(), client)],
        lineages,
    };
    record_and_notify(tx, "agent_registration", kinds, at_ms, &revoked, stop).await
}

/// 再利用の注入点を失効の口の注入点へ写す。系列の段の 3 点は呼び出し側が先に使うので `None`。
#[cfg(feature = "fault-injection")]
fn stop_of_reuse(at: Option<crate::ReuseFault>) -> Stop {
    use crate::ReuseFault as R;
    match at? {
        R::AfterRegistrationRevoke => Some(RevocationFault::AfterAgents),
        R::AfterSiblingLineages => Some(RevocationFault::AfterLineages),
        R::AfterSiblingRecords => Some(RevocationFault::AfterRevoke),
        R::AfterChangeRecord => Some(RevocationFault::AfterRecord),
        R::AfterRegistrationNotice => Some(RevocationFault::AfterNotice),
        R::BeforeCommit => Some(RevocationFault::BeforeCommit),
        R::AfterRevokeLineage | R::AfterRevocationRecords | R::AfterNotice => None,
    }
}

/// 再利用で失効した系列の持ち主が未失効の登録なら、同じトランザクションで登録・他の系列・記録・通知を書く（AUDB-55）。
/// 持ち主が登録でない系列・失効済みの登録では何も書かない。commit・rollback は呼び出し側。
/// - 前提: 呼び出し側が系列の失効を済ませている。登録の行のロックは系列より先に呼び出し側が取っている（AUDB-55）
/// - エラー: 記録の種別に `revocation` が無いのに登録を失効させる場合は `Unknown`（HOST-11・HOST-12）
pub(crate) async fn revoke_registration_of_lineage(
    tx: &mut Tx,
    lineage: i64,
    at_ms: i64,
    kinds: &[&'static str],
    #[cfg(feature = "fault-injection")] reuse_stop: Option<crate::ReuseFault>,
) -> Result<(), StoreError> {
    let rows: Vec<(Vec<u8>, Vec<u8>)> = sqlx::query_as(REVOKE_AGENT_OF_LINEAGE)
        .bind(lineage)
        .bind(at_ms)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| classify_revoke_sqlx(&e))?;
    let (id, client) = match rows.len() {
        0 => return Ok(()),
        1 => rows.into_iter().next().ok_or(StoreError::Unknown)?,
        _ => return Err(StoreError::Unknown),
    };
    if !kinds.contains(&"revocation") {
        return Err(StoreError::Unknown);
    }
    #[cfg(feature = "fault-injection")]
    let stop = stop_of_reuse(reuse_stop);
    #[cfg(not(feature = "fault-injection"))]
    let stop = Stop::default();
    inject(stop, Point::AfterAgents)?;
    let lineages = revoke_agent_lineages(tx, &id, at_ms, stop).await?;
    let revoked = Revoked {
        sessions: Vec::new(),
        agents: vec![(id, client)],
        lineages,
    };
    record_and_notify(
        tx,
        "agent_registration",
        &["revocation"],
        at_ms,
        &revoked,
        stop,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn revocation_records_require_revocation() {
        use ChangeKind::{Issuance, Link, Revocation};
        let names = |kind, extra: Option<ChangeKind>| {
            let r = Recorded::new((), kind);
            let r = match extra {
                Some(k) => r.with_kind(k),
                None => r,
            };
            revocation_kinds_of(&r.into_parts().1)
        };
        assert_eq!(names(Revocation, None), Some(vec!["revocation"]));
        assert_eq!(
            names(Link, Some(Revocation)),
            Some(vec!["link", "revocation"])
        );
        assert_eq!(names(Issuance, None), None);
        assert_eq!(names(Issuance, Some(Link)), None);
        assert_eq!(revocation_kinds_of(&[]), None);
    }

    #[test]
    fn operator_locks_check_the_idle_timeout() {
        let idle = |at: &str| {
            format!(
                "CASE WHEN s.last_active_at_ms <= 9223372036854775807 - s.idle_timeout_ms \
                THEN {at} < s.last_active_at_ms + s.idle_timeout_ms ELSE false END"
            )
        };
        assert!(LOCK_OWN_SESSIONS.contains(&idle("$4")));
        assert!(LOCK_PRINCIPAL_SESSIONS.contains(&idle("$3")));
        assert!(LOCK_PRINCIPAL_SESSIONS.contains("$3 < s.expires_at_ms"));
        assert!(LOCK_PRINCIPAL_SESSIONS.contains("COALESCE(s.scope = 'standard', false)"));
        for part in ["p.principal_id = $1", "s.revoked_at_ms IS NULL"] {
            assert!(LOCK_PRINCIPAL_SESSIONS.contains(part), "{part}");
        }
        for q in [LOCK_OWN_SESSIONS, LOCK_PRINCIPAL_SESSIONS] {
            assert!(q.ends_with("ORDER BY s.row_id FOR UPDATE OF s"));
        }
    }

    #[test]
    fn presented_revocation_requires_unrevoked_and_unexpired() {
        let q = REVOKE_PRESENTED_SESSION.to_ascii_lowercase();
        assert!(q.starts_with("update auth_sessions set revoked_at_ms = $2 "));
        assert!(q.contains("revoked_at_ms is null"));
        assert!(q.contains("$2 < expires_at_ms"));
        for w in ["select", "now()", "current_timestamp", ";"] {
            assert!(!q.contains(w), "{w}");
        }
    }

    #[test]
    fn agent_of_lineage_statement_binds_and_uses_no_db_clock() {
        let q = REVOKE_AGENT_OF_LINEAGE;
        assert!(!q.to_lowercase().contains("now()"));
        assert!(q.contains("a.revoked_at_ms IS NULL") && q.contains("o.lineage_id = $1"));
        assert!(q.contains("$2") && q.contains("RETURNING"));
    }

    #[test]
    fn duplicate_on_own_constraints_is_already_registered() {
        for c in ["outbox_notices_entry_id_key", "outbox_notices_jti_key"] {
            assert_eq!(
                classify(Some("23505"), Some(c)),
                StoreError::Rejected(Rejection::AlreadyRegistered)
            );
        }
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

    #[test]
    fn completion_rows_map() {
        assert_eq!(completed_from_rows(0), Ok(false));
        assert_eq!(completed_from_rows(1), Ok(true));
        assert_eq!(completed_from_rows(2), Err(StoreError::Unknown));
    }

    #[test]
    fn leased_wrap_rejects_empty_and_mismatch() {
        assert!(wrap_leased(vec![1], vec![2], Some(5), 5).is_ok());
        assert_eq!(
            wrap_leased(vec![], vec![2], Some(5), 5).err(),
            Some(StoreError::Unknown)
        );
        assert_eq!(
            wrap_leased(vec![1], vec![], Some(5), 5).err(),
            Some(StoreError::Unknown)
        );
        assert_eq!(
            wrap_leased(vec![1], vec![2], Some(6), 5).err(),
            Some(StoreError::Unknown)
        );
        assert_eq!(
            wrap_leased(vec![1], vec![2], None, 5).err(),
            Some(StoreError::Unknown)
        );
    }

    #[test]
    fn revoke_classification_never_reports_registration() {
        assert_eq!(classify_revoke(Some("23505")), StoreError::Unknown);
        assert_eq!(classify_revoke(Some("40001")), StoreError::Retryable);
        assert_eq!(classify_revoke(Some("40P01")), StoreError::Retryable);
        assert_eq!(classify_revoke(Some("XX000")), StoreError::Unknown);
        assert_eq!(classify_revoke(None), StoreError::Unknown);
    }

    #[test]
    fn expected_rows_must_match() {
        assert_eq!(expect_rows(2, 2), Ok(()));
        assert_eq!(expect_rows(1, 2), Err(StoreError::Unknown));
        assert_eq!(expect_rows(3, 2), Err(StoreError::Unknown));
        assert_eq!(rejected(), StoreError::Rejected(Rejection::AlreadyConsumed));
    }

    #[test]
    fn record_kinds_match_check_constraint() {
        use fandhe_auth_core::db_contract::ChangeKind;
        let all = [
            ChangeKind::Issuance,
            ChangeKind::Revocation,
            ChangeKind::Link,
            ChangeKind::Unlink,
            ChangeKind::PrincipalCreation,
            ChangeKind::FirstPasskeyGrantIssuance,
            ChangeKind::FirstPasskeyGrantConsumption,
            ChangeKind::Reauthentication,
        ];
        for k in all {
            let n = session::kind_name(k).expect("known kind");
            assert!(SCHEMA_CHANGE_RECORDS.contains(&format!("'{n}'")), "{n}");
        }
    }

    #[test]
    fn generated_ids_are_16_bytes_and_differ() {
        let a = new_id().expect("id");
        let b = new_id().expect("id");
        assert_eq!(a.len(), 16);
        assert_ne!(a, b);
    }
}
