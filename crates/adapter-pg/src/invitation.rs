//! `InvitationStore` の PostgreSQL 実装（AUDB-14）。試験専用で、本番の DB 実装ではない。
//!
//! 招待の消費・本人の作成・最初の credential の登録・連絡先・role・冪等の記録・記録を 1 トランザクションで書く（AUDB-53）。
//! 発行は操作中のセッションの条件・招待の行・記録を 1 文で書く（SESS-38）。発行者の状態の行の用意と同じトランザクションで、拒否では残さない（HOST-11）。
//! 発行と消費は発行した本人、取り消しは操作した本人が、停止・削除されていない管理者かを行をロックして確かめる（LIFE-10）。
//! 停止・削除・降格の書き込みは、トリガーで同じトランザクション内に発行者の未消費の招待と再招待を使えなくする。
//! 再招待の発行の手順は `reinvitation.rs`。招待の値は鍵なしの SHA-256 だけで保存する（SECR-4）。参照実装の合格は組込み先の合格に数えず、
//! AUDB-14 の確定の範囲を広げない（ACPT-7）。失敗の注入・同時消費の契約テストは `tests/invitation_contract_pg.rs`、変異 M6-1 は同ファイルと db-tests の `tests/mutation/invitation_m6_1.rs`（TASK-592 4/4）。

use std::fmt;

use fandhe_auth_core::db_contract::{
    ChangeKind, Contact, InvitationHandle, InvitationIssuance, InvitationListLimit,
    InvitationListPosition, InvitationRedemption, InvitationRevocation, InvitationStore,
    OpenInvitation, OpenInvitationList, PresentedInvitation, PresentedReinvitation, PrincipalId,
    PrincipalRole, Recorded, RegistrationAttempt, RegistrationReplay, ReinvitationIssuance,
    ReinvitationRedemption, Rejection, SecretString, StoreError,
};
use fandhe_auth_core::invitation::{InviteRecord, InviteRecordView, InviteUseState};
use sqlx::PgPool;

use crate::credential;
use crate::ledger_application;
use crate::principal::{self, CONTACT_PK, CONTACT_UNIQUE, ROLE_PK};
use crate::reinvitation;

const PRINCIPAL_CONSTRAINT: &str = "principals_principal_id_key";
const ATTEMPT_CONSTRAINT: &str = "registration_attempts_state_id_key";
const INVITATION_CONSTRAINT: &str = "invitations_secret_sha256_key";
const HANDLE_CONSTRAINT: &str = "invitations_handle_key";
const REINVITATION_CONSTRAINT: &str = "reinvitations_secret_sha256_key";

/// 試験の準備専用の招待に結び付ける発行者。
const SEED_ISSUER: &[u8] = b"seed-invitation-issuer";

/// 再招待。本人は行に結び付き、呼び出し側は選べない（LIFE-5）。平文・可逆な形の列は持たない（SECR-4）。
/// `revoked` は、新しい発行と、発行した本人の失格で立つ。発行者の無い行は消費できない（LIFE-40）。
pub(crate) const REINVITATIONS_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS reinvitations (\
    secret_sha256 bytea NOT NULL CHECK (octet_length(secret_sha256) = 32), \
    principal_id bytea NOT NULL CHECK (octet_length(principal_id) > 0), \
    expires_at_ms bigint NOT NULL, \
    consumed boolean NOT NULL DEFAULT FALSE, \
    revoked boolean NOT NULL DEFAULT FALSE, \
    issuer_principal_id bytea NULL \
    CONSTRAINT reinvitations_issuer_nonempty CHECK (octet_length(issuer_principal_id) > 0), \
    CONSTRAINT reinvitations_secret_sha256_key PRIMARY KEY (secret_sha256))";

/// 登録の冪等の記録（LIFE-11）。キーは `state`。招待・結び付けはハッシュだけで持つ（SECR-4）。
pub(crate) const ATTEMPTS_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS registration_attempts (\
    state_id bytea NOT NULL CHECK (octet_length(state_id) > 0), \
    invitation_sha256 bytea NOT NULL CHECK (octet_length(invitation_sha256) = 32), \
    principal_id bytea NOT NULL CHECK (octet_length(principal_id) > 0), \
    credential_id bytea NOT NULL CHECK (octet_length(credential_id) > 0), \
    binding_sha256 bytea NOT NULL CHECK (octet_length(binding_sha256) = 32), \
    at_ms bigint NOT NULL, \
    CONSTRAINT registration_attempts_state_id_key PRIMARY KEY (state_id))";

const SEED_REINVITATION: &str = "INSERT INTO reinvitations \
    (secret_sha256, principal_id, expires_at_ms, issuer_principal_id) VALUES ($1, $2, $3, $4)";

/// 条件付きの 1 文の消費。結び付いた本人が居て発行者のある行だけ。本人の行は作らない（LIFE-5・AUDB-15）。
const CONSUME_REINVITATION: &str = "UPDATE reinvitations r SET consumed = TRUE \
    WHERE r.secret_sha256 = $1 AND NOT r.consumed AND NOT r.revoked AND $2 < r.expires_at_ms \
    AND r.issuer_principal_id IS NOT NULL \
    AND EXISTS (SELECT 1 FROM principals p WHERE p.principal_id = r.principal_id) \
    RETURNING r.principal_id, r.issuer_principal_id";

/// 0 行だったときの分類専用の読み取り。同じトランザクションで行い、何も書かない。
const CLASSIFY_REINVITATION: &str = "SELECT r.consumed, r.revoked, r.expires_at_ms, \
    EXISTS (SELECT 1 FROM principals p WHERE p.principal_id = r.principal_id) \
    FROM reinvitations r WHERE r.secret_sha256 = $1";

/// 状態の書き込みと記録を 1 文で書く。本人が居なければ 0 行（本人を作らない）。
const RECORD_ATTEMPT: &str = "WITH ins AS (\
    INSERT INTO registration_attempts \
    (state_id, invitation_sha256, principal_id, credential_id, binding_sha256, at_ms) \
    SELECT $1, $2, $3, $4, $5, $6 \
    WHERE EXISTS (SELECT 1 FROM principals WHERE principal_id = $3) RETURNING principal_id) \
    INSERT INTO change_records (principal_id, kind) \
    SELECT ins.principal_id, k FROM ins CROSS JOIN unnest($7::text[]) AS k";

/// 4 つ全てが一致したときだけ行を返す読み取り 1 文。
const MATCH_ATTEMPT: &str = "SELECT principal_id FROM registration_attempts \
    WHERE state_id = $1 AND invitation_sha256 = $2 AND credential_id = $3 AND binding_sha256 = $4";

/// 招待。招待の値は鍵なしのハッシュだけで持ち、平文・可逆な形の列は持たない（SECR-4）。
/// `contact` は秘密値ではなく個人情報で、消費まで平文のまま持つ（LIFE-18。`principal_contacts` と同じ扱い）。
/// `contact` の形の CHECK は `principal_contacts` と同じ式。
/// 試験専用の参照実装の形で、組込み先の保存の形を決めない。時刻は UTC ミリ秒の整数だけ（AUDB-16）。
pub(crate) const INVITATIONS_SCHEMA: &str = concat!(
    "CREATE TABLE IF NOT EXISTS invitations (\
    secret_sha256 bytea NOT NULL CHECK (octet_length(secret_sha256) = 32), \
    expires_at_ms bigint NOT NULL, \
    consumed boolean NOT NULL DEFAULT FALSE, \
    role text NOT NULL DEFAULT 'member' \
    CONSTRAINT invitations_role_value CHECK (role IN ('member', 'administrator')), \
    contact text COLLATE \"C\" NULL \
    CONSTRAINT invitations_contact_form CHECK (contact IS NULL OR ",
    principal::contact_form!(),
    "), \
    issuer_principal_id bytea NULL \
    CONSTRAINT invitations_issuer_nonempty CHECK (octet_length(issuer_principal_id) > 0), \
    handle text COLLATE \"C\" NULL \
    CONSTRAINT invitations_handle_form CHECK (handle ~ '^[A-Za-z0-9_-]{21}[AQgw]$'), \
    revoked boolean NOT NULL DEFAULT FALSE, \
    CONSTRAINT invitations_handle_key UNIQUE (handle), \
    CONSTRAINT invitations_secret_sha256_key PRIMARY KEY (secret_sha256))"
);

pub(crate) const PRINCIPALS_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS principals (\
    principal_id bytea NOT NULL CHECK (octet_length(principal_id) > 0), \
    CONSTRAINT principals_principal_id_key PRIMARY KEY (principal_id))";

/// 記録の観測用の表。文字列・JSON・秘密値の欄を持たない（HOST-10・SECR-23）。
pub(crate) const CHANGE_RECORDS_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS change_records (\
    principal_id bytea NOT NULL CHECK (octet_length(principal_id) > 0), \
    kind text NOT NULL CHECK (kind IN ('issuance', 'revocation', 'link', 'unlink', \
    'principal_creation', 'first_passkey_grant_issuance', 'first_passkey_grant_consumption', \
    'administrator_invitation_issuance', 'suspension', 'resumption', \
    'administrator_reinvitation_issuance', 'deletion')))";

/// 条件・連絡先の重複・招待の挿入・記録を 1 文で書く。先に読まない（AUDB-2）。`FOR SHARE` で並行する失効・値の入れ替えと直列化し、
/// 待った後の最新の行で条件を見直す。返すのは（条件の成否, 連絡先の重複, 書いた記録の件数）の 1 行。
/// 重複の読みは文の開始の時点で、並行して確定した登録は消費の一意の制約が拒否する（LIFE-18）。
const ISSUE: &str = "WITH acting AS (\
    SELECT s.row_id FROM auth_sessions s \
    JOIN session_principals p ON p.session_row_id = s.row_id \
    JOIN principal_roles r ON r.principal_id = p.principal_id \
    JOIN public.principal_ledger_states t ON sha256(t.principal_id) = sha256(p.principal_id) \
    AND t.principal_id = p.principal_id \
    WHERE s.session_id_sha256 = $1 AND p.principal_id = $2 AND s.revoked_at_ms IS NULL \
    AND $3 < s.expires_at_ms AND s.scope = 'standard' AND r.role = 'administrator' \
    AND CASE WHEN s.last_active_at_ms <= 9223372036854775807 - s.idle_timeout_ms \
    THEN $3 < s.last_active_at_ms + s.idle_timeout_ms ELSE false END \
    AND (t.state IS NULL OR t.state = 'active') FOR SHARE OF s, r, t), \
    taken AS (SELECT 1 FROM principal_contacts WHERE contact_key = $8), \
    ins AS (INSERT INTO invitations \
    (secret_sha256, expires_at_ms, contact, role, issuer_principal_id, handle) \
    SELECT $4, $5, $6, $9, $2, $10 FROM acting WHERE NOT EXISTS (SELECT 1 FROM taken) RETURNING 1), \
    rec AS (INSERT INTO change_records (principal_id, kind) \
    SELECT $2, k FROM ins CROSS JOIN unnest($7::text[]) AS k RETURNING 1) \
    SELECT EXISTS (SELECT 1 FROM acting), EXISTS (SELECT 1 FROM taken), \
    (SELECT count(*) FROM rec)";

/// 取り消し。条件（操作した本人の役割と状態を含む）・更新・記録を 1 文で書く。
/// 消費と同じ行を取り合うので、片方だけが成功する（AUDB-15）。`FOR SHARE` で失効・降格・停止と直列化する。
const REVOKE: &str = "WITH acting AS (\
    SELECT s.row_id FROM auth_sessions s \
    JOIN session_principals p ON p.session_row_id = s.row_id \
    JOIN principal_roles r ON r.principal_id = p.principal_id \
    JOIN public.principal_ledger_states t ON sha256(t.principal_id) = sha256(p.principal_id) \
    AND t.principal_id = p.principal_id \
    WHERE s.session_id_sha256 = $1 AND p.principal_id = $2 AND s.revoked_at_ms IS NULL \
    AND $3 < s.expires_at_ms AND s.scope = 'standard' AND r.role = 'administrator' \
    AND CASE WHEN s.last_active_at_ms <= 9223372036854775807 - s.idle_timeout_ms \
    THEN $3 < s.last_active_at_ms + s.idle_timeout_ms ELSE false END \
    AND (t.state IS NULL OR t.state = 'active') FOR SHARE OF s, r, t), \
    upd AS (UPDATE invitations SET revoked = TRUE FROM acting \
    WHERE handle = $4 AND NOT consumed AND NOT invitations.revoked RETURNING 1) \
    INSERT INTO change_records (principal_id, kind) SELECT $2, 'revocation' FROM upd";

/// 未消費・未取り消し・期限内の招待。
const LIST_OPEN: &str = "SELECT handle, contact, role, expires_at_ms FROM invitations \
    WHERE NOT consumed AND NOT revoked AND $1 < expires_at_ms \
    AND handle IS NOT NULL AND contact IS NOT NULL \
    AND handle > coalesce($2::text, '') ORDER BY handle LIMIT $3";

const SEED: &str = "INSERT INTO invitations (secret_sha256, expires_at_ms, issuer_principal_id) \
    VALUES ($1, $2, $3)";
const SEED_WITH_CONTACT: &str = "INSERT INTO invitations \
    (secret_sha256, expires_at_ms, contact, issuer_principal_id) VALUES ($1, $2, $3, $4)";
const SEED_WITHOUT_ISSUER: &str =
    "INSERT INTO invitations (secret_sha256, expires_at_ms, contact) VALUES ($1, $2, $3)";
const SEED_ISSUER_PRINCIPAL: &str =
    "INSERT INTO principals (principal_id) VALUES ($1) ON CONFLICT (principal_id) DO NOTHING";
const SEED_ISSUER_ROLE: &str = "INSERT INTO principal_roles (principal_id, role, at_ms) \
    VALUES ($1, 'administrator', 0) \
    ON CONFLICT (principal_id) DO UPDATE SET role = 'administrator'";

/// 発行者の状態の行が無ければ、状態なし（有効）の行を置く。無い行はロックできないため。
const ENSURE_ISSUER_STATE: &str = "INSERT INTO public.principal_ledger_states (principal_id) \
    VALUES ($1) ON CONFLICT ((sha256(principal_id))) DO NOTHING";
/// 消費の確定まで、発行者の停止・削除を待たせる。
const LOCK_ISSUER_STATE: &str = "SELECT state FROM public.principal_ledger_states \
    WHERE sha256(principal_id) = sha256($1) AND principal_id = $1 FOR SHARE";
/// 消費の確定まで、発行者の降格を待たせる。
const LOCK_ISSUER_ROLE: &str = "SELECT role FROM principal_roles WHERE principal_id = $1 FOR SHARE";
/// 招待・再招待の行より先に発行者の行を押さえるための読み取り。発行者の欄は書き換えない。
const READ_ISSUER: &str = "SELECT issuer_principal_id FROM invitations \
    WHERE secret_sha256 = $1 AND issuer_principal_id IS NOT NULL";

const READ_REINVITATION_ISSUER: &str = "SELECT issuer_principal_id FROM reinvitations \
    WHERE secret_sha256 = $1 AND issuer_principal_id IS NOT NULL";

/// 停止・削除・降格・役割の行の削除で、発行者の未消費の招待と再招待を同じトランザクションで使えなくする。
/// 元へ戻しても戻さない。
/// BEFORE INSERT は、番号の古い停止のように状態の行を更新しない適用も拾う。状態の行 → 招待 → 再招待の順は消費と揃える。
/// 失格の書き込みは READ COMMITTED が前提（ロックを待った後の UPDATE が、並行して確定した行を見る）。
/// ほかの分離レベルでの失格の書き込みは、関数が誤りにして確定させない。
pub(crate) const ISSUER_LOSS_SCHEMA: &str = "\
    CREATE OR REPLACE FUNCTION revoke_invitations_of_stopped_issuer() RETURNS trigger \
    LANGUAGE plpgsql AS $$ BEGIN \
    IF current_setting('transaction_isolation') <> 'read committed' THEN \
    RAISE EXCEPTION 'issuer loss requires read committed'; END IF; \
    UPDATE invitations SET revoked = TRUE \
    WHERE issuer_principal_id = NEW.principal_id AND NOT consumed AND NOT revoked; \
    UPDATE reinvitations SET revoked = TRUE \
    WHERE issuer_principal_id = NEW.principal_id AND NOT consumed AND NOT revoked; \
    RETURN NULL; END $$; \
    REVOKE EXECUTE ON FUNCTION revoke_invitations_of_stopped_issuer() FROM PUBLIC; \
    CREATE OR REPLACE FUNCTION revoke_invitations_of_demoted_issuer() RETURNS trigger \
    LANGUAGE plpgsql AS $$ BEGIN \
    IF current_setting('transaction_isolation') <> 'read committed' THEN \
    RAISE EXCEPTION 'issuer loss requires read committed'; END IF; \
    UPDATE invitations SET revoked = TRUE \
    WHERE issuer_principal_id = OLD.principal_id AND NOT consumed AND NOT revoked; \
    UPDATE reinvitations SET revoked = TRUE \
    WHERE issuer_principal_id = OLD.principal_id AND NOT consumed AND NOT revoked; \
    RETURN NULL; END $$; \
    REVOKE EXECUTE ON FUNCTION revoke_invitations_of_demoted_issuer() FROM PUBLIC; \
    CREATE OR REPLACE FUNCTION revoke_invitations_before_stop_record() RETURNS trigger \
    LANGUAGE plpgsql AS $$ BEGIN \
    IF current_setting('transaction_isolation') <> 'read committed' THEN \
    RAISE EXCEPTION 'issuer loss requires read committed'; END IF; \
    PERFORM 1 FROM public.principal_ledger_states \
    WHERE sha256(principal_id) = sha256(NEW.principal_id) AND principal_id = NEW.principal_id FOR UPDATE; \
    UPDATE invitations SET revoked = TRUE \
    WHERE issuer_principal_id = NEW.principal_id AND NOT consumed AND NOT revoked; \
    UPDATE reinvitations SET revoked = TRUE \
    WHERE issuer_principal_id = NEW.principal_id AND NOT consumed AND NOT revoked; \
    RETURN NEW; END $$; \
    REVOKE EXECUTE ON FUNCTION revoke_invitations_before_stop_record() FROM PUBLIC; \
    CREATE OR REPLACE TRIGGER invitations_issuer_stop_recorded \
    BEFORE INSERT ON public.principal_ledger_states FOR EACH ROW \
    WHEN (NEW.state <> 'active') \
    EXECUTE FUNCTION revoke_invitations_before_stop_record(); \
    CREATE OR REPLACE TRIGGER invitations_issuer_stopped \
    AFTER INSERT OR UPDATE ON public.principal_ledger_states FOR EACH ROW \
    WHEN (NEW.state <> 'active') \
    EXECUTE FUNCTION revoke_invitations_of_stopped_issuer(); \
    CREATE OR REPLACE TRIGGER invitations_issuer_demoted \
    AFTER UPDATE ON principal_roles FOR EACH ROW \
    WHEN (OLD.role = 'administrator' AND (NEW.role <> 'administrator' \
    OR NEW.principal_id <> OLD.principal_id)) \
    EXECUTE FUNCTION revoke_invitations_of_demoted_issuer(); \
    CREATE OR REPLACE TRIGGER invitations_issuer_role_removed \
    AFTER DELETE ON principal_roles FOR EACH ROW WHEN (OLD.role = 'administrator') \
    EXECUTE FUNCTION revoke_invitations_of_demoted_issuer()";

/// 条件付きの 1 文の消費。読んでから書かない（AUDB-2・AUDB-15）。連絡先は招待の行から引く（LIFE-18）。
/// 連絡先の無い招待は消費せず 0 行にする（IDLK-26）。
const CONSUME: &str = "UPDATE invitations SET consumed = TRUE \
    WHERE secret_sha256 = $1 AND consumed = FALSE AND revoked = FALSE AND $2 < expires_at_ms \
    AND contact IS NOT NULL AND issuer_principal_id IS NOT NULL \
    RETURNING contact, role, issuer_principal_id";

/// 0 行だったときの分類専用の読み取り。同じトランザクションで行い、何も書かない。
const CLASSIFY_READ: &str =
    "SELECT consumed, revoked, expires_at_ms FROM invitations WHERE secret_sha256 = $1";

/// 登録の開始の照会の読み取り 1 文。何も書かない。
const FIND: &str = "SELECT i.consumed, i.expires_at_ms, i.contact IS NOT NULL, \
    NOT i.revoked AND i.issuer_principal_id IS NOT NULL \
    AND EXISTS (SELECT 1 FROM principal_roles r \
    WHERE r.principal_id = i.issuer_principal_id AND r.role = 'administrator') \
    AND NOT EXISTS (SELECT 1 FROM public.principal_ledger_states s \
    WHERE sha256(s.principal_id) = sha256(i.issuer_principal_id) \
    AND s.principal_id = i.issuer_principal_id AND s.state IS NOT NULL AND s.state <> 'active') \
    FROM invitations i WHERE i.secret_sha256 = $1";

const INSERT_PRINCIPAL: &str = "INSERT INTO principals (principal_id) VALUES ($1)";
pub(crate) const INSERT_RECORD: &str =
    "INSERT INTO change_records (principal_id, kind) VALUES ($1, $2)";
const INSERT_CONTACT: &str = "INSERT INTO principal_contacts (principal_id, contact, at_ms, contact_key) \
    VALUES ($1, $2, $3, $4)";
const INSERT_ROLE: &str =
    "INSERT INTO principal_roles (principal_id, role, at_ms) VALUES ($1, $2, $3)";
/// 冪等の記録の単独の挿入。`RECORD_ATTEMPT` は使わない（`change_records` を二重に書かないため）。
const INSERT_ATTEMPT: &str = "INSERT INTO registration_attempts \
    (state_id, invitation_sha256, principal_id, credential_id, binding_sha256, at_ms) \
    VALUES ($1, $2, $3, $4, $5, $6)";

/// 表を作る。試験の準備専用で migration ではない（本番の migration は組込み先）。
/// 発行には [`crate::install_session_schema`] の表も要る。
/// `credentials` は AUDB-8 の一意を同じ制約で守るため、credential 登録と同じ定義を使う。
pub async fn install_invitation_schema(pool: &PgPool) -> Result<(), sqlx::Error> {
    for ddl in [
        INVITATIONS_SCHEMA,
        PRINCIPALS_SCHEMA,
        credential::SCHEMA,
        crate::enrollment::SCHEMA,
        crate::revocation::SCHEMA_CREDENTIAL_REVOCATIONS,
        CHANGE_RECORDS_SCHEMA,
        principal::CONTACTS_SCHEMA,
        principal::ROLES_SCHEMA,
        REINVITATIONS_SCHEMA,
        ATTEMPTS_SCHEMA,
    ] {
        sqlx::query(ddl).execute(pool).await?;
    }
    // 消費が発行者の状態を読む表。複数の文を持つので `raw_sql` で流す。
    sqlx::raw_sql(ledger_application::PRINCIPAL_SCHEMA)
        .execute(pool)
        .await?;
    sqlx::raw_sql(ISSUER_LOSS_SCHEMA).execute(pool).await?;
    Ok(())
}

/// 試験専用の失敗の注入点（仮称）。`fault-injection` feature（既定で無効）の build だけに現れ、
/// 既定の build の公開面にも本番の操作経路にも入らない。この feature は検証を外さず、止めた誤りは
/// 必ず rollback して `Unknown` で返す（DPOL-30〜32・CSRF-7 の対象外。試験は `tests/invitation_contract_pg.rs`）。
#[cfg(feature = "fault-injection")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvitationFault {
    /// 招待の消費（文 1）の後。
    AfterConsume,
    /// 本人の作成（文 2）の後。
    AfterPrincipal,
    /// 最初の credential の登録（文 3）の後。
    AfterCredential,
    /// 連絡先（文 4。招待に連絡先が無くても通る）の後。
    AfterContact,
    /// role（文 5）の後。
    AfterRole,
    /// 冪等の記録（文 6）の後。
    AfterAttempt,
    /// 記録まで全部を書いた後、commit の直前。
    BeforeCommit,
}

/// `InvitationStore` の参照実装。
///
/// 全文を 1 つの明示トランザクションに置き、どの誤りでも commit しない（AUDB-14・HOST-11・HOST-12）。
/// 成否不明は `Unknown` で成功に倒さない（AUDB-28）。DB の誤りコード・文・値は外へ出さない（AUDB-5・SECR-23）。
pub struct PgInvitationStore {
    pool: PgPool,
}

impl PgInvitationStore {
    /// 接続プールから作る。
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// 招待を 1 件入れる。試験の準備専用で、招待の発行の契約の操作ではない。
    pub async fn seed_invitation(
        &self,
        invitation: &PresentedInvitation,
        expires_at_ms: i64,
    ) -> Result<(), StoreError> {
        self.seed_seed_issuer().await?;
        sqlx::query(SEED)
            .bind(secret_sha256(invitation))
            .bind(expires_at_ms)
            .bind(SEED_ISSUER)
            .execute(&self.pool)
            .await
            .map(|_| ())
            .map_err(|e| classify_sqlx(&e))
    }

    /// 連絡先つきの招待を 1 件入れる。試験の準備専用で、招待の発行の契約の操作ではない。
    pub async fn seed_invitation_with_contact(
        &self,
        invitation: &PresentedInvitation,
        contact: &Contact,
        expires_at_ms: i64,
    ) -> Result<(), StoreError> {
        self.seed_seed_issuer().await?;
        sqlx::query(SEED_WITH_CONTACT)
            .bind(secret_sha256(invitation))
            .bind(expires_at_ms)
            .bind(contact.as_str())
            .bind(SEED_ISSUER)
            .execute(&self.pool)
            .await
            .map(|_| ())
            .map_err(|e| classify_sqlx(&e))
    }

    /// 本人を役割が管理者の本人にする。試験の準備専用で、役割の付与の契約の操作ではない。
    pub async fn seed_issuer(&self, issuer: &PrincipalId) -> Result<(), StoreError> {
        self.seed_administrator(issuer.as_bytes()).await
    }

    /// 発行者の無い招待を 1 件入れる（列ができる前の行に当たる）。試験の準備専用。
    pub async fn seed_invitation_without_issuer(
        &self,
        invitation: &PresentedInvitation,
        contact: &Contact,
        expires_at_ms: i64,
    ) -> Result<(), StoreError> {
        sqlx::query(SEED_WITHOUT_ISSUER)
            .bind(secret_sha256(invitation))
            .bind(expires_at_ms)
            .bind(contact.as_str())
            .execute(&self.pool)
            .await
            .map(|_| ())
            .map_err(|e| classify_sqlx(&e))
    }

    async fn seed_seed_issuer(&self) -> Result<(), StoreError> {
        self.seed_administrator(SEED_ISSUER).await
    }

    async fn seed_administrator(&self, issuer: &[u8]) -> Result<(), StoreError> {
        for sql in [SEED_ISSUER_PRINCIPAL, SEED_ISSUER_ROLE] {
            sqlx::query(sql)
                .bind(issuer)
                .execute(&self.pool)
                .await
                .map_err(|e| classify_sqlx(&e))?;
        }
        Ok(())
    }

    /// 再招待を 1 件入れる。試験の準備専用で、再招待の発行の契約の操作ではない。
    /// 結び付ける本人は呼び出し側が先に用意する。発行者は有効な管理者を用意して結び付ける。
    pub async fn seed_reinvitation(
        &self,
        reinvitation: &PresentedReinvitation,
        principal: &PrincipalId,
        expires_at_ms: i64,
    ) -> Result<(), StoreError> {
        self.seed_seed_issuer().await?;
        sqlx::query(SEED_REINVITATION)
            .bind(sha256(reinvitation.secret()))
            .bind(principal.as_bytes().to_vec())
            .bind(expires_at_ms)
            .bind(SEED_ISSUER)
            .execute(&self.pool)
            .await
            .map(|_| ())
            .map_err(|e| classify_sqlx(&e))
    }

    /// 試験専用（`fault-injection` feature）: `at` の位置で失敗させ、rollback の完了を待ってから `Unknown` を返す。
    /// 契約の操作と同じ関数・同じ文を通る（文の写しを作らない）。
    #[cfg(feature = "fault-injection")]
    pub fn redeem_invitation_interrupted(
        &self,
        redemption: Recorded<InvitationRedemption>,
        now_ms: i64,
        at: InvitationFault,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        self.redeem_with(redemption, now_ms, Some(at))
    }

    fn redeem_with(
        &self,
        redemption: Recorded<InvitationRedemption>,
        now_ms: i64,
        #[cfg(feature = "fault-injection")] stop: Option<InvitationFault>,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        let pool = self.pool.clone();
        let (change, records) = redemption.into_parts();
        let hash = secret_sha256(change.invitation());
        let principal = change.principal().as_bytes().to_vec();
        let credential_id = change
            .first_credential()
            .credential_id()
            .as_bytes()
            .to_vec();
        // 全記録を先に写す。1 件でも未知なら何も書かない（HOST-12）。
        let state = change.state().as_bytes().to_vec();
        // SECR-16: expose はハッシュ化の直前だけ。
        let binding_hash = sha256(change.binding().secret());
        let kinds: Option<Vec<&'static str>> =
            records.iter().map(|r| kind_name(r.kind())).collect();
        async move {
            let kinds = kinds.ok_or(StoreError::Unknown)?;
            let mut tx = pool.begin().await.map_err(|e| classify_sqlx(&e))?;
            let args = RedeemArgs {
                hash: &hash,
                principal: &principal,
                credential_id: &credential_id,
                state: &state,
                binding_hash: &binding_hash,
                kinds: &kinds,
                now_ms,
                #[cfg(feature = "fault-injection")]
                stop,
            };
            // どの誤りでも rollback の完了を待ってから返す（AUDB-14）。drop だけに任せない。
            if let Err(e) = redeem_statements(&mut tx, &args).await {
                let _ = tx.rollback().await;
                return Err(e);
            }
            tx.commit().await.map_err(|e| classify_sqlx(&e))
        }
    }
}

impl fmt::Debug for PgInvitationStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PgInvitationStore(..)")
    }
}

/// 招待の SHA-256（鍵なし。SECR-4）。平文は DB へ送らない（SECR-23）。
fn secret_sha256(invitation: &PresentedInvitation) -> Vec<u8> {
    sha256(invitation.secret())
}

fn sha256(secret: &SecretString) -> Vec<u8> {
    // SECR-16: expose はハッシュ化の直前だけ。
    ring::digest::digest(&ring::digest::SHA256, secret.expose().as_bytes())
        .as_ref()
        .to_vec()
}

/// 照会の行（使用済みか・期限・連絡先があるか・使えるか）から契約の結果へ。連絡先の無い招待は無いと同じ（IDLK-26）。
/// 取り消し済みと、発行者が失格した招待は `Revoked`。
fn invite_record(row: Option<(bool, i64, bool, bool)>) -> InviteRecord {
    match row {
        Some((consumed, expires_at_ms, true, usable)) => {
            let state = if consumed {
                InviteUseState::Consumed
            } else if usable {
                InviteUseState::Unused
            } else {
                InviteUseState::Revoked
            };
            InviteRecord::Found(InviteRecordView::new(expires_at_ms, state))
        }
        _ => InviteRecord::NotFound,
    }
}

/// 再招待の 0 行の分類。未消費・未失効・本人が居て `now >= expires` のときだけ `Expired`。
/// 無い・消費済み・失効済み・本人が居ない・先を越されたは区別しない（THRT-25）。
fn reinvitation_rejection(row: Option<(bool, bool, i64, bool)>, now_ms: i64) -> Rejection {
    match row {
        Some((false, false, expires_at_ms, true)) if now_ms >= expires_at_ms => Rejection::Expired,
        _ => Rejection::AlreadyConsumed,
    }
}

/// 条件つきの書き込みの行数（書いた記録の件数）から契約の結果へ。0 行は条件の不成立（冪等の記録では本人が居ない、
/// 発行では操作中のセッションの条件）。
fn rows_from_conditional_write(rows: u64, kinds_len: usize) -> Result<(), StoreError> {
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

/// 発行の文の結果から契約の結果へ。判定の順は条件、連絡先の重複、記録の件数。
fn issue_outcome(
    (acting, taken, records): (bool, bool, i64),
    kinds_len: usize,
) -> Result<(), StoreError> {
    if !acting {
        Err(StoreError::Rejected(Rejection::AlreadyConsumed))
    } else if taken {
        Err(StoreError::Rejected(Rejection::AlreadyRegistered))
    } else if kinds_len > 0 && u64::try_from(records) == Ok(kinds_len as u64) {
        Ok(())
    } else {
        Err(StoreError::Unknown)
    }
}

/// 記録の種別名。未知の種別は `None`（`non_exhaustive`。飛ばさず操作ごと失敗させる。HOST-12）。
pub(crate) fn kind_name(kind: ChangeKind) -> Option<&'static str> {
    Some(match kind {
        ChangeKind::Issuance => "issuance",
        ChangeKind::Revocation => "revocation",
        ChangeKind::Link => "link",
        ChangeKind::Unlink => "unlink",
        ChangeKind::PrincipalCreation => "principal_creation",
        ChangeKind::FirstPasskeyGrantIssuance => "first_passkey_grant_issuance",
        ChangeKind::FirstPasskeyGrantConsumption => "first_passkey_grant_consumption",
        ChangeKind::AdministratorInvitationIssuance => "administrator_invitation_issuance",
        ChangeKind::Suspension => "suspension",
        ChangeKind::Resumption => "resumption",
        ChangeKind::AdministratorReinvitationIssuance => "administrator_reinvitation_issuance",
        ChangeKind::Deletion => "deletion",
        _ => return None,
    })
}

/// 招待の行の role。知らない値は権限の低い側へ倒さず `Unknown`（全体を巻き戻す）。
fn stored_role(name: &str) -> Result<PrincipalRole, StoreError> {
    match name {
        "member" => Ok(PrincipalRole::Member),
        "administrator" => Ok(PrincipalRole::Administrator),
        _ => Err(StoreError::Unknown),
    }
}

/// 消費が 0 行だったときの拒否の分類。無い・消費済み・同時に先を越された場合は区別しない（THRT-25）。
/// 未消費・未取り消しで `now_ms >= expires_at` だけが期限切れ（AUDB-16）。
fn rejection_for(row: Option<(bool, bool, i64)>, now_ms: i64) -> Rejection {
    match row {
        Some((false, false, expires_at_ms)) if now_ms >= expires_at_ms => Rejection::Expired,
        _ => Rejection::AlreadyConsumed,
    }
}

/// 1 行の挿入の行数から契約の結果へ。1 以外は成功に倒さない（AUDB-28）。
pub(crate) fn expect_one(rows_affected: u64) -> Result<(), StoreError> {
    if rows_affected == 1 {
        Ok(())
    } else {
        Err(StoreError::Unknown)
    }
}

/// SQLSTATE と制約名から契約の分類へ。既定は `Unknown`（AUDB-28）。
fn classify(code: Option<&str>, constraint: Option<&str>) -> StoreError {
    match (code, constraint) {
        (
            Some("23505"),
            Some(
                PRINCIPAL_CONSTRAINT
                | ATTEMPT_CONSTRAINT
                | CONTACT_PK
                | CONTACT_UNIQUE
                | ROLE_PK
                | INVITATION_CONSTRAINT
                | HANDLE_CONSTRAINT
                | REINVITATION_CONSTRAINT
                | credential::UNIQUE_CONSTRAINT,
            ),
        ) => StoreError::Rejected(Rejection::AlreadyRegistered),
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

impl InvitationStore for PgInvitationStore {
    fn find_invitation(
        &self,
        invitation: &PresentedInvitation,
    ) -> impl std::future::Future<Output = Result<InviteRecord, StoreError>> + Send {
        let pool = self.pool.clone();
        let hash = secret_sha256(invitation);
        async move {
            // 照会の失敗は `NotFound` に倒さない（AVLB-22）。
            sqlx::query_as(FIND)
                .bind(hash)
                .fetch_optional(&pool)
                .await
                .map(invite_record)
                .map_err(|e| classify_sqlx(&e))
        }
    }
    fn issue_reinvitation(
        &self,
        issuance: Recorded<ReinvitationIssuance>,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        let pool = self.pool.clone();
        let (change, records) = issuance.into_parts();
        let acting = change.acting_session();
        let session = crate::session::session_id_sha256(acting.session());
        let issuer = acting.principal().as_bytes().to_vec();
        let target = change.target().as_bytes().to_vec();
        let at_ms = acting.at_ms();
        let hash = sha256(change.reinvitation().secret());
        let expires_at_ms = change.expires_at_ms();
        let exact = matches!(
            records.as_slice(),
            [one] if one.kind() == ChangeKind::AdministratorReinvitationIssuance
        );
        async move {
            // HOST-11・HOST-12: 記録がちょうど再招待の発行 1 件でなければ DB に触れず失敗にする。
            if !exact {
                return Err(StoreError::Unknown);
            }
            let kind = kind_name(ChangeKind::AdministratorReinvitationIssuance)
                .ok_or(StoreError::Unknown)?;
            let args = reinvitation::IssueArgs {
                session: &session,
                issuer: &issuer,
                target: &target,
                hash: &hash,
                kind,
                at_ms,
                expires_at_ms,
            };
            let mut tx = pool.begin().await.map_err(|e| classify_sqlx(&e))?;
            // どの誤りでも rollback の完了を待ってから返す（AUDB-14）。
            if let Err(e) = reinvitation::issue_statements(&mut tx, &args).await {
                let _ = tx.rollback().await;
                return Err(e);
            }
            tx.commit().await.map_err(|e| classify_sqlx(&e))
        }
    }
    fn issue_invitation(
        &self,
        issuance: Recorded<InvitationIssuance>,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        let pool = self.pool.clone();
        let (change, records) = issuance.into_parts();
        let acting = change.acting_session();
        let session = crate::session::session_id_sha256(acting.session());
        let principal = acting.principal().as_bytes().to_vec();
        let at_ms = acting.at_ms();
        let invitation = secret_sha256(change.invitation());
        let contact = change.contact().as_str().to_owned();
        let contact_key = change.contact().comparison_key().to_owned();
        let expires_at_ms = change.expires_at_ms();
        let role = principal::role_name(change.role());
        let handle = change.handle().map(|h| h.as_str().to_owned());
        // 役割に対応する種別と、もう一方の発行の種別。知らない役割は `None`。
        let issuance_kinds = match change.role() {
            PrincipalRole::Member => Some((
                ChangeKind::Issuance,
                ChangeKind::AdministratorInvitationIssuance,
            )),
            PrincipalRole::Administrator => Some((
                ChangeKind::AdministratorInvitationIssuance,
                ChangeKind::Issuance,
            )),
            _ => None,
        };
        let matched = issuance_kinds.is_some_and(|(required, other)| {
            records.iter().any(|r| r.kind() == required)
                && records.iter().all(|r| r.kind() != other)
        });
        let kinds: Option<Vec<String>> = records
            .iter()
            .map(|r| kind_name(r.kind()).map(str::to_owned))
            .collect();
        async move {
            // HOST-11・HOST-12: 未知の種別と、役割に対応しない記録（0 件を含む）は DB に触れず失敗にする。
            let kinds = kinds.filter(|_| matched).ok_or(StoreError::Unknown)?;
            let role = role.ok_or(StoreError::Unknown)?;
            let handle = handle.ok_or(StoreError::Unknown)?;
            let n = kinds.len();
            let mut tx = pool.begin().await.map_err(|e| classify_sqlx(&e))?;
            let result = async {
                // 状態の行が無いとロックできないので、先に置く。拒否では rollback で残さない（HOST-11）。
                sqlx::query(ENSURE_ISSUER_STATE)
                    .bind(&principal)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| classify_sqlx(&e))?;
                sqlx::query_as::<_, (bool, bool, i64)>(ISSUE)
                    .bind(session)
                    .bind(&principal)
                    .bind(at_ms)
                    .bind(invitation)
                    .bind(expires_at_ms)
                    .bind(contact)
                    .bind(kinds)
                    .bind(contact_key)
                    .bind(role)
                    .bind(handle)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(|e| classify_sqlx(&e))
                    .and_then(|row| issue_outcome(row, n))
            }
            .await;
            if let Err(e) = result {
                let _ = tx.rollback().await;
                return Err(e);
            }
            tx.commit().await.map_err(|e| classify_sqlx(&e))
        }
    }
    fn revoke_invitation(
        &self,
        revocation: Recorded<InvitationRevocation>,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        let pool = self.pool.clone();
        let (change, records) = revocation.into_parts();
        let acting = change.acting_session();
        let session = crate::session::session_id_sha256(acting.session());
        let principal = acting.principal().as_bytes().to_vec();
        let at_ms = acting.at_ms();
        let handle = change.handle().as_str().to_owned();
        let exact = matches!(records.as_slice(), [one] if one.kind() == ChangeKind::Revocation);
        async move {
            // HOST-11・HOST-12: 記録がちょうど取り消し 1 件でなければ DB に触れず失敗にする。
            if !exact {
                return Err(StoreError::Unknown);
            }
            let mut tx = pool.begin().await.map_err(|e| classify_sqlx(&e))?;
            let result = async {
                // 状態の行が無いとロックできないので、先に置く。拒否では rollback で残さない。
                sqlx::query(ENSURE_ISSUER_STATE)
                    .bind(&principal)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| classify_sqlx(&e))?;
                let rows = sqlx::query(REVOKE)
                    .bind(session)
                    .bind(&principal)
                    .bind(at_ms)
                    .bind(handle)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| classify_sqlx(&e))?
                    .rows_affected();
                rows_from_conditional_write(rows, 1)
            }
            .await;
            if let Err(e) = result {
                let _ = tx.rollback().await;
                return Err(e);
            }
            tx.commit().await.map_err(|e| classify_sqlx(&e))
        }
    }
    fn list_open_invitations(
        &self,
        limit: InvitationListLimit,
        position: &InvitationListPosition,
        now_ms: i64,
    ) -> impl std::future::Future<Output = Result<OpenInvitationList, StoreError>> + Send {
        let pool = self.pool.clone();
        let after = position.handle().map(|h| h.as_str().to_owned());
        async move {
            // 続きの有無を知るために 1 行多く読み、その行は返さない。
            let fetch = i64::try_from(limit.get() + 1).map_err(|_| StoreError::Unknown)?;
            let mut rows: Vec<(String, String, String, i64)> = sqlx::query_as(LIST_OPEN)
                .bind(now_ms)
                .bind(after)
                .bind(fetch)
                .fetch_all(&pool)
                .await
                .map_err(|e| classify_sqlx(&e))?;
            let has_more = rows.len() > limit.get();
            rows.truncate(limit.get());
            let rows = rows
                .into_iter()
                .map(|(handle, contact, role, expires_at_ms)| {
                    Ok(OpenInvitation::new(
                        InvitationHandle::new(handle).ok_or(StoreError::Unknown)?,
                        Contact::new(contact).ok_or(StoreError::Unknown)?,
                        stored_role(&role)?,
                        expires_at_ms,
                    ))
                })
                .collect::<Result<Vec<_>, StoreError>>()?;
            OpenInvitationList::new(rows, has_more).ok_or(StoreError::Unknown)
        }
    }
    fn record_registration_attempt(
        &self,
        attempt: Recorded<RegistrationAttempt>,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        let pool = self.pool.clone();
        let (change, records) = attempt.into_parts();
        let state = change.state().as_bytes().to_vec();
        let invitation = secret_sha256(change.invitation());
        let principal = change.principal().as_bytes().to_vec();
        let credential = change.credential().as_bytes().to_vec();
        let binding = sha256(change.binding().secret());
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
            sqlx::query(RECORD_ATTEMPT)
                .bind(state)
                .bind(invitation)
                .bind(principal)
                .bind(credential)
                .bind(binding)
                .bind(at_ms)
                .bind(kinds)
                .execute(&pool)
                .await
                .map_err(|e| classify_sqlx(&e))
                .and_then(|r| rows_from_conditional_write(r.rows_affected(), n))
        }
    }
    fn match_registration_attempt(
        &self,
        replay: &RegistrationReplay,
    ) -> impl std::future::Future<Output = Result<Option<PrincipalId>, StoreError>> + Send {
        let pool = self.pool.clone();
        let state = replay.state().as_bytes().to_vec();
        let invitation = secret_sha256(replay.invitation());
        let credential = replay.credential().as_bytes().to_vec();
        let binding = sha256(replay.binding().secret());
        async move {
            // 照会の失敗は `None` に倒さない（LIFE-11）。
            let row: Option<(Vec<u8>,)> = sqlx::query_as(MATCH_ATTEMPT)
                .bind(state)
                .bind(invitation)
                .bind(credential)
                .bind(binding)
                .fetch_optional(&pool)
                .await
                .map_err(|e| classify_sqlx(&e))?;
            match row {
                None => Ok(None),
                Some((p,)) => PrincipalId::new(p).map(Some).ok_or(StoreError::Unknown),
            }
        }
    }
    fn redeem_reinvitation(
        &self,
        redemption: Recorded<ReinvitationRedemption>,
        now_ms: i64,
    ) -> impl std::future::Future<Output = Result<PrincipalId, StoreError>> + Send {
        let pool = self.pool.clone();
        let (change, records) = redemption.into_parts();
        let hash = sha256(change.reinvitation().secret());
        let credential_id = change.new_credential().as_bytes().to_vec();
        let kinds: Option<Vec<&'static str>> =
            records.iter().map(|r| kind_name(r.kind())).collect();
        async move {
            let kinds = kinds.ok_or(StoreError::Unknown)?;
            if kinds.is_empty() {
                return Err(StoreError::Unknown);
            }
            let mut tx = pool.begin().await.map_err(|e| classify_sqlx(&e))?;
            match reinvitation_statements(&mut tx, &hash, &credential_id, &kinds, now_ms).await {
                Ok(principal) => {
                    tx.commit().await.map_err(|e| classify_sqlx(&e))?;
                    Ok(principal)
                }
                Err(e) => {
                    let _ = tx.rollback().await;
                    Err(e)
                }
            }
        }
    }
    fn redeem_invitation(
        &self,
        redemption: Recorded<InvitationRedemption>,
        now_ms: i64,
    ) -> impl std::future::Future<Output = Result<(), StoreError>> + Send {
        self.redeem_with(
            redemption,
            now_ms,
            #[cfg(feature = "fault-injection")]
            None,
        )
    }
}

struct RedeemArgs<'a> {
    hash: &'a [u8],
    principal: &'a [u8],
    credential_id: &'a [u8],
    state: &'a [u8],
    binding_hash: &'a [u8],
    kinds: &'a [&'static str],
    now_ms: i64,
    #[cfg(feature = "fault-injection")]
    stop: Option<InvitationFault>,
}

/// 注入点に当たったら `Unknown` で止める（`fault-injection` の build だけ。`None` では何もしない）。
#[cfg(feature = "fault-injection")]
fn inject(a: &RedeemArgs<'_>, at: InvitationFault) -> Result<(), StoreError> {
    if a.stop == Some(at) {
        Err(StoreError::Unknown)
    } else {
        Ok(())
    }
}

/// 招待・再招待の行より先に発行者の行を押さえる。失格の書き込み（発行者の行 → その行）と順を揃えて
/// デッドロックを避ける。`read_issuer` は値のハッシュから発行者を読む文。
/// 成否は消費の後の [`require_qualified_issuer`] が決める。
async fn lock_issuer_first(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    read_issuer: &'static str,
    hash: &[u8],
) -> Result<(), StoreError> {
    let issuer: Option<(Vec<u8>,)> = sqlx::query_as(read_issuer)
        .bind(hash)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| classify_sqlx(&e))?;
    let Some((issuer,)) = issuer else {
        return Ok(());
    };
    for sql in [ENSURE_ISSUER_STATE, LOCK_ISSUER_STATE, LOCK_ISSUER_ROLE] {
        sqlx::query(sql)
            .bind(&issuer)
            .execute(&mut **tx)
            .await
            .map_err(|e| classify_sqlx(&e))?;
    }
    Ok(())
}

/// 発行者が、停止・削除されていない管理者のままかを、行をロックして確かめる（LIFE-10）。
/// 失格は使えない招待と同じ拒否にし、知らない値と読めない状態は `Unknown`。
pub(crate) async fn require_qualified_issuer(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    issuer: &[u8],
) -> Result<(), StoreError> {
    let refused = StoreError::Rejected(Rejection::AlreadyConsumed);
    sqlx::query(ENSURE_ISSUER_STATE)
        .bind(issuer)
        .execute(&mut **tx)
        .await
        .map_err(|e| classify_sqlx(&e))?;
    let state: Option<(Option<String>,)> = sqlx::query_as(LOCK_ISSUER_STATE)
        .bind(issuer)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| classify_sqlx(&e))?;
    match state.ok_or(StoreError::Unknown)?.0.as_deref() {
        None | Some("active") => {}
        Some("suspended" | "deleted") => return Err(refused),
        Some(_) => return Err(StoreError::Unknown),
    }
    let role: Option<(String,)> = sqlx::query_as(LOCK_ISSUER_ROLE)
        .bind(issuer)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| classify_sqlx(&e))?;
    match role {
        Some((role,)) if stored_role(&role)? == PrincipalRole::Administrator => Ok(()),
        _ => Err(refused),
    }
}

/// 再招待のトランザクション内の全文。commit・rollback は呼び出し側が行う（AUDB-49）。
///
/// 文 2 の credential の保存で、登録状態も同じ文で更新する（AUDB-79）。
async fn reinvitation_statements(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    hash: &[u8],
    credential_id: &[u8],
    kinds: &[&'static str],
    now_ms: i64,
) -> Result<PrincipalId, StoreError> {
    lock_issuer_first(tx, READ_REINVITATION_ISSUER, hash).await?;
    // 文 1: 条件付きの消費。本人と発行者は再招待の行から引く。
    let consumed: Option<(Vec<u8>, Vec<u8>)> = sqlx::query_as(CONSUME_REINVITATION)
        .bind(hash)
        .bind(now_ms)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| classify_sqlx(&e))?;
    let Some((owner, issuer)) = consumed else {
        let row: Option<(bool, bool, i64, bool)> = sqlx::query_as(CLASSIFY_REINVITATION)
            .bind(hash)
            .fetch_optional(&mut **tx)
            .await
            .map_err(|e| classify_sqlx(&e))?;
        return Err(StoreError::Rejected(reinvitation_rejection(row, now_ms)));
    };
    require_qualified_issuer(tx, &issuer).await?;
    let principal = PrincipalId::new(owner).ok_or(StoreError::Unknown)?;
    // 文 2: 結び付いた本人への新しい credential の登録。
    let n = sqlx::query(credential::INSERT)
        .bind(credential_id)
        .bind(principal.as_bytes())
        .execute(&mut **tx)
        .await
        .map_err(|e| classify_sqlx(&e))?
        .rows_affected();
    expect_one(n)?;
    // 文 3: 記録。
    for kind in kinds {
        let n = sqlx::query(INSERT_RECORD)
            .bind(principal.as_bytes())
            .bind(kind)
            .execute(&mut **tx)
            .await
            .map_err(|e| classify_sqlx(&e))?
            .rows_affected();
        expect_one(n)?;
    }
    Ok(principal)
}

/// トランザクション内の全文。commit・rollback は呼び出し側が行う（AUDB-14）。
async fn redeem_statements(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    a: &RedeemArgs<'_>,
) -> Result<(), StoreError> {
    lock_issuer_first(tx, READ_ISSUER, a.hash).await?;
    // 文 1: 招待の条件付き消費。0 行なら何も書かずに捨てる（ロールバック）。
    let consumed: Vec<(String, String, Vec<u8>)> = sqlx::query_as(CONSUME)
        .bind(a.hash)
        .bind(a.now_ms)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| classify_sqlx(&e))?;
    // 連絡先は招待の行から引く（LIFE-18）。値は誤りにも `Debug` にも出さない（SECR-23）。
    let (contact, role, issuer) = match consumed.as_slice() {
        // 行の値も `Contact` の規則を通す。外れる行は `Unknown` で全体を巻き戻す（AUDB-28）。
        [(contact, role, issuer)] => (
            Contact::new(contact.clone()).ok_or(StoreError::Unknown)?,
            stored_role(role)?,
            issuer,
        ),
        [] => {
            let row: Option<(bool, bool, i64)> = sqlx::query_as(CLASSIFY_READ)
                .bind(a.hash)
                .fetch_optional(&mut **tx)
                .await
                .map_err(|e| classify_sqlx(&e))?;
            return Err(StoreError::Rejected(rejection_for(row, a.now_ms)));
        }
        _ => return Err(StoreError::Unknown),
    };
    require_qualified_issuer(tx, issuer).await?;
    #[cfg(feature = "fault-injection")]
    inject(a, InvitationFault::AfterConsume)?;

    // 文 2: 本人の作成。`ON CONFLICT` で握りつぶさない。
    let n = sqlx::query(INSERT_PRINCIPAL)
        .bind(a.principal)
        .execute(&mut **tx)
        .await
        .map_err(|e| classify_sqlx(&e))?
        .rows_affected();
    expect_one(n)?;
    #[cfg(feature = "fault-injection")]
    inject(a, InvitationFault::AfterPrincipal)?;

    // 文 3: 最初の credential の登録。
    let n = sqlx::query(credential::INSERT)
        .bind(a.credential_id)
        .bind(a.principal)
        .execute(&mut **tx)
        .await
        .map_err(|e| classify_sqlx(&e))?
        .rows_affected();
    expect_one(n)?;
    #[cfg(feature = "fault-injection")]
    inject(a, InvitationFault::AfterCredential)?;

    // 文 4: 連絡先。重なれば一意違反で全体を巻き戻す（AUDB-53）。連絡先の無い招待は文 1 で拒否済み（IDLK-26）。
    let n = sqlx::query(INSERT_CONTACT)
        .bind(a.principal)
        .bind(contact.as_str())
        .bind(a.now_ms)
        .bind(contact.comparison_key())
        .execute(&mut **tx)
        .await
        .map_err(|e| classify_sqlx(&e))?
        .rows_affected();
    expect_one(n)?;
    #[cfg(feature = "fault-injection")]
    inject(a, InvitationFault::AfterContact)?;

    // 文 5: role。招待の行の値を使い、呼び出し側は選べない（LIFE-10）。
    let role = principal::role_name(role).ok_or(StoreError::Unknown)?;
    let n = sqlx::query(INSERT_ROLE)
        .bind(a.principal)
        .bind(role)
        .bind(a.now_ms)
        .execute(&mut **tx)
        .await
        .map_err(|e| classify_sqlx(&e))?
        .rows_affected();
    expect_one(n)?;
    #[cfg(feature = "fault-injection")]
    inject(a, InvitationFault::AfterRole)?;

    // 文 6: 冪等の記録。同じ `state` が既にあれば一意違反で全体を巻き戻す（AUDB-53・LIFE-11）。
    let n = sqlx::query(INSERT_ATTEMPT)
        .bind(a.state)
        .bind(a.hash)
        .bind(a.principal)
        .bind(a.credential_id)
        .bind(a.binding_hash)
        .bind(a.now_ms)
        .execute(&mut **tx)
        .await
        .map_err(|e| classify_sqlx(&e))?
        .rows_affected();
    expect_one(n)?;
    #[cfg(feature = "fault-injection")]
    inject(a, InvitationFault::AfterAttempt)?;

    // 文 7: 記録。
    for kind in a.kinds {
        let n = sqlx::query(INSERT_RECORD)
            .bind(a.principal)
            .bind(kind)
            .execute(&mut **tx)
            .await
            .map_err(|e| classify_sqlx(&e))?
            .rows_affected();
        expect_one(n)?;
    }
    #[cfg(feature = "fault-injection")]
    inject(a, InvitationFault::BeforeCommit)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::hash::{BuildHasher, Hasher};

    use fandhe_auth_secret::SecretString;

    use super::*;

    fn invitation(tag: &str) -> PresentedInvitation {
        // SECR-23: 模擬値は実行ごとに変わる値から作り、リテラルを書かない。
        let r = std::collections::hash_map::RandomState::new()
            .build_hasher()
            .finish();
        PresentedInvitation::new(SecretString::new(format!("{tag}{r:016x}"))).expect("non-empty")
    }

    #[test]
    fn duplicate_on_own_constraints_is_already_registered() {
        for c in [PRINCIPAL_CONSTRAINT, credential::UNIQUE_CONSTRAINT] {
            assert_eq!(
                classify(Some("23505"), Some(c)),
                StoreError::Rejected(Rejection::AlreadyRegistered)
            );
        }
    }

    #[test]
    fn duplicate_on_contact_and_role_constraints_is_already_registered() {
        for c in [CONTACT_PK, CONTACT_UNIQUE, ROLE_PK, ATTEMPT_CONSTRAINT] {
            assert_eq!(
                classify(Some("23505"), Some(c)),
                StoreError::Rejected(Rejection::AlreadyRegistered)
            );
        }
    }

    #[test]
    fn revoke_is_one_statement_with_the_acting_idle_condition() {
        for part in [
            "s.session_id_sha256 = $1",
            "p.principal_id = $2",
            "s.revoked_at_ms IS NULL",
            "$3 < s.expires_at_ms",
            "s.scope = 'standard'",
            "CASE WHEN s.last_active_at_ms <= 9223372036854775807 - s.idle_timeout_ms",
            "THEN $3 < s.last_active_at_ms + s.idle_timeout_ms ELSE false END",
            "FOR SHARE OF s, r, t",
        ] {
            assert!(REVOKE.contains(part), "{part}");
        }
        assert!(!REVOKE.contains(';'));
    }

    #[test]
    fn issue_is_one_statement_with_every_condition_and_no_plaintext_column() {
        for part in [
            "s.session_id_sha256 = $1",
            "p.principal_id = $2",
            "s.revoked_at_ms IS NULL",
            "$3 < s.expires_at_ms",
            "THEN $3 < s.last_active_at_ms + s.idle_timeout_ms ELSE false END",
            "s.scope = 'standard'",
            "FOR SHARE OF s",
            "FROM acting WHERE NOT EXISTS (SELECT 1 FROM taken)",
            "FROM principal_contacts WHERE contact_key = $8",
            "INSERT INTO change_records",
            "(secret_sha256, expires_at_ms, contact, role, issuer_principal_id, handle)",
            "SELECT $4, $5, $6, $9, $2, $10 FROM acting",
        ] {
            assert!(ISSUE.contains(part), "{part}");
        }
        assert!(!ISSUE.contains("ON CONFLICT"));
        assert!(!ISSUE.contains(';'));
    }

    #[test]
    fn issue_outcome_judges_the_condition_before_the_contact() {
        let consumed = Err(StoreError::Rejected(Rejection::AlreadyConsumed));
        let registered = Err(StoreError::Rejected(Rejection::AlreadyRegistered));
        assert_eq!(issue_outcome((false, true, 0), 1), consumed);
        assert_eq!(issue_outcome((false, false, 0), 1), consumed);
        assert_eq!(issue_outcome((true, true, 0), 1), registered);
        assert_eq!(issue_outcome((true, false, 2), 2), Ok(()));
        for row in [(true, false, 0), (true, false, 1), (true, false, -1)] {
            assert_eq!(issue_outcome(row, 2), Err(StoreError::Unknown), "{row:?}");
        }
        assert_eq!(issue_outcome((true, false, 0), 0), Err(StoreError::Unknown));
    }

    #[test]
    fn stored_role_accepts_only_known_names() {
        assert_eq!(stored_role("member"), Ok(PrincipalRole::Member));
        assert_eq!(
            stored_role("administrator"),
            Ok(PrincipalRole::Administrator)
        );
        assert_eq!(stored_role("owner"), Err(StoreError::Unknown));
    }

    #[test]
    fn duplicate_reinvitation_value_is_already_registered() {
        assert_eq!(
            classify(Some("23505"), Some(REINVITATION_CONSTRAINT)),
            StoreError::Rejected(Rejection::AlreadyRegistered)
        );
        assert!(REINVITATIONS_SCHEMA.contains(REINVITATION_CONSTRAINT));
    }

    #[test]
    fn duplicate_invitation_value_is_already_registered() {
        assert_eq!(
            classify(Some("23505"), Some(INVITATION_CONSTRAINT)),
            StoreError::Rejected(Rejection::AlreadyRegistered)
        );
        assert!(INVITATIONS_SCHEMA.contains(INVITATION_CONSTRAINT));
    }

    #[test]
    fn consume_returns_contact_and_never_inserts() {
        assert!(CONSUME.contains("RETURNING contact"));
        assert!(CONSUME.contains("contact IS NOT NULL"));
        assert!(!CONSUME.contains("INSERT"));
        assert!(!INSERT_ATTEMPT.contains("change_records"));
    }

    #[test]
    fn other_codes_default_safely() {
        assert_eq!(classify(Some("23505"), Some("other")), StoreError::Unknown);
        assert_eq!(classify(Some("23505"), None), StoreError::Unknown);
        assert_eq!(classify(Some("40001"), None), StoreError::Retryable);
        assert_eq!(classify(Some("40P01"), None), StoreError::Retryable);
        assert_eq!(classify(Some("XX000"), None), StoreError::Unknown);
        assert_eq!(classify(None, None), StoreError::Unknown);
    }

    #[test]
    fn rejection_mapping() {
        assert_eq!(rejection_for(None, 0), Rejection::AlreadyConsumed);
        assert_eq!(
            rejection_for(Some((true, false, 10)), 0),
            Rejection::AlreadyConsumed
        );
        // 取り消し済みは、期限を過ぎていても期限切れにしない。
        assert_eq!(
            rejection_for(Some((false, true, 10)), 11),
            Rejection::AlreadyConsumed
        );
        // 未消費で期限内（同時の消費に先を越されたか、発行者の無い行）。
        assert_eq!(
            rejection_for(Some((false, false, 10)), 9),
            Rejection::AlreadyConsumed
        );
        assert_eq!(
            rejection_for(Some((false, false, 10)), 10),
            Rejection::Expired
        );
        assert_eq!(
            rejection_for(Some((false, false, 10)), 11),
            Rejection::Expired
        );
    }

    #[test]
    fn reinvitation_rejection_mapping() {
        assert_eq!(reinvitation_rejection(None, 0), Rejection::AlreadyConsumed);
        // 未消費・未失効・本人が居て期限切れ（ちょうども）だけ `Expired`。
        assert_eq!(
            reinvitation_rejection(Some((false, false, 10, true)), 10),
            Rejection::Expired
        );
        for row in [
            (true, false, 10, true),
            (false, true, 10, true),
            (false, false, 10, false),
            (false, false, 10, true),
        ] {
            let now = if row.3 && !row.0 && !row.1 { 9 } else { 11 };
            assert_eq!(
                reinvitation_rejection(Some(row), now),
                Rejection::AlreadyConsumed,
                "{row:?}"
            );
        }
    }

    #[test]
    fn attempt_rows_mapping() {
        assert_eq!(rows_from_conditional_write(1, 1), Ok(()));
        assert_eq!(
            rows_from_conditional_write(0, 1),
            Err(StoreError::Rejected(Rejection::AlreadyConsumed))
        );
        assert_eq!(rows_from_conditional_write(1, 2), Err(StoreError::Unknown));
        assert_eq!(rows_from_conditional_write(0, 0), Err(StoreError::Unknown));
        assert_eq!(
            classify(Some("23505"), Some(ATTEMPT_CONSTRAINT)),
            StoreError::Rejected(Rejection::AlreadyRegistered)
        );
    }

    #[test]
    fn reinvitation_sql_never_inserts_a_principal() {
        assert!(!CONSUME_REINVITATION.contains("INSERT"));
        assert!(CONSUME_REINVITATION.contains("NOT r.revoked"));
        assert!(CONSUME_REINVITATION.contains("r.issuer_principal_id IS NOT NULL"));
        assert!(!CLASSIFY_REINVITATION.contains("UPDATE"));
        assert!(!MATCH_ATTEMPT.contains("INSERT"));
    }

    #[test]
    fn expect_one_only_accepts_one() {
        assert_eq!(expect_one(1), Ok(()));
        assert_eq!(expect_one(0), Err(StoreError::Unknown));
        assert_eq!(expect_one(2), Err(StoreError::Unknown));
    }

    #[test]
    fn kind_names_are_distinct() {
        let kinds = [
            ChangeKind::Issuance,
            ChangeKind::Revocation,
            ChangeKind::Link,
            ChangeKind::Unlink,
            ChangeKind::PrincipalCreation,
            ChangeKind::FirstPasskeyGrantIssuance,
            ChangeKind::FirstPasskeyGrantConsumption,
            ChangeKind::AdministratorInvitationIssuance,
            ChangeKind::Suspension,
            ChangeKind::Resumption,
            ChangeKind::AdministratorReinvitationIssuance,
            ChangeKind::Deletion,
        ];
        let mut names: Vec<_> = kinds
            .iter()
            .map(|k| kind_name(*k).expect("known"))
            .collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), kinds.len());
    }

    #[test]
    fn hash_is_32_bytes_and_input_dependent() {
        let a = invitation("a");
        let b = invitation("b");
        assert_eq!(secret_sha256(&a).len(), 32);
        assert_eq!(secret_sha256(&a), secret_sha256(&a));
        assert_ne!(secret_sha256(&a), secret_sha256(&b));
    }
}
