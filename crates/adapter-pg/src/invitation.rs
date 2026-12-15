//! `InvitationStore` の PostgreSQL 実装（AUDB-14）。試験専用で、本番の DB 実装ではない。
//!
//! 招待の消費・本人の作成・最初の credential の登録・記録を 1 トランザクションで書く。
//! 招待の値は鍵なしの SHA-256 だけで保存する（SECR-4）。参照実装の合格は組込み先の合格に数えず、
//! AUDB-14 の確定の範囲を広げない（ACPT-7）。失敗の注入・同時消費の契約テストは `tests/invitation_contract_pg.rs`、変異 M6-1 は同ファイルと db-tests の `tests/mutation/invitation_m6_1.rs`（TASK-592 4/4）。

use std::fmt;

use fandhe_auth_core::db_contract::{
    ChangeKind, InvitationRedemption, InvitationStore, PresentedInvitation, Recorded, Rejection,
    StoreError,
};
use sqlx::PgPool;

use crate::credential;

const PRINCIPAL_CONSTRAINT: &str = "principals_principal_id_key";

/// 招待。平文・可逆な形の列は持たない（SECR-4）。時刻は UTC ミリ秒の整数だけ（AUDB-16）。
const INVITATIONS_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS invitations (\
    secret_sha256 bytea NOT NULL CHECK (octet_length(secret_sha256) = 32), \
    expires_at_ms bigint NOT NULL, \
    consumed boolean NOT NULL DEFAULT FALSE, \
    CONSTRAINT invitations_secret_sha256_key PRIMARY KEY (secret_sha256))";

pub(crate) const PRINCIPALS_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS principals (\
    principal_id bytea NOT NULL CHECK (octet_length(principal_id) > 0), \
    CONSTRAINT principals_principal_id_key PRIMARY KEY (principal_id))";

/// 記録の観測用の表。文字列・JSON・秘密値の欄を持たない（HOST-10・SECR-23）。
const CHANGE_RECORDS_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS change_records (\
    principal_id bytea NOT NULL CHECK (octet_length(principal_id) > 0), \
    kind text NOT NULL CHECK (kind IN ('issuance', 'revocation', 'link', 'unlink', \
    'principal_creation', 'first_passkey_grant_issuance', 'first_passkey_grant_consumption')))";

const SEED: &str = "INSERT INTO invitations (secret_sha256, expires_at_ms) VALUES ($1, $2)";

/// 条件付きの 1 文の消費。読んでから書かない（AUDB-2・AUDB-15）。
const CONSUME: &str = "UPDATE invitations SET consumed = TRUE \
    WHERE secret_sha256 = $1 AND consumed = FALSE AND $2 < expires_at_ms";

/// 0 行だったときの分類専用の読み取り。同じトランザクションで行い、何も書かない。
const CLASSIFY_READ: &str =
    "SELECT consumed, expires_at_ms FROM invitations WHERE secret_sha256 = $1";

const INSERT_PRINCIPAL: &str = "INSERT INTO principals (principal_id) VALUES ($1)";
const INSERT_RECORD: &str = "INSERT INTO change_records (principal_id, kind) VALUES ($1, $2)";

/// 表を作る。試験の準備専用で migration ではない（本番の migration は組込み先）。
/// `credentials` は AUDB-8 の一意を同じ制約で守るため、credential 登録と同じ定義を使う。
pub async fn install_invitation_schema(pool: &PgPool) -> Result<(), sqlx::Error> {
    for ddl in [
        INVITATIONS_SCHEMA,
        PRINCIPALS_SCHEMA,
        credential::SCHEMA,
        CHANGE_RECORDS_SCHEMA,
    ] {
        sqlx::query(ddl).execute(pool).await?;
    }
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
        sqlx::query(SEED)
            .bind(secret_sha256(invitation))
            .bind(expires_at_ms)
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
        let kinds: Option<Vec<&'static str>> =
            records.iter().map(|r| kind_name(r.kind())).collect();
        async move {
            let kinds = kinds.ok_or(StoreError::Unknown)?;
            let mut tx = pool.begin().await.map_err(|e| classify_sqlx(&e))?;
            let args = RedeemArgs {
                hash: &hash,
                principal: &principal,
                credential_id: &credential_id,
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
    // SECR-16: expose はハッシュ化の直前だけ。
    ring::digest::digest(
        &ring::digest::SHA256,
        invitation.secret().expose().as_bytes(),
    )
    .as_ref()
    .to_vec()
}

/// 記録の種別名。未知の種別は `None`（`non_exhaustive`。飛ばさず操作ごと失敗させる。HOST-12）。
fn kind_name(kind: ChangeKind) -> Option<&'static str> {
    Some(match kind {
        ChangeKind::Issuance => "issuance",
        ChangeKind::Revocation => "revocation",
        ChangeKind::Link => "link",
        ChangeKind::Unlink => "unlink",
        ChangeKind::PrincipalCreation => "principal_creation",
        ChangeKind::FirstPasskeyGrantIssuance => "first_passkey_grant_issuance",
        ChangeKind::FirstPasskeyGrantConsumption => "first_passkey_grant_consumption",
        _ => return None,
    })
}

/// 消費が 0 行だったときの拒否の分類。無い・消費済み・同時に先を越された場合は区別しない（THRT-25）。
/// 未消費で `now_ms >= expires_at` だけが期限切れ（AUDB-16）。
fn rejection_for(row: Option<(bool, i64)>, now_ms: i64) -> Rejection {
    match row {
        Some((false, expires_at_ms)) if now_ms >= expires_at_ms => Rejection::Expired,
        _ => Rejection::AlreadyConsumed,
    }
}

/// 1 行の挿入の行数から契約の結果へ。1 以外は成功に倒さない（AUDB-28）。
fn expect_one(rows_affected: u64) -> Result<(), StoreError> {
    if rows_affected == 1 {
        Ok(())
    } else {
        Err(StoreError::Unknown)
    }
}

/// SQLSTATE と制約名から契約の分類へ。既定は `Unknown`（AUDB-28）。
fn classify(code: Option<&str>, constraint: Option<&str>) -> StoreError {
    match (code, constraint) {
        (Some("23505"), Some(PRINCIPAL_CONSTRAINT | credential::UNIQUE_CONSTRAINT)) => {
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

impl InvitationStore for PgInvitationStore {
    fn record_registration_attempt(
        &self,
        _: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::RegistrationAttempt,
        >,
    ) -> impl std::future::Future<Output = Result<(), fandhe_auth_core::db_contract::StoreError>> + Send
    {
        // TODO(TASK-610): 実装は #839。成功と読まれる値は返さない。
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    fn match_registration_attempt(
        &self,
        _: &fandhe_auth_core::db_contract::RegistrationReplay,
    ) -> impl std::future::Future<
        Output = Result<
            Option<fandhe_auth_core::db_contract::PrincipalId>,
            fandhe_auth_core::db_contract::StoreError,
        >,
    > + Send {
        std::future::ready(Err(fandhe_auth_core::db_contract::StoreError::Unknown))
    }
    fn redeem_reinvitation(
        &self,
        _: fandhe_auth_core::db_contract::Recorded<
            fandhe_auth_core::db_contract::ReinvitationRedemption,
        >,
        _: i64,
    ) -> impl std::future::Future<
        Output = Result<fandhe_auth_core::db_contract::PrincipalId, StoreError>,
    > + Send {
        // TODO(TASK-610): 実装は #839。成功・本人 ID と読まれる値は返さない。
        std::future::ready(Err(StoreError::Unknown))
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

/// トランザクション内の全文。commit・rollback は呼び出し側が行う（AUDB-14）。
async fn redeem_statements(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    a: &RedeemArgs<'_>,
) -> Result<(), StoreError> {
    // 文 1: 招待の条件付き消費。0 行なら何も書かずに捨てる（ロールバック）。
    let consumed = sqlx::query(CONSUME)
        .bind(a.hash)
        .bind(a.now_ms)
        .execute(&mut **tx)
        .await
        .map_err(|e| classify_sqlx(&e))?
        .rows_affected();
    match consumed {
        1 => {}
        0 => {
            let row: Option<(bool, i64)> = sqlx::query_as(CLASSIFY_READ)
                .bind(a.hash)
                .fetch_optional(&mut **tx)
                .await
                .map_err(|e| classify_sqlx(&e))?;
            return Err(StoreError::Rejected(rejection_for(row, a.now_ms)));
        }
        _ => return Err(StoreError::Unknown),
    }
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

    // 文 4: 記録。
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
            rejection_for(Some((true, 10)), 0),
            Rejection::AlreadyConsumed
        );
        // 未消費で期限内（同時の消費に先を越された）。
        assert_eq!(
            rejection_for(Some((false, 10)), 9),
            Rejection::AlreadyConsumed
        );
        assert_eq!(rejection_for(Some((false, 10)), 10), Rejection::Expired);
        assert_eq!(rejection_for(Some((false, 10)), 11), Rejection::Expired);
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
