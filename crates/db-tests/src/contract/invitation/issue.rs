//! 招待の発行の契約ケース（TASK-245 1/8。LIFE-7・SESS-38・IDLK-26）。
//!
//! 発行は操作中のセッションの条件を書き込みの中で確かめる。連絡先の無い発行は型で作れないのでケースを持たない。
//! 保存の形（ハッシュだけ）は読み返しの口では見えないので、DB ごとのダンプの走査が見る。
//! 見ないもの: 全ケースが逐次の呼び出しなので、条件の確認と書き込みを分けた実装（AUDB-2 違反）、同じ値の同時発行、
//! 記録の書き込みの途中失敗は検知しない。このケースの合格で原子性を確かめたと読まない。
//! 参照実装・偽の実装の合格は、組込み先の合格にも `LIFE-7`・`SESS-38` の確定にも数えない（ACPT-7）。
//! 失敗の理由は段の名前だけで、ID・招待の値・連絡先を出さない（SECR-23〜27）。

use super::{InvitationReadBack, RedemptionEffects};
use crate::contract::session::{SessionValueHashSource, assign_standard_scope};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ActingSessionCondition, AuthenticatedSession, ChangeKind, Contact, CredentialId,
    InvitationIssuance, InvitationRedemption, InvitationStore, PresentedInvitation,
    PresentedSession, PrincipalId, Recorded, RegistrationBinding, Rejection, SessionId,
    SessionLineageId, SessionRecord, SessionRenewal, SessionRevocation, SessionScope,
    SessionScopeAssignment, SessionStore, StoreError, WebauthnStateId,
};
use fandhe_auth_secret::SecretString;
use std::future::Future;

/// このケース表の ID の先頭の印。
const TAG: u8 = 0xB9;
/// セッションの作成時刻・発行の時刻・セッションの絶対期限・招待の期限。
const CREATED: i64 = 1_000;
const NOW: i64 = 2_000;
const SESSION_EXPIRES: i64 = 10_000;
const EXPIRES: i64 = 1_000_000;

/// 発行の観測専用の読み返し（仮称）。既定の実装は置かない（HOST-23）。
pub trait InvitationIssueReadBack: Send + Sync {
    /// 招待の操作の記録のうち、指定した本人を対象にする件数。
    fn count_issuer_records(
        &self,
        issuer: &PrincipalId,
    ) -> impl Future<Output = Result<usize, StoreError>> + Send;

    /// 指定した値の招待の行の件数。
    fn count_invitation_rows(
        &self,
        invitation: &PresentedInvitation,
    ) -> impl Future<Output = Result<usize, StoreError>> + Send;
}

/// 発行のケース表。
pub fn issue_cases<
    S: InvitationStore
        + InvitationIssueReadBack
        + InvitationReadBack
        + SessionStore
        + SessionValueHashSource,
>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "LIFE-7/issue-then-redeem",
            run: issue_then_redeem::<S>,
        },
        Case {
            id: "SESS-38/issue-condition",
            run: condition_refused::<S>,
        },
        Case {
            id: "SESS-38/issue-condition-before-duplicate",
            run: condition_before_duplicate::<S>,
        },
        Case {
            id: "LIFE-7/issue-no-overwrite",
            run: no_overwrite::<S>,
        },
        Case {
            id: "SESS-38/issue-after-session-renewal",
            run: after_renewal::<S>,
        },
    ]
}

/// 実行ごとに変わる値（SECR-23・SECR-26）。リテラルを書かない。
fn random_hex() -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    let part = |salt: u64| {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(salt);
        h.finish()
    };
    format!("{:016x}{:016x}", part(1), part(2))
}

fn secret() -> SecretString {
    SecretString::new(random_hex())
}

fn presented(value: &SecretString) -> Result<PresentedInvitation, String> {
    PresentedInvitation::new(value.clone()).ok_or_else(|| "invitation".to_owned())
}

/// 予約済みの無効なドメインの、実行ごとに変わる連絡先。
fn contact() -> Result<Contact, String> {
    Contact::new(format!("u{}@example.invalid", random_hex())).ok_or_else(|| "contact".to_owned())
}

fn principal(case: u8, who: u8) -> Result<PrincipalId, String> {
    PrincipalId::new(vec![TAG, case, who]).ok_or_else(|| "principal".to_owned())
}

/// ログインした本人の行。
struct IssuerSession {
    value: PresentedSession,
    id: SessionId,
    who: PrincipalId,
}

async fn insert<S: SessionStore + SessionValueHashSource>(
    store: &S,
    who: PrincipalId,
) -> Result<IssuerSession, String> {
    let value = PresentedSession::new(secret()).ok_or("presented")?;
    let lineage = SessionLineageId::new(random_hex().into_bytes()).ok_or("lineage")?;
    let record = SessionRecord::at_login(
        lineage,
        who.clone(),
        store.session_value_hash(&value),
        CREATED,
        SESSION_EXPIRES,
        CREATED,
    )
    .map_err(|_| "session record".to_string())?;
    store
        .insert_session(Recorded::new(record, ChangeKind::Issuance))
        .await
        .map_err(|_| "setup: insert not ok".to_owned())?;
    let id = match store.authenticate_session(&value, CREATED).await {
        Ok(Some(a)) => a.session().clone(),
        _ => return Err("setup: authenticate not ok".to_owned()),
    };
    Ok(IssuerSession { value, id, who })
}

/// 通常のスコープの行を作る。
async fn login<S: SessionStore + SessionValueHashSource>(
    store: &S,
    who: PrincipalId,
) -> Result<IssuerSession, String> {
    let login = insert(store, who).await?;
    assign_standard_scope(store, &login.value, CREATED).await?;
    Ok(login)
}

/// 発行を 1 回呼ぶ。外側の `Err` は準備の失敗。
async fn issue<S: InvitationStore>(
    store: &S,
    session: &SessionId,
    who: &PrincipalId,
    at_ms: i64,
    value: &SecretString,
    contact: &Contact,
    expires_at_ms: i64,
) -> Result<Result<(), StoreError>, String> {
    let acting = ActingSessionCondition::new(
        AuthenticatedSession::new(session.clone(), who.clone()),
        at_ms,
    );
    let issuance =
        InvitationIssuance::new(acting, presented(value)?, contact.clone(), expires_at_ms)
            .ok_or("issuance")?;
    Ok(store
        .issue_invitation(Recorded::new(issuance, ChangeKind::Issuance))
        .await)
}

async fn counts<S: InvitationIssueReadBack>(
    store: &S,
    who: &PrincipalId,
    value: &SecretString,
) -> Result<(usize, usize), String> {
    let records = store
        .count_issuer_records(who)
        .await
        .map_err(|_| "read back failed".to_owned())?;
    let rows = store
        .count_invitation_rows(&presented(value)?)
        .await
        .map_err(|_| "read back failed".to_owned())?;
    Ok((records, rows))
}

/// 発行した招待を消費する。`n` は作る本人を分ける番号。
async fn redeem<S: InvitationStore>(
    store: &S,
    case: u8,
    n: u8,
    value: &SecretString,
    now_ms: i64,
) -> Result<Result<(), StoreError>, String> {
    let id = |kind: u8| vec![TAG, case, n, kind];
    let redemption = InvitationRedemption::new(
        presented(value)?,
        PrincipalId::new(id(1)).ok_or("principal")?,
        CredentialId::new(id(2)).ok_or("credential")?,
        WebauthnStateId::new(id(3)).ok_or("state")?,
        RegistrationBinding::new(secret()).ok_or("binding")?,
    );
    Ok(store
        .redeem_invitation(
            Recorded::new(redemption, ChangeKind::PrincipalCreation),
            now_ms,
        )
        .await)
}

fn refused(kind: Rejection) -> Result<(), StoreError> {
    Err(StoreError::Rejected(kind))
}

fn issue_then_redeem<S>(store: &S) -> CaseFuture<'_>
where
    S: InvitationStore
        + InvitationIssueReadBack
        + InvitationReadBack
        + SessionStore
        + SessionValueHashSource,
{
    Box::pin(async move {
        let admin = login(store, principal(0, 1)?).await?;
        let (value, address) = (secret(), contact()?);
        let before = counts(store, &admin.who, &value).await?;
        if issue(store, &admin.id, &admin.who, NOW, &value, &address, EXPIRES).await? != Ok(()) {
            return Err("issue: not ok".to_owned());
        }
        let after = counts(store, &admin.who, &value).await?;
        if after != (before.0 + 1, 1) {
            return Err(format!("issue: records={} rows={}", after.0, after.1));
        }
        if redeem(store, 0, 1, &value, EXPIRES - 1).await? != Ok(()) {
            return Err("redeem: not ok".to_owned());
        }
        let created = PrincipalId::new(vec![TAG, 0, 1, 1]).ok_or("principal")?;
        let effects: RedemptionEffects = store
            .count_redemption_effects(std::slice::from_ref(&created))
            .await
            .map_err(|_| "read back failed".to_owned())?;
        if effects.contacts != 1 {
            return Err(format!("redeem: contacts={}", effects.contacts));
        }
        if redeem(store, 0, 2, &value, NOW).await? != refused(Rejection::AlreadyConsumed) {
            return Err("replay: not refused".to_owned());
        }
        let late = secret();
        if issue(
            store,
            &admin.id,
            &admin.who,
            NOW,
            &late,
            &contact()?,
            EXPIRES,
        )
        .await?
            != Ok(())
        {
            return Err("second issue: not ok".to_owned());
        }
        if redeem(store, 0, 3, &late, EXPIRES).await? != refused(Rejection::Expired) {
            return Err("at expiry: not expired".to_owned());
        }
        Ok(())
    })
}

fn condition_refused<S>(store: &S) -> CaseFuture<'_>
where
    S: InvitationStore + InvitationIssueReadBack + SessionStore + SessionValueHashSource,
{
    Box::pin(async move {
        let revoked = login(store, principal(1, 1)?).await?;
        let revocation = SessionRevocation::new(revoked.id.clone(), CREATED);
        store
            .revoke_session(Recorded::new(revocation, ChangeKind::Revocation))
            .await
            .map_err(|_| "setup: revoke not ok".to_owned())?;
        let expired = login(store, principal(1, 2)?).await?;
        let recovery = insert(store, principal(1, 3)?).await?;
        let scope = SessionScopeAssignment::new(
            recovery.id.clone(),
            SessionScope::RecoveryPasskeyRegistration,
            CREATED,
        );
        store
            .assign_session_scope(Recorded::new(scope, ChangeKind::Issuance))
            .await
            .map_err(|_| "setup: scope not ok".to_owned())?;
        let unscoped = insert(store, principal(1, 4)?).await?;
        let valid = login(store, principal(1, 5)?).await?;
        let other = principal(1, 6)?;
        let unknown = SessionId::new(random_hex()).ok_or("session")?;

        let cases = [
            ("revoked", &revoked.id, &revoked.who, NOW),
            ("expired", &expired.id, &expired.who, SESSION_EXPIRES),
            ("recovery scope", &recovery.id, &recovery.who, NOW),
            ("no scope", &unscoped.id, &unscoped.who, NOW),
            ("other principal", &valid.id, &other, NOW),
            ("unknown session", &unknown, &valid.who, NOW),
        ];
        for (stage, id, who, at_ms) in cases {
            let value = secret();
            let before = counts(store, who, &value).await?;
            let got = issue(store, id, who, at_ms, &value, &contact()?, EXPIRES).await?;
            if got != refused(Rejection::AlreadyConsumed) {
                return Err(format!("{stage}: not refused uniformly"));
            }
            if counts(store, who, &value).await? != (before.0, 0) {
                return Err(format!("{stage}: something changed"));
            }
        }
        // 陽性対照: 有効なセッションなら通る。
        let value = secret();
        let got = issue(
            store,
            &valid.id,
            &valid.who,
            NOW,
            &value,
            &contact()?,
            EXPIRES,
        )
        .await?;
        if got != Ok(()) {
            return Err("control: not ok".to_owned());
        }
        Ok(())
    })
}

fn condition_before_duplicate<S>(store: &S) -> CaseFuture<'_>
where
    S: InvitationStore + InvitationIssueReadBack + SessionStore + SessionValueHashSource,
{
    Box::pin(async move {
        let admin = login(store, principal(2, 1)?).await?;
        let value = secret();
        if issue(
            store,
            &admin.id,
            &admin.who,
            NOW,
            &value,
            &contact()?,
            EXPIRES,
        )
        .await?
            != Ok(())
        {
            return Err("issue: not ok".to_owned());
        }
        let revocation = SessionRevocation::new(admin.id.clone(), NOW);
        store
            .revoke_session(Recorded::new(revocation, ChangeKind::Revocation))
            .await
            .map_err(|_| "setup: revoke not ok".to_owned())?;
        let got = issue(
            store,
            &admin.id,
            &admin.who,
            NOW,
            &value,
            &contact()?,
            EXPIRES,
        )
        .await?;
        if got != refused(Rejection::AlreadyConsumed) {
            return Err("revoked and duplicate: condition not judged first".to_owned());
        }
        Ok(())
    })
}

fn no_overwrite<S>(store: &S) -> CaseFuture<'_>
where
    S: InvitationStore + InvitationIssueReadBack + SessionStore + SessionValueHashSource,
{
    Box::pin(async move {
        let admin = login(store, principal(3, 1)?).await?;
        let (value, address) = (secret(), contact()?);
        let before = counts(store, &admin.who, &value).await?;
        if issue(store, &admin.id, &admin.who, NOW, &value, &address, EXPIRES).await? != Ok(()) {
            return Err("issue: not ok".to_owned());
        }
        // 同じ連絡先の別の招待。元の連絡先が残ったことを、後の消費の拒否で見る。
        let twin = secret();
        if issue(store, &admin.id, &admin.who, NOW, &twin, &address, EXPIRES).await? != Ok(()) {
            return Err("twin issue: not ok".to_owned());
        }
        let got = issue(
            store,
            &admin.id,
            &admin.who,
            NOW,
            &value,
            &contact()?,
            EXPIRES * 2,
        )
        .await?;
        if got != refused(Rejection::AlreadyRegistered) {
            return Err("duplicate: not already_registered".to_owned());
        }
        let after = counts(store, &admin.who, &value).await?;
        if after != (before.0 + 2, 1) {
            return Err(format!("duplicate: records={} rows={}", after.0, after.1));
        }
        if redeem(store, 3, 1, &value, EXPIRES).await? != refused(Rejection::Expired) {
            return Err("duplicate: expiry overwritten".to_owned());
        }
        if redeem(store, 3, 2, &value, EXPIRES - 1).await? != Ok(()) {
            return Err("duplicate: original not usable".to_owned());
        }
        if redeem(store, 3, 3, &twin, NOW).await? != refused(Rejection::AlreadyRegistered) {
            return Err("duplicate: contact overwritten".to_owned());
        }
        Ok(())
    })
}

fn after_renewal<S>(store: &S) -> CaseFuture<'_>
where
    S: InvitationStore + InvitationIssueReadBack + SessionStore + SessionValueHashSource,
{
    Box::pin(async move {
        let admin = login(store, principal(4, 1)?).await?;
        let next = PresentedSession::new(secret()).ok_or("presented")?;
        let renewal = SessionRenewal::new(store.session_value_hash(&next), CREATED);
        store
            .renew_session_value(
                &admin.value,
                Recorded::new(renewal, ChangeKind::Reauthentication),
            )
            .await
            .map_err(|_| "setup: renew not ok".to_owned())?;
        let value = secret();
        let before = counts(store, &admin.who, &value).await?;
        let got = issue(
            store,
            &admin.id,
            &admin.who,
            NOW,
            &value,
            &contact()?,
            EXPIRES,
        )
        .await?;
        if got != refused(Rejection::AlreadyConsumed) {
            return Err("old id: not refused".to_owned());
        }
        if counts(store, &admin.who, &value).await? != (before.0, 0) {
            return Err("old id: something changed".to_owned());
        }
        let id = match store.authenticate_session(&next, NOW).await {
            Ok(Some(a)) => a.session().clone(),
            _ => return Err("setup: new value not accepted".to_owned()),
        };
        if issue(store, &id, &admin.who, NOW, &value, &contact()?, EXPIRES).await? != Ok(()) {
            return Err("new id: not ok".to_owned());
        }
        Ok(())
    })
}
