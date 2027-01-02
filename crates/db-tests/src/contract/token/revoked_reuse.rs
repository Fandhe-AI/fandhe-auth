//! 失効の操作の後も、消費済みの refresh の再提示が再利用と判定されることの契約テスト（TASK-617。AUDB-18・OPRV-44）。
//!
//! 流れは、系列を 2 回回転し、失効の操作を呼び、今の値の拒否と対象外の系列の回転を見る。消費済みの値は、別のクライアントには
//! 拒否されることを見てから、発行先が出し直す。
//! 期待は `TokenStore::rotate_refresh` の契約の文だけから出し、行が残るか・行数・通知の件数は問わない。
//! `revoke_sessions_by_connection` は表を分ける（[`revoked_reuse_connection_cases`]）。この操作は系列の失効までは
//! 約束せず、準備に [`SessionSeed`] が要り、PostgreSQL の参照実装が未実装（#5592）のため。
//! 系列 1 本の失効は `ledger_backed::lineages::lineage_cases`、認可コードの再提示は
//! [`exchange_lineage`](super::exchange_lineage) の表が見る。失効と回転の同時実行は見ない。
//! 今の値の拒否は持ち主のセッション・登録の失効だけでも満たすので、系列と `jti` の失効そのものはこの表で見ない。
//! 対象外の系列の消費済みの値と、期限の切れた消費済みの値の扱いも見ない。
//! 台帳の記録を付けない復旧の完了（`complete_recovery`。本番では使わない）の後は、`ledger_backed::lineages::lineage_cases` が見る。
//! 系列の通知の数は [`revoked_lineage_notice_cases`] が見る。
//! 失敗の理由は段の名前・試行・件数だけで、値・ID を出さない（SECR-23）。表の名前と id は仮称で人の確認待ち。
//! 合格は組込み先の合格にも確定にも数えない（ACPT-7）。

use super::agent_reuse::AgentLineageSeed;
use super::session_renewal::{insert_record, login_record};
use super::session_validity::SessionOwnedRefreshSeed;
use super::{Refresh, T, client, rotate, runtime_secret};
use crate::contract::session::{SessionSeed, SessionValueHashSource, assign_standard_scope};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ActingSessionAfter, ActingSessionCondition, AgentRegistrationId, AgentRegistrationRevocation,
    AuthenticatedSession, ChangeKind, CredentialId, CredentialRevocation, CredentialStore,
    NewCredential, OwnSessionRevocation, OwnSessionRevoked, PresentedSession, PrincipalId,
    PrincipalRevocation, PrincipalSessionsRevocation, Recorded, RefreshRotationOutcome,
    RevocationStore, SessionHandle, SessionId, SessionLineageId, SessionOrigin,
    SessionOriginRevocation, SessionRevocation, SessionScopeAssignment, SessionStore, StoreError,
    TokenStore,
};
use fandhe_auth_core::external_login::ConnectionId;

mod lineage_notice;
pub use lineage_notice::{revoked_lineage_interrupted_cases, revoked_lineage_notice_cases};

/// この表の jti と ID の印。
const TAG: u8 = 0xAD;
const ATTEMPTS: u32 = 2;
// 時刻は試験の値で、要件の値ではない（AUDB-16）。操作は無操作の期限と絶対期限の内に置く（SESS-19）。
const CREATED: i64 = T - 10;
const REVOKED_AT: i64 = T + 1;
const AFTER: i64 = T + 2;
const SESSION_EXP: i64 = T + 1_000_000;
const REFRESH_EXP: i64 = T + 10_000;

/// 失効の操作の後の再利用の判定のケース表（AUDB-18・OPRV-44）。0 件を合格と読まない（AUDB-6）。
///
/// [`revoked_reuse_connection_cases`] と合わせて流す。
pub fn revoked_reuse_cases<S>() -> Vec<Case<S>>
where
    S: SessionStore
        + SessionValueHashSource
        + TokenStore
        + SessionOwnedRefreshSeed
        + AgentLineageSeed
        + RevocationStore
        + CredentialStore,
{
    vec![
        Case {
            id: "AUDB-18/reuse-after-session",
            run: after_session::<S>,
        },
        Case {
            id: "AUDB-18/reuse-after-own-session",
            run: after_own_session::<S>,
        },
        Case {
            id: "AUDB-18/reuse-after-principal-sessions",
            run: after_principal_sessions::<S>,
        },
        Case {
            id: "AUDB-18/reuse-after-principal",
            run: after_principal::<S>,
        },
        Case {
            id: "AUDB-18/reuse-after-agent-registration",
            run: after_agent_registration::<S>,
        },
        Case {
            id: "AUDB-18/reuse-after-credential",
            run: after_credential::<S>,
        },
        Case {
            id: "AUDB-18/reuse-after-session-rotation",
            run: after_session_rotation::<S>,
        },
    ]
}

/// 接続 ID での失効の後の再利用の判定のケース表（AUDB-18・AUDB-78）。0 件を合格と読まない（AUDB-6）。
///
/// 見るのは、今の値の回転の拒否、別の接続の系列が `Rotated` になること、消費済みの値の再利用の判定だけ。
/// この表だけで系譜の失効を満たしたとは読まない。
/// [`SessionSeed`] の置く行は、通常のスコープにするか、スコープの未保存（後から割り当てられる）にし、
/// 表の時刻で期限が切れないようにする。
pub fn revoked_reuse_connection_cases<S>() -> Vec<Case<S>>
where
    S: SessionStore + SessionSeed + TokenStore + SessionOwnedRefreshSeed,
{
    vec![Case {
        id: "AUDB-18/reuse-after-connection",
        run: after_connection::<S>,
    }]
}

/// 消費済みの値 2 つと今の値 1 つを持つ系列。
struct Lineage([Refresh; 3]);

/// 本人のログイン中のセッション。
struct Login {
    value: PresentedSession,
    id: SessionId,
    handle: SessionHandle,
}

/// ケースと試行の中で、重ならない番号を配る。
struct Numbers {
    case: u8,
    attempt: u32,
    used: u8,
}

impl Numbers {
    fn new(case: u8, attempt: u32) -> Self {
        Self {
            case,
            attempt,
            used: 0,
        }
    }

    fn ctx(&self, what: &str) -> String {
        format!("attempt {}: {what}", self.attempt)
    }

    fn next(&mut self) -> Result<u8, String> {
        self.used = self.used.checked_add(1).ok_or("numbers exhausted")?;
        Ok(self.used)
    }

    fn bytes(&mut self) -> Result<Vec<u8>, String> {
        let mut out = vec![TAG, self.case, self.next()?];
        out.extend_from_slice(&self.attempt.to_be_bytes());
        Ok(out)
    }

    fn refresh(&mut self) -> Result<Refresh, String> {
        let mut jti = self.bytes()?;
        jti.resize(16, 0);
        Ok(Refresh {
            plain: runtime_secret(self.case, self.used, self.attempt),
            jti,
        })
    }

    fn value(&mut self) -> Result<PresentedSession, String> {
        let n = self.next()?;
        PresentedSession::new(runtime_secret(TAG ^ self.case, n, self.attempt))
            .ok_or_else(|| "presented".to_owned())
    }

    fn principal(&mut self) -> Result<PrincipalId, String> {
        PrincipalId::new(self.bytes()?).ok_or_else(|| "principal".to_owned())
    }
}

/// `who` の通常のスコープのセッションを足す。
async fn login<S: SessionStore + SessionValueHashSource>(
    store: &S,
    n: &mut Numbers,
    who: &PrincipalId,
) -> Result<Login, String> {
    let value = n.value()?;
    // 本体が作る形（22 文字の正準な base64url）に合わせる。
    let number = n.next()?;
    let text = format!("reuse-{}-{number}-{}", n.case, n.attempt);
    let handle = SessionHandle::new(format!("{text:0>21}A")).ok_or("handle")?;
    let lineage = SessionLineageId::new(n.bytes()?).ok_or("lineage")?;
    let value_hash = store.session_value_hash(&value);
    let record =
        login_record(lineage, who, value_hash, CREATED, SESSION_EXP)?.with_handle(handle.clone());
    let id = insert_record(store, &value, record, n.attempt, CREATED + 1).await?;
    assign_standard_scope(store, &value, CREATED + 1)
        .await
        .map_err(|e| n.ctx(&e))?;
    Ok(Login { value, id, handle })
}

/// 置いた系列を 2 回回転する。
async fn rotate_twice<S: TokenStore>(
    store: &S,
    n: &mut Numbers,
    first: Refresh,
) -> Result<Lineage, String> {
    let values = [first, n.refresh()?, n.refresh()?];
    for pair in values.windows(2) {
        let out = rotate(store, &pair[0], &pair[1], REFRESH_EXP, T)?.await;
        if out != Ok(RefreshRotationOutcome::Rotated) {
            return Err(n.ctx("setup rotation was not Rotated"));
        }
    }
    Ok(Lineage(values))
}

/// `session` が持ち主の系列を `count` 本置いて `out` に足す。
async fn owned<S: TokenStore + SessionOwnedRefreshSeed>(
    store: &S,
    n: &mut Numbers,
    session: &SessionId,
    count: usize,
    out: &mut Vec<Lineage>,
) -> Result<(), String> {
    for _ in 0..count {
        let first = n.refresh()?;
        store
            .seed_session_refresh(session, &first.issue(REFRESH_EXP)?, &client()?)
            .await
            .map_err(|_| n.ctx("setup seed refresh failed"))?;
        out.push(rotate_twice(store, n, first).await?);
    }
    Ok(())
}

/// `who` の登録を 1 件置き、その系列を `count` 本置いて `out` に足す。
async fn agent<S: TokenStore + AgentLineageSeed>(
    store: &S,
    n: &mut Numbers,
    who: &PrincipalId,
    count: usize,
    out: &mut Vec<Lineage>,
) -> Result<AgentRegistrationId, String> {
    let registration = AgentRegistrationId::new(n.bytes()?).ok_or("registration")?;
    store
        // 登録が持ち主の系列の発行先は、登録に保存したクライアント（`TokenStore` の説明）。系列と同じ値で置く。
        .seed_agent(&registration, who, super::CLIENT)
        .await
        .map_err(|_| n.ctx("setup seed registration failed"))?;
    for _ in 0..count {
        let first = n.refresh()?;
        store
            .seed_agent_lineage(&registration, &first.issue(REFRESH_EXP)?, &client()?)
            .await
            .map_err(|_| n.ctx("setup seed agent refresh failed"))?;
        out.push(rotate_twice(store, n, first).await?);
    }
    Ok(registration)
}

/// 失効の後の状態を見る。対象の今の値は拒否、対象外は回転でき、最後に対象の消費済みの値が再利用と判定される。
///
/// 再提示は最後に置く。登録の系列の再利用は登録とほかの系列も失効させる（AUDB-55）。
async fn verify<S: TokenStore>(
    store: &S,
    n: &mut Numbers,
    revoked: &[Lineage],
    kept: &[Lineage],
) -> Result<(), String> {
    for Lineage([_, _, current]) in revoked {
        let out = rotate(store, current, &n.refresh()?, REFRESH_EXP, AFTER)?.await;
        if !matches!(out, Err(StoreError::Rejected(_))) {
            return Err(n.ctx("rotation of the current value after revocation was not rejected"));
        }
    }
    for Lineage([_, _, current]) in kept {
        let out = rotate(store, current, &n.refresh()?, REFRESH_EXP, AFTER)?.await;
        if out != Ok(RefreshRotationOutcome::Rotated) {
            return Err(n.ctx("rotation of a lineage out of scope was not Rotated"));
        }
    }
    // 発行先でないクライアントには、失効の後も消費済みの値を一様に拒否する（再利用の判定より先）。
    let stranger = super::client_of(b"Token-Contract-Stranger")?;
    for Lineage([oldest, middle, _]) in revoked {
        for consumed in [oldest, middle] {
            let next = n.refresh()?;
            let out =
                super::rotate_as(store, &stranger, consumed, &next, REFRESH_EXP, AFTER)?.await;
            if !matches!(out, Err(StoreError::Rejected(_))) {
                return Err(n.ctx("replay by another client after revocation was not rejected"));
            }
        }
    }
    let mut missed = 0usize;
    for Lineage([oldest, middle, _]) in revoked {
        for consumed in [oldest, middle] {
            let out = rotate(store, consumed, &n.refresh()?, REFRESH_EXP, AFTER)?.await;
            if out != Ok(RefreshRotationOutcome::ReuseDetected) {
                missed += 1;
            }
        }
    }
    if missed > 0 {
        return Err(n.ctx(&format!(
            "replay of consumed values was not ReuseDetected: {missed} of {}",
            revoked.len() * 2
        )));
    }
    Ok(())
}

fn revocation<C>(change: C) -> Recorded<C> {
    Recorded::new(change, ChangeKind::Revocation)
}

fn after_session<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore
        + SessionValueHashSource
        + TokenStore
        + SessionOwnedRefreshSeed
        + RevocationStore,
{
    Box::pin(async move {
        for attempt in 0..ATTEMPTS {
            let n = &mut Numbers::new(1, attempt);
            let (who, other) = (n.principal()?, n.principal()?);
            let target = login(store, n, &who).await?;
            let sibling = login(store, n, &who).await?;
            let stranger = login(store, n, &other).await?;
            let (mut revoked, mut kept) = (Vec::new(), Vec::new());
            owned(store, n, &target.id, 2, &mut revoked).await?;
            owned(store, n, &sibling.id, 1, &mut kept).await?;
            owned(store, n, &stranger.id, 1, &mut kept).await?;

            store
                .revoke_session_with_notice(revocation(SessionRevocation::new(
                    target.id, REVOKED_AT,
                )))
                .await
                .map_err(|_| n.ctx("operation was not Ok"))?;
            verify(store, n, &revoked, &kept).await?;
        }
        Ok(())
    })
}

/// 操作中でないセッションを失効させてから、操作中のセッション自身を失効させる。
fn after_own_session<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore
        + SessionValueHashSource
        + TokenStore
        + SessionOwnedRefreshSeed
        + RevocationStore,
{
    Box::pin(async move {
        for attempt in 0..ATTEMPTS {
            let n = &mut Numbers::new(2, attempt);
            let (who, other) = (n.principal()?, n.principal()?);
            let current = login(store, n, &who).await?;
            let another = login(store, n, &who).await?;
            let sibling = login(store, n, &who).await?;
            let stranger = login(store, n, &other).await?;
            let (mut revoked, mut kept) = (Vec::new(), Vec::new());
            owned(store, n, &current.id, 2, &mut revoked).await?;
            owned(store, n, &another.id, 2, &mut revoked).await?;
            owned(store, n, &sibling.id, 1, &mut kept).await?;
            owned(store, n, &stranger.id, 1, &mut kept).await?;

            for (handle, want) in [
                (another.handle, OwnSessionRevoked::Other),
                (current.handle, OwnSessionRevoked::Current),
            ] {
                let change =
                    OwnSessionRevocation::new(who.clone(), handle, current.id.clone(), REVOKED_AT);
                let out = store
                    .revoke_own_session_with_notice(revocation(change))
                    .await;
                if out != Ok(want) {
                    return Err(n.ctx("operation did not report the expected target"));
                }
            }
            verify(store, n, &revoked, &kept).await?;
        }
        Ok(())
    })
}

/// `keep_session` なしと、ありの 2 通り。登録の系列は変わらない。
fn after_principal_sessions<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore
        + SessionValueHashSource
        + TokenStore
        + SessionOwnedRefreshSeed
        + AgentLineageSeed
        + RevocationStore,
{
    Box::pin(async move {
        for attempt in 0..ATTEMPTS {
            let n = &mut Numbers::new(3, attempt);
            for keep in [false, true] {
                let (who, other) = (n.principal()?, n.principal()?);
                let first = login(store, n, &who).await?;
                let second = login(store, n, &who).await?;
                let stranger = login(store, n, &other).await?;
                let (mut revoked, mut kept) = (Vec::new(), Vec::new());
                owned(store, n, &first.id, 2, &mut revoked).await?;
                owned(store, n, &second.id, 2, &mut revoked).await?;
                owned(store, n, &stranger.id, 1, &mut kept).await?;
                agent(store, n, &who, 1, &mut kept).await?;
                let keep_session = if keep {
                    let staying = login(store, n, &who).await?;
                    owned(store, n, &staying.id, 1, &mut kept).await?;
                    Some(staying.id)
                } else {
                    None
                };

                let change = PrincipalSessionsRevocation::new(who, keep_session, REVOKED_AT);
                store
                    .revoke_principal_sessions_with_notice(revocation(change))
                    .await
                    .map_err(|_| n.ctx("operation was not Ok"))?;
                verify(store, n, &revoked, &kept).await?;
            }
        }
        Ok(())
    })
}

/// 本人のセッションの系列と登録の系列。
fn after_principal<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore
        + SessionValueHashSource
        + TokenStore
        + SessionOwnedRefreshSeed
        + AgentLineageSeed
        + RevocationStore,
{
    Box::pin(async move {
        for attempt in 0..ATTEMPTS {
            let n = &mut Numbers::new(4, attempt);
            let (who, other) = (n.principal()?, n.principal()?);
            let first = login(store, n, &who).await?;
            let second = login(store, n, &who).await?;
            let stranger = login(store, n, &other).await?;
            let (mut revoked, mut kept) = (Vec::new(), Vec::new());
            owned(store, n, &first.id, 2, &mut revoked).await?;
            owned(store, n, &second.id, 2, &mut revoked).await?;
            agent(store, n, &who, 2, &mut revoked).await?;
            agent(store, n, &who, 1, &mut revoked).await?;
            owned(store, n, &stranger.id, 1, &mut kept).await?;
            agent(store, n, &other, 1, &mut kept).await?;

            store
                .revoke_principal_with_notice(revocation(PrincipalRevocation::new(who, REVOKED_AT)))
                .await
                .map_err(|_| n.ctx("operation was not Ok"))?;
            verify(store, n, &revoked, &kept).await?;
        }
        Ok(())
    })
}

fn after_agent_registration<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore
        + SessionValueHashSource
        + TokenStore
        + SessionOwnedRefreshSeed
        + AgentLineageSeed
        + RevocationStore,
{
    Box::pin(async move {
        for attempt in 0..ATTEMPTS {
            let n = &mut Numbers::new(5, attempt);
            let who = n.principal()?;
            let session = login(store, n, &who).await?;
            let (mut revoked, mut kept) = (Vec::new(), Vec::new());
            let target = agent(store, n, &who, 2, &mut revoked).await?;
            agent(store, n, &who, 1, &mut kept).await?;
            owned(store, n, &session.id, 1, &mut kept).await?;

            let change = AgentRegistrationRevocation::new(target, REVOKED_AT);
            store
                .revoke_agent_registration_with_notice(revocation(change))
                .await
                .map_err(|_| n.ctx("operation was not Ok"))?;
            verify(store, n, &revoked, &kept).await?;
        }
        Ok(())
    })
}

/// 認証手段の失効（台帳の記録なし）。`keep_session` なしと、ありの 2 通り。
fn after_credential<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore
        + SessionValueHashSource
        + TokenStore
        + SessionOwnedRefreshSeed
        + AgentLineageSeed
        + RevocationStore
        + CredentialStore,
{
    Box::pin(async move {
        for attempt in 0..ATTEMPTS {
            let n = &mut Numbers::new(6, attempt);
            for keep in [false, true] {
                let (who, other) = (n.principal()?, n.principal()?);
                let credential = CredentialId::new(n.bytes()?).ok_or("credential id")?;
                store
                    .register_credential(&NewCredential::new(who.clone(), credential.clone()))
                    .await
                    .map_err(|_| n.ctx("setup register credential failed"))?;
                let first = login(store, n, &who).await?;
                let second = login(store, n, &who).await?;
                let stranger = login(store, n, &other).await?;
                let (mut revoked, mut kept) = (Vec::new(), Vec::new());
                owned(store, n, &first.id, 2, &mut revoked).await?;
                owned(store, n, &second.id, 2, &mut revoked).await?;
                owned(store, n, &stranger.id, 1, &mut kept).await?;
                agent(store, n, &who, 1, &mut kept).await?;
                let (acting, after) = if keep {
                    let staying = login(store, n, &who).await?;
                    owned(store, n, &staying.id, 1, &mut kept).await?;
                    (staying.id, ActingSessionAfter::Keep)
                } else {
                    (first.id.clone(), ActingSessionAfter::Revoke)
                };

                let session = AuthenticatedSession::new(acting, who);
                let acting = ActingSessionCondition::new(session, REVOKED_AT);
                let change = CredentialRevocation::new(acting, credential, after);
                store
                    .revoke_credential_with_notice(revocation(change))
                    .await
                    .map_err(|_| n.ctx("operation was not Ok"))?;
                verify(store, n, &revoked, &kept).await?;
            }
        }
        Ok(())
    })
}

/// ログインの値の入れ替え（`rotate_session_with_notice`）は旧い行を失効させる。
fn after_session_rotation<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore + SessionValueHashSource + TokenStore + SessionOwnedRefreshSeed,
{
    Box::pin(async move {
        for attempt in 0..ATTEMPTS {
            let n = &mut Numbers::new(7, attempt);
            let who = n.principal()?;
            let old = login(store, n, &who).await?;
            let sibling = login(store, n, &who).await?;
            let (mut revoked, mut kept) = (Vec::new(), Vec::new());
            owned(store, n, &old.id, 2, &mut revoked).await?;
            owned(store, n, &sibling.id, 1, &mut kept).await?;

            let value = n.value()?;
            let lineage = SessionLineageId::new(n.bytes()?).ok_or("lineage")?;
            let value_hash = store.session_value_hash(&value);
            let record = login_record(lineage, &who, value_hash, REVOKED_AT, SESSION_EXP)?;
            let record =
                Recorded::new(record, ChangeKind::Issuance).with_kind(ChangeKind::Revocation);
            store
                .rotate_session_with_notice(&old.value, record)
                .await
                .map_err(|_| n.ctx("operation was not Ok"))?;
            verify(store, n, &revoked, &kept).await?;
        }
        Ok(())
    })
}

fn after_connection<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore + SessionSeed + TokenStore + SessionOwnedRefreshSeed,
{
    Box::pin(async move {
        for attempt in 0..ATTEMPTS {
            let n = &mut Numbers::new(8, attempt);
            let connected_by = |name: &str| {
                ConnectionId::new(format!("revoked-reuse-{name}-{attempt}"))
                    .map(SessionOrigin::ExternalLogin)
                    .map_err(|_| "connection".to_owned())
            };
            let (target, other) = (connected_by("target")?, connected_by("other")?);
            let (mut revoked, mut kept) = (Vec::new(), Vec::new());
            for (from, count, targeted) in
                [(&target, 2, true), (&target, 2, true), (&other, 1, false)]
            {
                let out = if targeted { &mut revoked } else { &mut kept };
                let who = n.principal()?;
                let id = SessionId::new(format!("revoked-reuse-{}-{attempt}", n.next()?))
                    .ok_or("session id")?;
                store
                    .seed_session(&id, &who, from)
                    .await
                    .map_err(|_| n.ctx("setup seed session failed"))?;
                // 置いた行が通常のスコープならこの割り当ては拒否されうる。結果は次の回転で確かめる。
                let scope = SessionScopeAssignment::standard(id.clone(), CREATED);
                let _ = store
                    .assign_session_scope(Recorded::new(scope, ChangeKind::Issuance))
                    .await;
                owned(store, n, &id, count, out).await?;
            }

            let change =
                SessionOriginRevocation::new(target, None, REVOKED_AT).ok_or("revocation")?;
            store
                .revoke_sessions_by_connection(revocation(change))
                .await
                .map_err(|_| n.ctx("operation was not Ok"))?;
            verify(store, n, &revoked, &kept).await?;
        }
        Ok(())
    })
}
