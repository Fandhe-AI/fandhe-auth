//! 失効・期限切れの認証セッションが持ち主の refresh は回転できないことの契約テスト（TASK-609 7/8。AUDB-48・OPRV-53）。
//!
//! 合格は一様の拒否（未知の値と同じ `Rejected`）だけで、成否不明・再試行可・別の拒否は合格に数えない（AUDB-28・AUDB-30）。
//! 失効は `SessionStore::revoke_session` で行う（系列の失効の口は使わない。使うとセッションを見ない実装も通る）。
//! 時刻は引数で渡す（AUDB-16）。理由は段の名前・試行・件数だけ（SECR-23〜27）。AUDB-48 は検討中で、参照実装の合格は組込み先の合格に数えない（ACPT-7）。

use super::{
    ATTEMPTS, Refresh, RefreshReuseEffects, RefreshReuseReadBack, T, client, rotate, runtime_secret,
};
use crate::contract::session::SessionExpirySeed;
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    AuthCodeClientId, ChangeKind, NewRefresh, Recorded, RefreshJti, RefreshRotationOutcome,
    SessionId, SessionRevocation, SessionStore, StoreError, TokenStore,
};
use std::future::Future;

/// このケース群の jti の印。
const TAG_SESSION: u8 = 0xC9;
/// 長い期限のセッションの絶対期限と、refresh の期限。
const LONG: i64 = T + 1_000_000;
const REFRESH_EXP: i64 = T + 10_000;
/// 期限切れのケースのセッションの絶対期限。refresh の期限より十分手前。
const SHORT: i64 = T + 100;

/// 試験の準備専用（仮称・人の確認待ち）。既存のセッションを持ち主とする新しい系列と、未消費の refresh を 1 件置く。
/// 契約の操作ではない。既定の実装は置かない（HOST-23）。
pub trait SessionOwnedRefreshSeed: Send + Sync {
    /// `session` に属し `client` を発行先とする新しい系列を始め、`first` を保存する。
    fn seed_session_refresh(
        &self,
        session: &SessionId,
        first: &NewRefresh,
        client: &AuthCodeClientId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// セッションの有効性と回転の契約のケース表。[0] 失効したセッション、[1] 期限切れのセッションとその境界（どちらも AUDB-48）。
/// 0 件を合格と読まない（AUDB-6）。
/// 準備で置くセッション（[`SessionExpirySeed`]）は通常のスコープを持つこと（回転の条件。LIFE-29）。
pub fn session_validity_cases<S>() -> Vec<Case<S>>
where
    S: TokenStore
        + SessionStore
        + SessionExpirySeed
        + SessionOwnedRefreshSeed
        + RefreshReuseReadBack,
{
    vec![
        Case {
            id: "AUDB-48/rotate-revoked-session",
            run: revoked_session::<S>,
        },
        Case {
            id: "AUDB-48/rotate-expired-session",
            run: expired_session::<S>,
        },
    ]
}

fn session_id(role: u8, attempt: u32) -> Result<SessionId, String> {
    SessionId::new(runtime_secret(TAG_SESSION, role, attempt).expose()).ok_or("session id".into())
}

pub(super) async fn count<S: RefreshReuseReadBack>(
    store: &S,
    jtis: &[&Refresh],
    now_ms: i64,
) -> Result<RefreshReuseEffects, String> {
    let list = jtis
        .iter()
        .map(|r| RefreshJti::new(r.jti.clone()).ok_or("jti"))
        .collect::<Result<Vec<_>, _>>()?;
    store
        .count_refresh_effects(&list, now_ms)
        .await
        .map_err(|_| "read back failed".to_owned())
}

/// 未知の値の回転で得た一様の拒否。`tag` はケース群の jti の印、`case` は群の中の番号。
pub(super) async fn baseline<S: TokenStore>(
    store: &S,
    tag: u8,
    case: u8,
) -> Result<StoreError, String> {
    let (u, un) = (
        Refresh::numbered(tag, 0xF0, u32::from(case)),
        Refresh::numbered(tag, 0xF1, u32::from(case)),
    );
    match rotate(store, &u, &un, REFRESH_EXP, T)?.await {
        Err(e @ StoreError::Rejected(_)) => Ok(e),
        _ => Err("baseline: unknown value was not rejected".to_owned()),
    }
}

/// セッションを置き、その持ち主の系列に未消費の refresh を 1 件置く。
async fn seed<S: SessionExpirySeed + SessionOwnedRefreshSeed>(
    store: &S,
    session: &SessionId,
    expires_at_ms: i64,
    first: &Refresh,
) -> Result<(), String> {
    store
        .seed_session_with_expiry(session, T - 10, T - 10, expires_at_ms)
        .await
        .map_err(|_| "setup: seed session failed".to_owned())?;
    store
        .seed_session_refresh(session, &first.issue(REFRESH_EXP)?, &client()?)
        .await
        .map_err(|_| "setup: seed refresh failed".to_owned())
}

/// AUDB-48: 失効したセッションの refresh の回転の成功は 0 件で、行は変わらない。
/// 失効の前の回転は成功し（陽性対照）、別のセッションの回転は失効の影響を受けない（AUDB-6）。
fn revoked_session<S>(store: &S) -> CaseFuture<'_>
where
    S: TokenStore
        + SessionStore
        + SessionExpirySeed
        + SessionOwnedRefreshSeed
        + RefreshReuseReadBack,
{
    Box::pin(async move {
        let base = baseline(store, TAG_SESSION, 0).await?;
        for n in 0..ATTEMPTS {
            let ctx = |what: &str| format!("attempt {n}: {what}");
            let (sa, sb) = (session_id(0, n)?, session_id(1, n)?);
            let rf = |role| Refresh::numbered(TAG_SESSION, role, n);
            let (a0, a1, a2, b0, b1) = (rf(0), rf(1), rf(2), rf(3), rf(4));
            seed(store, &sa, LONG, &a0).await?;
            seed(store, &sb, LONG, &b0).await?;
            if rotate(store, &a0, &a1, REFRESH_EXP, T)?.await != Ok(RefreshRotationOutcome::Rotated)
            {
                return Err(ctx("rotation before revoke was not Rotated"));
            }
            let rev = Recorded::new(SessionRevocation::new(sa, T + 1), ChangeKind::Revocation);
            if store.revoke_session(rev).await != Ok(()) {
                return Err(ctx("session revocation was not Ok"));
            }
            let all = [&a0, &a1, &a2];
            let before = count(store, &all, T + 2).await?;
            if before.stored != 2 {
                return Err(ctx("stored count before the rejected rotation"));
            }
            if rotate(store, &a1, &a2, REFRESH_EXP, T + 3)?.await != Err(base) {
                return Err(ctx("rotation under a revoked session was not rejected"));
            }
            if count(store, &all, T + 2).await? != before {
                return Err(ctx("rejected rotation changed stored rows"));
            }
            if rotate(store, &b0, &b1, REFRESH_EXP, T + 4)?.await
                != Ok(RefreshRotationOutcome::Rotated)
            {
                return Err(ctx("sibling session rotation was not Rotated"));
            }
        }
        Ok(())
    })
}

/// AUDB-48・AUDB-16: 絶対期限 `E` のセッションの回転は `now_ms == E` と `E + 1` で一様の拒否、`E - 1` で成立する。
/// 拒否は旧いものを消費せず、新しいものを発行しない。期限の長いセッションは `E + 1` でも成立する。
fn expired_session<S>(store: &S) -> CaseFuture<'_>
where
    S: TokenStore + SessionExpirySeed + SessionOwnedRefreshSeed + RefreshReuseReadBack,
{
    Box::pin(async move {
        let base = baseline(store, TAG_SESSION, 1).await?;
        for n in 0..ATTEMPTS {
            let ctx = |what: &str| format!("attempt {n}: {what}");
            let (sa, sb) = (session_id(0x10, n)?, session_id(0x11, n)?);
            let rf = |role| Refresh::numbered(TAG_SESSION, role, n);
            let (a0, a1, b0, b1) = (rf(0x10), rf(0x11), rf(0x13), rf(0x14));
            seed(store, &sa, SHORT, &a0).await?;
            seed(store, &sb, LONG, &b0).await?;
            let all = [&a0, &a1];
            let before = count(store, &all, T).await?;
            if before.stored != 1 || before.active != 1 {
                return Err(ctx("state before the rotations"));
            }
            for now in [SHORT, SHORT + 1] {
                if rotate(store, &a0, &a1, REFRESH_EXP, now)?.await != Err(base) {
                    return Err(ctx("rotation under an expired session was not rejected"));
                }
                if count(store, &all, T).await? != before {
                    return Err(ctx("rejected rotation changed stored rows"));
                }
            }
            if rotate(store, &a0, &a1, REFRESH_EXP, SHORT - 1)?.await
                != Ok(RefreshRotationOutcome::Rotated)
            {
                return Err(ctx("rotation just before expiry was not Rotated"));
            }
            if rotate(store, &b0, &b1, REFRESH_EXP, SHORT + 1)?.await
                != Ok(RefreshRotationOutcome::Rotated)
            {
                return Err(ctx("long-lived session rotation was not Rotated"));
            }
        }
        Ok(())
    })
}
