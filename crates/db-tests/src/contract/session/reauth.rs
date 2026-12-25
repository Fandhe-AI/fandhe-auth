//! 領域「認証セッション」の再認証・スコープの契約テストの本体（TASK-610 7/8。AUDB-49）。
//!
//! 再認証の時刻の記録・読み出し・スコープの保存を、戻り値と読み出しだけで判定する。
//! 鮮度の窓の判定と `reauth_required` は範囲外（TASK-236・TASK-237）。
//! 拒否の種別・記録の種別は今の trait の記述に合わせた仮置きで、未決（決める人は利用者）。決まったら合わせて直す。
//! 失敗の理由は段の名前・試行の番号・件数だけで、セッション値を出さない（SECR-23〜27）。
//! 参照実装・偽の実装での合格は、組込み先の合格にも `AUDB-49` の確定にも数えない（ACPT-7）。

use super::SessionExpirySeed;
use crate::contract::{StoreFuture, join_all};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ChangeKind, Recorded, Rejection, SessionAuthentication, SessionId, SessionReauthentication,
    SessionRevocation, SessionScope, SessionScopeAssignment, SessionStore, StoreError,
};

/// 同時に出す本数（試験の値で、要件の値ではない）。
const PARALLEL: usize = 64;
/// 同時のケースの繰り返しの回数。
const ATTEMPTS: usize = 20;
const CREATED: i64 = 1_000;
const AUTH: i64 = 1_000;
const EXPIRES: i64 = 100_000;
const TAG_FLOW: u8 = 0xD1;
const TAG_DEAD: u8 = 0xD2;
const TAG_SCOPE: u8 = 0xD3;
const TAG_CONCURRENT: u8 = 0xD4;

/// 再認証・スコープの契約のケース表（AUDB-49）。
/// [0] 再認証の流れ、[1] 無効なセッションの拒否、[2] スコープは一度だけ、[3] 同時の再認証とスコープの保存。
pub fn reauthentication_cases<S: SessionStore + SessionExpirySeed>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "AUDB-49/reauth-flow",
            run: reauth_flow::<S>,
        },
        Case {
            id: "AUDB-49/reauth-dead-rejected",
            run: dead_rejected::<S>,
        },
        Case {
            id: "AUDB-49/scope-once-not-widened",
            run: scope_once::<S>,
        },
        Case {
            id: "AUDB-49/reauth-concurrent",
            run: reauth_concurrent::<S>,
        },
    ]
}

/// 実行時に作るセッション値（SECR-26・SECR-27）。試験専用の疑似乱数で、暗号用ではない。
fn session_id(tag: u8, attempt: usize, n: usize) -> Option<SessionId> {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    let part = |salt: u64| {
        let mut h = RandomState::new().build_hasher();
        h.write_u8(tag);
        h.write_usize(attempt);
        h.write_usize(n);
        h.write_u64(salt);
        h.finish()
    };
    SessionId::new(format!("{:016x}{:016x}{:016x}", part(1), part(2), part(3)))
}

fn reauth(id: &SessionId, at_ms: i64) -> Recorded<SessionReauthentication> {
    Recorded::new(
        SessionReauthentication::new(id.clone(), at_ms),
        ChangeKind::Issuance,
    )
}

fn assign(id: &SessionId, scope: SessionScope, at_ms: i64) -> Recorded<SessionScopeAssignment> {
    Recorded::new(
        SessionScopeAssignment::new(id.clone(), scope, at_ms),
        ChangeKind::Issuance,
    )
}

fn rejected(r: &Result<(), StoreError>, want: Rejection) -> bool {
    matches!(r, Err(StoreError::Rejected(x)) if *x == want)
}

async fn seed<S: SessionExpirySeed>(store: &S, id: &SessionId) -> Result<(), String> {
    store
        .seed_session_with_expiry(id, CREATED, AUTH, EXPIRES)
        .await
        .map_err(|_| "setup: seed session failed".to_owned())
}

async fn read<S: SessionStore>(
    store: &S,
    id: &SessionId,
    now_ms: i64,
) -> Result<Option<SessionAuthentication>, String> {
    store
        .session_authentication(id, now_ms)
        .await
        .map_err(|_| "read back failed".to_owned())
}

fn want(auth_time_ms: i64, scope: Option<SessionScope>) -> Option<SessionAuthentication> {
    Some(SessionAuthentication::new(Some(auth_time_ms), scope))
}

/// AUDB-49・SESS-13・SESS-18: 再認証は時刻を新しくする方向にだけ進め、スコープを変えず、絶対期限を延ばさない。
fn reauth_flow<S: SessionStore + SessionExpirySeed>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let id = session_id(TAG_FLOW, 0, 0).ok_or("id")?;
        seed(store, &id).await?;
        if store
            .assign_session_scope(assign(&id, SessionScope::Standard, 1_100))
            .await
            .is_err()
        {
            return Err("setup: assign scope failed".to_owned());
        }
        if read(store, &id, 1_200).await? != want(AUTH, Some(SessionScope::Standard)) {
            return Err("initial read".to_owned());
        }
        if store
            .record_session_reauthentication(reauth(&id, 5_000))
            .await
            .is_err()
        {
            return Err("reauth at 5000 not ok".to_owned());
        }
        if read(store, &id, 5_100).await? != want(5_000, Some(SessionScope::Standard)) {
            return Err("read after reauth".to_owned());
        }
        if store
            .record_session_reauthentication(reauth(&id, 3_000))
            .await
            .is_err()
        {
            return Err("older reauth not ok".to_owned());
        }
        if read(store, &id, 5_200).await? != want(5_000, Some(SessionScope::Standard)) {
            return Err("older reauth moved the time back".to_owned());
        }
        let at_expiry = store
            .record_session_reauthentication(reauth(&id, EXPIRES))
            .await;
        if !rejected(&at_expiry, Rejection::Expired) {
            return Err("reauth at expiry not rejected".to_owned());
        }
        if read(store, &id, EXPIRES).await?.is_some() {
            return Err("expiry was extended".to_owned());
        }
        if read(store, &id, EXPIRES - 1).await? != want(5_000, Some(SessionScope::Standard)) {
            return Err("read before expiry".to_owned());
        }
        Ok(())
    })
}

/// AUDB-49・THRT-25・SESS-21: 未知・失効済み・期限切れは区別のない同じ拒否で、スコープの保存も拒否し、読み出しは `None`。
fn dead_rejected<S: SessionStore + SessionExpirySeed>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let unknown = session_id(TAG_DEAD, 0, 0).ok_or("id")?;
        let revoked = session_id(TAG_DEAD, 0, 1).ok_or("id")?;
        let expired = session_id(TAG_DEAD, 0, 2).ok_or("id")?;
        // スコープの条件で隠れないよう、再認証の拒否は `Standard` を保存した行でも見る。
        let revoked_scoped = session_id(TAG_DEAD, 0, 3).ok_or("id")?;
        let expired_scoped = session_id(TAG_DEAD, 0, 4).ok_or("id")?;
        for id in [&revoked, &expired, &revoked_scoped, &expired_scoped] {
            seed(store, id).await?;
        }
        for id in [&revoked_scoped, &expired_scoped] {
            store
                .assign_session_scope(assign(id, SessionScope::Standard, 1_100))
                .await
                .map_err(|_| "setup: assign scope failed".to_owned())?;
        }
        for id in [&revoked, &revoked_scoped] {
            let rev = Recorded::new(
                SessionRevocation::new(id.clone(), 2_000),
                ChangeKind::Revocation,
            );
            if store.revoke_session(rev).await.is_err() {
                return Err("setup: revoke failed".to_owned());
            }
        }
        for (name, id, at) in [
            ("revoked standard", &revoked_scoped, 3_000),
            ("expired standard", &expired_scoped, EXPIRES),
        ] {
            let r = store.record_session_reauthentication(reauth(id, at)).await;
            if !rejected(&r, Rejection::Expired) {
                return Err(format!("{name}: reauth not rejected"));
            }
        }
        for (name, id, at) in [
            ("unknown", &unknown, 3_000),
            ("revoked", &revoked, 3_000),
            ("expired", &expired, EXPIRES),
        ] {
            let r = store.record_session_reauthentication(reauth(id, at)).await;
            if !rejected(&r, Rejection::Expired) {
                return Err(format!("{name}: reauth not rejected"));
            }
            let s = store
                .assign_session_scope(assign(id, SessionScope::Standard, at))
                .await;
            if !rejected(&s, Rejection::Expired) {
                return Err(format!("{name}: scope not rejected"));
            }
            if read(store, id, at).await?.is_some() {
                return Err(format!("{name}: read not none"));
            }
        }
        Ok(())
    })
}

/// AUDB-49・LIFE-29: スコープは一度だけ保存し、同じ値でも上書きを拒否する。復旧と未保存の行の再認証は拒否して
/// 何も変えない。未保存は `None` と読める（呼び出し側が制限なしと読まない前提の観測）。
fn scope_once<S: SessionStore + SessionExpirySeed>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let id = session_id(TAG_SCOPE, 0, 0).ok_or("id")?;
        seed(store, &id).await?;
        if read(store, &id, 1_100).await? != want(AUTH, None) {
            return Err("unassigned scope not none".to_owned());
        }
        let r = store
            .record_session_reauthentication(reauth(&id, 1_150))
            .await;
        if !rejected(&r, Rejection::Expired) || read(store, &id, 1_160).await? != want(AUTH, None) {
            return Err("unassigned scope: reauth not rejected unchanged".to_owned());
        }
        let first = SessionScope::RecoveryPasskeyRegistration;
        if store
            .assign_session_scope(assign(&id, first, 1_200))
            .await
            .is_err()
        {
            return Err("first assign not ok".to_owned());
        }
        for (name, scope) in [
            ("widen", SessionScope::Standard),
            ("same", SessionScope::RecoveryPasskeyRegistration),
        ] {
            let r = store.assign_session_scope(assign(&id, scope, 1_300)).await;
            if !rejected(&r, Rejection::AlreadyRegistered) {
                return Err(format!("{name}: second assign not already_registered"));
            }
        }
        if read(store, &id, 1_400).await? != want(AUTH, Some(first)) {
            return Err("scope changed by second assign".to_owned());
        }
        let r = store
            .record_session_reauthentication(reauth(&id, 6_000))
            .await;
        if !rejected(&r, Rejection::Expired) {
            return Err("recovery scope: reauth not rejected".to_owned());
        }
        if read(store, &id, 6_100).await? != want(AUTH, Some(first)) {
            return Err("recovery scope: rejected reauth wrote".to_owned());
        }
        Ok(())
    })
}

/// AUDB-49・AUDB-15・AUDB-28: 同時の再認証は全て成功し時刻は最大の値、同時のスコープの保存は成功がちょうど 1 件で
/// 読み出しはその値。`Retryable`・`Unknown` は不合格にする。
fn reauth_concurrent<S: SessionStore + SessionExpirySeed>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for attempt in 0..ATTEMPTS {
            let id = session_id(TAG_CONCURRENT, attempt, 0).ok_or("id")?;
            seed(store, &id).await?;
            store
                .assign_session_scope(assign(&id, SessionScope::Standard, 1_100))
                .await
                .map_err(|_| format!("attempt {attempt}: setup assign scope failed"))?;
            let mut futs: Vec<StoreFuture<'_>> = Vec::with_capacity(PARALLEL);
            for i in 0..PARALLEL {
                // 最大の時刻を先頭に置き、後から来る小さい時刻が上書きすれば検知できるようにする。
                let at = 2_000 + (PARALLEL - 1 - i) as i64 * 10;
                futs.push(Box::pin(
                    store.record_session_reauthentication(reauth(&id, at)),
                ));
            }
            let results = join_all(futs).await;
            if results.iter().any(|r| r.is_err()) {
                return Err(format!("attempt {attempt}: reauth not all ok"));
            }
            let newest = 2_000 + (PARALLEL as i64 - 1) * 10;
            if read(store, &id, newest + 1).await? != want(newest, Some(SessionScope::Standard)) {
                return Err(format!("attempt {attempt}: auth time not newest"));
            }

            let fresh = session_id(TAG_CONCURRENT, attempt, 1).ok_or("id")?;
            seed(store, &fresh).await?;
            let scopes = [
                SessionScope::Standard,
                SessionScope::RecoveryPasskeyRegistration,
            ];
            let mut futs: Vec<StoreFuture<'_>> = Vec::with_capacity(PARALLEL);
            for i in 0..PARALLEL {
                let scope = scopes[i % 2];
                futs.push(Box::pin(store.assign_session_scope(assign(
                    &fresh,
                    scope,
                    newest + 1,
                ))));
            }
            let results = join_all(futs).await;
            let ok = results.iter().filter(|r| r.is_ok()).count();
            let taken = results
                .iter()
                .filter(|r| rejected(r, Rejection::AlreadyRegistered))
                .count();
            if ok != 1 || taken != PARALLEL - 1 {
                return Err(format!(
                    "attempt {attempt}: scope success={ok} already_registered={taken} of {PARALLEL}"
                ));
            }
            let winner = results.iter().position(|r| r.is_ok()).ok_or("winner")?;
            let after = read(store, &fresh, newest + 2).await?;
            if after != want(AUTH, Some(scopes[winner % 2])) {
                return Err(format!("attempt {attempt}: scope is not the winner"));
            }
        }
        Ok(())
    })
}
