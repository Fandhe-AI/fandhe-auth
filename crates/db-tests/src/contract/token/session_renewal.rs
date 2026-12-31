//! 引き継ぐ再認証の値の入れ替え（`renew_session_value`）の後の refresh と発行済みトークンの契約テスト（TASK-219 3/8。SESS-12）。
//!
//! 見るのは、入れ替えが系列と発行物を失効させないことと、系列がセッションに属し続けること。
//! 期限による判定と introspection は見ない。
//! 入れ替えの前に発行した未交換の認可コードの扱いは未決（決める人は利用者。追跡先は TASK-219）なので合否に入れない。
//! 失敗の理由は段の名前・試行・件数だけ（SECR-23〜27）。合格は `SESS-12` の確定にも組込み先の合格にも数えない（ACPT-7）。

use super::session_validity::SessionOwnedRefreshSeed;
use super::{
    ATTEMPTS, Refresh, RefreshReuseEffects, RefreshReuseReadBack, T, client, rotate, runtime_secret,
};
use crate::contract::auth_code::{
    AuthCodeIssuedReadBack, IssuedCounts, binding_for, recorded_issued, test_grant,
};
use crate::contract::session::{SessionValueHashSource, assign_standard_scope};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    AccessTokenJti, AuthCodeBinding, AuthCodeGrantId, AuthCodeStore, AuthCodeValue, ChangeKind,
    IssuedTokenSet, NewAuthCode, NewRefresh, PresentedSession, PrincipalId, Recorded, RefreshJti,
    RefreshRotationOutcome, Rejection, SessionId, SessionLineageId, SessionRecord, SessionRenewal,
    SessionRevocation, SessionStore, SessionValueHash, StoreError, TokenStore,
};

/// このケース群の印。
const TAG: u8 = 0xCE;
// 時刻は試験の値で、要件の値ではない（AUDB-16）。
const CREATED: i64 = T - 10;
const RENEWED: i64 = T + 1;
const AGAIN: i64 = T + 2;
const LONG: i64 = T + 1_000_000;
/// 期限の境界を見るセッションの絶対期限。refresh の期限より手前。
const SHORT: i64 = T + 100;
const REFRESH_EXP: i64 = T + 10_000;
const CODE_EXP: i64 = T + 1_000;
const TOKEN_EXP: i64 = T + 100_000;

/// 値の入れ替えの後の refresh と発行済みトークンのケース表（SESS-12）。
/// [0] refresh が失効せず回転できる、[1] 系列がセッションの失効と絶対期限に従い続ける、[2] 発行済みの refresh と jti が残る。
/// 0 件を合格と読まない（AUDB-6）。
pub fn session_renewal_token_cases<S>() -> Vec<Case<S>>
where
    S: SessionStore
        + SessionValueHashSource
        + TokenStore
        + SessionOwnedRefreshSeed
        + RefreshReuseReadBack
        + AuthCodeStore
        + AuthCodeIssuedReadBack,
{
    vec![
        Case {
            id: "SESS-12/renew-keeps-refresh",
            run: keeps_refresh::<S>,
        },
        Case {
            id: "SESS-12/renew-refresh-follows-session",
            run: refresh_follows_session::<S>,
        },
        Case {
            id: "SESS-12/renew-keeps-issued-tokens",
            run: keeps_issued_tokens::<S>,
        },
    ]
}

fn value(role: u8, attempt: u32) -> Result<PresentedSession, String> {
    PresentedSession::new(runtime_secret(TAG, role, attempt)).ok_or_else(|| "presented".to_owned())
}

/// 系譜 ID・本人 ID などに使う、ケース・役・試行で重ならないバイト列。
fn bytes(case: u8, role: u8, attempt: u32) -> Vec<u8> {
    let mut out = vec![TAG, case, role];
    out.extend_from_slice(&attempt.to_be_bytes());
    out
}

/// ログインの行を足し、認証で得た `SessionId` と本人を返す。
async fn login<S: SessionStore + SessionValueHashSource>(
    store: &S,
    case: u8,
    role: u8,
    attempt: u32,
    expires_at_ms: i64,
) -> Result<(PresentedSession, PrincipalId, SessionId), String> {
    let p = value(role, attempt)?;
    let id = bytes(case, role, attempt);
    let (who, session) = insert_session_row(store, &p, id, attempt, CREATED, expires_at_ms).await?;
    assign_standard_scope(store, &p, CREATED + 1)
        .await
        .map_err(|e| format!("attempt {attempt}: {e}"))?;
    Ok((p, who, session))
}

/// ログインの行を足し（スコープは保存しない）、認証で本人の `SessionId` を得る。`id` は系譜 ID と本人 ID に使う。
pub(super) async fn insert_session_row<S: SessionStore + SessionValueHashSource>(
    store: &S,
    presented: &PresentedSession,
    id: Vec<u8>,
    attempt: u32,
    created_at_ms: i64,
    expires_at_ms: i64,
) -> Result<(PrincipalId, SessionId), String> {
    let who = PrincipalId::new(id.clone()).ok_or("principal")?;
    let lineage = SessionLineageId::new(id).ok_or("lineage")?;
    let value_hash = store.session_value_hash(presented);
    let record = login_record(lineage, &who, value_hash, created_at_ms, expires_at_ms)?;
    let session = insert_record(store, presented, record, attempt, created_at_ms + 1).await?;
    Ok((who, session))
}

/// `who` のログインの行。無操作の期限の長さは [`SEED_IDLE_TIMEOUT`](crate::contract::SEED_IDLE_TIMEOUT)。
pub(super) fn login_record(
    lineage: SessionLineageId,
    who: &PrincipalId,
    value_hash: SessionValueHash,
    created_at_ms: i64,
    expires_at_ms: i64,
) -> Result<SessionRecord, String> {
    SessionRecord::at_login(
        lineage,
        who.clone(),
        value_hash,
        created_at_ms,
        expires_at_ms,
        crate::contract::SEED_IDLE_TIMEOUT,
        created_at_ms,
    )
    .map_err(|_| "record".to_owned())
}

/// `record` を足し、`presented` の認証で `now_ms` の `SessionId` を得る。
pub(super) async fn insert_record<S: SessionStore>(
    store: &S,
    presented: &PresentedSession,
    record: SessionRecord,
    attempt: u32,
    now_ms: i64,
) -> Result<SessionId, String> {
    let who = record.principal().clone();
    store
        .insert_session(Recorded::new(record, ChangeKind::Issuance))
        .await
        .map_err(|_| format!("attempt {attempt}: setup insert not ok"))?;
    accepted(store, presented, &who, now_ms)
        .await?
        .ok_or_else(|| format!("attempt {attempt}: setup value denied"))
}

/// 値が本人のセッションとして通ればその ID、拒否なら `None`。読めなければ失敗。
async fn accepted<S: SessionStore>(
    store: &S,
    p: &PresentedSession,
    who: &PrincipalId,
    now_ms: i64,
) -> Result<Option<SessionId>, String> {
    match store.authenticate_session(p, now_ms).await {
        Ok(Some(a)) if a.principal().as_bytes() == who.as_bytes() => Ok(Some(a.session().clone())),
        Ok(None) => Ok(None),
        _ => Err("authenticate not usable".to_owned()),
    }
}

/// 値を入れ替え、新しい値の `SessionId` を返す。旧い値の拒否は呼び出し側が見る。
pub(super) async fn renew<S: SessionStore + SessionValueHashSource>(
    store: &S,
    old: &PresentedSession,
    new: &PresentedSession,
    who: &PrincipalId,
    at_ms: i64,
) -> Result<SessionId, String> {
    let renewal = SessionRenewal::new(store.session_value_hash(new), at_ms);
    store
        .renew_session_value(old, Recorded::new(renewal, ChangeKind::Reauthentication))
        .await
        .map_err(|_| "renew not ok".to_owned())?;
    accepted(store, new, who, at_ms)
        .await?
        .ok_or_else(|| "new value denied".to_owned())
}

async fn seed_refresh<S: SessionOwnedRefreshSeed>(
    store: &S,
    session: &SessionId,
    first: &Refresh,
) -> Result<(), String> {
    store
        .seed_session_refresh(session, &first.issue(REFRESH_EXP)?, &client()?)
        .await
        .map_err(|_| "setup: seed refresh failed".to_owned())
}

async fn effects<S: RefreshReuseReadBack>(
    store: &S,
    jtis: &[&Refresh],
) -> Result<RefreshReuseEffects, String> {
    let list = jtis
        .iter()
        .map(|r| RefreshJti::new(r.jti.clone()).ok_or("jti"))
        .collect::<Result<Vec<_>, _>>()?;
    store
        .count_refresh_effects(&list, RENEWED)
        .await
        .map_err(|_| "read back failed".to_owned())
}

async fn rotated<S: TokenStore>(
    store: &S,
    from: &Refresh,
    to: &Refresh,
    now_ms: i64,
) -> Result<bool, String> {
    let out = rotate(store, from, to, REFRESH_EXP, now_ms)?.await;
    Ok(out == Ok(RefreshRotationOutcome::Rotated))
}

/// SESS-12: 入れ替えは系列を失効させない。旧い値は拒否され、回転は 2 回の入れ替えの後も成立する。
fn keeps_refresh<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore
        + SessionValueHashSource
        + TokenStore
        + SessionOwnedRefreshSeed
        + RefreshReuseReadBack,
{
    Box::pin(async move {
        for n in 0..ATTEMPTS {
            let ctx = |what: &str| format!("attempt {n}: {what}");
            let (old, who, session) = login(store, 0, 0, n, LONG).await?;
            let rf = |role| Refresh::numbered(TAG, role, n);
            let (r0, r1, r2) = (rf(0), rf(1), rf(2));
            seed_refresh(store, &session, &r0).await?;
            let before = effects(store, &[&r0]).await?;
            if (before.stored, before.active, before.revoked_records) != (1, 1, 0) {
                return Err(ctx("state before renew"));
            }

            let new = value(1, n)?;
            renew(store, &old, &new, &who, RENEWED)
                .await
                .map_err(|e| ctx(&e))?;
            if accepted(store, &old, &who, RENEWED).await?.is_some() {
                return Err(ctx("old value accepted after renew"));
            }
            if effects(store, &[&r0]).await? != before {
                return Err(ctx("renew changed the refresh state"));
            }
            if !rotated(store, &r0, &r1, RENEWED).await? {
                return Err(ctx("rotation after renew was not Rotated"));
            }

            let newer = value(2, n)?;
            renew(store, &new, &newer, &who, AGAIN)
                .await
                .map_err(|e| ctx(&e))?;
            if !rotated(store, &r1, &r2, AGAIN).await? {
                return Err(ctx("rotation after the second renew was not Rotated"));
            }
        }
        Ok(())
    })
}

/// SESS-12・SESS-18: 入れ替えの後も系列はセッションに属する。失効は回転に届き、絶対期限は延びない。
fn refresh_follows_session<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore
        + SessionValueHashSource
        + TokenStore
        + SessionOwnedRefreshSeed
        + RefreshReuseReadBack,
{
    Box::pin(async move {
        // 未知の値の回転で得た一様の拒否。
        let (u, un) = (
            Refresh::numbered(TAG, 0xF0, 0),
            Refresh::numbered(TAG, 0xF1, 0),
        );
        let base = match rotate(store, &u, &un, REFRESH_EXP, T)?.await {
            Err(e @ StoreError::Rejected(_)) => e,
            _ => return Err("baseline: unknown value was not rejected".to_owned()),
        };
        for n in 0..ATTEMPTS {
            let ctx = |what: &str| format!("attempt {n}: {what}");
            // [0] 失効させる、[1] 期限の境界を見る、[2] 対照。
            let (a, who_a, sa) = login(store, 1, 0x10, n, LONG).await?;
            let (b, who_b, sb) = login(store, 1, 0x11, n, SHORT).await?;
            let (_, _, sc) = login(store, 1, 0x12, n, LONG).await?;
            let rf = |role| Refresh::numbered(TAG, role, n);
            let (a0, a1, b0, b1, c0, c1) =
                (rf(0x10), rf(0x11), rf(0x13), rf(0x14), rf(0x16), rf(0x17));
            seed_refresh(store, &sa, &a0).await?;
            seed_refresh(store, &sb, &b0).await?;
            seed_refresh(store, &sc, &c0).await?;
            let renewed_a = renew(store, &a, &value(0x20, n)?, &who_a, RENEWED)
                .await
                .map_err(|e| ctx(&e))?;
            renew(store, &b, &value(0x21, n)?, &who_b, RENEWED)
                .await
                .map_err(|e| ctx(&e))?;

            let revocation = SessionRevocation::new(renewed_a, AGAIN);
            store
                .revoke_session(Recorded::new(revocation, ChangeKind::Revocation))
                .await
                .map_err(|_| ctx("session revocation was not Ok"))?;
            let before = effects(store, &[&a0, &a1]).await?;
            if rotate(store, &a0, &a1, REFRESH_EXP, AGAIN + 1)?.await != Err(base) {
                return Err(ctx("rotation under a revoked session was not rejected"));
            }
            if effects(store, &[&a0, &a1]).await? != before {
                return Err(ctx("rejected rotation changed stored rows"));
            }

            for now in [SHORT, SHORT + 1] {
                if rotate(store, &b0, &b1, REFRESH_EXP, now)?.await != Err(base) {
                    return Err(ctx(
                        "rotation at or after the session expiry was not rejected",
                    ));
                }
            }
            if !rotated(store, &b0, &b1, SHORT - 1).await? {
                return Err(ctx(
                    "rotation just before the session expiry was not Rotated",
                ));
            }
            if !rotated(store, &c0, &c1, SHORT + 1).await? {
                return Err(ctx("sibling session rotation was not Rotated"));
            }
        }
        Ok(())
    })
}

/// 認可コードを発行して交換し、発行物を保存させる。返すのは発行したコードと提示の組。
async fn exchange<S: AuthCodeStore>(
    store: &S,
    session: &SessionId,
    client: u8,
    attempt: u32,
) -> Result<(NewAuthCode, AuthCodeBinding), String> {
    let ctx = |what: &str| format!("attempt {attempt}: {what}");
    let mut grant_id = bytes(2, client, attempt);
    grant_id.resize(32, TAG);
    let grant =
        test_grant(AuthCodeGrantId::new(grant_id).ok_or("grant id")?, client).ok_or("grant")?;
    let code = AuthCodeValue::new(runtime_secret(TAG, 0x40 + client, attempt)).ok_or("code")?;
    let new = NewAuthCode::new(code, grant.clone(), session.clone(), CODE_EXP);
    store
        .issue_auth_code(&new)
        .await
        .map_err(|_| ctx("setup issue not ok"))?;
    let binding = binding_for(&grant);
    let set = issued(client, 0, attempt)?;
    match store
        .exchange_auth_code(new.value(), &binding, T, recorded_issued(&set))
        .await
    {
        Ok(g) if g == grant => Ok((new, binding)),
        _ => Err(ctx("setup exchange not ok")),
    }
}

fn issued(client: u8, n: u8, attempt: u32) -> Result<IssuedTokenSet, String> {
    let mut jti = bytes(2, client, attempt);
    jti.push(n);
    Ok(IssuedTokenSet::new(
        NewRefresh::new(
            RefreshJti::new([&[0xAAu8][..], &jti].concat()).ok_or("refresh jti")?,
            runtime_secret(TAG, 0x50 + client * 2 + n, attempt),
            TOKEN_EXP,
        )
        .ok_or("refresh")?,
        AccessTokenJti::new(jti).ok_or("jti")?,
        TOKEN_EXP,
    ))
}

async fn expect_issued<S: AuthCodeIssuedReadBack>(
    store: &S,
    code: &AuthCodeValue,
    live: usize,
    stage: &str,
    attempt: u32,
) -> Result<(), String> {
    let want = IssuedCounts {
        stored: 1,
        live_refresh: live,
        live_access_jti: live,
    };
    match store.count_issued(code).await {
        Ok(got) if got == want => Ok(()),
        Ok(got) => Err(format!(
            "attempt {attempt} {stage}: stored={} live_refresh={} live_jti={}",
            got.stored, got.live_refresh, got.live_access_jti
        )),
        Err(_) => Err(format!("attempt {attempt} {stage}: read back failed")),
    }
}

/// SESS-12 の (4): 入れ替えは発行済みの refresh と jti に失効の印を付けない。
/// 入れ替えないセッションの再提示で印が付くことを見て、読み返しが失効を観測できることを示す（AUDB-6）。
fn keeps_issued_tokens<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore + SessionValueHashSource + AuthCodeStore + AuthCodeIssuedReadBack,
{
    Box::pin(async move {
        for n in 0..ATTEMPTS {
            let ctx = |what: &str| format!("attempt {n}: {what}");
            let (old, who, session) = login(store, 2, 0x30, n, LONG).await?;
            let (_, _, other) = login(store, 2, 0x31, n, LONG).await?;
            let (first, _) = exchange(store, &session, 1, n).await?;
            let (second, _) = exchange(store, &session, 2, n).await?;
            let (control, binding) = exchange(store, &other, 3, n).await?;
            for code in [&first, &second, &control] {
                expect_issued(store, code.value(), 1, "before renew", n).await?;
            }

            renew(store, &old, &value(0x32, n)?, &who, RENEWED)
                .await
                .map_err(|e| ctx(&e))?;
            for code in [&first, &second] {
                expect_issued(store, code.value(), 1, "after renew", n).await?;
            }

            let replayed = issued(3, 1, n)?;
            let replay = store
                .exchange_auth_code(control.value(), &binding, AGAIN, recorded_issued(&replayed))
                .await;
            if !matches!(
                replay,
                Err(StoreError::Rejected(Rejection::AlreadyConsumed))
            ) {
                return Err(ctx("control replay was not already consumed"));
            }
            expect_issued(store, control.value(), 0, "control replay", n).await?;
        }
        Ok(())
    })
}
