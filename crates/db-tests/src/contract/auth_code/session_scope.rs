//! 持ち主のセッションが通常のスコープでない認可コードは交換できないことの契約テスト（#8059。LIFE-29・AUDB-48）。
//!
//! 復旧のスコープと、スコープ未保存の持ち主を、一致の提示のコードと不一致の提示のコードに分けて見る。
//! - 一致: 保存されていない値と同じ拒否で、コードもセッションも変わらない（LIFE-29）。
//! - 不一致: 同じ拒否で何も残さず、コードは消費されて以後の正しい提示も通らない（OPRV-32）。不一致の変え方は試行ごとに回す。
//! - 期限切れのセッション: 不一致の提示でも拒否し、コードは消費しない。期限の前の時刻の正しい提示が成功することで読む。
//!   拒否の種類は見ない。失効させたセッションは、種類を見ずに消費の有無を読む手段が無いので流さない。
//!
//! 変わらないことは、発行物と記録の件数、期限の時刻の提示が「期限切れ」（消費済みなら「消費済み」）であること、拒否した提示と
//! 同じ発行物の組が別のコードの交換で使えること（系列や refresh が残っていれば使えない）で読む。失効の通知は数えない。
//! 条件の置き方は仮置き・人の確認待ち（Claude の案）。合格は組込み先の合格にも `AUDB-48`・`LIFE-29` の確定にも数えない（ACPT-7）。
//! 理由は段の名前・試行の番号だけで、値・jti・セッション値を出さない（SECR-23〜27）。

use super::injection::{AuthCodeRecordReadBack, RecordCounts};
use super::rejection::{MISMATCH_VARIANTS, any_variant};
use super::{
    ATTEMPTS, AuthCodeIssuedReadBack, CODE_EXPIRES_MS, IssuedCounts, NOW_MS, SESSION_EXPIRES_MS,
    binding_for, counts, grant_for, issued_set, nothing_issued, recorded_issued, runtime_secret,
};
use crate::contract::SEED_IDLE_TIMEOUT;
use crate::contract::session::{
    SessionRecoveryScopeSeed, SessionValueHashSource, assign_standard_scope, seed_recovery_scope,
};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    AuthCodeGrant, AuthCodeStore, AuthCodeValue, ChangeKind, IssuedTokenSet, NewAuthCode,
    PresentedSession, PrincipalId, Recorded, Rejection, SessionId, SessionLineageId, SessionRecord,
    SessionScope, SessionStore, StoreError,
};
use fandhe_auth_secret::SecretString;

/// このケース群の印。
const TAG: u8 = 0x7A;
/// 不一致の変え方で「別のコードの付与」に使う印。保存しない。
const OTHER_TAG: u8 = 0x7B;
const CREATED_MS: i64 = NOW_MS - 10;
/// 期限切れのセッションの期限。コードの期限より前に切れる。
const SHORT_SESSION_EXPIRES_MS: i64 = NOW_MS + 500;
/// セッションは期限切れで、コードは期限内の時刻。
const SESSION_GONE_MS: i64 = SHORT_SESSION_EXPIRES_MS + 1;
const _: () = assert!(NOW_MS < SHORT_SESSION_EXPIRES_MS && SESSION_GONE_MS < CODE_EXPIRES_MS);

/// 持ち主のスコープと交換の契約のケース表。[0] 復旧のスコープ、[1] スコープ未保存（どちらも LIFE-29）。
pub fn session_scope_cases<S>() -> Vec<Case<S>>
where
    S: AuthCodeStore
        + SessionStore
        + SessionValueHashSource
        + SessionRecoveryScopeSeed
        + AuthCodeIssuedReadBack
        + AuthCodeRecordReadBack,
{
    vec![
        Case {
            id: "LIFE-29/exchange-recovery-scope",
            run: recovery_scope::<S>,
        },
        Case {
            id: "LIFE-29/exchange-unsaved-scope",
            run: unsaved_scope::<S>,
        },
    ]
}

fn recovery_scope<S>(store: &S) -> CaseFuture<'_>
where
    S: AuthCodeStore
        + SessionStore
        + SessionValueHashSource
        + SessionRecoveryScopeSeed
        + AuthCodeIssuedReadBack
        + AuthCodeRecordReadBack,
{
    Box::pin(rejected_under(
        store,
        0,
        Some(SessionScope::RecoveryPasskeyRegistration),
    ))
}

fn unsaved_scope<S>(store: &S) -> CaseFuture<'_>
where
    S: AuthCodeStore
        + SessionStore
        + SessionValueHashSource
        + SessionRecoveryScopeSeed
        + AuthCodeIssuedReadBack
        + AuthCodeRecordReadBack,
{
    Box::pin(rejected_under(store, 1, None))
}

/// ログインの行（スコープは未保存）と、その行に結び付いたコードの 1 組。
struct Held {
    presented: PresentedSession,
    session: SessionId,
    value: AuthCodeValue,
    grant: AuthCodeGrant,
}

/// 生の文字列から認可コードの値を作る。`runtime_secret` は呼ぶたびに違う値を返すので、同じコードは 1 回の生成から作る。
fn code_value(plain: &str) -> Result<AuthCodeValue, String> {
    AuthCodeValue::new(SecretString::new(plain.to_owned())).ok_or_else(|| "code".to_owned())
}

/// `session` に結び付いたコードを 1 件発行する。`slot` は 8 未満で、付与の ID はケース・役・試行の全部で重ならない。
async fn issue_code<S: AuthCodeStore>(
    store: &S,
    session: &SessionId,
    slot: u8,
    attempt: usize,
) -> Result<(AuthCodeValue, AuthCodeGrant), String> {
    let grant = grant_for(TAG, attempt * 8 + usize::from(slot)).ok_or("grant")?;
    let plain = runtime_secret(TAG, attempt, slot.into());
    let new = NewAuthCode::new(
        code_value(&plain)?,
        grant.clone(),
        session.clone(),
        CODE_EXPIRES_MS,
    );
    if store.issue_auth_code(&new).await.is_err() {
        return Err(format!("attempt {attempt}: issue failed"));
    }
    Ok((code_value(&plain)?, grant))
}

async fn login_with_code<S>(
    store: &S,
    slot: u8,
    attempt: usize,
    session_expires_ms: i64,
) -> Result<Held, String>
where
    S: AuthCodeStore + SessionStore + SessionValueHashSource,
{
    let presented = PresentedSession::new(SecretString::new(runtime_secret(
        TAG,
        attempt,
        0x100 + u64::from(slot),
    )))
    .ok_or("presented")?;
    let mut id = vec![TAG, slot];
    id.extend_from_slice(&(attempt as u64).to_be_bytes());
    let who = PrincipalId::new(id.clone()).ok_or("principal")?;
    let record = SessionRecord::at_login(
        SessionLineageId::new(id).ok_or("lineage")?,
        who.clone(),
        store.session_value_hash(&presented),
        CREATED_MS,
        session_expires_ms,
        SEED_IDLE_TIMEOUT,
        CREATED_MS,
    )
    .map_err(|_| "record".to_owned())?;
    store
        .insert_session(Recorded::new(record, ChangeKind::Issuance))
        .await
        .map_err(|_| format!("attempt {attempt}: setup insert not ok"))?;
    let session = match store.authenticate_session(&presented, NOW_MS).await {
        Ok(Some(a)) if a.principal().as_bytes() == who.as_bytes() => a.session().clone(),
        _ => return Err(format!("attempt {attempt}: setup value denied")),
    };
    let (value, grant) = issue_code(store, &session, slot, attempt).await?;
    Ok(Held {
        presented,
        session,
        value,
        grant,
    })
}

/// セッションが有効なままで、スコープが `scope` のままであること。
async fn session_kept<S: SessionStore>(
    store: &S,
    id: &SessionId,
    scope: Option<SessionScope>,
    stage: &str,
    attempt: usize,
) -> Result<(), String> {
    match store.session_authentication(id, NOW_MS).await {
        Ok(Some(a)) if a.scope() == scope => Ok(()),
        _ => Err(format!("attempt {attempt} {stage}: session changed")),
    }
}

async fn unchanged<S: AuthCodeIssuedReadBack + AuthCodeRecordReadBack>(
    store: &S,
    value: &AuthCodeValue,
    stage: &str,
    attempt: usize,
) -> Result<(), String> {
    nothing_issued(store, value, stage, attempt).await?;
    match store.count_records(value).await {
        Ok(RecordCounts {
            issuance: 0,
            revocation: 0,
        }) => Ok(()),
        _ => Err(format!("attempt {attempt} {stage}: records not empty")),
    }
}

/// 交換が成功し、発行物が 1 件有効で、発行の記録が 1 件だけ在ること。
async fn exchanged<S>(
    store: &S,
    held: &Held,
    set: &IssuedTokenSet,
    stage: &str,
    attempt: usize,
) -> Result<(), String>
where
    S: AuthCodeStore + AuthCodeIssuedReadBack + AuthCodeRecordReadBack,
{
    let got = store
        .exchange_auth_code(
            &held.value,
            &binding_for(&held.grant),
            NOW_MS,
            recorded_issued(set),
        )
        .await;
    if !matches!(got, Ok(g) if g == held.grant) {
        return Err(format!("attempt {attempt} {stage}: exchange not ok"));
    }
    let live = IssuedCounts {
        stored: 1,
        live_refresh: 1,
        live_access_jti: 1,
    };
    let records = RecordCounts {
        issuance: 1,
        revocation: 0,
    };
    if counts(store, &held.value, stage, attempt).await? != live
        || store.count_records(&held.value).await != Ok(records)
    {
        return Err(format!("attempt {attempt} {stage}: counts"));
    }
    Ok(())
}

/// 対象の 2 つのコードは保存されていない値と同じ拒否になり、一致の提示の側は何も変わらず、不一致の側は消費だけが残る。
/// 通常のスコープの対照は交換できる（陽性対照。AUDB-6）。未保存のケースは、通常のスコープの保存の後も見る。
async fn rejected_under<S>(store: &S, case: u8, scope: Option<SessionScope>) -> Result<(), String>
where
    S: AuthCodeStore
        + SessionStore
        + SessionValueHashSource
        + SessionRecoveryScopeSeed
        + AuthCodeIssuedReadBack
        + AuthCodeRecordReadBack,
{
    // 役の番号と発行物の組の番号は、2 つのケースの間で重ならない。
    let (slot, set_base) = (case * 4, usize::from(case) * 6);
    for attempt in 0..ATTEMPTS {
        let fail = |what: &str| Err(format!("attempt {attempt}: {what}"));
        let set = |n: usize| issued_set(TAG, attempt, set_base + n).ok_or("issued");
        let target = login_with_code(store, slot, attempt, SESSION_EXPIRES_MS).await?;
        let (mis_value, mis_grant) = issue_code(store, &target.session, slot + 1, attempt).await?;
        let control = login_with_code(store, slot + 2, attempt, SESSION_EXPIRES_MS).await?;
        let gone = login_with_code(store, slot + 3, attempt, SHORT_SESSION_EXPIRES_MS).await?;
        if scope.is_some() {
            seed_recovery_scope(store, &target.session, NOW_MS).await?;
        }
        assign_standard_scope(store, &control.presented, NOW_MS).await?;
        // スコープは通常にして、拒否の理由をセッションの期限だけにする。
        assign_standard_scope(store, &gone.presented, NOW_MS).await?;
        // 失効・期限切れでなくスコープが理由であることを、交換の前に確かめる。
        session_kept(store, &target.session, scope, "before", attempt).await?;

        let binding = binding_for(&target.grant);
        // 保存されていない値の拒否を、この保存先の基準にする。
        let unknown = code_value(&runtime_secret(TAG, attempt, 0xF0 + u64::from(case)))?;
        let base = match store
            .exchange_auth_code(&unknown, &binding, NOW_MS, recorded_issued(&set(0)?))
            .await
        {
            Err(e @ StoreError::Rejected(_)) => e,
            _ => return fail("unknown code was not rejected"),
        };
        let refused = set(1)?;

        // 一致の提示: 何も変えない。
        let got = store
            .exchange_auth_code(&target.value, &binding, NOW_MS, recorded_issued(&refused))
            .await;
        if got != Err(base) {
            return fail("rejected: not rejected as an unknown code");
        }
        unchanged(store, &target.value, "rejected", attempt).await?;
        session_kept(store, &target.session, scope, "rejected", attempt).await?;
        // 未消費なら期限の時刻は「期限切れ」で、消費済みなら「消費済み」になる。
        let got = store
            .exchange_auth_code(
                &target.value,
                &binding,
                CODE_EXPIRES_MS,
                recorded_issued(&refused),
            )
            .await;
        if got != Err(StoreError::Rejected(Rejection::Expired)) {
            return fail("rejected code is not left unconsumed");
        }
        unchanged(store, &target.value, "expiry", attempt).await?;

        // 不一致の提示: 消費だけを確定する。
        let other_grant = grant_for(OTHER_TAG, attempt).ok_or("grant")?;
        let n = attempt % MISMATCH_VARIANTS;
        let other = any_variant(&mis_grant, &other_grant, n).ok_or("variant")?;
        let got = store
            .exchange_auth_code(&mis_value, &other, NOW_MS, recorded_issued(&refused))
            .await;
        if got != Err(base) {
            return fail("mismatch: not rejected as an unknown code");
        }
        unchanged(store, &mis_value, "mismatch", attempt).await?;
        session_kept(store, &target.session, scope, "mismatch", attempt).await?;
        let mis_binding = binding_for(&mis_grant);
        let got = store
            .exchange_auth_code(
                &mis_value,
                &mis_binding,
                CODE_EXPIRES_MS,
                recorded_issued(&refused),
            )
            .await;
        if got != Err(StoreError::Rejected(Rejection::AlreadyConsumed)) {
            return fail("mismatched code is not left consumed");
        }
        unchanged(store, &mis_value, "mismatch expiry", attempt).await?;

        // 拒否した提示と同じ組で対照を交換する。系列か refresh が残っていれば成功しない。
        exchanged(store, &control, &refused, "control", attempt).await?;

        // セッションが期限切れの時刻の不一致の提示: 消費もしない。時刻は引数だけで判定するので、期限の前で読み直せる（AUDB-16）。
        let wrong = any_variant(&gone.grant, &other_grant, n).ok_or("variant")?;
        // 未保存の組を渡す。保存済みの組は、拒否でなく `Unknown` を返す実装も契約に合う。
        let gone_set = set(4)?;
        let got = store
            .exchange_auth_code(
                &gone.value,
                &wrong,
                SESSION_GONE_MS,
                recorded_issued(&gone_set),
            )
            .await;
        if !matches!(got, Err(StoreError::Rejected(_))) {
            return fail("expired session: not rejected");
        }
        unchanged(store, &gone.value, "expired session mismatch", attempt).await?;
        exchanged(store, &gone, &gone_set, "expired session", attempt).await?;

        if scope.is_none() {
            assign_standard_scope(store, &target.presented, NOW_MS).await?;
            let got = store
                .exchange_auth_code(&mis_value, &mis_binding, NOW_MS, recorded_issued(&set(2)?))
                .await;
            if got != Err(base) {
                return fail("mismatched code is usable after standard");
            }
            unchanged(store, &mis_value, "mismatch after standard", attempt).await?;
            exchanged(store, &target, &set(3)?, "after standard", attempt).await?;
        }
    }
    Ok(())
}
