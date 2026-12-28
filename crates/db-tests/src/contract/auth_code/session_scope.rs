//! 持ち主のセッションが通常のスコープでない認可コードは交換できないことの契約テスト（#8059。LIFE-29・AUDB-48）。
//!
//! 復旧のスコープと、スコープ未保存の持ち主を見る。合格は、保存されていない値と同じ拒否で、コードも行も変わらないことだけ。
//! 変わらないことは、発行物と記録の件数、期限の時刻の提示が「期限切れ」（消費済みなら「消費済み」）であること、拒否した提示と
//! 同じ発行物の組が別のコードの交換で使えること（系列や refresh が残っていれば使えない）で読む。失効の通知は数えない。
//! 条件の置き方は仮置き・人の確認待ち（Claude の案）。合格は組込み先の合格にも `AUDB-48`・`LIFE-29` の確定にも数えない（ACPT-7）。
//! 理由は段の名前・試行の番号だけで、値・jti・セッション値を出さない（SECR-23〜27）。

use super::injection::{AuthCodeRecordReadBack, RecordCounts};
use super::{
    ATTEMPTS, AuthCodeIssuedReadBack, CODE_EXPIRES_MS, IssuedCounts, NOW_MS, SESSION_EXPIRES_MS,
    binding_for, counts, grant_for, issued_set, nothing_issued, other_client_binding,
    recorded_issued, runtime_secret,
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
const CREATED_MS: i64 = NOW_MS - 10;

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

async fn login_with_code<S>(store: &S, role: u8, attempt: usize) -> Result<Held, String>
where
    S: AuthCodeStore + SessionStore + SessionValueHashSource,
{
    let presented = PresentedSession::new(SecretString::new(runtime_secret(
        TAG,
        attempt,
        0x100 + u64::from(role),
    )))
    .ok_or("presented")?;
    let mut id = vec![TAG, role];
    id.extend_from_slice(&(attempt as u64).to_be_bytes());
    let who = PrincipalId::new(id.clone()).ok_or("principal")?;
    let record = SessionRecord::at_login(
        SessionLineageId::new(id).ok_or("lineage")?,
        who.clone(),
        store.session_value_hash(&presented),
        CREATED_MS,
        SESSION_EXPIRES_MS,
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
    let grant = grant_for(TAG, attempt * 2 + usize::from(role % 2)).ok_or("grant")?;
    let plain = runtime_secret(TAG, attempt, role.into());
    let value = code_value(&plain)?;
    let new = NewAuthCode::new(
        code_value(&plain)?,
        grant.clone(),
        session.clone(),
        CODE_EXPIRES_MS,
    );
    if store.issue_auth_code(&new).await.is_err() {
        return Err(format!("attempt {attempt}: issue failed"));
    }
    Ok(Held {
        presented,
        session,
        value,
        grant,
    })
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

/// 対象の交換は、保存されていない値と同じ拒否で何も変えず、通常のスコープの対照は交換できる（陽性対照。AUDB-6）。
/// 未保存のケースは、通常のスコープの保存の後に同じコードが交換できることも見る。
async fn rejected_under<S>(store: &S, case: u8, scope: Option<SessionScope>) -> Result<(), String>
where
    S: AuthCodeStore
        + SessionStore
        + SessionValueHashSource
        + SessionRecoveryScopeSeed
        + AuthCodeIssuedReadBack
        + AuthCodeRecordReadBack,
{
    for attempt in 0..ATTEMPTS {
        let fail = |what: &str| Err(format!("attempt {attempt}: {what}"));
        let target = login_with_code(store, case * 2, attempt).await?;
        let control = login_with_code(store, case * 2 + 1, attempt).await?;
        if scope.is_some() {
            seed_recovery_scope(store, &target.session, NOW_MS).await?;
        }
        assign_standard_scope(store, &control.presented, NOW_MS).await?;
        // 失効・期限切れでなくスコープが理由であることを、交換の前に確かめる。
        match store.session_authentication(&target.session, NOW_MS).await {
            Ok(Some(a)) if a.scope() == scope => {}
            _ => return fail("target session state before the exchange"),
        }

        let set = issued_set(TAG, attempt, usize::from(case * 2)).ok_or("issued")?;
        let binding = binding_for(&target.grant);
        // 保存されていない値の拒否を、この保存先の基準にする。
        let unknown = code_value(&runtime_secret(TAG, attempt, 0xF0 + u64::from(case)))?;
        let base = match store
            .exchange_auth_code(&unknown, &binding, NOW_MS, recorded_issued(&set))
            .await
        {
            Err(e @ StoreError::Rejected(_)) => e,
            _ => return fail("unknown code was not rejected"),
        };

        let other = other_client_binding(&target.grant, TAG)?;
        for (stage, presented) in [("rejected", &binding), ("mismatch", &other)] {
            let got = store
                .exchange_auth_code(&target.value, presented, NOW_MS, recorded_issued(&set))
                .await;
            if got != Err(base) {
                return fail(&format!("{stage}: not rejected as an unknown code"));
            }
            unchanged(store, &target.value, stage, attempt).await?;
        }
        // 未消費なら期限の時刻は「期限切れ」で、消費済みなら「消費済み」になる。
        let got = store
            .exchange_auth_code(
                &target.value,
                &binding,
                CODE_EXPIRES_MS,
                recorded_issued(&set),
            )
            .await;
        if got != Err(StoreError::Rejected(Rejection::Expired)) {
            return fail("rejected code is not left unconsumed");
        }
        unchanged(store, &target.value, "expiry", attempt).await?;

        // 拒否した提示と同じ組で対照を交換する。系列か refresh が残っていれば成功しない。
        exchanged(store, &control, &set, "control", attempt).await?;

        if scope.is_none() {
            assign_standard_scope(store, &target.presented, NOW_MS).await?;
            let next = issued_set(TAG, attempt, usize::from(case * 2 + 1)).ok_or("issued")?;
            exchanged(store, &target, &next, "after standard", attempt).await?;
        }
    }
    Ok(())
}
