//! 開始の拒否のケース（`THRT-25`・`LIFE-24`。TASK-718。名前は仮称）。
//!
//! 秘密部の不一致・別の本人のコード・存在しないコードでは始められず、消費・復旧セッション・記録が増えない。
//! その後に正しい持ち主のコードで開始できる（陽性対照。AUDB-6）。拒否の種類は固定せず、存在しないコードの拒否と
//! 区別できないことを見る。失敗の理由は段の名前と試行の番号だけで、ID・秘密部を出さない（SECR-23〜27）。

use super::start::started_state;
use super::{
    ATTEMPTS, EXPIRES, NOW, RecoveryFlowFixture, RecoveryFlowReadBack, RecoveryFlowSeed,
    RecoveryObservation, observe, record, runtime_secret,
};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    PresentedRecoveryCode, PrincipalId, RecoveryCodeId, RecoveryFlowStore, RecoveryStart,
    StoreError,
};
use fandhe_auth_secret::SecretString;

const CASE_START_REJECT: u8 = 0xCD;
/// 拒否される開始に渡す復旧セッションの番号。
const REFERENCE_SESSION: u8 = 0xA5;
const REJECTED_SESSION: u8 = 0xA6;

#[derive(Clone, Copy)]
enum Wrong {
    Secret,
    Principal,
    Code,
}

/// 開始の拒否のケース表。[0] 秘密部の不一致、[1] 別の本人、[2] 存在しないコード。
pub fn rejection_cases<S: RecoveryFlowStore + RecoveryFlowSeed + RecoveryFlowReadBack>()
-> Vec<Case<S>> {
    vec![
        Case {
            id: "THRT-25/start-wrong-secret",
            run: wrong_secret::<S>,
        },
        Case {
            id: "LIFE-24/start-other-principal",
            run: other_principal::<S>,
        },
        Case {
            id: "THRT-25/start-unknown-code",
            run: unknown_code::<S>,
        },
    ]
}

fn wrong_secret<S: RecoveryFlowStore + RecoveryFlowSeed + RecoveryFlowReadBack>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(rejected_start(store, Wrong::Secret, 0))
}

fn other_principal<S: RecoveryFlowStore + RecoveryFlowSeed + RecoveryFlowReadBack>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(rejected_start(store, Wrong::Principal, 1))
}

fn unknown_code<S: RecoveryFlowStore + RecoveryFlowSeed + RecoveryFlowReadBack>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(rejected_start(store, Wrong::Code, 2))
}

/// `owner` の 0 番のコードを、`wrong` の点だけ変えた提示。`claimed` は別の本人。
fn presented(
    owner: &RecoveryFlowFixture,
    claimed: &PrincipalId,
    wrong: Wrong,
) -> Option<PresentedRecoveryCode> {
    let principal = match wrong {
        Wrong::Principal => claimed.clone(),
        Wrong::Secret | Wrong::Code => owner.principal()?,
    };
    let id = match wrong {
        Wrong::Code => owner.id(7, 0),
        Wrong::Secret | Wrong::Principal => owner.id(3, 0),
    };
    let secret: SecretString = match wrong {
        Wrong::Secret => runtime_secret(owner.case, owner.attempt, 0xD0),
        Wrong::Principal | Wrong::Code => owner.secrets.first()?.clone(),
    };
    PresentedRecoveryCode::new(principal, RecoveryCodeId::new(id)?, secret)
}

async fn start_with_code<S: RecoveryFlowStore>(
    store: &S,
    fx: &RecoveryFlowFixture,
    code: PresentedRecoveryCode,
    session: u8,
) -> Result<Result<(), StoreError>, String> {
    let session = fx.recovery_session_n(session).ok_or("session")?;
    let start = RecoveryStart::new(code, session, EXPIRES, NOW).ok_or("start")?;
    Ok(store.start_recovery(record(start)).await)
}

/// 持ち主と別の本人の両方の観測。
async fn both<S: RecoveryFlowReadBack>(
    store: &S,
    owner: &PrincipalId,
    claimed: &PrincipalId,
    label: &str,
) -> Result<(RecoveryObservation, RecoveryObservation), String> {
    Ok((
        observe(store, owner, label).await?,
        observe(store, claimed, label).await?,
    ))
}

async fn rejected_start<S: RecoveryFlowStore + RecoveryFlowSeed + RecoveryFlowReadBack>(
    store: &S,
    wrong: Wrong,
    sub: u8,
) -> Result<(), String> {
    for attempt in 0..ATTEMPTS {
        let label = format!("start reject attempt {attempt}");
        // 秘密部の印（case ^ sub）が他のケースと重ならないよう、持ち主と別の本人に別の sub を使う。
        let owner = RecoveryFlowFixture::new(CASE_START_REJECT, sub * 2, attempt);
        let other = RecoveryFlowFixture::new(CASE_START_REJECT, sub * 2 + 1, attempt);
        let pa = owner.principal().ok_or("principal")?;
        let pb = other.principal().ok_or("principal")?;
        for fx in [&owner, &other] {
            store
                .seed_recovery_flow(fx.plan().ok_or("plan")?)
                .await
                .map_err(|_| format!("{label}: seed failed"))?;
        }
        let before = both(store, &pa, &pb, &label).await?;

        let code = presented(&owner, &pb, Wrong::Code).ok_or("code")?;
        let reference = start_with_code(store, &owner, code, REFERENCE_SESSION).await?;
        if !matches!(reference, Err(StoreError::Rejected(_))) {
            return Err(format!("{label}: unknown code not rejected"));
        }
        let code = presented(&owner, &pb, wrong).ok_or("code")?;
        let got = start_with_code(store, &owner, code, REJECTED_SESSION).await?;
        if got.is_ok() {
            return Err(format!("{label}: accepted"));
        }
        if got != reference {
            return Err(format!("{label}: rejection differs from unknown code"));
        }
        if both(store, &pa, &pb, &label).await? != before {
            return Err(format!("{label}: state_changed"));
        }

        let session = owner.recovery_session().ok_or("session")?;
        store
            .start_recovery(owner.start(&session).ok_or("start")?)
            .await
            .map_err(|_| format!("{label}: owner start failed"))?;
        let after = observe(store, &pa, &label).await?;
        let bad = started_state(&before.0, &after);
        if !bad.is_empty() {
            return Err(format!("{label}: unexpected state: {}", bad.join(",")));
        }
    }
    Ok(())
}
