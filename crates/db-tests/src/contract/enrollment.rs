//! 領域「本人の登録状態」の契約テストの本体（TASK-758 5/6。`IDLK-21`・`IDLK-25`・`AUDB-79` の読み取りの側）。
//!
//! 契約の操作の戻り値だけで判定する。登録状態を passkey の件数から導く実装は、全 credential を失効させた
//! 「件数 0 の登録済み」で見分ける（`IDLK-25`）。許可の消費の経路は [`grant`]（TASK-796 5/6）、再招待・復旧コードの経路の更新は `AUDB-79` の契約テストの残り（TASK-796）が持つ。
//! 試行の回数は試験の値で要件の値ではない。ケース id・名前は仮称で人の確認待ち。
//! 〔モック〕の合格や 0 件の表を `IDLK-21`・`IDLK-25` の充足の根拠にしない（AUDB-6・ACPT-7）。
//! 不合格の理由は段の名前と試行番号だけにし、ID・値を入れない（SECR-23〜27）。

pub mod grant;

use crate::contract::session::ActingSessionSeed;
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ActingSessionAfter, ActingSessionCondition, AuthenticatedSession, ChangeKind,
    CredentialEnrollment, CredentialId, CredentialRevocation, CredentialStore, EnrollmentStore,
    NewCredential, PrincipalId, Recorded, Rejection, RevocationStore, StoreError,
};
use std::future::Future;

/// 試行の回数（試験の値）。
const ATTEMPTS: u8 = 10;
/// 固定の時刻（UTC ミリ秒）。時計を読まない（AUDB-16）。
const NOW_MS: i64 = 1_700_000_000_000;

/// 準備専用: 未登録の本人を 1 件作る。契約の操作ではない。
///
/// 挿入だけで、既に記録がある本人には失敗する。登録済みを未登録へ戻す・登録済みを作る口は置かない。
/// 成否不明も `Err` で、成功に数えない（AUDB-28）。既定の実装は置かない（HOST-23）。
pub trait EnrollmentSeed: Send + Sync {
    /// 未登録の本人を作る。
    fn seed_not_enrolled(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// 登録状態の契約のケース表。
pub fn cases<S>() -> Vec<Case<S>>
where
    S: EnrollmentStore + CredentialStore + RevocationStore + EnrollmentSeed + ActingSessionSeed,
{
    vec![
        Case {
            id: "IDLK-21/unknown-principal",
            run: unknown_principal::<S>,
        },
        Case {
            id: "IDLK-21/register-marks-enrolled",
            run: register_marks_enrolled::<S>,
        },
        Case {
            id: "IDLK-25/zero-credentials-stays-enrolled",
            run: zero_credentials_stays_enrolled::<S>,
        },
        Case {
            id: "IDLK-21/rejected-registration-keeps-state",
            run: rejected_registration_keeps_state::<S>,
        },
    ]
}

const NOT: Option<CredentialEnrollment> = Some(CredentialEnrollment::NotEnrolled);
const ENR: Option<CredentialEnrollment> = Some(CredentialEnrollment::Enrolled);

/// ケースの印・試行・役から本人を作る。同じ DB を使い回してもケース間で重ならない。
fn pid(case: u8, attempt: u8, role: u8) -> Result<PrincipalId, String> {
    PrincipalId::new(vec![
        0xE5, case, attempt, role, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ])
    .ok_or_else(|| "stage principal-id".to_owned())
}

fn cid(case: u8, attempt: u8, n: u8) -> Result<CredentialId, String> {
    CredentialId::new(vec![
        0xE6, case, attempt, n, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
    ])
    .ok_or_else(|| "stage credential-id".to_owned())
}

fn at(stage: &str, attempt: u8) -> String {
    format!("stage {stage} attempt {attempt}")
}

async fn seed<S: EnrollmentSeed>(store: &S, p: &PrincipalId, attempt: u8) -> Result<(), String> {
    store
        .seed_not_enrolled(p)
        .await
        .map_err(|_| at("seed", attempt))
}

/// 読み取りが `want` と等しいことを確かめる。`Err` は `Ok(None)` とも未登録とも読まない（AUDB-28）。
async fn expect<S: EnrollmentStore>(
    store: &S,
    p: &PrincipalId,
    want: Option<CredentialEnrollment>,
    stage: &str,
    attempt: u8,
) -> Result<(), String> {
    match store.credential_enrollment(p).await {
        Ok(got) if got == want => Ok(()),
        _ => Err(at(stage, attempt)),
    }
}

async fn register_ok<S: CredentialStore>(
    store: &S,
    p: &PrincipalId,
    c: &CredentialId,
    stage: &str,
    attempt: u8,
) -> Result<(), String> {
    store
        .register_credential(&NewCredential::new(p.clone(), c.clone()))
        .await
        .map_err(|_| at(stage, attempt))
}

/// 準備していない本人は `Ok(None)`。未登録とも読まない。
fn unknown_principal<S: EnrollmentStore + CredentialStore + RevocationStore + EnrollmentSeed>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for a in 0..ATTEMPTS {
            expect(store, &pid(1, a, 0)?, None, "unknown", a).await?;
        }
        Ok(())
    })
}

/// 登録で未登録から登録済みへ進み、2 件目でも登録済みのまま。ほかの本人は動かない。
fn register_marks_enrolled<
    S: EnrollmentStore + CredentialStore + RevocationStore + EnrollmentSeed,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for a in 0..ATTEMPTS {
            let (p, other) = (pid(2, a, 0)?, pid(2, a, 1)?);
            seed(store, &p, a).await?;
            seed(store, &other, a).await?;
            expect(store, &p, NOT, "before", a).await?;
            register_ok(store, &p, &cid(2, a, 1)?, "register-1", a).await?;
            expect(store, &p, ENR, "after-1", a).await?;
            register_ok(store, &p, &cid(2, a, 2)?, "register-2", a).await?;
            expect(store, &p, ENR, "after-2", a).await?;
            expect(store, &other, NOT, "other", a).await?;
        }
        Ok(())
    })
}

/// 全 credential を失効させて一覧が空でも、登録済みのまま（`IDLK-25`）。
fn zero_credentials_stays_enrolled<S>(store: &S) -> CaseFuture<'_>
where
    S: EnrollmentStore + CredentialStore + RevocationStore + EnrollmentSeed + ActingSessionSeed,
{
    Box::pin(async move {
        for a in 0..ATTEMPTS {
            let p = pid(3, a, 0)?;
            seed(store, &p, a).await?;
            let ids = [cid(3, a, 1)?, cid(3, a, 2)?];
            for (n, c) in ids.iter().enumerate() {
                let stage = if n == 0 { "register-1" } else { "register-2" };
                register_ok(store, &p, c, stage, a).await?;
            }
            let seeded = store.seed_acting_session(&p, NOW_MS).await;
            let session = seeded.map_err(|_| at("session", a))?;
            let current = AuthenticatedSession::new(session, p.clone());
            for c in &ids {
                let acting = ActingSessionCondition::new(current.clone(), NOW_MS);
                let keep = ActingSessionAfter::Keep;
                store
                    .revoke_credential_with_notice(Recorded::new(
                        CredentialRevocation::new(acting, c.clone(), keep),
                        ChangeKind::Revocation,
                    ))
                    .await
                    .map_err(|_| at("revoke", a))?;
            }
            // 前提: 件数が 0。空でなければ別の理由の不合格にする（0 件を試さずに合格させない）。
            match store.list_credentials(&p).await {
                Ok(list) if list.is_empty() => {}
                _ => return Err(at("list-not-empty", a)),
            }
            expect(store, &p, ENR, "zero-credentials", a).await?;
        }
        Ok(())
    })
}

/// 拒否された登録は、拒否された本人の状態も、登録済みの本人の状態も動かさない。
fn rejected_registration_keeps_state<
    S: EnrollmentStore + CredentialStore + RevocationStore + EnrollmentSeed,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for a in 0..ATTEMPTS {
            let (winner, loser) = (pid(4, a, 0)?, pid(4, a, 1)?);
            let shared = cid(4, a, 1)?;
            seed(store, &winner, a).await?;
            seed(store, &loser, a).await?;
            register_ok(store, &winner, &shared, "register-winner", a).await?;
            let r = store
                .register_credential(&NewCredential::new(loser.clone(), shared.clone()))
                .await;
            // `Retryable`・`Unknown`・ほかの拒否は不合格（AUDB-28・AUDB-30）。
            if !matches!(r, Err(StoreError::Rejected(Rejection::AlreadyRegistered))) {
                return Err(at("register-loser", a));
            }
            expect(store, &loser, NOT, "loser", a).await?;
            expect(store, &winner, ENR, "winner", a).await?;
        }
        Ok(())
    })
}
