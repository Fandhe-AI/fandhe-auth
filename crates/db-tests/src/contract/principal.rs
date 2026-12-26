//! 領域「本人」の契約テストの本体（TASK-610 4/8。AUDB-49・AUDB-15）。
//!
//! 連絡先の一意を、逐次と同時の 2 ケースで戻り値と読み返しから判定する。
//! 失敗の理由は試行の番号と件数だけで、ID・連絡先を出さない（SECR-23〜27）。
//! 正規形（大文字小文字など）は TASK-253 が決める（未決）。ここは完全一致だけを見る。
//! 参照実装・偽の実装での合格は、組込み先の合格にも `AUDB-49` の確定にも数えない（ACPT-7）。

pub mod profile;

use super::{StoreFuture, join_all};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ChangeKind, Contact, ContactRegistration, PrincipalId, PrincipalStore, Recorded, Rejection,
    StoreError,
};
use std::future::Future;

/// 同じ連絡先に同時に出す保存の本数。
const PARALLEL: usize = 64;
/// 同時のケースの繰り返し回数。
const ATTEMPTS: usize = 100;
pub(super) const NOW: i64 = 1_000;
const CASE_SEQ: u8 = 0xC1;
const CASE_CONC: u8 = 0xC2;

/// 試験の準備専用の本人の保存（仮称）。本人を作る契約の操作ではない。既定の実装は置かない（HOST-23）。
pub trait PrincipalSeed: Send + Sync {
    /// 連絡先を持たない本人を 1 件置く。
    fn seed_principal(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// 試験専用の読み返し（仮称・観測専用）。既定の実装は置かない（HOST-23）。
pub trait PrincipalContactProbe: Send + Sync {
    /// 指定した本人のうち、その連絡先を持つ本人の数。
    fn count_contact_holders(
        &self,
        contact: &Contact,
        principals: &[PrincipalId],
    ) -> impl Future<Output = Result<usize, StoreError>> + Send;
}

/// 本人の契約のケース表。[0] 逐次の一意、[1] 同時の一意（どちらも AUDB-49）。
pub fn cases<S: PrincipalStore + PrincipalSeed + PrincipalContactProbe>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "AUDB-49/contact-unique-sequential",
            run: sequential::<S>,
        },
        Case {
            id: "AUDB-49/contact-unique-concurrent",
            run: concurrent::<S>,
        },
    ]
}

pub(super) fn pid(case: u8, attempt: usize, worker: usize) -> Option<PrincipalId> {
    let mut v = vec![case, 1, 0, 0];
    v.extend_from_slice(&(attempt as u32).to_be_bytes());
    v.extend_from_slice(&(worker as u32).to_be_bytes());
    PrincipalId::new(v)
}

/// 試行ごとに別の連絡先（実行時に作る。例示用の予約ドメイン）。
pub(super) fn contact(case: u8, attempt: usize) -> Option<Contact> {
    Contact::new(format!("c{case:02x}-{attempt}@example.test"))
}

fn register(contact: Contact, principal: PrincipalId) -> Recorded<ContactRegistration> {
    Recorded::new(
        ContactRegistration::new(principal, contact, NOW),
        ChangeKind::Issuance,
    )
}

fn duplicate(r: &Result<(), StoreError>) -> bool {
    matches!(r, Err(StoreError::Rejected(Rejection::AlreadyRegistered)))
}

/// AUDB-49: 本人 A の保存が成功した後、本人 B が同じ連絡先を保存すると「登録済み」で、持ち主は A の 1 件のまま。
fn sequential<S: PrincipalStore + PrincipalSeed + PrincipalContactProbe>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let a = pid(CASE_SEQ, 0, 0).ok_or("ids")?;
        let b = pid(CASE_SEQ, 0, 1).ok_or("ids")?;
        let c = contact(CASE_SEQ, 0).ok_or("contact")?;
        for p in [&a, &b] {
            if store.seed_principal(p).await.is_err() {
                return Err("seed failed".to_owned());
            }
        }
        if store
            .register_principal_contact(register(c.clone(), a.clone()))
            .await
            .is_err()
        {
            return Err("first registration failed".to_owned());
        }
        let second = store
            .register_principal_contact(register(c.clone(), b.clone()))
            .await;
        if !duplicate(&second) {
            return Err("second registration not already_registered".to_owned());
        }
        let both = [a.clone(), b];
        let holders = store
            .count_contact_holders(&c, &both)
            .await
            .map_err(|_| "read back failed".to_owned())?;
        let first_kept = store
            .count_contact_holders(&c, std::slice::from_ref(&a))
            .await
            .map_err(|_| "read back failed".to_owned())?;
        if holders != 1 || first_kept != 1 {
            return Err(format!("holders={holders} first_kept={first_kept}"));
        }
        Ok(())
    })
}

/// AUDB-49・AUDB-15: 64 本が同じ連絡先を同時に保存する試行を 100 回行い、成功がちょうど 1 件、
/// 残りは全て「登録済み」で、持ち主が 1 件であること。ほかの結果は「登録済み」に数えない（AUDB-6・AUDB-28）。
fn concurrent<S: PrincipalStore + PrincipalSeed + PrincipalContactProbe>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for attempt in 0..ATTEMPTS {
            let c = contact(CASE_CONC, attempt).ok_or("contact")?;
            let all: Vec<PrincipalId> = (0..PARALLEL)
                .map(|w| pid(CASE_CONC, attempt, w).ok_or("ids"))
                .collect::<Result<_, _>>()?;
            for p in &all {
                if store.seed_principal(p).await.is_err() {
                    return Err(format!("attempt {attempt}: seed failed"));
                }
            }
            let mut futs: Vec<StoreFuture<'_>> = Vec::with_capacity(PARALLEL);
            for p in &all {
                futs.push(Box::pin(
                    store.register_principal_contact(register(c.clone(), p.clone())),
                ));
            }
            let results = join_all(futs).await;
            let ok = results.iter().filter(|r| r.is_ok()).count();
            let dup = results.iter().filter(|r| duplicate(r)).count();
            if ok != 1 || dup != PARALLEL - 1 {
                return Err(format!(
                    "attempt {attempt}: success={ok} already_registered={dup} of {PARALLEL}"
                ));
            }
            let holders = store
                .count_contact_holders(&c, &all)
                .await
                .map_err(|_| format!("attempt {attempt}: read back failed"))?;
            if holders != 1 {
                return Err(format!("attempt {attempt}: holders={holders}"));
            }
            // 成功した 1 件の本人が持ち主であること（別の本人が持ち主になっていないこと）。
            let winner = results
                .iter()
                .position(|r| r.is_ok())
                .and_then(|i| all.get(i))
                .ok_or("winner")?;
            let winner_holds = store
                .count_contact_holders(&c, std::slice::from_ref(winner))
                .await
                .map_err(|_| format!("attempt {attempt}: read back failed"))?;
            if winner_holds != 1 {
                return Err(format!("attempt {attempt}: winner is not the holder"));
            }
        }
        Ok(())
    })
}
