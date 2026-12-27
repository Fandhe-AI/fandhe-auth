//! 領域「本人」の契約テストの本体（TASK-610 4/8。AUDB-49・AUDB-15）。
//!
//! 連絡先の一意を、逐次・同時・大文字小文字の変種の 3 ケースで戻り値と読み返しから判定する。
//! 失敗の理由は試行の番号と件数だけで、ID・連絡先を出さない（SECR-23〜27）。
//! 変種は大文字小文字の違いだけを見る。招待の発行を含む変種 100 件は TASK-253 の後続（#1734）で足す。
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
const NOW: i64 = 1_000;
const CASE_SEQ: u8 = 0xC1;
const CASE_CONC: u8 = 0xC2;
const CASE_VARIANT: u8 = 0xC3;

/// 試験の準備専用の本人の保存（仮称）。本人を作る契約の操作ではない。既定の実装は置かない（HOST-23）。
pub trait PrincipalSeed: Send + Sync {
    /// 連絡先・role・変更記録がどれも 0 件の本人を 1 件置く。
    fn seed_principal(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// 試験専用の読み返し（仮称・観測専用）。既定の実装は置かない（HOST-23）。
pub trait PrincipalContactProbe: Send + Sync {
    /// 本人の連絡先として保存されている値を、そのまま返す（無ければ `None`）。小文字化などの変換をしない。
    fn stored_contact(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<Option<String>, StoreError>> + Send;

    /// 指定した本人のうち、その連絡先（[`Contact::as_str`] の完全一致）を持つ本人の数。
    fn count_contact_holders(
        &self,
        contact: &Contact,
        principals: &[PrincipalId],
    ) -> impl Future<Output = Result<usize, StoreError>> + Send;
}

/// 本人の契約のケース表。[0] 逐次の一意、[1] 同時の一意、[2] 大文字小文字の変種と元の値の保存（いずれも AUDB-49。[2] は LIFE-18 も）。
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
        Case {
            id: "AUDB-49/contact-unique-case-variant",
            run: case_variant::<S>,
        },
    ]
}

fn pid(case: u8, attempt: usize, worker: usize) -> Option<PrincipalId> {
    let mut v = vec![case, 1, 0, 0];
    v.extend_from_slice(&(attempt as u32).to_be_bytes());
    v.extend_from_slice(&(worker as u32).to_be_bytes());
    PrincipalId::new(v)
}

/// 試行ごとに別の連絡先（実行時に作る。例示用の予約ドメイン）。
fn contact(case: u8, attempt: usize) -> Option<Contact> {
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

/// AUDB-49・AUDB-15・LIFE-18: 64 本が同じ連絡先（大文字小文字の変種を混ぜる）を同時に保存する試行を 100 回行い、
/// 成功がちょうど 1 件、残りは全て「登録済み」で、連絡先を持つ本人が 1 人（成功した本人で、出した値のまま）であること。ほかの結果は「登録済み」に数えない（AUDB-6・AUDB-28）。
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
            // 本人ごとに、小文字・大文字・先頭だけ大文字の 3 つの形を順に割り当てる。
            let lower = c.as_str().to_owned();
            let forms = [
                lower.clone(),
                lower.to_ascii_uppercase(),
                format!("C{}", lower.get(1..).ok_or("contact")?),
            ];
            let values: Vec<&String> = forms.iter().cycle().take(PARALLEL).collect();
            let mut futs: Vec<StoreFuture<'_>> = Vec::with_capacity(PARALLEL);
            for (p, value) in all.iter().zip(&values) {
                let contact = Contact::new((*value).clone()).ok_or("contact")?;
                futs.push(Box::pin(
                    store.register_principal_contact(register(contact, p.clone())),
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
            let mut owners = Vec::new();
            for (i, p) in all.iter().enumerate() {
                let stored = store
                    .stored_contact(p)
                    .await
                    .map_err(|_| format!("attempt {attempt}: read back failed"))?;
                if let Some(stored) = stored {
                    owners.push((i, stored));
                }
            }
            if owners.len() != 1 {
                return Err(format!("attempt {attempt}: holders={}", owners.len()));
            }
            // 成功した 1 件の本人が持ち主で、出した値のまま保存されていること。
            let winner = results.iter().position(|r| r.is_ok()).ok_or("winner")?;
            let submitted = values.get(winner).ok_or("winner")?;
            if !owners
                .iter()
                .any(|(i, stored)| *i == winner && stored == *submitted)
            {
                return Err(format!("attempt {attempt}: winner is not the holder"));
            }
            let kept = Contact::new((*submitted).clone()).ok_or("contact")?;
            let holders = store
                .count_contact_holders(&kept, &all)
                .await
                .map_err(|_| format!("attempt {attempt}: read back failed"))?;
            if holders != 1 {
                return Err(format!("attempt {attempt}: holders={holders}"));
            }
        }
        Ok(())
    })
}

/// AUDB-49・LIFE-18: 本人 A の保存の後、本人 B が大文字小文字だけ違う連絡先を保存すると「登録済み」で、B には何も残らず、
/// A の連絡先は登録した値のまま読み返せること。比較用キーを使わない実装と、キーを元の値の代わりに保存する実装を落とす。
fn case_variant<S: PrincipalStore + PrincipalSeed + PrincipalContactProbe>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let a = pid(CASE_VARIANT, 0, 0).ok_or("ids")?;
        let b = pid(CASE_VARIANT, 0, 1).ok_or("ids")?;
        let original = "Case.Variant@Example.Test";
        for p in [&a, &b] {
            if store.seed_principal(p).await.is_err() {
                return Err("seed failed".to_owned());
            }
        }
        let first = Contact::new(original.to_owned()).ok_or("contact")?;
        if store
            .register_principal_contact(register(first, a.clone()))
            .await
            .is_err()
        {
            return Err("first registration failed".to_owned());
        }
        for variant in [original.to_ascii_lowercase(), original.to_ascii_uppercase()] {
            let variant = Contact::new(variant).ok_or("contact")?;
            let second = store
                .register_principal_contact(register(variant, b.clone()))
                .await;
            if !duplicate(&second) {
                return Err("case variant not already_registered".to_owned());
            }
        }
        let kept = store
            .stored_contact(&a)
            .await
            .map_err(|_| "read back failed".to_owned())?;
        if kept.as_deref() != Some(original) {
            return Err("stored value differs from the registered value".to_owned());
        }
        let other = store
            .stored_contact(&b)
            .await
            .map_err(|_| "read back failed".to_owned())?;
        if other.is_some() {
            return Err("rejected principal has a contact".to_owned());
        }
        Ok(())
    })
}
