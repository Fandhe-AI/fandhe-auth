//! 領域「本人」の拒否・上書き・記録・role の契約テスト（`TASK-718`。`LIFE-5`・`AUDB-49`・`HOST-11`・`HOST-12`）。
//!
//! 戻り値と読み返しで判定する。名前・型・ケース id は仮称で人の確認待ち。試行の回数は試験の値で要件の値ではない。
//! 拒否の分類は契約の doc に合わせた（未決。分類が変われば期待も直す）。
//! 不合格の理由は点・試行の番号・段の名前だけで、ID・連絡先を出さない（`SECR-23`〜`SECR-27`）。
//! 参照実装・偽の実装での合格は、組込み先の合格にも行の確定にも数えない（`ACPT-7`）。

use super::{NOW, PrincipalContactProbe, PrincipalSeed, contact, pid};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ChangeKind, Contact, ContactRegistration, PrincipalId, PrincipalRole, PrincipalStore, Recorded,
    Rejection, RoleAssignment, StoreError,
};
use std::future::Future;

/// 点ごとの試行の回数（試験の値で要件の値ではない）。
const ATTEMPTS: usize = 20;
// ケースごとの印。共有の保存先で ID と連絡先が重ならないようにする。
const MISSING_CONTACT: u8 = 0xD1;
const MISSING_ROLE: u8 = 0xD2;
const KEPT_CONTACT: u8 = 0xD3;
const KEPT_ROLE: u8 = 0xD4;
const RECORDS_CONTACT: u8 = 0xD5;
const RECORDS_ROLE: u8 = 0xD6;
const INJECT_CONTACT: u8 = 0xD7;
const INJECT_ROLE: u8 = 0xD8;

/// 1 人の本人について保存されている行（観測用。連絡先の値は載せない。`SECR-23`）。
///
/// non_exhaustive を付けない理由: 読み返しを実装する側が全ての欄を組み立てる。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PrincipalProfileRows {
    /// 本人の行の数。
    pub principals: usize,
    /// 連絡先の行の数。
    pub contacts: usize,
    /// 保存されている role。
    pub roles: Vec<PrincipalRole>,
    /// その本人を対象にした変更記録の種別（順序は約束しない）。
    pub records: Vec<ChangeKind>,
}

/// 試験専用の読み返し（仮称・観測専用）。既定の実装は置かない（`HOST-23`）。
pub trait PrincipalProfileReadBack: Send + Sync {
    /// 本人の行が無くても、連絡先・role・記録を実際に数えて返す（孤立した行を見落とさないため）。
    fn principal_profile(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<PrincipalProfileRows, StoreError>> + Send;
}

/// 失敗を注入する位置（仮称）。位置は文の番号でなく契約の意味で決める。
///
/// non_exhaustive を付けない理由: 点を足したとき、実装する側が網羅の誤りで気付けるようにする。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrincipalWriteInjection {
    /// 状態の更新の後。
    AfterState,
    /// 記録の後。
    AfterRecord,
}

/// 注入する点の全部。
pub const PRINCIPAL_WRITE_POINTS: [PrincipalWriteInjection; 2] = [
    PrincipalWriteInjection::AfterState,
    PrincipalWriteInjection::AfterRecord,
];

/// 試験専用の注入つきの保存（仮称）。
///
/// 契約の操作と同じ並びを同じ単位で流し、`at` の位置で失敗させて確定しない。成功も拒否も返さない。
/// 判定を写した別の経路で代えない。既定の実装は置かない（`HOST-23`）。
pub trait PrincipalWriteInterrupted: Send + Sync {
    /// 連絡先の保存。
    fn register_principal_contact_interrupted(
        &self,
        registration: Recorded<ContactRegistration>,
        at: PrincipalWriteInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
    /// role の保存。
    fn assign_principal_role_interrupted(
        &self,
        assignment: Recorded<RoleAssignment>,
        at: PrincipalWriteInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// 本人の拒否・上書き・記録・role のケース表（`LIFE-5`・`AUDB-49`・`HOST-11`）。
pub fn profile_cases<
    S: PrincipalStore
        + PrincipalSeed
        + PrincipalContactProbe
        + PrincipalProfileReadBack
        + PrincipalWriteInterrupted,
>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "LIFE-5/contact-missing-principal",
            run: contact_missing_principal::<S>,
        },
        Case {
            id: "LIFE-5/role-missing-principal",
            run: role_missing_principal::<S>,
        },
        Case {
            id: "AUDB-49/contact-not-overwritten",
            run: contact_not_overwritten::<S>,
        },
        Case {
            id: "AUDB-49/role-not-overwritten",
            run: role_not_overwritten::<S>,
        },
        Case {
            id: "HOST-11/contact-records-kept",
            run: contact_records_kept::<S>,
        },
        Case {
            id: "HOST-11/role-records-kept",
            run: role_records_kept::<S>,
        },
        Case {
            id: "HOST-11/contact-injection-no-partial",
            run: contact_injection_no_partial::<S>,
        },
        Case {
            id: "HOST-11/role-injection-no-partial",
            run: role_injection_no_partial::<S>,
        },
    ]
}

fn ids(case: u8, attempt: usize, worker: usize) -> Result<PrincipalId, String> {
    pid(case, attempt, worker).ok_or_else(|| "ids".to_owned())
}

fn address(case: u8, attempt: usize) -> Result<Contact, String> {
    contact(case, attempt).ok_or_else(|| "contact".to_owned())
}

fn contact_change(
    principal: &PrincipalId,
    value: &Contact,
    kinds: &[ChangeKind],
) -> Result<Recorded<ContactRegistration>, String> {
    let change = ContactRegistration::new(principal.clone(), value.clone(), NOW);
    recorded(change, kinds)
}

fn role_change(
    principal: &PrincipalId,
    role: PrincipalRole,
    kinds: &[ChangeKind],
) -> Result<Recorded<RoleAssignment>, String> {
    recorded(RoleAssignment::new(principal.clone(), role, NOW), kinds)
}

fn recorded<T>(change: T, kinds: &[ChangeKind]) -> Result<Recorded<T>, String> {
    let (first, rest) = kinds.split_first().ok_or("kinds")?;
    Ok(rest
        .iter()
        .fold(Recorded::new(change, *first), |r, k| r.with_kind(*k)))
}

fn rejected(r: &Result<(), StoreError>, kind: Rejection) -> bool {
    matches!(r, Err(StoreError::Rejected(k)) if *k == kind)
}

/// 順序によらず、同じ値を同じ件数だけ持つか。
fn same_items<T: PartialEq>(actual: &[T], expected: &[T]) -> bool {
    let count = |items: &[T], x: &T| items.iter().filter(|i| *i == x).count();
    actual.len() == expected.len()
        && expected
            .iter()
            .all(|x| count(actual, x) == count(expected, x))
}

/// 読み返しが期待の行と一致することを確かめる。
async fn expect_rows<S: PrincipalProfileReadBack>(
    store: &S,
    principal: &PrincipalId,
    (principals, contacts): (usize, usize),
    roles: &[PrincipalRole],
    records: &[ChangeKind],
    step: &str,
) -> Result<(), String> {
    let got = store
        .principal_profile(principal)
        .await
        .map_err(|_| format!("{step}: read back failed"))?;
    if got.principals != principals
        || got.contacts != contacts
        || !same_items(&got.roles, roles)
        || !same_items(&got.records, records)
    {
        return Err(format!(
            "{step}: principals={} contacts={} roles={} records={}",
            got.principals,
            got.contacts,
            got.roles.len(),
            got.records.len()
        ));
    }
    Ok(())
}

async fn expect_holders<S: PrincipalContactProbe>(
    store: &S,
    value: &Contact,
    principal: &PrincipalId,
    expected: usize,
    step: &str,
) -> Result<(), String> {
    let n = store
        .count_contact_holders(value, std::slice::from_ref(principal))
        .await
        .map_err(|_| format!("{step}: read back failed"))?;
    if n != expected {
        return Err(format!("{step}: holders={n}"));
    }
    Ok(())
}

async fn seed<S: PrincipalSeed>(store: &S, principal: &PrincipalId) -> Result<(), String> {
    store
        .seed_principal(principal)
        .await
        .map_err(|_| "seed failed".to_owned())
}

/// `LIFE-5`: 本人が無ければ拒否し、行を作らない。置いた後は同じ値を保存できる（常に拒否する実装を落とす）。
fn contact_missing_principal<
    S: PrincipalStore + PrincipalSeed + PrincipalContactProbe + PrincipalProfileReadBack,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let a = ids(MISSING_CONTACT, 0, 0)?;
        let value = address(MISSING_CONTACT, 0)?;
        let kinds = [ChangeKind::Issuance];
        let got = store
            .register_principal_contact(contact_change(&a, &value, &kinds)?)
            .await;
        if !rejected(&got, Rejection::AlreadyConsumed) {
            return Err("missing principal not rejected".to_owned());
        }
        expect_rows(store, &a, (0, 0), &[], &[], "after rejection").await?;
        expect_holders(store, &value, &a, 0, "after rejection").await?;
        seed(store, &a).await?;
        store
            .register_principal_contact(contact_change(&a, &value, &kinds)?)
            .await
            .map_err(|_| "registration after seed failed".to_owned())?;
        expect_holders(store, &value, &a, 1, "after seed").await
    })
}

/// `LIFE-5`: role も本人が無ければ拒否し、行を作らない。
fn role_missing_principal<S: PrincipalStore + PrincipalSeed + PrincipalProfileReadBack>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let a = ids(MISSING_ROLE, 0, 0)?;
        let kinds = [ChangeKind::Issuance];
        let got = store
            .assign_principal_role(role_change(&a, PrincipalRole::Member, &kinds)?)
            .await;
        if !rejected(&got, Rejection::AlreadyConsumed) {
            return Err("missing principal not rejected".to_owned());
        }
        expect_rows(store, &a, (0, 0), &[], &[], "after rejection").await?;
        seed(store, &a).await?;
        store
            .assign_principal_role(role_change(&a, PrincipalRole::Member, &kinds)?)
            .await
            .map_err(|_| "assignment after seed failed".to_owned())?;
        expect_rows(
            store,
            &a,
            (1, 0),
            &[PrincipalRole::Member],
            &kinds,
            "after seed",
        )
        .await
    })
}

/// `AUDB-49`: 本人が持つ連絡先は、別の値でも同じ値でも上書きせず、記録も増やさない。
fn contact_not_overwritten<
    S: PrincipalStore + PrincipalSeed + PrincipalContactProbe + PrincipalProfileReadBack,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let a = ids(KEPT_CONTACT, 0, 0)?;
        let b = ids(KEPT_CONTACT, 0, 1)?;
        let first = address(KEPT_CONTACT, 0)?;
        let other = address(KEPT_CONTACT, 1)?;
        let kinds = [ChangeKind::Issuance];
        seed(store, &a).await?;
        seed(store, &b).await?;
        store
            .register_principal_contact(contact_change(&a, &first, &kinds)?)
            .await
            .map_err(|_| "first registration failed".to_owned())?;
        // 別の値を後に出す（上書きして拒否を返す実装で、最初の値に戻らないようにする）。
        for value in [&first, &other] {
            let got = store
                .register_principal_contact(contact_change(&a, value, &kinds)?)
                .await;
            if !rejected(&got, Rejection::AlreadyRegistered) {
                return Err("second registration not already_registered".to_owned());
            }
        }
        expect_rows(store, &a, (1, 1), &[], &kinds, "after rejection").await?;
        expect_holders(store, &first, &a, 1, "kept value").await?;
        expect_holders(store, &other, &a, 0, "rejected value").await?;
        // 拒否した値の残骸が無ければ、別の本人が保存できる。
        store
            .register_principal_contact(contact_change(&b, &other, &kinds)?)
            .await
            .map_err(|_| "rejected value is not free".to_owned())?;
        expect_holders(store, &other, &b, 1, "other principal").await
    })
}

/// `AUDB-49`: 本人が持つ role は上書きせず、記録も増やさない。保存する値は呼び出しの値である。
fn role_not_overwritten<S: PrincipalStore + PrincipalSeed + PrincipalProfileReadBack>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let a = ids(KEPT_ROLE, 0, 0)?;
        let b = ids(KEPT_ROLE, 0, 1)?;
        let kinds = [ChangeKind::Issuance];
        seed(store, &a).await?;
        seed(store, &b).await?;
        store
            .assign_principal_role(role_change(&a, PrincipalRole::Member, &kinds)?)
            .await
            .map_err(|_| "first assignment failed".to_owned())?;
        for role in [PrincipalRole::Member, PrincipalRole::Administrator] {
            let got = store
                .assign_principal_role(role_change(&a, role, &kinds)?)
                .await;
            if !rejected(&got, Rejection::AlreadyRegistered) {
                return Err("second assignment not already_registered".to_owned());
            }
        }
        let member = [PrincipalRole::Member];
        expect_rows(store, &a, (1, 0), &member, &kinds, "after rejection").await?;
        store
            .assign_principal_role(role_change(&b, PrincipalRole::Administrator, &kinds)?)
            .await
            .map_err(|_| "other assignment failed".to_owned())?;
        let admin = [PrincipalRole::Administrator];
        expect_rows(store, &b, (1, 0), &admin, &kinds, "other principal").await
    })
}

/// `HOST-11`: 渡した記録を捨てず、種別と件数のとおりに残す（連絡先）。
fn contact_records_kept<S: PrincipalStore + PrincipalSeed + PrincipalProfileReadBack>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let a = ids(RECORDS_CONTACT, 0, 0)?;
        let value = address(RECORDS_CONTACT, 0)?;
        let kinds = [ChangeKind::Issuance, ChangeKind::Link];
        seed(store, &a).await?;
        store
            .register_principal_contact(contact_change(&a, &value, &kinds)?)
            .await
            .map_err(|_| "registration failed".to_owned())?;
        expect_rows(store, &a, (1, 1), &[], &kinds, "after registration").await
    })
}

/// `HOST-11`: 渡した記録を捨てず、種別と件数のとおりに残す（role）。
fn role_records_kept<S: PrincipalStore + PrincipalSeed + PrincipalProfileReadBack>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let a = ids(RECORDS_ROLE, 0, 0)?;
        let kinds = [ChangeKind::Issuance, ChangeKind::Link];
        seed(store, &a).await?;
        store
            .assign_principal_role(role_change(&a, PrincipalRole::Member, &kinds)?)
            .await
            .map_err(|_| "assignment failed".to_owned())?;
        let member = [PrincipalRole::Member];
        expect_rows(store, &a, (1, 0), &member, &kinds, "after assignment").await
    })
}

/// 注入の結果が成功か拒否なら、注入が効いていない。
fn effective(got: Result<(), StoreError>, ctx: &str) -> Result<(), String> {
    match got {
        Ok(()) | Err(StoreError::Rejected(_)) => Err(format!("{ctx}: injection not effective")),
        Err(_) => Ok(()),
    }
}

/// `HOST-11`・`HOST-12`: 途中で失敗した連絡先の保存は状態も記録も残さず、やり直すと 1 回分だけ増える。
fn contact_injection_no_partial<
    S: PrincipalStore
        + PrincipalSeed
        + PrincipalContactProbe
        + PrincipalProfileReadBack
        + PrincipalWriteInterrupted,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let kinds = [ChangeKind::Issuance];
        for (p, at) in PRINCIPAL_WRITE_POINTS.iter().enumerate() {
            for n in 0..ATTEMPTS {
                let ctx = format!("point={p} attempt={n}");
                let a = ids(INJECT_CONTACT, n, p)?;
                let value = address(INJECT_CONTACT, p * ATTEMPTS + n)?;
                seed(store, &a).await?;
                expect_rows(store, &a, (1, 0), &[], &[], &ctx).await?;
                let got = store
                    .register_principal_contact_interrupted(
                        contact_change(&a, &value, &kinds)?,
                        *at,
                    )
                    .await;
                effective(got, &ctx)?;
                expect_rows(store, &a, (1, 0), &[], &[], &ctx).await?;
                expect_holders(store, &value, &a, 0, &ctx).await?;
                store
                    .register_principal_contact(contact_change(&a, &value, &kinds)?)
                    .await
                    .map_err(|_| format!("{ctx}: redo failed"))?;
                expect_rows(store, &a, (1, 1), &[], &kinds, &ctx).await?;
                expect_holders(store, &value, &a, 1, &ctx).await?;
            }
        }
        Ok(())
    })
}

/// `HOST-11`・`HOST-12`: 途中で失敗した role の保存は状態も記録も残さず、やり直すと 1 回分だけ増える。
fn role_injection_no_partial<
    S: PrincipalStore + PrincipalSeed + PrincipalProfileReadBack + PrincipalWriteInterrupted,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let kinds = [ChangeKind::Issuance];
        let member = [PrincipalRole::Member];
        for (p, at) in PRINCIPAL_WRITE_POINTS.iter().enumerate() {
            for n in 0..ATTEMPTS {
                let ctx = format!("point={p} attempt={n}");
                let a = ids(INJECT_ROLE, n, p)?;
                seed(store, &a).await?;
                expect_rows(store, &a, (1, 0), &[], &[], &ctx).await?;
                let got = store
                    .assign_principal_role_interrupted(
                        role_change(&a, PrincipalRole::Member, &kinds)?,
                        *at,
                    )
                    .await;
                effective(got, &ctx)?;
                expect_rows(store, &a, (1, 0), &[], &[], &ctx).await?;
                store
                    .assign_principal_role(role_change(&a, PrincipalRole::Member, &kinds)?)
                    .await
                    .map_err(|_| format!("{ctx}: redo failed"))?;
                expect_rows(store, &a, (1, 0), &member, &kinds, &ctx).await?;
            }
        }
        Ok(())
    })
}
