//! 領域「本人」の拒否・上書き・記録・role の契約テスト（`TASK-718`。`LIFE-5`・`AUDB-49`・`HOST-11`・`HOST-12`）。
//!
//! 同じ本人への同時の保存は `AUDB-15`。条件の組と見ない範囲は `docs/records/t718-principal.md`。
//! `Retryable` を上限つきでやり直すのは同時のケースだけ。競合の無い逐次の呼び出しの `Retryable` は不合格。
//! 戻り値と読み返しで判定する。名前・型・ケース id は仮称で人の確認待ち。試行の回数は試験の値で要件の値ではない。
//! 拒否の分類は契約の doc に合わせた（未決。分類が変われば期待も直す）。
//! 不合格の理由は点・試行の番号・段の名前だけで、ID・連絡先を出さない（`SECR-23`〜`SECR-27`）。
//! 参照実装・偽の実装での合格は、組込み先の合格にも行の確定にも数えない（`ACPT-7`）。

use super::{NOW, PrincipalContactProbe, PrincipalSeed, contact, pid};
use crate::contract::{StoreFuture, join_all};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ChangeKind, Contact, ContactRegistration, PrincipalId, PrincipalRole, PrincipalStore, Recorded,
    Rejection, RoleAssignment, StoreError,
};
use std::future::Future;

/// 点ごとの試行の回数（試験の値で要件の値ではない）。
const ATTEMPTS: usize = 20;
// ケースごとの印。共有の保存先で ID と連絡先が重ならないようにする。
const MISSING_CONTACT: u8 = 0x81;
const MISSING_ROLE: u8 = 0x82;
const KEPT_CONTACT: u8 = 0x83;
const KEPT_ROLE: u8 = 0x84;
const RECORDS_CONTACT: u8 = 0x85;
const RECORDS_ROLE: u8 = 0x86;
const INJECT_CONTACT: u8 = 0x87;
const INJECT_ROLE: u8 = 0x88;
const CONTACT_THEN_ROLE: u8 = 0x89;
const ROLE_THEN_CONTACT: u8 = 0x8A;
const CONCURRENT_CONTACT: u8 = 0x8B;
const CONCURRENT_ROLE: u8 = 0x8C;
const CONCURRENT_BOTH: u8 = 0x8D;
/// 同じ本人に同時に出す保存の本数と、繰り返しの回数（試験の値）。
const PARALLEL: usize = 16;
const CONCURRENT_ATTEMPTS: usize = 20;
/// 同時のケースで `Retryable` をやり直す上限（試験の値）。
const RETRIES: usize = 20;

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
    /// 記録の保存だけが失敗する（`HOST-12`）。
    RecordWrite,
}

/// 注入する点の全部。
pub const PRINCIPAL_WRITE_POINTS: [PrincipalWriteInjection; 3] = [
    PrincipalWriteInjection::AfterState,
    PrincipalWriteInjection::AfterRecord,
    PrincipalWriteInjection::RecordWrite,
];

/// 試験専用の注入つきの保存（仮称）。
///
/// 契約の操作と同じ並びを同じ単位で流し、`at` の位置で失敗させて確定しない。成功も拒否も返さない。
/// 判定を写した別の経路で代えない。既定の実装は置かない（`HOST-23`）。本番の構成に入れない。
///
/// - 業務の書き込みは契約の操作と同じ順・同じ単位で流す。`RecordWrite` で失敗させるのは記録の保存だけにし、
///   その誤りの扱いは契約の操作と同じ経路を通す。
/// - 別の経路に写したり、状態を書く前に打ち切ったり、何もせず誤りを返したりする口では、この表は何も確かめない。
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
        Case {
            id: "AUDB-49/contact-then-role-kept",
            run: contact_then_role::<S>,
        },
        Case {
            id: "AUDB-49/role-then-contact-kept",
            run: role_then_contact::<S>,
        },
        Case {
            id: "AUDB-15/contact-same-principal-concurrent",
            run: contact_concurrent::<S>,
        },
        Case {
            id: "AUDB-15/role-same-principal-concurrent",
            run: role_concurrent::<S>,
        },
        Case {
            id: "AUDB-15/contact-and-role-concurrent",
            run: contact_and_role_concurrent::<S>,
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
/// 別の本人が持つ連絡先の拒否は、拒否された側に記録も行も残さず、持ち主を変えない（`HOST-11`）。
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
        // b が連絡先を持つ前に出す（持った後では、他人の連絡先の拒否を通らない）。
        // 一意は比較用キーで判定するので、大文字小文字だけ違う値も拒否する（`LIFE-18`）。
        let upper = Contact::new(first.as_str().to_ascii_uppercase()).ok_or("contact")?;
        let got = store
            .register_principal_contact(contact_change(&b, &upper, &kinds)?)
            .await;
        if !rejected(&got, Rejection::AlreadyRegistered) {
            return Err("taken contact variant not already_registered".to_owned());
        }
        expect_rows(store, &b, (1, 0), &[], &[], "taken contact variant").await?;
        let got = store
            .register_principal_contact(contact_change(&b, &first, &kinds)?)
            .await;
        if !rejected(&got, Rejection::AlreadyRegistered) {
            return Err("taken contact not already_registered".to_owned());
        }
        expect_rows(store, &b, (1, 0), &[], &[], "taken contact").await?;
        expect_rows(store, &a, (1, 1), &[], &kinds, "taken contact holder").await?;
        expect_holders(store, &first, &b, 0, "taken contact").await?;
        expect_holders(store, &first, &a, 1, "taken contact holder").await?;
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
        expect_rows(store, &b, (1, 0), &admin, &kinds, "other principal").await?;
        // Administrator を持つ本人への降格も、同じ値の再保存も拒否する。
        for role in [PrincipalRole::Member, PrincipalRole::Administrator] {
            let got = store
                .assign_principal_role(role_change(&b, role, &[ChangeKind::Link])?)
                .await;
            if !rejected(&got, Rejection::AlreadyRegistered) {
                return Err("administrator overwrite not already_registered".to_owned());
            }
            expect_rows(store, &b, (1, 0), &admin, &kinds, "administrator kept").await?;
        }
        Ok(())
    })
}

/// `HOST-11`: 渡した記録を捨てず、種別と件数のとおりに残す（連絡先）。
fn contact_records_kept<S: PrincipalStore + PrincipalSeed + PrincipalProfileReadBack>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let a = ids(RECORDS_CONTACT, 0, 0)?;
        let value = address(RECORDS_CONTACT, 0)?;
        // 同じ種別の 2 件を 1 件にまとめない。
        let kinds = [ChangeKind::Issuance, ChangeKind::Issuance, ChangeKind::Link];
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
        // 同じ種別の 2 件を 1 件にまとめない。
        let kinds = [ChangeKind::Issuance, ChangeKind::Issuance, ChangeKind::Link];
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
/// 奇数番の試行は role を持つ本人で行い、先に持つ値と記録が失敗で消えないことも見る。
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
                let mut roles = Vec::new();
                let mut records = Vec::new();
                if n % 2 == 1 {
                    store
                        .assign_principal_role(role_change(
                            &a,
                            PrincipalRole::Member,
                            &[ChangeKind::Link],
                        )?)
                        .await
                        .map_err(|_| format!("{ctx}: setup failed"))?;
                    roles.push(PrincipalRole::Member);
                    records.push(ChangeKind::Link);
                }
                expect_rows(store, &a, (1, 0), &roles, &records, &ctx).await?;
                let got = store
                    .register_principal_contact_interrupted(
                        contact_change(&a, &value, &kinds)?,
                        *at,
                    )
                    .await;
                effective(got, &ctx)?;
                expect_rows(store, &a, (1, 0), &roles, &records, &ctx).await?;
                expect_holders(store, &value, &a, 0, &ctx).await?;
                store
                    .register_principal_contact(contact_change(&a, &value, &kinds)?)
                    .await
                    .map_err(|_| format!("{ctx}: redo failed"))?;
                records.extend(kinds);
                expect_rows(store, &a, (1, 1), &roles, &records, &ctx).await?;
                expect_holders(store, &value, &a, 1, &ctx).await?;
            }
        }
        Ok(())
    })
}

/// `HOST-11`・`HOST-12`: 途中で失敗した role の保存は状態も記録も残さず、やり直すと 1 回分だけ増える。
/// 奇数番の試行は連絡先を持つ本人で行う。
fn role_injection_no_partial<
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
                let a = ids(INJECT_ROLE, n, p)?;
                let value = address(INJECT_ROLE, p * ATTEMPTS + n)?;
                seed(store, &a).await?;
                let held = usize::from(n % 2 == 1);
                let mut records = Vec::new();
                if held == 1 {
                    store
                        .register_principal_contact(contact_change(
                            &a,
                            &value,
                            &[ChangeKind::Link],
                        )?)
                        .await
                        .map_err(|_| format!("{ctx}: setup failed"))?;
                    records.push(ChangeKind::Link);
                }
                expect_rows(store, &a, (1, held), &[], &records, &ctx).await?;
                let got = store
                    .assign_principal_role_interrupted(
                        role_change(&a, PrincipalRole::Member, &kinds)?,
                        *at,
                    )
                    .await;
                effective(got, &ctx)?;
                expect_rows(store, &a, (1, held), &[], &records, &ctx).await?;
                store
                    .assign_principal_role(role_change(&a, PrincipalRole::Member, &kinds)?)
                    .await
                    .map_err(|_| format!("{ctx}: redo failed"))?;
                records.extend(kinds);
                let member = [PrincipalRole::Member];
                expect_rows(store, &a, (1, held), &member, &records, &ctx).await?;
                expect_holders(store, &value, &a, held, &ctx).await?;
            }
        }
        Ok(())
    })
}

/// 連絡先と role を順に保存し、毎回、先の値と記録が残ることを確かめる。両方を持った後の再保存は何も変えない。
async fn keeps_both<
    S: PrincipalStore + PrincipalSeed + PrincipalContactProbe + PrincipalProfileReadBack,
>(
    store: &S,
    case: u8,
    role: PrincipalRole,
    contact_first: bool,
) -> Result<(), String> {
    let a = ids(case, 0, 0)?;
    let value = address(case, 0)?;
    let first = [ChangeKind::Issuance];
    let second = [ChangeKind::Link];
    let both = [ChangeKind::Issuance, ChangeKind::Link];
    let roles = [role];
    seed(store, &a).await?;
    if contact_first {
        store
            .register_principal_contact(contact_change(&a, &value, &first)?)
            .await
            .map_err(|_| "first save failed".to_owned())?;
        expect_rows(store, &a, (1, 1), &[], &first, "first save").await?;
        expect_holders(store, &value, &a, 1, "first save").await?;
        store
            .assign_principal_role(role_change(&a, role, &second)?)
            .await
            .map_err(|_| "second save failed".to_owned())?;
    } else {
        store
            .assign_principal_role(role_change(&a, role, &first)?)
            .await
            .map_err(|_| "first save failed".to_owned())?;
        expect_rows(store, &a, (1, 0), &roles, &first, "first save").await?;
        expect_holders(store, &value, &a, 0, "first save").await?;
        store
            .register_principal_contact(contact_change(&a, &value, &second)?)
            .await
            .map_err(|_| "second save failed".to_owned())?;
    }
    expect_rows(store, &a, (1, 1), &roles, &both, "second save").await?;
    expect_holders(store, &value, &a, 1, "second save").await?;
    let again = store
        .register_principal_contact(contact_change(&a, &value, &first)?)
        .await;
    if !rejected(&again, Rejection::AlreadyRegistered) {
        return Err("contact again not already_registered".to_owned());
    }
    expect_rows(store, &a, (1, 1), &roles, &both, "contact again").await?;
    let again = store
        .assign_principal_role(role_change(&a, role, &first)?)
        .await;
    if !rejected(&again, Rejection::AlreadyRegistered) {
        return Err("role again not already_registered".to_owned());
    }
    expect_rows(store, &a, (1, 1), &roles, &both, "role again").await?;
    expect_holders(store, &value, &a, 1, "role again").await
}

/// `AUDB-49`: 連絡先の後の role の保存は、連絡先と先の記録を残す。
fn contact_then_role<
    S: PrincipalStore + PrincipalSeed + PrincipalContactProbe + PrincipalProfileReadBack,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(keeps_both(
        store,
        CONTACT_THEN_ROLE,
        PrincipalRole::Member,
        true,
    ))
}

/// `AUDB-49`: role の後の連絡先の保存は、role と先の記録を残す。
fn role_then_contact<
    S: PrincipalStore + PrincipalSeed + PrincipalContactProbe + PrincipalProfileReadBack,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(keeps_both(
        store,
        ROLE_THEN_CONTACT,
        PrincipalRole::Administrator,
        false,
    ))
}

/// 本数ごとの記録の種別（勝った側の記録が残ったかを見分ける）。
fn kind_of(worker: usize) -> ChangeKind {
    if worker.is_multiple_of(2) {
        ChangeKind::Issuance
    } else {
        ChangeKind::Link
    }
}

/// 連絡先の保存。`Retryable` だけ上限つきでやり直し（間に順番を譲る）、超えれば `Retryable` のまま返す。
fn contact_retrying<'a, S: PrincipalStore>(
    store: &'a S,
    principal: &'a PrincipalId,
    value: &'a Contact,
    kind: ChangeKind,
) -> StoreFuture<'a> {
    Box::pin(async move {
        let mut got = Err(StoreError::Retryable);
        for _ in 0..RETRIES {
            // 記録の組み立ての失敗は起きないが、起きれば成功と読ませない。
            let change =
                contact_change(principal, value, &[kind]).map_err(|_| StoreError::Unknown)?;
            got = store.register_principal_contact(change).await;
            if !matches!(got, Err(StoreError::Retryable)) {
                break;
            }
            crate::contract::yield_once().await;
        }
        got
    })
}

/// role の保存。やり直しは [`contact_retrying`] と同じ。
fn role_retrying<'a, S: PrincipalStore>(
    store: &'a S,
    principal: &'a PrincipalId,
    role: PrincipalRole,
    kind: ChangeKind,
) -> StoreFuture<'a> {
    Box::pin(async move {
        let mut got = Err(StoreError::Retryable);
        for _ in 0..RETRIES {
            let change = role_change(principal, role, &[kind]).map_err(|_| StoreError::Unknown)?;
            got = store.assign_principal_role(change).await;
            if !matches!(got, Err(StoreError::Retryable)) {
                break;
            }
            crate::contract::yield_once().await;
        }
        got
    })
}

/// 成功がちょうど 1 件で、残りが全て「登録済み」なら、成功した番号を返す。
fn single_winner(results: &[Result<(), StoreError>], ctx: &str) -> Result<usize, String> {
    let ok = results.iter().filter(|r| r.is_ok()).count();
    let dup = results
        .iter()
        .filter(|r| rejected(r, Rejection::AlreadyRegistered))
        .count();
    match results.iter().position(Result::is_ok) {
        Some(winner) if ok == 1 && dup + 1 == results.len() => Ok(winner),
        _ => Err(format!("{ctx}: success={ok} already_registered={dup}")),
    }
}

/// `AUDB-15`・`AUDB-49`: 同じ本人に違う連絡先を同時に出すと、成功は 1 件で、残る値と記録は成功した側のもの。
fn contact_concurrent<
    S: PrincipalStore + PrincipalSeed + PrincipalContactProbe + PrincipalProfileReadBack,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for n in 0..CONCURRENT_ATTEMPTS {
            let ctx = format!("attempt={n}");
            let a = ids(CONCURRENT_CONTACT, n, 0)?;
            seed(store, &a).await?;
            let values = (0..PARALLEL)
                .map(|w| address(CONCURRENT_CONTACT, n * PARALLEL + w))
                .collect::<Result<Vec<_>, _>>()?;
            let mut futs: Vec<StoreFuture<'_>> = Vec::with_capacity(PARALLEL);
            for (w, value) in values.iter().enumerate() {
                futs.push(contact_retrying(store, &a, value, kind_of(w)));
            }
            let winner = single_winner(&join_all(futs).await, &ctx)?;
            expect_rows(store, &a, (1, 1), &[], &[kind_of(winner)], &ctx).await?;
            for (w, value) in values.iter().enumerate() {
                expect_holders(store, value, &a, usize::from(w == winner), &ctx).await?;
            }
        }
        Ok(())
    })
}

/// `AUDB-15`・`AUDB-49`: 同じ本人に違う role を同時に出すと、成功は 1 件で、残る値と記録は成功した側のもの。
fn role_concurrent<S: PrincipalStore + PrincipalSeed + PrincipalProfileReadBack>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        // 番号の偶奇で role を分ける。成功した番号の role と記録だけが残る。
        let role_of = |w: usize| {
            if w.is_multiple_of(2) {
                PrincipalRole::Member
            } else {
                PrincipalRole::Administrator
            }
        };
        for n in 0..CONCURRENT_ATTEMPTS {
            let ctx = format!("attempt={n}");
            let a = ids(CONCURRENT_ROLE, n, 0)?;
            seed(store, &a).await?;
            let mut futs: Vec<StoreFuture<'_>> = Vec::with_capacity(PARALLEL);
            for w in 0..PARALLEL {
                // 試行ごとに先頭の role を入れ替え、片方の値に固定する実装を通さない。
                futs.push(role_retrying(store, &a, role_of(w + n), kind_of(w + n)));
            }
            let winner = single_winner(&join_all(futs).await, &ctx)? + n;
            let roles = [role_of(winner)];
            expect_rows(store, &a, (1, 0), &roles, &[kind_of(winner)], &ctx).await?;
        }
        Ok(())
    })
}

/// `AUDB-15`: 同じ本人の連絡先と role を同時に保存すると、両方が成功し、値も記録も失われない。
fn contact_and_role_concurrent<
    S: PrincipalStore + PrincipalSeed + PrincipalContactProbe + PrincipalProfileReadBack,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let member = [PrincipalRole::Member];
        let both = [ChangeKind::Issuance, ChangeKind::Link];
        for n in 0..CONCURRENT_ATTEMPTS {
            let ctx = format!("attempt={n}");
            let a = ids(CONCURRENT_BOTH, n, 0)?;
            let value = address(CONCURRENT_BOTH, n)?;
            seed(store, &a).await?;
            let futs = vec![
                contact_retrying(store, &a, &value, ChangeKind::Issuance),
                role_retrying(store, &a, PrincipalRole::Member, ChangeKind::Link),
            ];
            if join_all(futs).await.iter().any(Result::is_err) {
                return Err(format!("{ctx}: a save failed"));
            }
            expect_rows(store, &a, (1, 1), &member, &both, &ctx).await?;
            expect_holders(store, &value, &a, 1, &ctx).await?;
        }
        Ok(())
    })
}
