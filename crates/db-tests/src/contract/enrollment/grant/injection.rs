//! 許可の発行・消費の途中の失敗の注入（TASK-796 5/6。`AUDB-79` の (1)・`AUDB-2`・`AUDB-28`）。
//!
//! 注入の位置で失敗させ、戻り値が `Unknown` であること、件数・登録状態・記録が前と同じであること（「credential だけ」
//! 「消費だけ」「登録状態だけ」「記録だけ」の中間が 0 件）、期限内の再試行が成功することを確かめる。
//! 〔モック〕の合格は `AUDB-79` の充足の根拠にしない（ACPT-7）。不合格の理由に ID・値を入れない（SECR-23〜27）。

use super::{
    EXP, GrantStore, NOW, at, cid, consume_ok, expect_enrollment, expect_find, expect_fx, fx, gid,
    issue_ok, new_grant, redemption, same, seed_issue, who,
};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    CredentialEnrollment, FirstPasskeyGrantRedemption, NewFirstPasskeyGrant, Recorded, StoreError,
};
use std::future::Future;

const ATTEMPTS: u8 = 3;
const C_CONSUME: u8 = 20;
const C_ISSUE: u8 = 21;

/// 再発行の注入の位置（仮称・人の確認待ち）。位置は文の番号でなく契約の意味で決める。
///
/// 注入点を足したとき、実装する側が網羅の誤りで気付けるよう `non_exhaustive` にしない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantIssueInjection {
    /// 旧い許可の取り消しの後。
    AfterRevokeOld,
    /// 新しい許可の保存の後。
    AfterInsertNew,
    /// 記録の後。
    AfterRecord,
    /// 全部を書いた後、commit の直前。
    BeforeCommit,
}

/// 消費の注入の位置（仮称・人の確認待ち）。`non_exhaustive` にしない理由は [`GrantIssueInjection`] と同じ。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantConsumeInjection {
    /// 許可の更新（消費済みにする）の後。
    AfterGrantUpdate,
    /// credential の保存の後。
    AfterCredentialInsert,
    /// 登録状態の更新の後。
    AfterEnrollmentUpdate,
    /// 記録の後。
    AfterRecord,
    /// 全部を書いた後、commit の直前。
    BeforeCommit,
}

const ISSUE_POINTS: [GrantIssueInjection; 4] = [
    GrantIssueInjection::AfterRevokeOld,
    GrantIssueInjection::AfterInsertNew,
    GrantIssueInjection::AfterRecord,
    GrantIssueInjection::BeforeCommit,
];

const CONSUME_POINTS: [GrantConsumeInjection; 5] = [
    GrantConsumeInjection::AfterGrantUpdate,
    GrantConsumeInjection::AfterCredentialInsert,
    GrantConsumeInjection::AfterEnrollmentUpdate,
    GrantConsumeInjection::AfterRecord,
    GrantConsumeInjection::BeforeCommit,
];

/// 試験専用の注入つきの操作（仮称）。契約の操作と同じ文の並びを同じ単位で流し、`at` の位置で失敗させて
/// 全てを無かったことにする。文を写した別の経路で代えない。既定の実装は置かない（HOST-23）。
pub trait FirstPasskeyGrantInterrupted: Send + Sync {
    /// `at` で失敗させる再発行。成功を返さない。
    fn issue_first_passkey_grant_interrupted(
        &self,
        grant: Recorded<NewFirstPasskeyGrant>,
        at: GrantIssueInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// `at` で失敗させる消費。成功を返さない。
    fn consume_first_passkey_grant_interrupted(
        &self,
        redemption: Recorded<FirstPasskeyGrantRedemption>,
        now_ms: i64,
        at: GrantConsumeInjection,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// 注入のケース表（`AUDB-79` の (1)）。
pub fn grant_injection_cases<S: GrantStore + FirstPasskeyGrantInterrupted>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "AUDB-79/consume-injection",
            run: consume_injection::<S>,
        },
        Case {
            id: "AUDB-79/reissue-injection",
            run: reissue_injection::<S>,
        },
    ]
}

/// 消費の各位置で失敗させても、中間の状態が残らず、期限内の再試行が成功する。
fn consume_injection<S: GrantStore + FirstPasskeyGrantInterrupted>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for a in 0..ATTEMPTS {
            for (i, point) in CONSUME_POINTS.iter().enumerate() {
                let role = u8::try_from(i).map_err(|_| at("role", a))?;
                let (w, g, c) = (
                    who(C_CONSUME, a, role)?,
                    gid(C_CONSUME, a, role)?,
                    cid(C_CONSUME, a, role)?,
                );
                seed_issue(store, &w, &g, a).await?;
                let r = store
                    .consume_first_passkey_grant_interrupted(redemption(&w, &g, &c), NOW, *point)
                    .await;
                // 成功・拒否は不合格。成否不明の `Unknown` だけが期待（AUDB-28）。
                same(r, Err(StoreError::Unknown), "interrupted", a)?;
                expect_fx(store, &w.p, fx(1, 0, 0, 0, 1, 0), "no-partial", a).await?;
                expect_enrollment(store, &w.p, CredentialEnrollment::NotEnrolled, "state", a)
                    .await?;
                expect_find(store, &w, NOW, Some(&g), "still-pending", a).await?;
                consume_ok(store, redemption(&w, &g, &c), NOW, "retry", a).await?;
                expect_fx(store, &w.p, fx(0, 1, 0, 1, 1, 1), "retry-rows", a).await?;
            }
        }
        Ok(())
    })
}

/// 再発行の各位置で失敗させても、旧い許可が有効なまま 1 件残り（0 件にも 2 件にもならない）、旧い許可で消費できる。
fn reissue_injection<S: GrantStore + FirstPasskeyGrantInterrupted>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for a in 0..ATTEMPTS {
            for (i, point) in ISSUE_POINTS.iter().enumerate() {
                let role = u8::try_from(i).map_err(|_| at("role", a))?;
                let (w, old, new) = (
                    who(C_ISSUE, a, role)?,
                    gid(C_ISSUE, a, role * 2)?,
                    gid(C_ISSUE, a, role * 2 + 1)?,
                );
                super::seed(store, &w, a).await?;
                issue_ok(store, &w, &old, "issue-old", a).await?;
                let r = store
                    .issue_first_passkey_grant_interrupted(new_grant(&w, &new, EXP), *point)
                    .await;
                same(r, Err(StoreError::Unknown), "interrupted", a)?;
                expect_fx(store, &w.p, fx(1, 0, 0, 0, 1, 0), "old-kept", a).await?;
                expect_find(store, &w, NOW, Some(&old), "old-pending", a).await?;
                let c = cid(C_ISSUE, a, role)?;
                consume_ok(store, redemption(&w, &old, &c), NOW, "old-consumes", a).await?;
            }
        }
        Ok(())
    })
}
