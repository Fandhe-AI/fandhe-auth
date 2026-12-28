//! 認可コードの交換の途中失敗の注入（TASK-619 3/4。AUDB-52・HOST-11・HOST-12）。
//!
//! 発行の文の後・記録の文の後などで失敗させ、「発行だけ」「記録だけ」の状態が 0 件であることを確かめる。
//! 新しい口は仮称で人の確認待ち。既定の実装は置かない（HOST-23）。
//! 参照実装・偽の実装の合格は組込み先の合格でも `AUDB-52` の確定でもない（ACPT-7）。
//! 失敗の理由は段の名前・注入点・試行の番号・件数だけで、値・jti・セッション値を出さない（SECR-23〜27）。

use super::super::session::SessionExpirySeed;
use super::{ATTEMPTS, AuthCodeIssuedReadBack, NOW_MS, issued_set, recorded_issued, seed};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    AuthCodeBinding, AuthCodeGrant, AuthCodeStore, AuthCodeValue, IssuedTokenSet, Recorded,
    Rejection, StoreError,
};
use std::future::Future;

/// 交換の失敗の注入点（仮称・人の確認待ち）。位置は文の番号でなく契約の意味で決める。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExchangeInjection {
    /// 成功の経路: コードの消費の後。
    AfterConsume,
    /// 成功の経路: 系列と最初の refresh を置いた後、発行物の保存の前。
    AfterLineageStart,
    /// 成功の経路: 発行物の保存の後、発行の記録の前。
    AfterIssue,
    /// 成功の経路: 発行の記録の後、commit の前。
    AfterIssueRecord,
    /// 再提示の経路: 発行物の失効の後、系列の失効の前。
    AfterRevoke,
    /// 再提示の経路: 系列の失効・jti の記録・通知の後、発行物の失効の記録の前。
    AfterLineageRevoke,
    /// 再提示の経路: 失効の記録の後、commit の前。
    AfterRevocationRecord,
}

/// 注入つきの交換の試験専用の口（仮称・人の確認待ち。契約の操作ではない）。
///
/// 契約の `exchange_auth_code` と同じ文の並びを同じトランザクションで流し、`at` で失敗させる。
/// 失敗は `Unknown` で返し（拒否・成功に見せない。AUDB-28）、書いたものは全て戻す。既定の実装は置かない（HOST-23）。
pub trait AuthCodeInterruptedExchange: Send + Sync {
    /// `at` の位置で失敗させる交換。
    fn exchange_auth_code_interrupted(
        &self,
        code: &AuthCodeValue,
        presented: &AuthCodeBinding,
        now_ms: i64,
        issued: Recorded<&IssuedTokenSet>,
        at: ExchangeInjection,
    ) -> impl Future<Output = Result<AuthCodeGrant, StoreError>> + Send;
}

/// コード 1 つに紐付く変更の記録の件数（値・jti は持たない）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordCounts {
    /// 発行の記録の件数。
    pub issuance: usize,
    /// 失効の記録の件数。
    pub revocation: usize,
}

/// 記録の件数の読み出し専用の口（仮称・人の確認待ち。契約の操作ではない）。
///
/// 読めないときは `Err` で、合格に数えない（AUDB-28）。既定の実装は置かない（HOST-23）。
pub trait AuthCodeRecordReadBack: Send + Sync {
    /// `code` の記録の件数を返す。
    fn count_records(
        &self,
        code: &AuthCodeValue,
    ) -> impl Future<Output = Result<RecordCounts, StoreError>> + Send;
}

const TAGS_ISSUE: [(ExchangeInjection, u8); 4] = [
    (ExchangeInjection::AfterConsume, 0xE0),
    (ExchangeInjection::AfterLineageStart, 0xED),
    (ExchangeInjection::AfterIssue, 0xE1),
    (ExchangeInjection::AfterIssueRecord, 0xE2),
];
const TAGS_REPLAY: [(ExchangeInjection, u8); 3] = [
    (ExchangeInjection::AfterRevoke, 0xE3),
    (ExchangeInjection::AfterLineageRevoke, 0xEF),
    (ExchangeInjection::AfterRevocationRecord, 0xE4),
];

/// 途中失敗の注入のケース表。[0] 成功の経路、[1] 再提示の経路（どちらも ADB-3・AUDB-52）。
pub fn injection_cases<
    S: AuthCodeStore
        + SessionExpirySeed
        + AuthCodeIssuedReadBack
        + AuthCodeRecordReadBack
        + AuthCodeInterruptedExchange,
>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "ADB-3/AUDB-52/success-path",
            run: issue_path::<S>,
        },
        Case {
            id: "ADB-3/AUDB-52/replay-path",
            run: replay_path::<S>,
        },
    ]
}

/// 注入が効いた（`Unknown`）こと。成功・拒否・再試行は「効いていない」で不合格（AUDB-28）。
fn injected(r: &Result<AuthCodeGrant, StoreError>) -> bool {
    matches!(r, Err(StoreError::Unknown))
}

async fn state<S: AuthCodeIssuedReadBack + AuthCodeRecordReadBack>(
    store: &S,
    value: &AuthCodeValue,
    stage: &str,
    at: ExchangeInjection,
    attempt: usize,
) -> Result<(usize, usize, usize, RecordCounts), String> {
    let fail = |what: &str| format!("{at:?} attempt {attempt} {stage}: {what} read back failed");
    let issued = store
        .count_issued(value)
        .await
        .map_err(|_| fail("issued"))?;
    let records = store
        .count_records(value)
        .await
        .map_err(|_| fail("records"))?;
    Ok((
        issued.stored,
        issued.live_refresh,
        issued.live_access_jti,
        records,
    ))
}

/// 成功の経路: 注入で失敗しても、発行物 0・発行の記録 0・失効の記録 0（「発行だけ」「記録だけ」が 0 件）。
/// コードは未消費に戻り、続く通常の交換は成功して発行物 1・発行の記録 1・失効の記録 0 になる。
fn issue_path<
    S: AuthCodeStore
        + SessionExpirySeed
        + AuthCodeIssuedReadBack
        + AuthCodeRecordReadBack
        + AuthCodeInterruptedExchange,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for (at, tag) in TAGS_ISSUE {
            for attempt in 0..ATTEMPTS {
                let seeded = seed(store, tag, attempt).await?;
                let set = issued_set(tag, attempt, 0).ok_or("issued")?;
                let r = store
                    .exchange_auth_code_interrupted(
                        &seeded.value,
                        &seeded.binding,
                        NOW_MS,
                        recorded_issued(&set),
                        at,
                    )
                    .await;
                if !injected(&r) {
                    return Err(format!("{at:?} attempt {attempt}: injection not effective"));
                }
                let (stored, live, jti, rec) =
                    state(store, &seeded.value, "after fault", at, attempt).await?;
                if (stored, live, jti, rec.issuance, rec.revocation) != (0, 0, 0, 0, 0) {
                    return Err(format!(
                        "{at:?} attempt {attempt}: stored={stored} live={live} access_jti={jti} issuance_records={} revocation_records={} of 0",
                        rec.issuance, rec.revocation
                    ));
                }
                let again = issued_set(tag, attempt, 1).ok_or("issued")?;
                let ok = store
                    .exchange_auth_code(
                        &seeded.value,
                        &seeded.binding,
                        NOW_MS,
                        recorded_issued(&again),
                    )
                    .await;
                if !matches!(&ok, Ok(g) if *g == seeded.grant) {
                    return Err(format!("{at:?} attempt {attempt}: retry exchange not ok"));
                }
                let (stored, live, jti, rec) =
                    state(store, &seeded.value, "retry", at, attempt).await?;
                if (stored, live, jti, rec.issuance, rec.revocation) != (1, 1, 1, 1, 0) {
                    return Err(format!(
                        "{at:?} attempt {attempt} retry: stored={stored} live={live} access_jti={jti} issuance_records={} revocation_records={}",
                        rec.issuance, rec.revocation
                    ));
                }
            }
        }
        Ok(())
    })
}

/// 再提示の経路: 注入で失敗しても、失効だけ・失効の記録だけが残らない（発行物は生きたまま、失効の記録 0、発行の記録 1）。
/// 続く通常の再提示は「消費済み」で、生きている発行物 0・失効の記録 1 になる。
fn replay_path<
    S: AuthCodeStore
        + SessionExpirySeed
        + AuthCodeIssuedReadBack
        + AuthCodeRecordReadBack
        + AuthCodeInterruptedExchange,
>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        for (at, tag) in TAGS_REPLAY {
            for attempt in 0..ATTEMPTS {
                let seeded = seed(store, tag, attempt).await?;
                let first = issued_set(tag, attempt, 0).ok_or("issued")?;
                let ok = store
                    .exchange_auth_code(
                        &seeded.value,
                        &seeded.binding,
                        NOW_MS,
                        recorded_issued(&first),
                    )
                    .await;
                if !matches!(&ok, Ok(g) if *g == seeded.grant) {
                    return Err(format!("{at:?} attempt {attempt}: first exchange not ok"));
                }
                let second = issued_set(tag, attempt, 1).ok_or("issued")?;
                let r = store
                    .exchange_auth_code_interrupted(
                        &seeded.value,
                        &seeded.binding,
                        NOW_MS,
                        recorded_issued(&second),
                        at,
                    )
                    .await;
                if !injected(&r) {
                    return Err(format!("{at:?} attempt {attempt}: injection not effective"));
                }
                let (stored, live, jti, rec) =
                    state(store, &seeded.value, "after fault", at, attempt).await?;
                if (stored, live, jti, rec.issuance, rec.revocation) != (1, 1, 1, 1, 0) {
                    return Err(format!(
                        "{at:?} attempt {attempt}: stored={stored} live={live} access_jti={jti} issuance_records={} revocation_records={} of (1,1,1,1,0)",
                        rec.issuance, rec.revocation
                    ));
                }
                let third = issued_set(tag, attempt, 2).ok_or("issued")?;
                let replay = store
                    .exchange_auth_code(
                        &seeded.value,
                        &seeded.binding,
                        NOW_MS,
                        recorded_issued(&third),
                    )
                    .await;
                if replay != Err(StoreError::Rejected(Rejection::AlreadyConsumed)) {
                    return Err(format!(
                        "{at:?} attempt {attempt}: replay not already_consumed"
                    ));
                }
                let (stored, live, jti, rec) =
                    state(store, &seeded.value, "replay", at, attempt).await?;
                if (stored, live, jti, rec.issuance, rec.revocation) != (1, 0, 0, 1, 1) {
                    return Err(format!(
                        "{at:?} attempt {attempt} replay: stored={stored} live={live} access_jti={jti} issuance_records={} revocation_records={}",
                        rec.issuance, rec.revocation
                    ));
                }
            }
        }
        Ok(())
    })
}
