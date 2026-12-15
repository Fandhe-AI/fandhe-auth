//! 領域「冪等な発行」の契約テストの本体（TASK-604。AUDB-28）。
//!
//! 判定は戻り値だけで行う。行数の確認は参照実装の試験が持つ。

use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    IssuanceOutcome, IssuanceRequestId, IssuanceStore, IssuedClientId, NewIssuance,
    PrincipalClientIssuance, PrincipalId,
};

// 変異 M15-1 の模擬は `tests/mutation/issuance_m15_1.rs`、PG への当て方は adapter-pg の `issuance_disconnect_pg.rs`。
// 成否不明（3/6）と切断（5/6）は故障を注入できないため、参照実装の試験（`issuance_pg.rs`・`issuance_disconnect_pg.rs`）で確かめる。
/// 冪等な発行の契約のケース表。
pub fn cases<S: IssuanceStore>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "ADB-15/issue",
            run: issue_once_per_request_id::<S>,
        },
        Case {
            id: "ADB-15/lookup",
            run: lookup_by_request_id::<S>,
        },
        Case {
            id: "AUDB-67/record-same-pair",
            run: record_same_pair::<S>,
        },
    ]
}

/// このケースの要求 ID の印。ほかのケースと衝突させない。
const ID_TAG: u8 = 0xB5;

fn issuance(last: u8) -> Result<NewIssuance, String> {
    issuance_for(last, 0xA1, 0xC1)
}

/// 要求 ID の末尾・本人・クライアントを指定して作る。
fn issuance_for(last: u8, principal: u8, client: u8) -> Result<NewIssuance, String> {
    let mut id = vec![ID_TAG; 32];
    id[31] = last;
    let id = IssuanceRequestId::new(id).ok_or("request id")?;
    let principal = PrincipalId::new(vec![principal; 16]).ok_or("principal")?;
    let client = IssuedClientId::new(vec![client; 16]).ok_or("client")?;
    Ok(NewIssuance::new(
        id,
        PrincipalClientIssuance::new(principal, client, 1_000),
    ))
}

/// 正常系（AUDB-28）: 新しい要求 ID は `Issued`、同じ ID の 2 回目・3 回目は `AlreadyIssued`、別の ID は `Issued`。
/// `Retryable`・`Unknown`・拒否は合格に数えない（AUDB-6・AUDB-30）。
fn issue_once_per_request_id<S: IssuanceStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let a = issuance(1)?;
        let b = issuance(2)?;
        let steps = [
            (&a, IssuanceOutcome::Issued, "first issue was not Issued"),
            (
                &a,
                IssuanceOutcome::AlreadyIssued,
                "second issue with the same request id was not AlreadyIssued",
            ),
            (
                &a,
                IssuanceOutcome::AlreadyIssued,
                "third issue with the same request id was not AlreadyIssued",
            ),
            (
                &b,
                IssuanceOutcome::Issued,
                "issue with another request id was not Issued",
            ),
        ];
        for (new, want, msg) in steps {
            match store.issue_with_request_id(new).await {
                Ok(got) if got == want => {}
                _ => return Err(msg.to_string()),
            }
        }
        Ok(())
    })
}

/// 照会（AUDB-28）: 照会は読み取りだけで、発行の前後で `false`→`true`、何度照会しても結果と発行の結果が変わらない。
/// 別の要求 ID・先頭だけ同じ要求 ID は `false`（完全一致）。`Err` は不合格に数える（AUDB-6）。
fn lookup_by_request_id<S: IssuanceStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let c = issuance(3)?;
        let d = issuance(4)?;
        if store.issuance_exists(c.request_id()).await != Ok(false) {
            return Err("lookup before issue was not false".to_string());
        }
        if store.issue_with_request_id(&c).await != Ok(IssuanceOutcome::Issued) {
            return Err("issue after lookup was not Issued".to_string());
        }
        for _ in 0..2 {
            if store.issuance_exists(c.request_id()).await != Ok(true) {
                return Err("lookup after issue was not true".to_string());
            }
        }
        if store.issue_with_request_id(&c).await != Ok(IssuanceOutcome::AlreadyIssued) {
            return Err("reissue after lookups was not AlreadyIssued".to_string());
        }
        if store.issuance_exists(d.request_id()).await != Ok(false) {
            return Err("lookup of a request id never issued was not false".to_string());
        }
        let prefix =
            IssuanceRequestId::new(c.request_id().as_bytes()[..31].to_vec()).ok_or("request id")?;
        if store.issuance_exists(&prefix).await != Ok(false) {
            return Err("lookup of a prefix of the request id was not false".to_string());
        }
        Ok(())
    })
}

/// 記録（AUDB-67）: 同じ（本人, クライアント）で別の要求 ID の発行を重ねても、すべて `Issued`（記録の重複で拒否も
/// `AlreadyIssued` もしない）。別のクライアント・別の本人でも `Issued`。`Err` と `Issued` 以外は不合格に数える（AUDB-6）。
/// 行数は参照実装の試験が持つ。
fn record_same_pair<S: IssuanceStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let issues = [
            (
                issuance_for(10, 0xA2, 0xC2)?,
                "first issue of a pair was not Issued",
            ),
            (
                issuance_for(11, 0xA2, 0xC2)?,
                "second issue of the same pair was not Issued",
            ),
            (
                issuance_for(12, 0xA2, 0xC2)?,
                "third issue of the same pair was not Issued",
            ),
            (
                issuance_for(13, 0xA2, 0xC3)?,
                "issue for another client was not Issued",
            ),
            (
                issuance_for(14, 0xA3, 0xC2)?,
                "issue for another principal was not Issued",
            ),
        ];
        for (new, msg) in &issues {
            if store.issue_with_request_id(new).await != Ok(IssuanceOutcome::Issued) {
                return Err((*msg).to_string());
            }
        }
        Ok(())
    })
}
