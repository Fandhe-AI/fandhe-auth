//! 領域「冪等な発行」の契約テストの本体（TASK-604。AUDB-28）。
//!
//! 判定は戻り値だけで行う。行数の確認は参照実装の試験が持つ。

use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    IssuanceOutcome, IssuanceRequestId, IssuanceStore, NewIssuance,
};

// TODO(TASK-604): 照会・切断・変異のケースは 4/6〜6/6（#824〜#826）で足す。成否不明（3/6）は故障を注入できないため、参照実装の試験（adapter-pg）で確かめる。
/// 冪等な発行の契約のケース表。
pub fn cases<S: IssuanceStore>() -> Vec<Case<S>> {
    vec![Case {
        id: "ADB-15/issue",
        run: issue_once_per_request_id::<S>,
    }]
}

/// このケースの要求 ID の印。ほかのケースと衝突させない。
const ID_TAG: u8 = 0xB5;

fn issuance(last: u8) -> Result<NewIssuance, String> {
    let mut id = vec![ID_TAG; 32];
    id[31] = last;
    let id = IssuanceRequestId::new(id).ok_or("request id")?;
    Ok(NewIssuance::new(id))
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
