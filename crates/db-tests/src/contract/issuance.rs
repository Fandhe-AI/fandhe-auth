//! 領域「冪等な発行」の契約テストの本体（TASK-604・TASK-615 3/6。AUDB-28・AUDB-67）。
//!
//! 判定は戻り値だけで行う。行数の確認は参照実装の試験が持つ。

use super::join_all;
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ChangeKind, IssuanceOutcome, IssuanceRequestId, IssuanceStore, IssuedClientId, NewIssuance,
    PrincipalClientIssuance, PrincipalId, PrincipalRevocation, Recorded, RevocationStore,
    StoreError,
};
use std::future::Future;

// 引く操作（TASK-615 3/6）は本人 0xA4〜0xA6・クライアント 0xC4〜0xC6・要求 ID の末尾 20〜24 を使う。
// 変異 M15-1 の模擬は `tests/mutation/issuance_m15_1.rs`、PG への当て方は adapter-pg の `issuance_disconnect_pg.rs`。
// 4/6 の 2 ケースは本人 0xA7・0xA8、クライアント 0xC7 と、0〜99 の n を全バイトに敷いたもの（`issued_implies_recorded`）、要求 ID の 30 バイト目の印 0x67・0x68 を使う。
// 5/6 は本人 0xA9・クライアント 0xC9（確定の前の発行）と 0xCA（確定と競う発行）、要求 ID の 30 バイト目の印 0x69〜0x6B を使い、末尾 2 バイトを「ケースの印・試行の番号」にする。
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
        Case {
            id: "AUDB-67/read-own-records",
            run: read_own_records::<S>,
        },
        Case {
            id: "AUDB-67/hundred-issues-one-record",
            run: hundred_issues_one_record::<S>,
        },
        Case {
            id: "AUDB-67/issued-implies-recorded",
            run: issued_implies_recorded::<S>,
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

/// 4/6 用: 要求 ID の 30 バイト目に印、末尾に n を置く。本人・クライアントは全 16 バイトを同じ値で埋める。
fn issuance_tagged(tag: u8, n: u8, principal: u8, client: u8) -> Result<NewIssuance, String> {
    let mut id = vec![ID_TAG; 32];
    id[30] = tag;
    id[31] = n;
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

/// 引く操作（AUDB-67・RVPG-25）: 本人の記録のクライアントだけを返し、他の本人の行を含まず、重複も無く、
/// 記録の無い本人は空。引いても行は変わらない。比較は集合で、並び順に依らない。`Err` は不合格に数える（AUDB-6）。
fn read_own_records<S: IssuanceStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let (p, q, r) = (
            PrincipalId::new(vec![0xA4; 16]).ok_or("principal")?,
            PrincipalId::new(vec![0xA5; 16]).ok_or("principal")?,
            PrincipalId::new(vec![0xA6; 16]).ok_or("principal")?,
        );
        let c4 = IssuedClientId::new(vec![0xC4; 16]).ok_or("client")?;
        let c5 = IssuedClientId::new(vec![0xC5; 16]).ok_or("client")?;
        let issues = [
            issuance_for(20, 0xA4, 0xC4)?,
            issuance_for(21, 0xA4, 0xC4)?,
            issuance_for(22, 0xA5, 0xC5)?,
            issuance_for(23, 0xA5, 0xC4)?,
        ];
        for new in &issues {
            if store.issue_with_request_id(new).await != Ok(IssuanceOutcome::Issued) {
                return Err("setup issue was not Issued".to_string());
            }
        }
        for _ in 0..2 {
            match store.issued_clients_of_principal(&p).await {
                Ok(got) if got.len() == 1 && got[0] == c4 => {}
                Ok(_) => return Err("own records were not exactly the own client".to_string()),
                Err(_) => return Err("read of own records failed".to_string()),
            }
        }
        match store.issued_clients_of_principal(&q).await {
            Ok(got) if got.len() == 2 && got.contains(&c4) && got.contains(&c5) => {}
            Ok(_) => {
                return Err("records of another principal were not exactly its own".to_string());
            }
            Err(_) => return Err("read of another principal failed".to_string()),
        }
        match store.issued_clients_of_principal(&r).await {
            Ok(got) if got.is_empty() => {}
            Ok(_) => return Err("principal without records was not empty".to_string()),
            Err(_) => return Err("read of a principal without records failed".to_string()),
        }
        if store
            .issue_with_request_id(&issuance_for(24, 0xA4, 0xC6)?)
            .await
            != Ok(IssuanceOutcome::Issued)
        {
            return Err("issue after reads was not Issued".to_string());
        }
        Ok(())
    })
}

/// 記録の一意（AUDB-67 (a)）: 同じ（本人, クライアント）へ別の要求 ID で 100 回発行しても、すべて `Issued` で、
/// 引いた記録はそのクライアント 1 件だけ。回数は試験の条件で要件の値ではない（THRT-29）。行数は参照実装の試験が持つ。
fn hundred_issues_one_record<S: IssuanceStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for n in 0..100u8 {
            let new = issuance_tagged(0x67, n, 0xA7, 0xC7)?;
            if store.issue_with_request_id(&new).await != Ok(IssuanceOutcome::Issued) {
                return Err("issue of the repeated pair was not Issued".to_string());
            }
        }
        let principal = PrincipalId::new(vec![0xA7; 16]).ok_or("principal")?;
        let client = IssuedClientId::new(vec![0xC7; 16]).ok_or("client")?;
        match store.issued_clients_of_principal(&principal).await {
            Ok(got) if got.len() == 1 && got[0] == client => Ok(()),
            Ok(_) => Err("repeated pair was not recorded exactly once".to_string()),
            Err(_) => Err("read of the repeated pair failed".to_string()),
        }
    })
}

/// 発行と記録の対（AUDB-67 (b) のうち契約から見える部分）: `Issued` を返した 100 の別々のクライアントが、
/// 引いた記録とちょうど一致する（漏れ・余り・重複 0）。失敗の注入は契約からできず、参照実装の試験が持つ。
fn issued_implies_recorded<S: IssuanceStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let mut issued = Vec::new();
        for n in 0..100u8 {
            let new = issuance_tagged(0x68, n, 0xA8, n)?;
            let client = IssuedClientId::new(vec![n; 16]).ok_or("client")?;
            if store.issue_with_request_id(&new).await != Ok(IssuanceOutcome::Issued) {
                return Err("issue for a distinct client was not Issued".to_string());
            }
            issued.push(client);
        }
        let principal = PrincipalId::new(vec![0xA8; 16]).ok_or("principal")?;
        match store.issued_clients_of_principal(&principal).await {
            Ok(got) if got.len() == issued.len() && issued.iter().all(|c| got.contains(c)) => {
                Ok(())
            }
            Ok(_) => Err("issued clients and recorded clients differ".to_string()),
            Err(_) => Err("read of recorded clients failed".to_string()),
        }
    })
}

/// 試験の準備専用（仮称・人の確認待ち。契約の操作ではない）。既定の実装は置かない（HOST-23）。
pub trait IssuanceStopSeed: Send + Sync {
    /// 本人単位の失効が未知の本人として拒否しないよう、本人を置く。
    fn seed_stop_principal(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// 停止（削除）の確定と別クライアントの発行を競わせる契約のケース表（TASK-615 5/6。AUDB-67 (c)・RVPG-25）。
///
/// - 確定は本人単位の失効 `revoke_principal_with_notice`（`RVPG-3` の停止・削除が起こす失効）で代理する。書き手の読みで、決定ではない。
/// - (c) の期待（`Issued` を返した発行は後で引いた記録に含まれる）は、spec 上も書き手の読みである。
/// - 見られないこと: 宛先を決めた後に書かれた発行の漏れ（`A-2026-10-16-20` の (3) の競合）。失効が記録を読む結線（案 R1）は未結線で、`TASK-386`・`TASK-389` が扱う。
/// - 拒否の種別は未決（`THRT-25`）なので、`Rejected` は種別を問わず可とし、拒否した発行の記録が残れば不合格にする。
/// - 後で引く形は確定の後も記録が残ることを暗に求める。記録の保持・削除は未決で、決定として扱わない。
/// - 合格は `AUDB-67` の確定の根拠にしない（CG-2・ACPT-7）。回数は試験の条件で要件の値ではない（THRT-29）。
pub fn stop_race_cases<S: IssuanceStore + RevocationStore + IssuanceStopSeed>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "AUDB-67/stop-race",
            run: stop_race_concurrent::<S>,
        },
        Case {
            id: "AUDB-67/issue-then-stop",
            run: stop_race_issue_first::<S>,
        },
        Case {
            id: "AUDB-67/stop-then-issue",
            run: stop_race_stop_first::<S>,
        },
    ]
}

/// 試行の回数（試験の条件で要件の値ではない）。
const STOP_TRIALS: u8 = 100;

#[derive(Clone, Copy)]
enum Order {
    Concurrent,
    IssueFirst,
    StopFirst,
}

impl Order {
    /// 要求 ID の 30 バイト目の印と、本人・クライアントの末尾の「ケースの印」。
    fn marks(self) -> (u8, u8) {
        match self {
            Order::Concurrent => (0x69, 0),
            Order::IssueFirst => (0x6A, 1),
            Order::StopFirst => (0x6B, 2),
        }
    }
}

fn stop_race_concurrent<S: IssuanceStore + RevocationStore + IssuanceStopSeed>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(stop_trials(store, Order::Concurrent))
}

fn stop_race_issue_first<S: IssuanceStore + RevocationStore + IssuanceStopSeed>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(stop_trials(store, Order::IssueFirst))
}

fn stop_race_stop_first<S: IssuanceStore + RevocationStore + IssuanceStopSeed>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(stop_trials(store, Order::StopFirst))
}

enum Done {
    Stop(Result<(), StoreError>),
    Issue(Result<IssuanceOutcome, StoreError>),
}

async fn stop_trials<S: IssuanceStore + RevocationStore + IssuanceStopSeed>(
    store: &S,
    order: Order,
) -> Result<(), String> {
    for n in 0..STOP_TRIALS {
        stop_trial(store, order, n)
            .await
            .map_err(|e| format!("trial {n}: {e}"))?;
    }
    Ok(())
}

/// 本人・クライアント・要求 ID を、ケースの印・試行の番号・用途で一意に作る。
fn stop_issuance(order: Order, n: u8, client_fill: u8, sub: u8) -> Result<NewIssuance, String> {
    let (tag, mark) = order.marks();
    let mut id = vec![ID_TAG; 32];
    id[29] = sub;
    id[30] = tag;
    id[31] = n;
    let id = IssuanceRequestId::new(id).ok_or("request id")?;
    let principal = stop_principal(order, n)?;
    let mut client = vec![client_fill; 16];
    client[14] = mark;
    client[15] = n;
    let client = IssuedClientId::new(client).ok_or("client")?;
    Ok(NewIssuance::new(
        id,
        PrincipalClientIssuance::new(principal, client, 1_000),
    ))
}

fn stop_principal(order: Order, n: u8) -> Result<PrincipalId, String> {
    let mut p = vec![0xA9; 16];
    p[14] = order.marks().1;
    p[15] = n;
    PrincipalId::new(p).ok_or_else(|| "principal".to_string())
}

async fn stop_trial<S: IssuanceStore + RevocationStore + IssuanceStopSeed>(
    store: &S,
    order: Order,
    n: u8,
) -> Result<(), String> {
    let principal = stop_principal(order, n)?;
    store
        .seed_stop_principal(&principal)
        .await
        .map_err(|_| "seed failed".to_string())?;
    let pre = stop_issuance(order, n, 0xC9, 0)?;
    if store.issue_with_request_id(&pre).await != Ok(IssuanceOutcome::Issued) {
        return Err("issue before the stop was not Issued".to_string());
    }
    let main = stop_issuance(order, n, 0xCA, 1)?;
    let revocation = || {
        Recorded::new(
            PrincipalRevocation::new(principal.clone(), 2_000),
            ChangeKind::Revocation,
        )
    };
    let (stop, issue) = match order {
        Order::Concurrent => {
            let futs: Vec<std::pin::Pin<Box<dyn Future<Output = Done> + Send + '_>>> = vec![
                Box::pin(async {
                    Done::Stop(store.revoke_principal_with_notice(revocation()).await)
                }),
                Box::pin(async { Done::Issue(store.issue_with_request_id(&main).await) }),
            ];
            let mut stop = Err(StoreError::Unknown);
            let mut issue = Err(StoreError::Unknown);
            for d in join_all(futs).await {
                match d {
                    Done::Stop(r) => stop = r,
                    Done::Issue(r) => issue = r,
                }
            }
            (stop, issue)
        }
        Order::IssueFirst => {
            let issue = store.issue_with_request_id(&main).await;
            (
                store.revoke_principal_with_notice(revocation()).await,
                issue,
            )
        }
        Order::StopFirst => {
            let stop = store.revoke_principal_with_notice(revocation()).await;
            (stop, store.issue_with_request_id(&main).await)
        }
    };
    if stop != Ok(()) {
        return Err("stop was not Ok".to_string());
    }
    let issued = match issue {
        Ok(IssuanceOutcome::Issued) => true,
        // 未停止の本人への発行は拒否できない。拒否を許すのは停止と競う順だけ（AUDB-6）。
        Err(StoreError::Rejected(_)) if !matches!(order, Order::IssueFirst) => false,
        _ => return Err("issue was neither Issued nor Rejected".to_string()),
    };
    let got = store
        .issued_clients_of_principal(&principal)
        .await
        .map_err(|_| "read of recorded clients failed".to_string())?;
    let pre_client = pre.record().client();
    let main_client = main.record().client();
    if !got.contains(pre_client) {
        return Err("issue before the stop is missing from the records".to_string());
    }
    if got.contains(main_client) != issued {
        return Err(if issued {
            "issued client is missing from the records".to_string()
        } else {
            "rejected issue left a record".to_string()
        });
    }
    if got.len() != 1 + usize::from(issued) {
        return Err("records were not exactly the expected clients".to_string());
    }
    Ok(())
}
