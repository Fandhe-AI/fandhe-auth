//! 認可コードの交換で始まる系列の、失効の通知の数の契約テスト（TASK-617。`AUDB-18`・`AUDB-47`）。
//!
//! - 期待は、新しく失効した系列ごとに 1 件だけ増え、ほかの系列は増えない（`D-2026-12-31-3` の (3)(s)）。
//! - 失効の口は、コードの再提示・消費済みの refresh の再提示・セッション 1 件の失効。
//! - 見ないもの: 失効済みの系列への消費済みの値の 2 回目の再提示で通知が増えるか（`TokenStore` の文から決まらない）、
//!   途中の失敗で残る通知、同時の実行、期限の切れた系列、通知の宛先と中身（宛先は [`super::notice`]）。
//! - 失敗の理由は段の名前・試行・件数だけで、値・jti を出さない（SECR-23〜27）。
//! - 表の名前と id は仮称で人の確認待ち。合格は組込み先の合格にも確定にも数えない（ACPT-7）。

use super::{NOW, Refresh, TAG, TOKEN_EXP, exchanged, issue, open, replayed, rotate, rotated};
use crate::contract::ledger_backed::lineages::RefreshLineageNoticeReadBack;
use crate::contract::session::SessionValueHashSource;
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    AuthCodeStore, ChangeKind, Recorded, RefreshJti, RefreshRotationOutcome, RevocationStore,
    SessionRevocation, SessionStore, TokenStore,
};

const ATTEMPTS: u32 = 10;

/// 交換で始まる系列の通知の数のケース表（`AUDB-18`）。0 件を合格と読まない（AUDB-6）。
pub fn code_lineage_notice_cases<S>() -> Vec<Case<S>>
where
    S: SessionStore
        + SessionValueHashSource
        + TokenStore
        + AuthCodeStore
        + RevocationStore
        + RefreshLineageNoticeReadBack,
{
    vec![
        Case {
            id: "AUDB-18/exchange-lineage/code-replay-notices",
            run: code_replay::<S>,
        },
        Case {
            id: "AUDB-18/exchange-lineage/reuse-notices",
            run: reuse::<S>,
        },
        Case {
            id: "AUDB-47/exchange-lineage/session-revocation-notices",
            run: session_revocation::<S>,
        },
    ]
}

/// 系列ごとの通知の数が `want` であること。
async fn expect_notices<S: RefreshLineageNoticeReadBack>(
    store: &S,
    lineages: &[&[&Refresh]],
    want: &[usize],
    stage: &str,
) -> Result<(), String> {
    let mut seen = Vec::new();
    for lineage in lineages {
        let jtis = lineage
            .iter()
            .map(|r| RefreshJti::new(r.jti.clone()).ok_or("jti"))
            .collect::<Result<Vec<_>, _>>()?;
        let count = store
            .count_lineage_notices(&jtis)
            .await
            .map_err(|_| format!("{stage}: lineage notice read back failed"))?;
        seen.push(count);
    }
    if seen == want {
        Ok(())
    } else {
        Err(format!("{stage}: lineage notices {seen:?}, want {want:?}"))
    }
}

fn code_replay<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore
        + SessionValueHashSource
        + TokenStore
        + AuthCodeStore
        + RefreshLineageNoticeReadBack,
{
    Box::pin(async move {
        for n in 0..ATTEMPTS {
            let stage = format!("attempt {n}");
            let rf = |k: u8| Refresh::numbered(TAG, 0x50 + k, n);
            let (r0, r1, other) = (rf(0), rf(1), rf(2));
            let session = open(store, 0x50, n).await?;
            let target = issue(store, &session, 0x50, n).await?;
            let control = issue(store, &session, 0x51, n).await?;
            exchanged(store, &target, &r0, &stage).await?;
            exchanged(store, &control, &other, &stage).await?;
            rotated(store, &r0, &r1, &stage).await?;
            let lineages: [&[&Refresh]; 2] = [&[&r0, &r1], &[&other]];
            expect_notices(store, &lineages, &[0, 0], &stage).await?;

            replayed(store, &target, &rf(3), &stage).await?;
            expect_notices(store, &lineages, &[1, 0], &stage).await?;
            let second = format!("{stage} second replay");
            replayed(store, &target, &rf(4), &second).await?;
            expect_notices(store, &lineages, &[1, 0], &second).await?;
        }
        Ok(())
    })
}

fn reuse<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore
        + SessionValueHashSource
        + TokenStore
        + AuthCodeStore
        + RefreshLineageNoticeReadBack,
{
    Box::pin(async move {
        for n in 0..ATTEMPTS {
            let stage = format!("attempt {n}");
            let rf = |k: u8| Refresh::numbered(TAG, 0x58 + k, n);
            let (r0, r1, other) = (rf(0), rf(1), rf(2));
            let session = open(store, 0x58, n).await?;
            let target = issue(store, &session, 0x58, n).await?;
            let control = issue(store, &session, 0x59, n).await?;
            exchanged(store, &target, &r0, &stage).await?;
            exchanged(store, &control, &other, &stage).await?;
            rotated(store, &r0, &r1, &stage).await?;
            let lineages: [&[&Refresh]; 2] = [&[&r0, &r1], &[&other]];
            expect_notices(store, &lineages, &[0, 0], &stage).await?;

            if rotate(store, &r0, &rf(3), TOKEN_EXP, NOW)?.await
                != Ok(RefreshRotationOutcome::ReuseDetected)
            {
                return Err(format!("{stage}: reuse was not detected"));
            }
            expect_notices(store, &lineages, &[1, 0], &stage).await?;
        }
        Ok(())
    })
}

/// 失効させるセッションに交換の系列 2 本、別のセッションに 1 本を置く。
fn session_revocation<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore
        + SessionValueHashSource
        + TokenStore
        + AuthCodeStore
        + RevocationStore
        + RefreshLineageNoticeReadBack,
{
    Box::pin(async move {
        for n in 0..ATTEMPTS {
            let stage = format!("attempt {n}");
            let rf = |k: u8| Refresh::numbered(TAG, 0x80 + k, n);
            let (r0, r1, second, other) = (rf(0), rf(1), rf(2), rf(3));
            let session = open(store, 0x80, n).await?;
            let sibling = open(store, 0x83, n).await?;
            let a = issue(store, &session, 0x80, n).await?;
            let b = issue(store, &session, 0x81, n).await?;
            let control = issue(store, &sibling, 0x82, n).await?;
            exchanged(store, &a, &r0, &stage).await?;
            exchanged(store, &b, &second, &stage).await?;
            exchanged(store, &control, &other, &stage).await?;
            rotated(store, &r0, &r1, &stage).await?;
            let lineages: [&[&Refresh]; 3] = [&[&r0, &r1], &[&second], &[&other]];
            expect_notices(store, &lineages, &[0, 0, 0], &stage).await?;

            let change = SessionRevocation::new(session, NOW);
            store
                .revoke_session_with_notice(Recorded::new(change, ChangeKind::Revocation))
                .await
                .map_err(|_| format!("{stage}: revocation not ok"))?;
            expect_notices(store, &lineages, &[1, 1, 0], &stage).await?;
        }
        Ok(())
    })
}
