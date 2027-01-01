//! 1 件のセッション・自分のセッション・登録 1 件の失効で積む、系列の失効の通知の数の契約テスト（TASK-617。`AUDB-18`・`AUDB-47`）。
//!
//! - 期待は、新しく失効した系列ごとに 1 件だけ増え、先に失効させた系列と対象外の系列は増えない（`D-2026-12-31-3` の (3)(s)）。
//!   同じ失効の呼び直しは拒否され、どの系列も増えない。
//! - 系列は 2 回回転して `jti` を 3 つ持たせる（操作ごと・`jti` ごとに数える形を分ける）。
//! - 途中の失敗の表（[`revoked_lineage_interrupted_cases`]）は、1 件のセッションと登録 1 件の失効を各注入点で止め、
//!   系列の通知・`jti` の記録が残らず、系列が回転でき、続く同じ失効が `Ok` になることを見る。
//!   続く失効の後は、対象の系列の `jti` が全件記録されていることも見る（記録が読める側の対照）。
//!   注入点が全て最初の確定の前にある作りでは、確定の後の別の書き込みは分からない。
//!   注入の口が本番と同じ並びを流さず、何も書かずに誤りだけを返す形も分からない（口の実装を読んで確かめる）。
//! - 見ないもの: 通知の宛先と中身、系列以外の通知、期限切れの系列、同時の実行。
//! - 件数は消費済みの値を出し直す前に読む。失敗の理由は段の名前・試行・件数だけで、値・ID を出さない（SECR-23）。
//! - 表の名前と id は仮称で人の確認待ち。合格は組込み先の合格にも確定にも数えない（ACPT-7）。

use super::{
    AFTER, ATTEMPTS, Lineage, Numbers, REFRESH_EXP, REVOKED_AT, agent, client, login, owned,
    revocation,
};
use crate::contract::ledger_backed::lineages::RefreshLineageNoticeReadBack;
use crate::contract::revocation::notice::{POINTS, RevocationInterruptedRevoke, RevokeInjection};
use crate::contract::session::SessionValueHashSource;
use crate::contract::token::agent_reuse::AgentLineageSeed;
use crate::contract::token::session_validity::SessionOwnedRefreshSeed;
use crate::contract::token::{RefreshReuseReadBack, revoke_as, rotate};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    AgentRegistrationRevocation, ChangeKind, OwnSessionRevocation, RefreshJti,
    RefreshRotationOutcome, RevocationStore, SessionRevocation, SessionStore, StoreError,
    TokenStore,
};

/// 失効の口ごとの、系列の通知の数のケース表（`AUDB-47`）。0 件を合格と読まない（AUDB-6）。
pub fn revoked_lineage_notice_cases<S>() -> Vec<Case<S>>
where
    S: SessionStore
        + SessionValueHashSource
        + TokenStore
        + SessionOwnedRefreshSeed
        + AgentLineageSeed
        + RevocationStore
        + RefreshLineageNoticeReadBack,
{
    vec![
        Case {
            id: "AUDB-47/session-revocation-lineage-notices",
            run: by_session::<S>,
        },
        Case {
            id: "AUDB-47/own-session-revocation-lineage-notices",
            run: by_own_session::<S>,
        },
        Case {
            id: "AUDB-47/agent-registration-revocation-lineage-notices",
            run: by_agent_registration::<S>,
        },
    ]
}

/// 操作の対象の系列（`fresh`）、先に失効させた系列（`ended`）、対象外の系列（`others`）。
struct Placed {
    fresh: Vec<Lineage>,
    ended: Lineage,
    others: Vec<Lineage>,
}

impl Placed {
    /// `targeted` の末尾の 1 本を、系列 1 本の失効の口で先に失効させる。
    async fn new<S: TokenStore>(
        store: &S,
        n: &Numbers,
        mut targeted: Vec<Lineage>,
        others: Vec<Lineage>,
    ) -> Result<Self, String> {
        let ended = targeted.pop().ok_or("lineage")?;
        revoke_as(
            store,
            &client()?,
            &ended.0[2],
            ChangeKind::Revocation,
            REVOKED_AT,
        )?
        .await
        .map_err(|_| n.ctx("setup lineage revocation was not Ok"))?;
        Ok(Self {
            fresh: targeted,
            ended,
            others,
        })
    }

    /// 系列ごとの通知の数（`fresh`・`ended`・`others` の順）。
    async fn counts<S: RefreshLineageNoticeReadBack>(
        &self,
        store: &S,
        n: &Numbers,
    ) -> Result<Vec<usize>, String> {
        let mut out = Vec::new();
        let all = self.fresh.iter().chain([&self.ended]).chain(&self.others);
        for Lineage(values) in all {
            let jtis = values
                .iter()
                .map(|v| RefreshJti::new(v.jti.clone()).ok_or("jti"))
                .collect::<Result<Vec<_>, _>>()?;
            let count = store
                .count_lineage_notices(&jtis)
                .await
                .map_err(|_| n.ctx("lineage notice read back failed"))?;
            out.push(count);
        }
        Ok(out)
    }

    /// 操作の前の件数。先に失効させた系列だけが 1 件を持つ。
    async fn before<S: RefreshLineageNoticeReadBack>(
        &self,
        store: &S,
        n: &Numbers,
    ) -> Result<Vec<usize>, String> {
        let seen = self.counts(store, n).await?;
        let want: Vec<usize> = (0..seen.len())
            .map(|at| usize::from(at == self.fresh.len()))
            .collect();
        if seen != want {
            return Err(n.ctx("precondition: lineage notices before the operation"));
        }
        Ok(seen)
    }

    /// `fresh` は 1 件ずつ増え、ほかは増えない。
    async fn expect<S: RefreshLineageNoticeReadBack>(
        &self,
        store: &S,
        n: &Numbers,
        before: &[usize],
        stage: &str,
    ) -> Result<(), String> {
        let seen = self.counts(store, n).await?;
        let (mut missing, mut extra) = (0, 0);
        for (at, (&old, &new)) in before.iter().zip(&seen).enumerate() {
            let want = old + usize::from(at < self.fresh.len());
            missing += want.saturating_sub(new);
            extra += new.saturating_sub(want);
        }
        if missing + extra != 0 {
            return Err(n.ctx(&format!(
                "{stage}: lineage notices missing {missing}, extra {extra}"
            )));
        }
        Ok(())
    }
}

/// 呼び直しは拒否される（失効済み）。
fn refused<T>(out: Result<T, StoreError>, n: &Numbers) -> Result<(), String> {
    match out {
        Err(StoreError::Rejected(_)) => Ok(()),
        _ => Err(n.ctx("second revocation was not rejected")),
    }
}

fn by_session<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore
        + SessionValueHashSource
        + TokenStore
        + SessionOwnedRefreshSeed
        + AgentLineageSeed
        + RevocationStore
        + RefreshLineageNoticeReadBack,
{
    Box::pin(async move {
        for attempt in 0..ATTEMPTS {
            let n = &mut Numbers::new(21, attempt);
            let (who, other) = (n.principal()?, n.principal()?);
            let target = login(store, n, &who).await?;
            let sibling = login(store, n, &who).await?;
            let stranger = login(store, n, &other).await?;
            let (mut targeted, mut others) = (Vec::new(), Vec::new());
            owned(store, n, &target.id, 3, &mut targeted).await?;
            owned(store, n, &sibling.id, 1, &mut others).await?;
            owned(store, n, &stranger.id, 1, &mut others).await?;
            agent(store, n, &who, 1, &mut others).await?;
            let placed = Placed::new(store, n, targeted, others).await?;
            let before = placed.before(store, n).await?;

            let first = SessionRevocation::new(target.id.clone(), REVOKED_AT);
            store
                .revoke_session_with_notice(revocation(first))
                .await
                .map_err(|_| n.ctx("operation was not Ok"))?;
            placed.expect(store, n, &before, "first").await?;

            let again = SessionRevocation::new(target.id, AFTER);
            refused(store.revoke_session_with_notice(revocation(again)).await, n)?;
            placed.expect(store, n, &before, "second").await?;
        }
        Ok(())
    })
}

/// 偶数の試行は別のセッションから指し、奇数の試行は自分自身を指す。
fn by_own_session<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore
        + SessionValueHashSource
        + TokenStore
        + SessionOwnedRefreshSeed
        + AgentLineageSeed
        + RevocationStore
        + RefreshLineageNoticeReadBack,
{
    Box::pin(async move {
        for attempt in 0..ATTEMPTS {
            let n = &mut Numbers::new(22, attempt);
            let (who, other) = (n.principal()?, n.principal()?);
            let target = login(store, n, &who).await?;
            let sibling = login(store, n, &who).await?;
            let stranger = login(store, n, &other).await?;
            let (mut targeted, mut others) = (Vec::new(), Vec::new());
            owned(store, n, &target.id, 3, &mut targeted).await?;
            owned(store, n, &sibling.id, 1, &mut others).await?;
            owned(store, n, &stranger.id, 1, &mut others).await?;
            agent(store, n, &who, 1, &mut others).await?;
            let placed = Placed::new(store, n, targeted, others).await?;
            let before = placed.before(store, n).await?;

            let acting = if attempt % 2 == 0 {
                &sibling.id
            } else {
                &target.id
            };
            let change = |at| {
                OwnSessionRevocation::new(who.clone(), target.handle.clone(), acting.clone(), at)
            };
            store
                .revoke_own_session_with_notice(revocation(change(REVOKED_AT)))
                .await
                .map_err(|_| n.ctx("operation was not Ok"))?;
            placed.expect(store, n, &before, "first").await?;

            let second = store
                .revoke_own_session_with_notice(revocation(change(AFTER)))
                .await;
            refused(second, n)?;
            placed.expect(store, n, &before, "second").await?;
        }
        Ok(())
    })
}

fn by_agent_registration<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore
        + SessionValueHashSource
        + TokenStore
        + SessionOwnedRefreshSeed
        + AgentLineageSeed
        + RevocationStore
        + RefreshLineageNoticeReadBack,
{
    Box::pin(async move {
        for attempt in 0..ATTEMPTS {
            let n = &mut Numbers::new(23, attempt);
            let (who, other) = (n.principal()?, n.principal()?);
            let session = login(store, n, &who).await?;
            let (mut targeted, mut others) = (Vec::new(), Vec::new());
            let registration = agent(store, n, &who, 3, &mut targeted).await?;
            agent(store, n, &who, 1, &mut others).await?;
            agent(store, n, &other, 1, &mut others).await?;
            owned(store, n, &session.id, 1, &mut others).await?;
            let placed = Placed::new(store, n, targeted, others).await?;
            let before = placed.before(store, n).await?;

            let first = AgentRegistrationRevocation::new(registration.clone(), REVOKED_AT);
            store
                .revoke_agent_registration_with_notice(revocation(first))
                .await
                .map_err(|_| n.ctx("operation was not Ok"))?;
            placed.expect(store, n, &before, "first").await?;

            let again = AgentRegistrationRevocation::new(registration, AFTER);
            let second = store
                .revoke_agent_registration_with_notice(revocation(again))
                .await;
            refused(second, n)?;
            placed.expect(store, n, &before, "second").await?;
        }
        Ok(())
    })
}

/// 途中の失敗の後に系列だけが残らないことのケース表（`AUDB-18`）。0 件を合格と読まない（AUDB-6）。
pub fn revoked_lineage_interrupted_cases<S>() -> Vec<Case<S>>
where
    S: SessionStore
        + SessionValueHashSource
        + TokenStore
        + SessionOwnedRefreshSeed
        + AgentLineageSeed
        + RevocationStore
        + RevocationInterruptedRevoke
        + RefreshReuseReadBack
        + RefreshLineageNoticeReadBack,
{
    vec![
        Case {
            id: "AUDB-18/interrupted-session-revocation-keeps-lineages",
            run: interrupted_session::<S>,
        },
        Case {
            id: "AUDB-18/interrupted-agent-registration-revocation-keeps-lineages",
            run: interrupted_agent_registration::<S>,
        },
    ]
}

impl Placed {
    /// 対象の系列ごとの、`jti` の数と、失効の記録がある `jti` の数。
    async fn recorded<S>(&self, store: &S, n: &Numbers) -> Result<Vec<(usize, usize)>, String>
    where
        S: RefreshReuseReadBack,
    {
        let mut out = Vec::new();
        for Lineage(values) in &self.fresh {
            let jtis = values
                .iter()
                .map(|v| RefreshJti::new(v.jti.clone()).ok_or("jti"))
                .collect::<Result<Vec<_>, _>>()?;
            let effects = store
                .count_refresh_effects(&jtis, AFTER)
                .await
                .map_err(|_| n.ctx("refresh read back failed"))?;
            out.push((jtis.len(), effects.revoked_records));
        }
        Ok(out)
    }

    /// 失効の成立の後: 対象の系列の `jti` が全件記録されている（途中の失敗の後の 0 件の対照）。
    async fn expect_recorded<S>(&self, store: &S, n: &Numbers) -> Result<(), String>
    where
        S: RefreshReuseReadBack,
    {
        let counts = self.recorded(store, n).await?;
        if counts.iter().any(|(all, recorded)| recorded != all) {
            return Err(n.ctx("retry: jti revocation records missing"));
        }
        Ok(())
    }

    /// 途中の失敗の後: 戻り値は成功でも拒否でもなく、通知と `jti` の記録が増えず、対象の系列は回転できる。
    async fn expect_untouched<S>(
        &self,
        store: &S,
        n: &mut Numbers,
        before: &[usize],
        out: Result<(), StoreError>,
        at: RevokeInjection,
    ) -> Result<(), String>
    where
        S: TokenStore + RefreshReuseReadBack + RefreshLineageNoticeReadBack,
    {
        let fail = |n: &Numbers, what: &str| n.ctx(&format!("{at:?}: {what}"));
        if out.is_ok() || matches!(out, Err(StoreError::Rejected(_))) {
            return Err(fail(n, "injection not effective"));
        }
        if self.counts(store, n).await? != before {
            return Err(fail(n, "interrupted: lineage notices changed"));
        }
        for (_, recorded) in self.recorded(store, n).await? {
            if recorded != 0 {
                return Err(fail(n, "interrupted: jti revocation records remain"));
            }
        }
        for Lineage([_, _, current]) in &self.fresh {
            let out = rotate(store, current, &n.refresh()?, REFRESH_EXP, AFTER)?.await;
            if out != Ok(RefreshRotationOutcome::Rotated) {
                return Err(fail(
                    n,
                    "interrupted: rotation of a lineage was not Rotated",
                ));
            }
        }
        Ok(())
    }
}

fn interrupted_session<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore
        + SessionValueHashSource
        + TokenStore
        + SessionOwnedRefreshSeed
        + RevocationStore
        + RevocationInterruptedRevoke
        + RefreshReuseReadBack
        + RefreshLineageNoticeReadBack,
{
    Box::pin(async move {
        for (case, at) in (24_u8..).zip(POINTS) {
            for attempt in 0..ATTEMPTS {
                let n = &mut Numbers::new(case, attempt);
                let (who, other) = (n.principal()?, n.principal()?);
                let target = login(store, n, &who).await?;
                let stranger = login(store, n, &other).await?;
                let (mut targeted, mut others) = (Vec::new(), Vec::new());
                owned(store, n, &target.id, 3, &mut targeted).await?;
                owned(store, n, &stranger.id, 1, &mut others).await?;
                let placed = Placed::new(store, n, targeted, others).await?;
                let before = placed.before(store, n).await?;

                let change = SessionRevocation::new(target.id.clone(), REVOKED_AT);
                let out = store
                    .revoke_session_with_notice_interrupted(revocation(change), at)
                    .await;
                placed.expect_untouched(store, n, &before, out, at).await?;

                let change = SessionRevocation::new(target.id, AFTER);
                store
                    .revoke_session_with_notice(revocation(change))
                    .await
                    .map_err(|_| n.ctx(&format!("{at:?}: retry after interruption was not Ok")))?;
                placed.expect(store, n, &before, "retry").await?;
                placed.expect_recorded(store, n).await?;
            }
        }
        Ok(())
    })
}

fn interrupted_agent_registration<S>(store: &S) -> CaseFuture<'_>
where
    S: TokenStore
        + AgentLineageSeed
        + RevocationStore
        + RevocationInterruptedRevoke
        + RefreshReuseReadBack
        + RefreshLineageNoticeReadBack,
{
    Box::pin(async move {
        for (case, at) in (27_u8..).zip(POINTS) {
            for attempt in 0..ATTEMPTS {
                let n = &mut Numbers::new(case, attempt);
                let (who, other) = (n.principal()?, n.principal()?);
                let (mut targeted, mut others) = (Vec::new(), Vec::new());
                let registration = agent(store, n, &who, 3, &mut targeted).await?;
                agent(store, n, &other, 1, &mut others).await?;
                let placed = Placed::new(store, n, targeted, others).await?;
                let before = placed.before(store, n).await?;

                let change = AgentRegistrationRevocation::new(registration.clone(), REVOKED_AT);
                let out = store
                    .revoke_agent_registration_with_notice_interrupted(revocation(change), at)
                    .await;
                placed.expect_untouched(store, n, &before, out, at).await?;

                let change = AgentRegistrationRevocation::new(registration, AFTER);
                store
                    .revoke_agent_registration_with_notice(revocation(change))
                    .await
                    .map_err(|_| n.ctx(&format!("{at:?}: retry after interruption was not Ok")))?;
                placed.expect(store, n, &before, "retry").await?;
                placed.expect_recorded(store, n).await?;
            }
        }
        Ok(())
    })
}
