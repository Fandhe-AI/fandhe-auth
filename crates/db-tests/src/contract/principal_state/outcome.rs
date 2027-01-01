//! 成功の後に残る値と、読んだ後に変わった対象への呼び出しのケース。

use super::{
    NOW, Op, Operation, PrincipalStateContract, Ready, Toggle, call, expect_state,
    expect_unchanged, is, member, ready, record, seen, version_of,
};
use crate::contract::join_all;
use crate::contract::ledger_effects::retrying;
use crate::contract::ledger_invitations::{expect_unusable, expect_usable, unused_value};
use crate::runner::CaseFuture;
use fandhe_auth_core::db_contract::{Rejection, StoreError};
use std::future::Future;

/// 手前に未適用の記録がある成功は、適用済みの番号を進めない（`AUDB-68`）。
pub(super) fn stops_before_unapplied<S: PrincipalStateContract, O: Operation>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let ready = ready(store, O::OP).await?;
        let Ready { by, target, .. } = &ready;
        let before = seen(store, target).await?;
        let other = member(store).await?;
        record(store, by, &other, Op::Suspend).await?;
        let new = record(store, by, target, O::OP).await?;
        let version = version_of(&before);
        let done = call(store, O::OP, &by.session, target, version, Some(&new), NOW).await?;
        done.map_err(|_| "the call failed".to_owned())?;
        if seen(store, target).await?.2 != before.2 {
            return Err("the applied number crossed an unapplied record".to_owned());
        }
        Ok(())
    })
}

/// 状態が往復した後は、状態が同じでも古い版の呼び出しと、版より大きくない番号の記録の呼び出しは通らない。
pub(super) fn stale_version<S: PrincipalStateContract, O: Toggle>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let ready = ready(store, O::OP).await?;
        let Ready { by, target, .. } = &ready;
        let old = version_of(&seen(store, target).await?);
        let mut used = None;
        for op in [O::OP, <O::Opposite as Operation>::OP] {
            let version = version_of(&seen(store, target).await?);
            let new = record(store, by, target, op).await?;
            let done = call(store, op, &by.session, target, version, Some(&new), NOW).await?;
            done.map_err(|_| "setup: the round trip failed".to_owned())?;
            used.get_or_insert(new);
        }
        // 往復の停止で招待は使えなくなるので、招待は見ない。
        let ready = Ready {
            invitation: None,
            ..ready
        };
        let before = seen(store, &ready.target).await?;
        let new = record(store, &ready.by, &ready.target, O::OP).await?;
        let result = call(
            store,
            O::OP,
            &ready.by.session,
            &ready.target,
            old,
            Some(&new),
            NOW,
        )
        .await?;
        let expected = is(Rejection::StateMismatch);
        expect_unchanged(store, &ready, &before, result, expected).await?;
        let used = used.ok_or("setup: the used record")?;
        let result = call(
            store,
            O::OP,
            &ready.by.session,
            &ready.target,
            version_of(&before),
            Some(&used),
            NOW,
        )
        .await?;
        let expected = is(Rejection::StateMismatch);
        expect_unchanged(store, &ready, &before, result, expected).await
    })
}

/// 同じ状態と版への同時の 2 件で、成功はちょうど 1 件。
pub(super) fn concurrent<S: PrincipalStateContract, O: Operation>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let ready = ready(store, O::OP).await?;
        let Ready { by, target, .. } = &ready;
        let before = seen(store, target).await?;
        let version = version_of(&before);
        let records = [
            record(store, by, target, O::OP).await?,
            record(store, by, target, O::OP).await?,
        ];
        let calls = records
            .iter()
            .map(|new| {
                let future = call(store, O::OP, &by.session, target, version, Some(new), NOW);
                Box::pin(future) as std::pin::Pin<Box<dyn Future<Output = _> + Send + '_>>
            })
            .collect();
        let mut succeeded = 0;
        let mut winner = None;
        for (result, new) in join_all(calls).await.into_iter().zip(&records) {
            match result? {
                Ok(()) => {
                    succeeded += 1;
                    winner = Some(new.seq());
                }
                Err(StoreError::Rejected(Rejection::StateMismatch)) => {}
                Err(_) => return Err("the losing call was not a mismatch".to_owned()),
            }
        }
        if succeeded != 1 {
            return Err("concurrent calls did not succeed exactly once".to_owned());
        }
        let after = seen(store, target).await?;
        expect_state(&after, O::OP.state(), "after concurrent calls")?;
        if version_of(&after) != winner {
            return Err("the version is not the winner's record number".to_owned());
        }
        let keys = match O::OP.revokes() {
            true => winner,
            false => before.3,
        };
        if after.3 != keys {
            return Err("the key revocation is not the winner's".to_owned());
        }
        let added = after.1.len() - before.1.len();
        if added != O::OP.kinds().len() {
            return Err("the change records were written more than once".to_owned());
        }
        Ok(())
    })
}

/// 停止は対象が発行した招待を使えなくし、再開しても戻さない。ほかの発行者の招待は残る。
pub(super) fn invitations<S: PrincipalStateContract>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let ready = ready(store, Op::Suspend).await?;
        let Ready { by, target, .. } = &ready;
        let invitation = ready.invitation.as_ref().ok_or("setup: invitation")?;
        let other = unused_value(store, &member(store).await?).await?;
        for op in [Op::Suspend, Op::Resume] {
            let version = version_of(&seen(store, target).await?);
            let new = record(store, by, target, op).await?;
            let done = call(store, op, &by.session, target, version, Some(&new), NOW).await?;
            done.map_err(|_| "the call failed".to_owned())?;
        }
        expect_unusable(store, invitation, "after suspension and resumption").await?;
        expect_usable(store, &other, "another issuer").await
    })
}

/// 記録つきの停止は本人の API Key・PAT を記録の番号で失効させる。再開しても戻さず、次の停止で番号が進む。
/// 操作者の分は変えない。
pub(super) fn key_revocation<S: PrincipalStateContract>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let ready = ready(store, Op::Suspend).await?;
        let Ready { by, target, .. } = &ready;
        let read = || store.read_state_key_revocation(target);
        if retrying("read keys", read).await?.is_some() {
            return Err("the keys were revoked before the suspension".to_owned());
        }
        let mut suspension = None;
        for op in [Op::Suspend, Op::Resume, Op::Suspend] {
            let version = version_of(&seen(store, target).await?);
            let new = record(store, by, target, op).await?;
            let done = call(store, op, &by.session, target, version, Some(&new), NOW).await?;
            done.map_err(|_| "the call failed".to_owned())?;
            if op == Op::Suspend {
                suspension = Some(new.seq());
            }
            if retrying("read keys", read).await? != suspension {
                return Err("the keys are not revoked by the latest suspension".to_owned());
            }
        }
        let other = || store.read_state_key_revocation(&by.id);
        if retrying("read keys", other).await?.is_some() {
            return Err("the keys of another principal were revoked".to_owned());
        }
        Ok(())
    })
}
