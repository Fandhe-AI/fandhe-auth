//! 削除にだけあるケース（`LIFE-49`・`LIFE-50`・`LIFE-55`・`HOST-11`）。

use super::{
    Delete, NOW, Op, Operation, PrincipalStateContract, Ready, Resume, Suspend, admin, call,
    expect_state, expect_unchanged, is, member, ready, record, seen, version_of,
};
use crate::contract::ledger_effects::retrying;
use crate::contract::ledger_invitations::{expect_unusable, expect_usable, unused_value};
use crate::runner::CaseFuture;
use fandhe_auth_core::db_contract::{ChangeKind, PrincipalState, Rejection, StoreError};

/// 操作を版を読み直して 1 回呼び、成功を求める。戻り値は添えた記録の番号。
async fn succeed<S: PrincipalStateContract>(
    store: &S,
    by: &super::Admin,
    target: &fandhe_auth_core::db_contract::PrincipalId,
    op: Op,
) -> Result<fandhe_auth_core::db_contract::LedgerSeq, String> {
    let version = version_of(&seen(store, target).await?);
    let new = record(store, by, target, op).await?;
    let done = call(store, op, &by.session, target, version, Some(&new), NOW).await?;
    done.map_err(|_| "the call failed".to_owned())?;
    Ok(new.seq())
}

/// 削除の成功で残る値。`records` は削除の直前の記録の種別。
async fn expect_deleted<S: PrincipalStateContract>(
    store: &S,
    target: &fandhe_auth_core::db_contract::PrincipalId,
    mut records: Vec<String>,
    seq: fandhe_auth_core::db_contract::LedgerSeq,
) -> Result<(), String> {
    let after = seen(store, target).await?;
    expect_state(&after, PrincipalState::Deleted, "after the deletion")?;
    if version_of(&after) != Some(seq) {
        return Err("the version is not the record number".to_owned());
    }
    records.extend(Delete::OP.kinds().iter().map(|k| format!("{k:?}")));
    records.sort();
    if after.1 != records {
        return Err("the change records differ".to_owned());
    }
    if after.2 != Some(seq) {
        return Err("the applied number did not reach the record".to_owned());
    }
    Ok(())
}

/// 停止中の本人も削除できる。
pub(super) fn from_suspended<S: PrincipalStateContract>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let ready = ready(store, Resume::OP).await?;
        let Ready { by, target, .. } = &ready;
        let records = seen(store, target).await?.1;
        let seq = succeed(store, by, target, Delete::OP).await?;
        expect_deleted(store, target, records, seq).await
    })
}

/// 操作者と対象が同じ削除（本人の削除）も通る。
pub(super) fn own<S: PrincipalStateContract>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let ready = ready(store, Delete::OP).await?;
        let by = &ready.by;
        let records = seen(store, &by.id).await?.1;
        let seq = succeed(store, by, &by.id, Delete::OP).await?;
        expect_deleted(store, &by.id, records, seq).await
    })
}

/// 状態が往復した後は、古い版の削除と、版より大きくない番号の記録の削除は通らない。
pub(super) fn stale_version<S: PrincipalStateContract>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let ready = ready(store, Delete::OP).await?;
        let Ready { by, target, .. } = &ready;
        let old = version_of(&seen(store, target).await?);
        // 往復の前に追記した記録は、往復の後の版より小さい番号を持つ。
        let early = record(store, by, target, Delete::OP).await?;
        for op in [Suspend::OP, Resume::OP] {
            succeed(store, by, target, op).await?;
        }
        // 往復の停止で招待は使えなくなるので、招待は見ない。
        let ready = Ready {
            invitation: None,
            ..ready
        };
        let before = seen(store, &ready.target).await?;
        let new = record(store, &ready.by, &ready.target, Delete::OP).await?;
        for (version, used) in [(old, &new), (version_of(&before), &early)] {
            let result = call(
                store,
                Delete::OP,
                &ready.by.session,
                &ready.target,
                version,
                Some(used),
                NOW,
            )
            .await?;
            let expected = is(Rejection::StateMismatch);
            expect_unchanged(store, &ready, &before, result, expected).await?;
        }
        Ok(())
    })
}

/// 削除の操作の後は、停止も再開もできない。
pub(super) fn terminal<S: PrincipalStateContract>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let ready = ready(store, Delete::OP).await?;
        let Ready { by, target, .. } = &ready;
        succeed(store, by, target, Delete::OP).await?;
        // 削除で招待は使えなくなるので、招待は見ない。
        let ready = Ready {
            invitation: None,
            ..ready
        };
        let before = seen(store, &ready.target).await?;
        for op in [Suspend::OP, Resume::OP] {
            let new = record(store, &ready.by, &ready.target, op).await?;
            let result = call(
                store,
                op,
                &ready.by.session,
                &ready.target,
                version_of(&before),
                Some(&new),
                NOW,
            )
            .await?;
            let expected = is(Rejection::StateMismatch);
            expect_unchanged(store, &ready, &before, result, expected).await?;
        }
        Ok(())
    })
}

/// 停止中の本人は、残っているセッションで自分を削除できない。
pub(super) fn stopped_self<S: PrincipalStateContract>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let ready = ready(store, Delete::OP).await?;
        let second = admin(store).await?;
        succeed(store, &second, &ready.by.id, Suspend::OP).await?;
        let ready = Ready {
            target: ready.by.id.clone(),
            invitation: None,
            by: ready.by,
        };
        let before = seen(store, &ready.target).await?;
        let new = record(store, &ready.by, &ready.target, Delete::OP).await?;
        let result = call(
            store,
            Delete::OP,
            &ready.by.session,
            &ready.target,
            version_of(&before),
            Some(&new),
            NOW,
        )
        .await?;
        let expected = |e| matches!(e, StoreError::Rejected(_));
        expect_unchanged(store, &ready, &before, result, expected).await
    })
}

/// 削除済みの管理者は、残っているセッションでほかの本人を削除できない。
pub(super) fn removed_actor<S: PrincipalStateContract>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let ready = ready(store, Delete::OP).await?;
        let second = admin(store).await?;
        succeed(store, &second, &ready.by.id, Delete::OP).await?;
        let before = seen(store, &ready.target).await?;
        let new = record(store, &ready.by, &ready.target, Delete::OP).await?;
        let result = call(
            store,
            Delete::OP,
            &ready.by.session,
            &ready.target,
            version_of(&before),
            Some(&new),
            NOW,
        )
        .await?;
        let expected = |e| matches!(e, StoreError::Rejected(_));
        expect_unchanged(store, &ready, &before, result, expected).await
    })
}

/// 削除は対象が発行した招待を使えなくする。ほかの発行者の招待は残る。
pub(super) fn invitations<S: PrincipalStateContract>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let ready = ready(store, Delete::OP).await?;
        let Ready { by, target, .. } = &ready;
        let invitation = ready.invitation.as_ref().ok_or("setup: invitation")?;
        let other = unused_value(store, &member(store).await?).await?;
        succeed(store, by, target, Delete::OP).await?;
        expect_unusable(store, invitation, "after deletion").await?;
        expect_usable(store, &other, "another issuer").await
    })
}

/// 削除は本人の API Key・PAT を削除の記録の番号で失効させる。前の停止の番号より進み、操作者の分は変えない。
pub(super) fn key_revocation<S: PrincipalStateContract>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let ready = ready(store, Delete::OP).await?;
        let Ready { by, target, .. } = &ready;
        let read = || store.read_state_key_revocation(target);
        for op in [Suspend::OP, Delete::OP] {
            let seq = succeed(store, by, target, op).await?;
            if retrying("read keys", read).await? != Some(seq) {
                return Err("the keys are not revoked by the latest record".to_owned());
            }
        }
        let other = || store.read_state_key_revocation(&by.id);
        if retrying("read keys", other).await?.is_some() {
            return Err("the keys of another principal were revoked".to_owned());
        }
        let records = retrying("read records", || store.read_state_records(target)).await?;
        if !records.contains(&ChangeKind::Revocation) {
            return Err("the revocation was not recorded".to_owned());
        }
        Ok(())
    })
}
