//! 領域「本人の停止と再開」の契約テストの本体（`PrincipalStateStore`。`LIFE-49`・`LIFE-50`・`LIFE-55`・`AUDB-68`）。
//!
//! - 台帳・適用先・本人の状態・招待を同じ業務の DB に持つ 1 つの型で受ける。
//! - 前提: `factory` は呼ぶたびに台帳の ID を登録していない新しい保存先を返す。
//! - 本人とセッションの ID は実行ごとに乱数で作り、不合格の理由には段と固定の文言だけを出す（`SECR-23`・`SECR-26`）。
//! - 時刻と期限は試験の値。
//! - 見ないもの: 停止と同じ単位であること（操作の途中の失敗）、API Key・PAT の個々の値の拒否（失効は番号で見る）、
//!   セッションの失効、複数プロセスからの同時実行、操作中のセッションの有効の条件の各項目。実装の側で試験する。
//!
//! 合格は各行の確定にならない（`ACPT-7`）。名前は仮称で人の確認待ち（#1870）。

use crate::contract::invitation::issue::random_hex;
use crate::contract::ledger_application::mark::drain;
use crate::contract::ledger_application::rows::prepare_ledger_id;
use crate::contract::ledger_effects::retrying;
use crate::contract::ledger_invitations::{
    LedgerInvitationSeed, expect_unusable, expect_usable, unused_value,
};
use crate::contract::tombstone_ledger::{append, entry};
use crate::contract::{join_all, yield_once};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ActingSessionCondition, AuthenticatedSession, ChangeKind, InvitationStore, LedgerActor,
    LedgerApplicationStore, LedgerChange, LedgerId, LedgerReceipt, LedgerRecord, LedgerSeq,
    PrincipalId, PrincipalResumption, PrincipalState, PrincipalStateSnapshot, PrincipalStateStore,
    PrincipalSuspension, Recorded, Rejection, SessionId, StoreError, TombstoneLedger,
};
use fandhe_auth_secret::SecretString;
use std::future::Future;

/// 操作の時刻とセッションの期限（試験の値）。
const NOW: i64 = 1_000;
const EXPIRES: i64 = 1_000_000;
/// `Retryable` をやり直す回数の上限（試験の値）。
const RETRIES: usize = 20;

/// 本人の状態の契約の準備と読み返しの、試験専用の口（仮称）。既定の実装は置かない（`HOST-23`）。本番の型に実装しない。
pub trait PrincipalStateSeed: Send + Sync {
    /// 有効な本人を 1 人置く。
    fn seed_state_principal(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// 置いた本人を、版の無い停止中にする。停止の操作は通さない（記録の無い停止は拒否されるので、未登録の
    /// DB の再開の準備に使う）。
    fn seed_state_suspension(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// 本人の通常のスコープの有効なセッションを 1 件置いて返す。`expires_at_ms` より前は有効。
    fn seed_state_session(
        &self,
        principal: &PrincipalId,
        expires_at_ms: i64,
    ) -> impl Future<Output = Result<AuthenticatedSession, StoreError>> + Send;

    /// 本人を対象に残った変更の記録の種別の全部。順は問わない。
    fn read_state_records(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<Vec<ChangeKind>, StoreError>> + Send;

    /// 本人の API Key・PAT をまとめて失効させた台帳の番号。失効していなければ `None`。
    fn read_state_key_revocation(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<Option<LedgerSeq>, StoreError>> + Send;
}

/// 本人の状態の契約が要る境界。
pub trait PrincipalStateContract:
    TombstoneLedger
    + LedgerApplicationStore
    + PrincipalStateStore
    + PrincipalStateSeed
    + InvitationStore
    + LedgerInvitationSeed
{
}

impl<S> PrincipalStateContract for S where
    S: TombstoneLedger
        + LedgerApplicationStore
        + PrincipalStateStore
        + PrincipalStateSeed
        + InvitationStore
        + LedgerInvitationSeed
{
}

macro_rules! case {
    ($id:literal, $run:expr) => {
        Case { id: $id, run: $run }
    };
}

/// 本人の停止と再開の契約のケース表。
pub fn cases<S: PrincipalStateContract>() -> Vec<Case<S>> {
    vec![
        case!("LIFE-49/suspend", success::<S, false>),
        case!("LIFE-49/resume", success::<S, true>),
        case!("AUDB-68/suspend-other-ledger", other_ledger::<S, false>),
        case!("AUDB-68/resume-other-ledger", other_ledger::<S, true>),
        case!(
            "AUDB-68/suspend-record-unregistered",
            unregistered::<S, false>
        ),
        case!(
            "AUDB-68/resume-record-unregistered",
            unregistered::<S, true>
        ),
        case!("AUDB-68/suspend-missing-record", missing_record::<S, false>),
        case!("AUDB-68/resume-missing-record", missing_record::<S, true>),
        case!("AUDB-68/suspend-no-ledger", no_ledger::<S, false>),
        case!("AUDB-68/resume-no-ledger", no_ledger::<S, true>),
        case!("LIFE-50/suspend-wrong-state", wrong_state::<S, false>),
        case!("LIFE-50/resume-wrong-state", wrong_state::<S, true>),
        case!("LIFE-55/suspend-stale-version", stale_version::<S, false>),
        case!("LIFE-55/resume-stale-version", stale_version::<S, true>),
        case!("SESS-45/suspend-dead-session", dead_session::<S, false>),
        case!("SESS-45/resume-dead-session", dead_session::<S, true>),
        case!(
            "LIFE-49/suspend-by-stopped-actor",
            stopped_actor::<S, false>
        ),
        case!("LIFE-49/resume-by-stopped-actor", stopped_actor::<S, true>),
        case!("LIFE-50/suspend-unknown", unknown_principal::<S, false>),
        case!("LIFE-50/resume-unknown", unknown_principal::<S, true>),
        case!("LIFE-55/suspend-concurrent", concurrent::<S, false>),
        case!("LIFE-55/resume-concurrent", concurrent::<S, true>),
        case!("LIFE-49/suspend-drops-invitations", invitations::<S>),
        case!("HOST-11/suspend-revokes-api-keys", key_revocation::<S>),
    ]
}

fn principal() -> Result<PrincipalId, String> {
    PrincipalId::new(random_hex().into_bytes()).ok_or_else(|| "principal id".to_owned())
}

struct Admin {
    id: PrincipalId,
    session: AuthenticatedSession,
}

async fn admin<S: PrincipalStateContract>(store: &S) -> Result<Admin, String> {
    let id = principal()?;
    retrying("setup: principal", || store.seed_state_principal(&id)).await?;
    let session = retrying("setup: session", || store.seed_state_session(&id, EXPIRES)).await?;
    Ok(Admin { id, session })
}

async fn member<S: PrincipalStateContract>(store: &S) -> Result<PrincipalId, String> {
    let id = principal()?;
    retrying("setup: principal", || store.seed_state_principal(&id)).await?;
    Ok(id)
}

fn change(resume: bool, target: &PrincipalId) -> LedgerChange {
    if resume {
        LedgerChange::principal_reactivation(target.clone())
    } else {
        LedgerChange::principal_suspension(target.clone())
    }
}

/// 台帳に 1 件追記して、その記録を作る。
async fn record<S: TombstoneLedger>(
    store: &S,
    by: &Admin,
    target: &PrincipalId,
    resume: bool,
) -> Result<LedgerRecord, String> {
    let actor = LedgerActor::Principal(by.id.clone());
    let new = entry(change(resume, target), actor, NOW)?;
    let seq = append(store, &new).await?;
    let ledger = retrying("ledger head", || store.ledger_head()).await?;
    let receipt = LedgerReceipt::new(ledger.ledger(), seq);
    Ok(LedgerRecord::from_entry(receipt, &new))
}

/// 停止か再開を 1 回呼ぶ。`Retryable` だけをやり直す。
async fn call<S: PrincipalStateStore>(
    store: &S,
    resume: bool,
    session: &AuthenticatedSession,
    target: &PrincipalId,
    version: Option<LedgerSeq>,
    record: Option<&LedgerRecord>,
    at_ms: i64,
) -> Result<Result<(), StoreError>, String> {
    let mut result = Err(StoreError::Retryable);
    for _ in 0..RETRIES {
        let acting = ActingSessionCondition::new(session.clone(), at_ms);
        let refused = || "the input did not accept its own record".to_owned();
        result = if resume {
            let mut input = PrincipalResumption::new(target.clone(), version, acting);
            if let Some(record) = record {
                input = input
                    .with_ledger_entry(record.clone())
                    .ok_or_else(refused)?;
            }
            let recorded = Recorded::new(input, ChangeKind::Resumption);
            store.resume_principal(recorded).await
        } else {
            let mut input = PrincipalSuspension::new(target.clone(), version, acting);
            if let Some(record) = record {
                input = input
                    .with_ledger_entry(record.clone())
                    .ok_or_else(refused)?;
            }
            let recorded =
                Recorded::new(input, ChangeKind::Suspension).with_kind(ChangeKind::Revocation);
            store.suspend_principal(recorded).await
        };
        if result != Err(StoreError::Retryable) {
            break;
        }
        yield_once().await;
    }
    Ok(result)
}

/// 対象の状態と版・記録の種別・適用済みの番号。
type Seen = (
    Option<PrincipalStateSnapshot>,
    Vec<String>,
    Option<LedgerSeq>,
);

async fn seen<S: PrincipalStateContract>(store: &S, target: &PrincipalId) -> Result<Seen, String> {
    let state = retrying("read state", || store.principal_state(target)).await?;
    let records = retrying("read records", || store.read_state_records(target)).await?;
    let mut records: Vec<String> = records.iter().map(|k| format!("{k:?}")).collect();
    records.sort();
    let applied = retrying("read applied", || store.applied_ledger_seq()).await?;
    Ok((state, records, applied))
}

fn version_of(seen: &Seen) -> Option<LedgerSeq> {
    seen.0.and_then(|s| s.version())
}

fn expect_state(seen: &Seen, state: PrincipalState, ctx: &str) -> Result<(), String> {
    if seen.0.map(|s| s.state()) == Some(state) {
        Ok(())
    } else {
        Err(format!("{ctx}: unexpected state"))
    }
}

/// 対象を操作の変更元の状態にする。`ledger` があれば記録つきで行う。
async fn prepare<S: PrincipalStateContract>(
    store: &S,
    by: &Admin,
    target: &PrincipalId,
    resume: bool,
    ledger: bool,
) -> Result<(), String> {
    if !resume {
        return Ok(());
    }
    if !ledger {
        let seed = || store.seed_state_suspension(target);
        return retrying("setup: suspension", seed).await;
    }
    let appended = record(store, by, target, false).await?;
    let done = call(
        store,
        false,
        &by.session,
        target,
        None,
        Some(&appended),
        NOW,
    )
    .await?;
    done.map_err(|_| "setup: suspension failed".to_owned())
}

/// 1 件の拒否の準備。台帳の ID は登録済みで、対象は変更元の状態。
struct Ready {
    by: Admin,
    target: PrincipalId,
    /// 停止の操作だけ、対象が発行した招待を置く。
    invitation: Option<SecretString>,
}

async fn ready<S: PrincipalStateContract>(store: &S, resume: bool) -> Result<Ready, String> {
    prepare_ledger_id(store, store).await?;
    drain(store).await?;
    let by = admin(store).await?;
    let target = member(store).await?;
    let invitation = match resume {
        true => None,
        false => Some(unused_value(store, &target).await?),
    };
    prepare(store, &by, &target, resume, true).await?;
    Ok(Ready {
        by,
        target,
        invitation,
    })
}

/// 拒否が期待どおりで、状態・版・記録・適用済みの番号・招待が変わっていないことを見る。
async fn expect_unchanged<S: PrincipalStateContract>(
    store: &S,
    ready: &Ready,
    before: &Seen,
    result: Result<(), StoreError>,
    expected: impl Fn(StoreError) -> bool,
) -> Result<(), String> {
    if !matches!(result, Err(e) if expected(e)) {
        return Err("the call was not refused as expected".to_owned());
    }
    if seen(store, &ready.target).await? != *before {
        return Err("a refused call changed something".to_owned());
    }
    if let Some(invitation) = &ready.invitation {
        expect_usable(store, invitation, "after a refused call").await?;
    }
    Ok(())
}

fn is(rejection: Rejection) -> impl Fn(StoreError) -> bool {
    move |e| e == StoreError::Rejected(rejection)
}

fn success<S: PrincipalStateContract, const RESUME: bool>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let ready = ready(store, RESUME).await?;
        let Ready { by, target, .. } = &ready;
        let (_, mut records, _) = seen(store, target).await?;
        let version = version_of(&seen(store, target).await?);
        let new = record(store, by, target, RESUME).await?;
        let done = call(store, RESUME, &by.session, target, version, Some(&new), NOW).await?;
        done.map_err(|_| "the call failed".to_owned())?;
        let after = seen(store, target).await?;
        let state = match RESUME {
            true => PrincipalState::Active,
            false => PrincipalState::Suspended,
        };
        expect_state(&after, state, "after the call")?;
        if version_of(&after) != Some(new.seq()) {
            return Err("the version is not the record number".to_owned());
        }
        match RESUME {
            true => records.push(format!("{:?}", ChangeKind::Resumption)),
            false => records
                .extend([ChangeKind::Suspension, ChangeKind::Revocation].map(|k| format!("{k:?}"))),
        }
        records.sort();
        if after.1 != records {
            return Err("the change records differ".to_owned());
        }
        if after.2 != Some(new.seq()) {
            return Err("the applied number did not reach the record".to_owned());
        }
        Ok(())
    })
}

fn other_ledger<S: PrincipalStateContract, const RESUME: bool>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let ready = ready(store, RESUME).await?;
        let before = seen(store, &ready.target).await?;
        let new = record(store, &ready.by, &ready.target, RESUME).await?;
        let mut bytes = new.ledger().to_bytes();
        bytes[0] ^= 1;
        let foreign = LedgerRecord::new(
            LedgerId::new(bytes),
            new.seq(),
            new.change().clone(),
            new.actor().cloned(),
            new.at_ms(),
            new.writer(),
        );
        let result = call(
            store,
            RESUME,
            &ready.by.session,
            &ready.target,
            version_of(&before),
            Some(&foreign),
            NOW,
        )
        .await?;
        let expected = is(Rejection::DifferentLedger);
        expect_unchanged(store, &ready, &before, result, expected).await
    })
}

fn unregistered<S: PrincipalStateContract, const RESUME: bool>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let by = admin(store).await?;
        let target = member(store).await?;
        let invitation = match RESUME {
            true => None,
            false => Some(unused_value(store, &target).await?),
        };
        prepare(store, &by, &target, RESUME, false).await?;
        let ready = Ready {
            by,
            target,
            invitation,
        };
        let before = seen(store, &ready.target).await?;
        let new = record(store, &ready.by, &ready.target, RESUME).await?;
        let result = call(
            store,
            RESUME,
            &ready.by.session,
            &ready.target,
            version_of(&before),
            Some(&new),
            NOW,
        )
        .await?;
        let expected = is(Rejection::UnregisteredLedger);
        expect_unchanged(store, &ready, &before, result, expected).await
    })
}

fn missing_record<S: PrincipalStateContract, const RESUME: bool>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let ready = ready(store, RESUME).await?;
        let before = seen(store, &ready.target).await?;
        let result = call(
            store,
            RESUME,
            &ready.by.session,
            &ready.target,
            version_of(&before),
            None,
            NOW,
        )
        .await?;
        let expected = is(Rejection::LedgerRecordRequired);
        expect_unchanged(store, &ready, &before, result, expected).await
    })
}

/// 台帳の ID を登録していない DB の記録の無い呼び出し。停止は拒否して何も変えず、再開は通して版は無いまま。
fn no_ledger<S: PrincipalStateContract, const RESUME: bool>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let by = admin(store).await?;
        let target = member(store).await?;
        let invitation = match RESUME {
            true => None,
            false => Some(unused_value(store, &target).await?),
        };
        prepare(store, &by, &target, RESUME, false).await?;
        let ready = Ready {
            by,
            target,
            invitation,
        };
        let Ready { by, target, .. } = &ready;
        let before = seen(store, target).await?;
        let result = call(store, RESUME, &by.session, target, None, None, NOW).await?;
        if !RESUME {
            let expected = is(Rejection::LedgerRecordRequired);
            expect_unchanged(store, &ready, &before, result, expected).await?;
            let keys = || store.read_state_key_revocation(target);
            return match retrying("read keys", keys).await? {
                None => Ok(()),
                Some(_) => Err("a refused call revoked the keys".to_owned()),
            };
        }
        result.map_err(|_| "the call failed".to_owned())?;
        let after = seen(store, target).await?;
        expect_state(&after, PrincipalState::Active, "after the call")?;
        if version_of(&after).is_some() {
            return Err("a version appeared without a record".to_owned());
        }
        Ok(())
    })
}

fn wrong_state<S: PrincipalStateContract, const RESUME: bool>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        // 変更先の状態にいる対象へ、同じ操作をもう一度呼ぶ。
        let ready = ready(store, !RESUME).await?;
        let ready = Ready {
            invitation: None,
            ..ready
        };
        let before = seen(store, &ready.target).await?;
        let new = record(store, &ready.by, &ready.target, RESUME).await?;
        let result = call(
            store,
            RESUME,
            &ready.by.session,
            &ready.target,
            version_of(&before),
            Some(&new),
            NOW,
        )
        .await?;
        let expected = is(Rejection::StateMismatch);
        expect_unchanged(store, &ready, &before, result, expected).await
    })
}

/// 読んだ後に状態が往復したら、状態が同じでも古い版の呼び出しは通らない。
fn stale_version<S: PrincipalStateContract, const RESUME: bool>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let ready = ready(store, RESUME).await?;
        let Ready { by, target, .. } = &ready;
        let old = version_of(&seen(store, target).await?);
        for resume in [RESUME, !RESUME] {
            let version = version_of(&seen(store, target).await?);
            let new = record(store, by, target, resume).await?;
            let done = call(store, resume, &by.session, target, version, Some(&new), NOW).await?;
            done.map_err(|_| "setup: the round trip failed".to_owned())?;
        }
        // 往復の停止で招待は使えなくなるので、招待は見ない。
        let ready = Ready {
            invitation: None,
            ..ready
        };
        let before = seen(store, &ready.target).await?;
        let new = record(store, &ready.by, &ready.target, RESUME).await?;
        let result = call(
            store,
            RESUME,
            &ready.by.session,
            &ready.target,
            old,
            Some(&new),
            NOW,
        )
        .await?;
        let expected = is(Rejection::StateMismatch);
        expect_unchanged(store, &ready, &before, result, expected).await
    })
}

/// 保存先に無いセッションと、期限の切れたセッションを拒否する。
fn dead_session<S: PrincipalStateContract, const RESUME: bool>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let ready = ready(store, RESUME).await?;
        let before = seen(store, &ready.target).await?;
        let unknown = SessionId::new(random_hex()).ok_or("session id")?;
        let unknown = AuthenticatedSession::new(unknown, ready.by.id.clone());
        for (session, at_ms) in [(&unknown, NOW), (&ready.by.session, EXPIRES)] {
            let actor = LedgerActor::Principal(ready.by.id.clone());
            let new = entry(change(RESUME, &ready.target), actor, at_ms)?;
            let seq = append(store, &new).await?;
            let head = retrying("ledger head", || store.ledger_head()).await?;
            let new = LedgerRecord::from_entry(LedgerReceipt::new(head.ledger(), seq), &new);
            let version = version_of(&before);
            let result = call(
                store,
                RESUME,
                session,
                &ready.target,
                version,
                Some(&new),
                at_ms,
            )
            .await?;
            if !matches!(result, Err(StoreError::Rejected(_))) {
                return Err("an unusable session was not refused".to_owned());
            }
            if seen(store, &ready.target).await? != before {
                return Err("a refused call changed something".to_owned());
            }
        }
        match &ready.invitation {
            Some(invitation) => expect_usable(store, invitation, "after a refused call").await,
            None => Ok(()),
        }
    })
}

/// 停止中の管理者のセッションが残っていても、停止・再開は通らない。
fn stopped_actor<S: PrincipalStateContract, const RESUME: bool>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let ready = ready(store, RESUME).await?;
        let second = admin(store).await?;
        let new = record(store, &second, &ready.by.id, false).await?;
        let done = call(
            store,
            false,
            &second.session,
            &ready.by.id,
            None,
            Some(&new),
            NOW,
        )
        .await?;
        done.map_err(|_| "setup: suspending the actor failed".to_owned())?;
        let before = seen(store, &ready.target).await?;
        let new = record(store, &ready.by, &ready.target, RESUME).await?;
        let result = call(
            store,
            RESUME,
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

fn unknown_principal<S: PrincipalStateContract, const RESUME: bool>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        prepare_ledger_id(store, store).await?;
        drain(store).await?;
        let by = admin(store).await?;
        let ready = Ready {
            by,
            target: principal()?,
            invitation: None,
        };
        let before = seen(store, &ready.target).await?;
        if before.0.is_some() {
            return Err("an unknown principal has a state".to_owned());
        }
        let new = record(store, &ready.by, &ready.target, RESUME).await?;
        let result = call(
            store,
            RESUME,
            &ready.by.session,
            &ready.target,
            None,
            Some(&new),
            NOW,
        )
        .await?;
        let expected = is(Rejection::StateMismatch);
        expect_unchanged(store, &ready, &before, result, expected).await
    })
}

/// 同じ状態と版への同時の 2 件で、成功はちょうど 1 件。
fn concurrent<S: PrincipalStateContract, const RESUME: bool>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let ready = ready(store, RESUME).await?;
        let Ready { by, target, .. } = &ready;
        let before = seen(store, target).await?;
        let version = version_of(&before);
        let records = [
            record(store, by, target, RESUME).await?,
            record(store, by, target, RESUME).await?,
        ];
        let calls = records
            .iter()
            .map(|new| {
                let future = call(store, RESUME, &by.session, target, version, Some(new), NOW);
                Box::pin(future) as std::pin::Pin<Box<dyn Future<Output = _> + Send + '_>>
            })
            .collect();
        let mut succeeded = 0;
        for result in join_all(calls).await {
            match result? {
                Ok(()) => succeeded += 1,
                Err(StoreError::Rejected(Rejection::StateMismatch)) => {}
                Err(_) => return Err("the losing call was not a mismatch".to_owned()),
            }
        }
        if succeeded != 1 {
            return Err("concurrent calls did not succeed exactly once".to_owned());
        }
        let added = seen(store, target).await?.1.len() - before.1.len();
        if added != if RESUME { 1 } else { 2 } {
            return Err("the change records were written more than once".to_owned());
        }
        Ok(())
    })
}

/// 停止は対象が発行した招待を使えなくし、再開しても戻さない。ほかの発行者の招待は残る。
fn invitations<S: PrincipalStateContract>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let ready = ready(store, false).await?;
        let Ready { by, target, .. } = &ready;
        let invitation = ready.invitation.as_ref().ok_or("setup: invitation")?;
        let other = unused_value(store, &member(store).await?).await?;
        for resume in [false, true] {
            let version = version_of(&seen(store, target).await?);
            let new = record(store, by, target, resume).await?;
            let done = call(store, resume, &by.session, target, version, Some(&new), NOW).await?;
            done.map_err(|_| "the call failed".to_owned())?;
        }
        expect_unusable(store, invitation, "after suspension and resumption").await?;
        expect_usable(store, &other, "another issuer").await
    })
}

/// 記録つきの停止は本人の API Key・PAT を記録の番号で失効させ、再開しても戻さない。
fn key_revocation<S: PrincipalStateContract>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let ready = ready(store, false).await?;
        let Ready { by, target, .. } = &ready;
        let read = || store.read_state_key_revocation(target);
        if retrying("read keys", read).await?.is_some() {
            return Err("the keys were revoked before the suspension".to_owned());
        }
        let mut suspension = None;
        for resume in [false, true] {
            let version = version_of(&seen(store, target).await?);
            let new = record(store, by, target, resume).await?;
            let done = call(store, resume, &by.session, target, version, Some(&new), NOW).await?;
            done.map_err(|_| "the call failed".to_owned())?;
            let expected = *suspension.get_or_insert(new.seq());
            if retrying("read keys", read).await? != Some(expected) {
                return Err("the keys are not revoked by the suspension".to_owned());
            }
        }
        Ok(())
    })
}
