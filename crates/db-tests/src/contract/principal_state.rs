//! 領域「本人の停止・再開・削除」の契約テストの本体（`PrincipalStateStore`。`LIFE-49`・`LIFE-50`・`LIFE-55`・`AUDB-68`）。
//!
//! - 台帳・適用先・本人の状態・招待を同じ業務の DB に持つ 1 つの型で受ける。
//! - 前提: `factory` は呼ぶたびに台帳の ID を登録していない新しい保存先を返す。
//! - 本人とセッションの ID は実行ごとに乱数で作り、不合格の理由には段と固定の文言だけを出す（`SECR-23`・`SECR-26`）。
//! - 時刻と期限は試験の値。
//! - 見ないもの: 停止・削除と同じ単位であること（操作の途中の失敗）、API Key・PAT の個々の値の拒否（失効は番号で見る）、
//!   セッションの失効、複数プロセスからの同時実行、操作中のセッションの有効の条件の各項目。実装の側で試験する。
//!
//! 合格は各行の確定にならない（`ACPT-7`）。名前は仮称で人の確認待ち（#1870）。

use crate::contract::invitation::issue::random_hex;
use crate::contract::ledger_application::mark::drain;
use crate::contract::ledger_application::reapply;
use crate::contract::ledger_application::rows::prepare_ledger_id;
use crate::contract::ledger_effects::retrying;
use crate::contract::ledger_invitations::{LedgerInvitationSeed, expect_usable, unused_value};
use crate::contract::tombstone_ledger::{append, entry};
use crate::contract::yield_once;
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ActingSessionCondition, AuthenticatedSession, ChangeKind, InvitationStore, LedgerActor,
    LedgerApplicationStore, LedgerChange, LedgerId, LedgerReceipt, LedgerRecord, LedgerSeq,
    PrincipalDeletion, PrincipalId, PrincipalResumption, PrincipalState, PrincipalStateSnapshot,
    PrincipalStateStore, PrincipalSuspension, Recorded, Rejection, SessionId, StoreError,
    TombstoneLedger,
};
use fandhe_auth_secret::SecretString;
use std::future::Future;

mod deletion;
mod outcome;
use outcome::{concurrent, invitations, key_revocation, stale_version, stops_before_unapplied};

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

/// 表の行が呼ぶ操作。
#[derive(Clone, Copy, PartialEq)]
enum Op {
    Suspend,
    Resume,
    Delete,
}

impl Op {
    /// 台帳に書く変更。
    fn change(self, target: &PrincipalId) -> LedgerChange {
        match self {
            Self::Suspend => LedgerChange::principal_suspension(target.clone()),
            Self::Resume => LedgerChange::principal_reactivation(target.clone()),
            Self::Delete => LedgerChange::principal_deletion(target.clone()),
        }
    }

    /// 成功の後の状態。
    fn state(self) -> PrincipalState {
        match self {
            Self::Suspend => PrincipalState::Suspended,
            Self::Resume => PrincipalState::Active,
            Self::Delete => PrincipalState::Deleted,
        }
    }

    /// 成功で残る変更の記録の種別。
    fn kinds(self) -> &'static [ChangeKind] {
        match self {
            Self::Suspend => &[ChangeKind::Suspension, ChangeKind::Revocation],
            Self::Resume => &[ChangeKind::Resumption],
            Self::Delete => &[ChangeKind::Deletion, ChangeKind::Revocation],
        }
    }

    /// 招待の無効化と API Key・PAT の失効を伴うか。
    fn revokes(self) -> bool {
        self != Self::Resume
    }
}

/// ケースを操作ごとに実体化する型の目印。
trait Operation {
    const OP: Op;
}

/// 往復の相手を持つ操作。
trait Toggle: Operation {
    type Opposite: Toggle;
}

struct Suspend;
struct Resume;
struct Delete;

impl Operation for Suspend {
    const OP: Op = Op::Suspend;
}
impl Operation for Resume {
    const OP: Op = Op::Resume;
}
impl Operation for Delete {
    const OP: Op = Op::Delete;
}
impl Toggle for Suspend {
    type Opposite = Resume;
}
impl Toggle for Resume {
    type Opposite = Suspend;
}

macro_rules! case {
    ($id:literal, $run:expr) => {
        Case { id: $id, run: $run }
    };
}

/// 本人の停止・再開・削除の契約のケース表。
pub fn cases<S: PrincipalStateContract>() -> Vec<Case<S>> {
    vec![
        case!("LIFE-49/suspend", success::<S, Suspend>),
        case!("LIFE-49/resume", success::<S, Resume>),
        case!("AUDB-68/suspend-other-ledger", other_ledger::<S, Suspend>),
        case!("AUDB-68/resume-other-ledger", other_ledger::<S, Resume>),
        case!(
            "AUDB-68/suspend-record-unregistered",
            unregistered::<S, Suspend>
        ),
        case!(
            "AUDB-68/resume-record-unregistered",
            unregistered::<S, Resume>
        ),
        case!(
            "AUDB-68/suspend-missing-record",
            missing_record::<S, Suspend>
        ),
        case!("AUDB-68/resume-missing-record", missing_record::<S, Resume>),
        case!("AUDB-68/suspend-no-ledger", no_ledger::<S, Suspend>),
        case!("AUDB-68/resume-no-ledger", no_ledger::<S, Resume>),
        case!("LIFE-50/suspend-wrong-state", wrong_state::<S, Suspend>),
        case!("LIFE-50/resume-wrong-state", wrong_state::<S, Resume>),
        case!("LIFE-55/suspend-stale-version", stale_version::<S, Suspend>),
        case!("LIFE-55/resume-stale-version", stale_version::<S, Resume>),
        case!("LIFE-50/suspend-deleted", deleted::<S, Suspend>),
        case!("LIFE-50/resume-deleted", deleted::<S, Resume>),
        case!(
            "AUDB-68/suspend-unapplied-before",
            stops_before_unapplied::<S, Suspend>
        ),
        case!(
            "AUDB-68/resume-unapplied-before",
            stops_before_unapplied::<S, Resume>
        ),
        case!("SESS-45/suspend-dead-session", dead_session::<S, Suspend>),
        case!("SESS-45/resume-dead-session", dead_session::<S, Resume>),
        case!(
            "LIFE-49/suspend-by-stopped-actor",
            stopped_actor::<S, Suspend>
        ),
        case!(
            "LIFE-49/resume-by-stopped-actor",
            stopped_actor::<S, Resume>
        ),
        case!("LIFE-50/suspend-unknown", unknown_principal::<S, Suspend>),
        case!("LIFE-50/resume-unknown", unknown_principal::<S, Resume>),
        case!("LIFE-55/suspend-concurrent", concurrent::<S, Suspend>),
        case!("LIFE-55/resume-concurrent", concurrent::<S, Resume>),
        case!("LIFE-49/suspend-drops-invitations", invitations::<S>),
        case!("HOST-11/suspend-revokes-api-keys", key_revocation::<S>),
        case!("LIFE-49/delete", success::<S, Delete>),
        case!(
            "LIFE-49/delete-from-suspended",
            deletion::from_suspended::<S>
        ),
        case!("LIFE-49/delete-self", deletion::own::<S>),
        case!("AUDB-68/delete-other-ledger", other_ledger::<S, Delete>),
        case!(
            "AUDB-68/delete-record-unregistered",
            unregistered::<S, Delete>
        ),
        case!("AUDB-68/delete-missing-record", missing_record::<S, Delete>),
        case!("AUDB-68/delete-no-ledger", no_ledger::<S, Delete>),
        case!(
            "AUDB-68/delete-unapplied-before",
            stops_before_unapplied::<S, Delete>
        ),
        case!("LIFE-55/delete-stale-version", deletion::stale_version::<S>),
        case!("LIFE-55/delete-concurrent", concurrent::<S, Delete>),
        case!("LIFE-50/delete-deleted", deleted::<S, Delete>),
        case!("LIFE-50/after-delete", deletion::terminal::<S>),
        case!("LIFE-50/delete-unknown", unknown_principal::<S, Delete>),
        case!("SESS-45/delete-dead-session", dead_session::<S, Delete>),
        case!(
            "LIFE-49/delete-by-stopped-actor",
            stopped_actor::<S, Delete>
        ),
        case!(
            "LIFE-49/delete-by-removed-actor",
            deletion::removed_actor::<S>
        ),
        case!(
            "LIFE-49/delete-by-stopped-self",
            deletion::stopped_self::<S>
        ),
        case!(
            "LIFE-49/delete-drops-invitations",
            deletion::invitations::<S>
        ),
        case!(
            "HOST-11/delete-revokes-api-keys",
            deletion::key_revocation::<S>
        ),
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

/// 台帳に 1 件追記して、その記録を作る。
async fn record<S: TombstoneLedger>(
    store: &S,
    by: &Admin,
    target: &PrincipalId,
    op: Op,
) -> Result<LedgerRecord, String> {
    appended(store, by, op.change(target)).await
}

/// 台帳に 1 件追記して、その記録を作る。
async fn appended<S: TombstoneLedger>(
    store: &S,
    by: &Admin,
    change: LedgerChange,
) -> Result<LedgerRecord, String> {
    let actor = LedgerActor::Principal(by.id.clone());
    let new = entry(change, actor, NOW)?;
    let seq = append(store, &new).await?;
    let ledger = retrying("ledger head", || store.ledger_head()).await?;
    let receipt = LedgerReceipt::new(ledger.ledger(), seq);
    Ok(LedgerRecord::from_entry(receipt, &new))
}

/// 操作の種別を全部添えた入力。
fn recorded<C>(input: C, op: Op) -> Recorded<C> {
    let (first, rest) = op.kinds().split_at(1);
    rest.iter()
        .fold(Recorded::new(input, first[0]), |r, k| r.with_kind(*k))
}

/// 操作を 1 回呼ぶ。`Retryable` だけをやり直す。
async fn call<S: PrincipalStateStore>(
    store: &S,
    op: Op,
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
        result = match op {
            Op::Resume => {
                let mut input = PrincipalResumption::new(target.clone(), version, acting);
                if let Some(record) = record {
                    input = input
                        .with_ledger_entry(record.clone())
                        .ok_or_else(refused)?;
                }
                store.resume_principal(recorded(input, op)).await
            }
            Op::Suspend => {
                let mut input = PrincipalSuspension::new(target.clone(), version, acting);
                if let Some(record) = record {
                    input = input
                        .with_ledger_entry(record.clone())
                        .ok_or_else(refused)?;
                }
                store.suspend_principal(recorded(input, op)).await
            }
            Op::Delete => {
                let mut input = PrincipalDeletion::new(target.clone(), version, acting);
                if let Some(record) = record {
                    input = input
                        .with_ledger_entry(record.clone())
                        .ok_or_else(refused)?;
                }
                store.delete_principal(recorded(input, op)).await
            }
        };
        if result != Err(StoreError::Retryable) {
            break;
        }
        yield_once().await;
    }
    Ok(result)
}

/// 対象の状態と版・記録の種別・適用済みの番号・API Key の失効の番号。
type Seen = (
    Option<PrincipalStateSnapshot>,
    Vec<String>,
    Option<LedgerSeq>,
    Option<LedgerSeq>,
);

async fn seen<S: PrincipalStateContract>(store: &S, target: &PrincipalId) -> Result<Seen, String> {
    let state = retrying("read state", || store.principal_state(target)).await?;
    let records = retrying("read records", || store.read_state_records(target)).await?;
    let mut records: Vec<String> = records.iter().map(|k| format!("{k:?}")).collect();
    records.sort();
    let applied = retrying("read applied", || store.applied_ledger_seq()).await?;
    let keys = retrying("read keys", || store.read_state_key_revocation(target)).await?;
    Ok((state, records, applied, keys))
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
    op: Op,
    ledger: bool,
) -> Result<(), String> {
    if op != Op::Resume {
        return Ok(());
    }
    if !ledger {
        let seed = || store.seed_state_suspension(target);
        return retrying("setup: suspension", seed).await;
    }
    let appended = record(store, by, target, Op::Suspend).await?;
    let done = call(
        store,
        Op::Suspend,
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
    /// 招待を無効化する操作だけ、対象が発行した招待を置く。
    invitation: Option<SecretString>,
}

async fn ready<S: PrincipalStateContract>(store: &S, op: Op) -> Result<Ready, String> {
    prepare_ledger_id(store, store).await?;
    drain(store).await?;
    let by = admin(store).await?;
    let target = member(store).await?;
    let invitation = match op.revokes() {
        true => Some(unused_value(store, &target).await?),
        false => None,
    };
    prepare(store, &by, &target, op, true).await?;
    Ok(Ready {
        by,
        target,
        invitation,
    })
}

/// 拒否が期待どおりで、状態・版・記録・適用済みの番号・鍵の失効・招待が変わっていないことを見る。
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

fn success<S: PrincipalStateContract, O: Operation>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let ready = ready(store, O::OP).await?;
        let Ready { by, target, .. } = &ready;
        let (_, mut records, _, _) = seen(store, target).await?;
        let version = version_of(&seen(store, target).await?);
        let new = record(store, by, target, O::OP).await?;
        let done = call(store, O::OP, &by.session, target, version, Some(&new), NOW).await?;
        done.map_err(|_| "the call failed".to_owned())?;
        let after = seen(store, target).await?;
        expect_state(&after, O::OP.state(), "after the call")?;
        if version_of(&after) != Some(new.seq()) {
            return Err("the version is not the record number".to_owned());
        }
        records.extend(O::OP.kinds().iter().map(|k| format!("{k:?}")));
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

fn other_ledger<S: PrincipalStateContract, O: Operation>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let ready = ready(store, O::OP).await?;
        let before = seen(store, &ready.target).await?;
        let new = record(store, &ready.by, &ready.target, O::OP).await?;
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
            O::OP,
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

fn unregistered<S: PrincipalStateContract, O: Operation>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let by = admin(store).await?;
        let target = member(store).await?;
        let invitation = match O::OP.revokes() {
            true => Some(unused_value(store, &target).await?),
            false => None,
        };
        prepare(store, &by, &target, O::OP, false).await?;
        let ready = Ready {
            by,
            target,
            invitation,
        };
        let before = seen(store, &ready.target).await?;
        let new = record(store, &ready.by, &ready.target, O::OP).await?;
        let result = call(
            store,
            O::OP,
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

fn missing_record<S: PrincipalStateContract, O: Operation>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let ready = ready(store, O::OP).await?;
        let before = seen(store, &ready.target).await?;
        let result = call(
            store,
            O::OP,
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

/// 台帳の ID を登録していない DB の記録の無い呼び出し。再開でない操作は拒否して何も変えず、再開は通して版は無いまま。
fn no_ledger<S: PrincipalStateContract, O: Operation>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let by = admin(store).await?;
        let target = member(store).await?;
        let invitation = match O::OP.revokes() {
            true => Some(unused_value(store, &target).await?),
            false => None,
        };
        prepare(store, &by, &target, O::OP, false).await?;
        let ready = Ready {
            by,
            target,
            invitation,
        };
        let Ready { by, target, .. } = &ready;
        let before = seen(store, target).await?;
        let result = call(store, O::OP, &by.session, target, None, None, NOW).await?;
        if O::OP != Op::Resume {
            let expected = is(Rejection::LedgerRecordRequired);
            return expect_unchanged(store, &ready, &before, result, expected).await;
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

fn wrong_state<S: PrincipalStateContract, O: Toggle>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        // 変更先の状態にいる対象へ、同じ操作をもう一度呼ぶ。
        let ready = ready(store, <O::Opposite as Operation>::OP).await?;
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
            version_of(&before),
            Some(&new),
            NOW,
        )
        .await?;
        let expected = is(Rejection::StateMismatch);
        expect_unchanged(store, &ready, &before, result, expected).await
    })
}

/// 保存先に無いセッションと、期限の切れたセッションを拒否する。
fn dead_session<S: PrincipalStateContract, O: Operation>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let ready = ready(store, O::OP).await?;
        let before = seen(store, &ready.target).await?;
        let unknown = SessionId::new(random_hex()).ok_or("session id")?;
        let unknown = AuthenticatedSession::new(unknown, ready.by.id.clone());
        for (session, at_ms) in [(&unknown, NOW), (&ready.by.session, EXPIRES)] {
            let actor = LedgerActor::Principal(ready.by.id.clone());
            let new = entry(O::OP.change(&ready.target), actor, at_ms)?;
            let seq = append(store, &new).await?;
            let head = retrying("ledger head", || store.ledger_head()).await?;
            let new = LedgerRecord::from_entry(LedgerReceipt::new(head.ledger(), seq), &new);
            let version = version_of(&before);
            let result = call(
                store,
                O::OP,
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

/// 停止中の管理者のセッションが残っていても、停止・再開・削除は通らない。
fn stopped_actor<S: PrincipalStateContract, O: Operation>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let ready = ready(store, O::OP).await?;
        let second = admin(store).await?;
        let new = record(store, &second, &ready.by.id, Op::Suspend).await?;
        let done = call(
            store,
            Op::Suspend,
            &second.session,
            &ready.by.id,
            None,
            Some(&new),
            NOW,
        )
        .await?;
        done.map_err(|_| "setup: suspending the actor failed".to_owned())?;
        let before = seen(store, &ready.target).await?;
        let new = record(store, &ready.by, &ready.target, O::OP).await?;
        let result = call(
            store,
            O::OP,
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

fn unknown_principal<S: PrincipalStateContract, O: Operation>(store: &S) -> CaseFuture<'_> {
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
        let new = record(store, &ready.by, &ready.target, O::OP).await?;
        let result = call(
            store,
            O::OP,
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

/// 削除は再適用で反映する。削除済みの本人はどの操作もできない（`LIFE-50`）。
fn deleted<S: PrincipalStateContract, O: Operation>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let ready = ready(store, O::OP).await?;
        // 削除の適用で招待は使えなくなるので、招待は見ない。
        let ready = Ready {
            invitation: None,
            ..ready
        };
        let after = retrying("read applied", || store.applied_ledger_seq()).await?;
        let deletion = LedgerChange::principal_deletion(ready.target.clone());
        let deletion = appended(store, &ready.by, deletion).await?;
        // 反映できたことは、下の状態の確認で見る。
        let _report = reapply(store, after, &[deletion], "setup: deletion").await?;
        let before = seen(store, &ready.target).await?;
        expect_state(&before, PrincipalState::Deleted, "setup: deletion")?;
        let new = record(store, &ready.by, &ready.target, O::OP).await?;
        let result = call(
            store,
            O::OP,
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
