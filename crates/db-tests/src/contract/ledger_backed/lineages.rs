//! 記録を添えた passkey の削除・復旧の完了の、refresh の系列と `jti` の失効（`AUDB-18`・`AUDB-68`・`ORST-16`。仮称）。
//!
//! - 系列の数 × 消費・期限切れ・失効済み × 発行先の組を機械的に作る。登録は 2 件で、系列の発行先は登録のクライアント。
//! - 期待は操作と持ち主だけから出す（`targeted`）。削除は `keep_session` 以外の本人のセッションの系列を失効させ、
//!   残すセッションの系列と登録に属する系列は変えない。失効済みの `keep_session` は残す対象にならない
//!   （`RevocationStore::revoke_credential_with_notice` の doc）。復旧の完了は本人のセッション（失効済みを含む）と
//!   登録の系列を全部失効させる（`RecoveryFlowStore::complete_recovery` の doc。LIFE-32）。
//! - 失効は置いた `jti` の全件の記録で見て、残った値の回転が拒否されることでも見る。失効した系列の消費済みの値は
//!   再利用と判定されることを最後に見る（`TokenStore::rotate_refresh` の doc）。未消費の行を消すかは契約に無いので問わない。
//! - 見ないもの（追跡 #8256）: 通知の件数、`keep_session` でない失効済みのセッションの系列の削除での扱い、
//!   確定の後に系列だけを別に失効させる形、回転と記録つきの削除・復旧の同時実行。
//! - 前提はケースの間にほかの書き手がいないこと。不合格の理由は固定の文言と件数だけで、値・ID を出さない（SECR-23）。
//!
//! 合格は上の ID の確定にならない（ACPT-7）。

use super::super::ledger_application::applied;
use super::super::ledger_application::mark::appended;
use super::super::recovery_flow::{
    POINTS, RecoveryFlowFixture, RecoveryFlowInterruptedComplete, RecoveryFlowReadBack,
};
use super::super::revocation::principal_injection::{
    CREDENTIAL_POINTS, PrincipalInterruptedRevoke,
};
use super::super::token::agent_reuse::AgentLineageSeed;
use super::super::token::session_validity::SessionOwnedRefreshSeed;
use super::super::token::{RefreshReuseEffects, RefreshReuseReadBack};
use super::effects::expect_interrupted;
use super::{Backed, REMOVE_AT, RETRIES, at_tail, complete_recorded, started};
use crate::contract::invitation::issue::random_hex;
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    AgentRegistrationId, AuthCodeClientId, ChangeKind, CredentialId, CredentialRevocation,
    LedgerChange, LedgerRecord, LedgerSeq, NewRefresh, PresentedRefresh, PrincipalId, Recorded,
    RefreshJti, RefreshLineageRevocation, RefreshRotation, RefreshRotationOutcome, SessionId,
    StoreError, TokenStore,
};
use fandhe_auth_secret::SecretString;

/// ケースごとの ID の先頭の印。
const CASE_REMOVAL: u8 = 0x5E;
const CASE_KEPT: u8 = 0x5F;
const CASE_RECOVERY: u8 = 0x65;
const CASE_REVOKED: u8 = 0x66;
const CASE_INTERRUPTED_REMOVAL: u8 = 0x6C;
const CASE_INTERRUPTED_RECOVERY: u8 = 0x6D;
/// 変わらないことを見る別の本人の印。
const CASE_BYSTANDER: u8 = 0x6E;
const CASE_REVOKED_REGISTRATION: u8 = 0x6F;
/// 失効済みの passkey のケースで残すセッションの番号（削除の後に足す 2 つ目）。
const KEPT_AFTER_REMOVAL: usize = 2;
/// 準備の時刻、操作の後の読み戻しと回転の時刻、期限内の期限、期限切れの期限（試験の値）。
const ROTATE_AT: i64 = 1_000;
const AFTER_AT: i64 = 10_000;
const LIVE_UNTIL: i64 = 50_000;
const EXPIRED_AT: i64 = 5;

/// 試験の準備専用（仮称・人の確認待ち）。契約の操作ではない。既定の実装は置かない（HOST-23）。
pub trait SessionRevocationMarkSeed: Send + Sync {
    /// 置いたセッションの失効の印だけを立て、系列・通知・記録は変えない。
    fn mark_session_revoked(
        &self,
        session: &SessionId,
        at_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// 試験の準備専用（仮称・人の確認待ち）。契約の操作ではない。既定の実装は置かない（HOST-23）。
pub trait AgentRevocationMarkSeed: Send + Sync {
    /// 置いた登録の失効の印だけを立て、系列・通知・記録は変えない。
    fn mark_agent_registration_revoked(
        &self,
        registration: &AgentRegistrationId,
        at_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// 系列のケース表が要る境界をまとめた名前。
trait Lineages:
    Backed
    + RecoveryFlowReadBack
    + RecoveryFlowInterruptedComplete
    + PrincipalInterruptedRevoke
    + TokenStore
    + SessionOwnedRefreshSeed
    + SessionRevocationMarkSeed
    + AgentLineageSeed
    + AgentRevocationMarkSeed
    + RefreshReuseReadBack
{
}
impl<S> Lineages for S where
    S: Backed
        + RecoveryFlowReadBack
        + RecoveryFlowInterruptedComplete
        + PrincipalInterruptedRevoke
        + TokenStore
        + SessionOwnedRefreshSeed
        + SessionRevocationMarkSeed
        + AgentLineageSeed
        + AgentRevocationMarkSeed
        + RefreshReuseReadBack
{
}

/// 記録を添えた削除・復旧の完了の、系列と `jti` の失効のケース表。
pub fn lineage_cases<
    S: super::TombstoneLedger
        + super::LedgerApplicationStore
        + super::RevocationStore
        + super::RecoveryFlowStore
        + super::RecoveryFlowSeed
        + RecoveryFlowReadBack
        + RecoveryFlowInterruptedComplete
        + PrincipalInterruptedRevoke
        + TokenStore
        + SessionOwnedRefreshSeed
        + SessionRevocationMarkSeed
        + AgentLineageSeed
        + AgentRevocationMarkSeed
        + RefreshReuseReadBack,
>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "AUDB-18/recorded-removal-revokes-lineages",
            run: removal::<S>,
        },
        Case {
            id: "AUDB-18/recorded-removal-keeps-kept-lineages",
            run: kept_removal::<S>,
        },
        Case {
            id: "AUDB-18/recorded-recovery-revokes-lineages",
            run: recovery::<S>,
        },
        Case {
            id: "AUDB-18/revoked-passkey-removal-revokes-lineages",
            run: revoked_passkey_removal::<S>,
        },
        Case {
            id: "AUDB-18/interrupted-recorded-removal-keeps-lineages",
            run: interrupted_removal::<S>,
        },
        Case {
            id: "AUDB-18/interrupted-recorded-recovery-keeps-lineages",
            run: interrupted_recovery::<S>,
        },
        Case {
            id: "AUDB-18/recorded-removal-revokes-revoked-keep-lineages",
            run: revoked_keep_removal::<S>,
        },
        Case {
            id: "AUDB-18/recorded-recovery-revokes-revoked-session-lineages",
            run: revoked_session_recovery::<S>,
        },
        Case {
            id: "AUDB-18/interrupted-recorded-kept-removal-keeps-lineages",
            run: interrupted_kept_removal::<S>,
        },
        Case {
            id: "AUDB-18/interrupted-recorded-revoked-passkey-removal-keeps-lineages",
            run: interrupted_again_removal::<S>,
        },
        Case {
            id: "AUDB-18/recorded-recovery-revokes-revoked-registration-lineages",
            run: revoked_registration_recovery::<S>,
        },
    ]
}

/// 系列の操作の前の履歴。
#[derive(Clone, Copy, PartialEq)]
enum History {
    Fresh,
    /// 1 回回転して、消費済みの `jti` を持つ。
    Rotated,
    Expired,
    /// 系列 1 本の失効の口で失効済み。
    Revoked,
}

const HISTORIES: [History; 4] = [
    History::Fresh,
    History::Rotated,
    History::Expired,
    History::Revoked,
];
/// 発行先のクライアントの番号（2 つ）。
const CLIENTS: [u8; 2] = [0, 1];

/// 系列 1 本の置き方。`session` は本人のセッションの番号。
#[derive(Clone, Copy)]
struct Spec {
    session: usize,
    history: History,
    client: u8,
}

/// セッションの系列の組み合わせ。0 本、履歴ごとの 1 本、3 本、履歴とクライアントの全部。
fn scenarios() -> Vec<Vec<Spec>> {
    let spec = |session, history, client| Spec {
        session,
        history,
        client,
    };
    let mut all = vec![Vec::new()];
    for (history, client) in HISTORIES.into_iter().zip(CLIENTS.into_iter().cycle()) {
        all.push(vec![spec(0, history, client)]);
    }
    all.push(
        HISTORIES
            .into_iter()
            .take(3)
            .enumerate()
            .map(|(at, history)| spec(at, history, CLIENTS[at % 2]))
            .collect(),
    );
    all.push(
        // セッションの番号は発行先とずらし、どちらのセッションにも両方の発行先を置く。
        HISTORIES
            .into_iter()
            .flat_map(|h| CLIENTS.map(|c| (h, c)))
            .enumerate()
            .map(|(at, (history, client))| spec((at + at / 2) % 2, history, client))
            .collect(),
    );
    all
}

/// 持ち主。
#[derive(Clone, Copy, PartialEq)]
enum Owner {
    Session(usize),
    Agent,
    Bystander,
}

/// 置いた系列。`jtis` は保存した全部、`consumed` は消費済みの値、`current` は最後の値。
struct Lineage {
    owner: Owner,
    history: History,
    client: AuthCodeClientId,
    jtis: Vec<RefreshJti>,
    consumed: Vec<SecretString>,
    current: SecretString,
}

/// 操作の種類。期待はこれと持ち主だけから出す。
#[derive(Clone, Copy)]
enum Op {
    /// 削除。`Some` は本人の番号のセッションを残す。
    Remove(Option<usize>),
    /// 削除で、別の本人のセッションを残す対象に渡す（無視される）。
    RemoveKeepingForeign,
    /// 削除で、保存先に無いセッションを残す対象に渡す。
    RemoveKeepingUnknown,
    /// 削除で、失効済みの本人のセッションを残す対象に渡す（残す対象にならない）。
    RemoveKeepingRevoked(usize),
    Recover,
}

/// 操作がその持ち主の系列を失効させるか。
fn targeted(op: Op, owner: Owner) -> bool {
    match (op, owner) {
        (_, Owner::Bystander) => false,
        (Op::Recover, _) => true,
        (_, Owner::Agent) => false,
        (Op::Remove(keep), Owner::Session(at)) => keep != Some(at),
        (
            Op::RemoveKeepingForeign | Op::RemoveKeepingUnknown | Op::RemoveKeepingRevoked(_),
            Owner::Session(_),
        ) => true,
    }
}

/// 本人 1 人と、置いた系列。
struct World {
    seeded: super::Seeded,
    principal: PrincipalId,
    sessions: Vec<SessionId>,
    lineages: Vec<Lineage>,
    foreign: SessionId,
    /// 本人の最初の登録。
    registration: AgentRegistrationId,
}

/// 本人・passkey 2 件・コード・通常のセッション 1 件を置き、そのセッションの ID を返す。
async fn seed_owner<S: Lineages>(
    store: &S,
    case: u8,
    sub: u8,
    base: Option<LedgerSeq>,
) -> Result<(RecoveryFlowFixture, [CredentialId; 2], SessionId), String> {
    let attempt = usize::try_from(base.map_or(0, LedgerSeq::get)).map_err(|_| "attempt")?;
    let flow = RecoveryFlowFixture::new(case, sub, attempt);
    let id = |n: u8| {
        let text = format!("audb18-{case}-{sub}-{attempt}-{n}-{}", random_hex());
        CredentialId::new(text.into_bytes()).ok_or("credential id")
    };
    let passkeys = [id(0)?, id(1)?];
    let mut plan = flow.plan().ok_or("plan")?;
    plan.credentials = passkeys.to_vec();
    let session = plan.other_session.clone();
    seed_plan(store, plan).await?;
    Ok((flow, passkeys, session))
}

async fn seed_plan<S: Lineages>(
    store: &S,
    plan: super::super::recovery_flow::RecoverySeedPlan,
) -> Result<(), String> {
    store
        .seed_recovery_flow(plan)
        .await
        .map_err(|_| "seed failed".to_owned())
}

/// 同じ本人の通常のセッションを 1 件足す。
async fn add_session<S: Lineages>(
    store: &S,
    flow: &RecoveryFlowFixture,
) -> Result<SessionId, String> {
    let mut plan = flow.plan().ok_or("plan")?;
    plan.credentials = Vec::new();
    plan.codes = Vec::new();
    let session = plan.other_session.clone();
    seed_plan(store, plan).await?;
    Ok(session)
}

fn client_id(n: u8) -> Result<AuthCodeClientId, String> {
    AuthCodeClientId::new(format!("audb18-client-{n}").into_bytes()).ok_or_else(|| "client".into())
}

fn jti() -> Result<RefreshJti, String> {
    RefreshJti::new(random_hex().into_bytes()).ok_or_else(|| "jti".to_owned())
}

fn value() -> SecretString {
    SecretString::new(format!("{}{}", random_hex(), random_hex()))
}

fn new_refresh(
    jti: &RefreshJti,
    secret: &SecretString,
    expires_at_ms: i64,
) -> Result<NewRefresh, String> {
    NewRefresh::new(jti.clone(), secret.clone(), expires_at_ms).ok_or_else(|| "new refresh".into())
}

/// 系列の発行先として `presented` を提示して回転する。`Retryable` は上限つきでやり直す。戻り値は結果と次の `jti`・値。
async fn rotate<S: Lineages>(
    store: &S,
    lineage: &Lineage,
    presented: &SecretString,
    at_ms: i64,
) -> Result<
    (
        Result<RefreshRotationOutcome, StoreError>,
        RefreshJti,
        SecretString,
    ),
    String,
> {
    let (next_jti, next) = (jti()?, value());
    let mut result = Err(StoreError::Retryable);
    for _ in 0..RETRIES {
        let presented = PresentedRefresh::new(presented.clone()).ok_or("presented")?;
        let refresh = new_refresh(&next_jti, &next, LIVE_UNTIL)?;
        let rotation = RefreshRotation::new(presented, lineage.client.clone(), refresh, at_ms)
            .ok_or("rotation")?;
        let rotation =
            Recorded::new(rotation, ChangeKind::Issuance).with_kind(ChangeKind::Revocation);
        result = store.rotate_refresh(rotation).await;
        if result != Err(StoreError::Retryable) {
            break;
        }
    }
    Ok((result, next_jti, next))
}

/// 系列を 1 本置き、履歴の状態にする。
async fn seed_lineage<S: Lineages>(
    store: &S,
    owner: Owner,
    session: Option<&SessionId>,
    agent: Option<&AgentRegistrationId>,
    history: History,
    client: u8,
) -> Result<Lineage, String> {
    let client = client_id(client)?;
    let (first, current) = (jti()?, value());
    let expires = if history == History::Expired {
        EXPIRED_AT
    } else {
        LIVE_UNTIL
    };
    let refresh = new_refresh(&first, &current, expires)?;
    match (session, agent) {
        (Some(id), _) => store.seed_session_refresh(id, &refresh, &client).await,
        (None, Some(id)) => store.seed_agent_lineage(id, &refresh, &client).await,
        (None, None) => return Err("lineage owner".to_owned()),
    }
    .map_err(|_| "lineage seed failed".to_owned())?;
    let mut lineage = Lineage {
        owner,
        history,
        client,
        jtis: vec![first],
        consumed: Vec::new(),
        current,
    };
    if history == History::Rotated {
        let (result, next_jti, next) = rotate(store, &lineage, &lineage.current, ROTATE_AT).await?;
        if result != Ok(RefreshRotationOutcome::Rotated) {
            return Err("precondition: the seeded lineage does not rotate".to_owned());
        }
        lineage.jtis.push(next_jti);
        let old = std::mem::replace(&mut lineage.current, next);
        lineage.consumed.push(old);
    }
    if history == History::Revoked {
        let mut result = Err(StoreError::Retryable);
        for _ in 0..RETRIES {
            let presented = PresentedRefresh::new(lineage.current.clone()).ok_or("presented")?;
            let revocation =
                RefreshLineageRevocation::new(presented, lineage.client.clone(), ROTATE_AT);
            let revocation = Recorded::new(revocation, ChangeKind::Revocation);
            result = store.revoke_refresh_lineage(revocation).await;
            if result != Err(StoreError::Retryable) {
                break;
            }
        }
        result.map_err(|_| "lineage revocation failed".to_owned())?;
    }
    Ok(lineage)
}

/// クライアントごとに登録を 1 件置き、そのクライアントを発行先とする `histories` の系列を置く。
async fn seed_agent_lineages<S: Lineages>(
    store: &S,
    principal: &PrincipalId,
    owner: Owner,
    histories: [&[History]; 2],
) -> Result<(Vec<Lineage>, Vec<AgentRegistrationId>), String> {
    let mut lineages = Vec::new();
    let mut registrations = Vec::new();
    for (histories, client) in histories.into_iter().zip(CLIENTS) {
        if histories.is_empty() {
            continue;
        }
        let registration = AgentRegistrationId::new(random_hex().into_bytes()).ok_or("agent id")?;
        store
            .seed_agent(&registration, principal, client_id(client)?.as_bytes())
            .await
            .map_err(|_| "agent seed failed".to_owned())?;
        for history in histories {
            let lineage = seed_lineage(store, owner, None, Some(&registration), *history, client);
            lineages.push(lineage.await?);
        }
        registrations.push(registration);
    }
    Ok((lineages, registrations))
}

/// 本人のセッションに `specs` の系列、登録 2 件の系列 3 本、別の本人のセッションと登録の系列を置く。
async fn world<S: Lineages>(
    store: &S,
    case: u8,
    sub: u8,
    base: Option<LedgerSeq>,
    specs: &[Spec],
) -> Result<World, String> {
    let (other, _, foreign) = seed_owner(store, CASE_BYSTANDER, case ^ sub, base).await?;
    let other = other.principal().ok_or("principal")?;
    let mut lineages = vec![
        seed_lineage(
            store,
            Owner::Bystander,
            Some(&foreign),
            None,
            History::Fresh,
            0,
        )
        .await?,
    ];
    let histories: [&[History]; 2] = [&[History::Fresh], &[]];
    let (seeded, _) = seed_agent_lineages(store, &other, Owner::Bystander, histories).await?;
    lineages.extend(seeded);

    let (flow, passkeys, first) = seed_owner(store, case, sub, base).await?;
    let principal = flow.principal().ok_or("principal")?;
    let mut sessions = vec![first];
    let needed = specs.iter().map(|s| s.session + 1).max().unwrap_or(1);
    while sessions.len() < needed {
        sessions.push(add_session(store, &flow).await?);
    }
    for spec in specs {
        let owner = Owner::Session(spec.session);
        let session = sessions.get(spec.session);
        let lineage = seed_lineage(store, owner, session, None, spec.history, spec.client);
        lineages.push(lineage.await?);
    }
    let histories: [&[History]; 2] = [&[History::Fresh, History::Rotated], &[History::Fresh]];
    let (seeded, registrations) =
        seed_agent_lineages(store, &principal, Owner::Agent, histories).await?;
    lineages.extend(seeded);
    let registration = registrations.into_iter().next().ok_or("registration")?;
    Ok(World {
        seeded: super::Seeded { flow, passkeys },
        principal,
        sessions,
        lineages,
        foreign,
        registration,
    })
}

async fn effects_of<S: Lineages>(
    store: &S,
    lineage: &Lineage,
) -> Result<RefreshReuseEffects, String> {
    for _ in 0..RETRIES {
        match store.count_refresh_effects(&lineage.jtis, AFTER_AT).await {
            Ok(seen) => return Ok(seen),
            Err(StoreError::Retryable) => crate::contract::yield_once().await,
            Err(_) => break,
        }
    }
    Err("lineage read back failed".to_owned())
}

/// 系列が操作の前の状態のときの件数。
fn before_effects(lineage: &Lineage) -> RefreshReuseEffects {
    let stored = lineage.jtis.len();
    let (active, revoked_records) = match lineage.history {
        History::Fresh | History::Rotated => (1, 0),
        History::Expired => (0, 0),
        History::Revoked => (0, stored),
    };
    RefreshReuseEffects {
        stored,
        active,
        revoked_records,
    }
}

/// 読み返しが操作の前の状態のままか。失効済みの履歴は、未消費の行を消してよいので行の数を比べない。
fn unchanged(lineage: &Lineage, seen: &RefreshReuseEffects) -> bool {
    let before = before_effects(lineage);
    if lineage.history == History::Revoked {
        seen.active == before.active && seen.revoked_records == before.revoked_records
    } else {
        *seen == before
    }
}

async fn observe_all<S: Lineages>(
    store: &S,
    world: &World,
) -> Result<Vec<RefreshReuseEffects>, String> {
    let mut seen = Vec::new();
    for lineage in &world.lineages {
        seen.push(effects_of(store, lineage).await?);
    }
    Ok(seen)
}

/// 系列が全部、操作の前の状態のまま。
async fn expect_before<S: Lineages>(store: &S, world: &World, ctx: &str) -> Result<(), String> {
    let seen = observe_all(store, world).await?;
    let changed = world
        .lineages
        .iter()
        .zip(&seen)
        .filter(|(lineage, seen)| !unchanged(lineage, seen))
        .count();
    if changed != 0 {
        return Err(format!("{ctx}: lineages changed {changed}"));
    }
    Ok(())
}

/// 操作の後の系列の状態を、件数と回転の両方で見る。回転は値を消費するので最後に呼ぶ。
async fn expect_after<S: Lineages>(
    store: &S,
    world: &World,
    op: Op,
    ctx: &str,
) -> Result<(), String> {
    let seen = observe_all(store, world).await?;
    let (mut live, mut unrecorded, mut changed) = (0, 0, 0);
    for (lineage, seen) in world.lineages.iter().zip(seen) {
        if targeted(op, lineage.owner) || lineage.history == History::Revoked {
            live += usize::from(seen.active != 0);
            // 未消費の行を消すかは契約に無いので、残った行の数でなく置いた `jti` の数から数える。
            unrecorded += lineage.jtis.len().saturating_sub(seen.revoked_records);
        } else {
            changed += usize::from(!unchanged(lineage, &seen));
        }
    }
    if live + unrecorded + changed != 0 {
        return Err(format!(
            "{ctx}: live {live}, jtis without a record {unrecorded}, untouched changed {changed}"
        ));
    }
    let (mut rotated, mut refused) = (0, 0);
    for lineage in &world.lineages {
        let revoked = targeted(op, lineage.owner) || lineage.history == History::Revoked;
        if lineage.history == History::Expired {
            continue;
        }
        let (result, _, _) = rotate(store, lineage, &lineage.current, AFTER_AT).await?;
        if revoked {
            rotated += usize::from(!matches!(result, Err(StoreError::Rejected(_))));
        } else {
            refused += usize::from(result != Ok(RefreshRotationOutcome::Rotated));
        }
    }
    if rotated + refused != 0 {
        return Err(format!(
            "{ctx}: revoked lineages not refused {rotated}, untouched lineages refused {refused}"
        ));
    }
    // 登録の系列の再利用は登録とほかの系列も失効させるので、確かめの最後に置く。
    let mut unnoticed = 0;
    for lineage in &world.lineages {
        if !(targeted(op, lineage.owner) || lineage.history == History::Revoked) {
            continue;
        }
        for consumed in &lineage.consumed {
            let (result, _, _) = rotate(store, lineage, consumed, AFTER_AT).await?;
            unnoticed += usize::from(result != Ok(RefreshRotationOutcome::ReuseDetected));
        }
    }
    if unnoticed != 0 {
        return Err(format!(
            "{ctx}: consumed values not detected as reuse {unnoticed}"
        ));
    }
    Ok(())
}

/// 1 件目の passkey の記録を追記する。
async fn removal_record<S: Lineages>(
    store: &S,
    world: &World,
    base: Option<LedgerSeq>,
) -> Result<LedgerRecord, String> {
    let [id, _] = world.seeded.passkeys.clone();
    let [record] = appended(store, base, [LedgerChange::credential_removal(id)]).await?;
    Ok(record)
}

fn removal_of(
    world: &World,
    keep: Option<SessionId>,
    record: &LedgerRecord,
) -> Result<Recorded<CredentialRevocation>, String> {
    let [id, _] = world.seeded.passkeys.clone();
    let change = CredentialRevocation::new(world.principal.clone(), id, keep, REMOVE_AT)
        .with_ledger_entry(record.clone())
        .ok_or("the record was not accepted")?;
    Ok(Recorded::new(change, ChangeKind::Revocation))
}

/// 記録つきの削除を呼ぶ。番号の扱いは、適用の番号の表が見る。
async fn remove<S: Lineages>(
    store: &S,
    world: &World,
    op: Op,
    base: Option<LedgerSeq>,
) -> Result<(), String> {
    let keep = match op {
        Op::Remove(keep) => keep.and_then(|at| world.sessions.get(at).cloned()),
        Op::RemoveKeepingForeign => Some(world.foreign.clone()),
        Op::RemoveKeepingUnknown => Some(SessionId::new(random_hex()).ok_or("unknown session")?),
        Op::RemoveKeepingRevoked(at) => world.sessions.get(at).cloned(),
        Op::Recover => return Err("not a removal".to_owned()),
    };
    let record = removal_record(store, world, base).await?;
    let mut result = Err(StoreError::Retryable);
    for _ in 0..RETRIES {
        let change = removal_of(world, keep.clone(), &record)?;
        result = store.revoke_credential_with_notice(change).await;
        if result != Err(StoreError::Retryable) {
            break;
        }
    }
    result.map_err(|_| "removal failed".to_owned())
}

fn recovery_changes(world: &World) -> [LedgerChange; 2] {
    world
        .seeded
        .passkeys
        .clone()
        .map(LedgerChange::recovery_credential_removal)
}

/// 全部の組み合わせで、`op` の削除の後の系列を見る。
async fn removals<S: Lineages>(store: &S, case: u8, ops: &[Op]) -> Result<(), String> {
    for (op_at, op) in (0_u8..).zip(ops) {
        for (at, specs) in (0_u8..).zip(scenarios()) {
            at_tail(store).await?;
            let base = applied(store).await?;
            let ctx = format!("operation {op_at}, combination {at}");
            let world = world(store, case, op_at * 16 + at, base, &specs).await?;
            expect_before(store, &world, &ctx).await?;
            remove(store, &world, *op, base).await?;
            expect_after(store, &world, *op, &ctx).await?;
        }
    }
    Ok(())
}

fn removal<S: Lineages>(store: &S) -> CaseFuture<'_> {
    Box::pin(removals(
        store,
        CASE_REMOVAL,
        &[
            Op::Remove(None),
            Op::RemoveKeepingForeign,
            Op::RemoveKeepingUnknown,
        ],
    ))
}

fn kept_removal<S: Lineages>(store: &S) -> CaseFuture<'_> {
    Box::pin(removals(store, CASE_KEPT, &[Op::Remove(Some(0))]))
}

/// 復旧を開始し、記録つきで完了する。開始では系列が変わらないことも見る。
async fn finish_recovery<S: Lineages>(
    store: &S,
    world: &World,
    base: Option<LedgerSeq>,
    ctx: &str,
) -> Result<(), String> {
    let session = started(store, &world.seeded).await?;
    expect_before(store, world, ctx).await?;
    let records = appended(store, base, recovery_changes(world)).await?;
    complete_recorded(store, &world.seeded, &session, &records)
        .await?
        .map_err(|_| "recovery finish failed".to_owned())
}

/// 全部の組み合わせで、記録つきの復旧の完了の後の系列を見る。
fn recovery<S: Lineages>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for (at, specs) in (0_u8..).zip(scenarios()) {
            at_tail(store).await?;
            let base = applied(store).await?;
            let ctx = format!("combination {at}");
            let world = world(store, CASE_RECOVERY, at, base, &specs).await?;
            finish_recovery(store, &world, base, &ctx).await?;
            expect_after(store, &world, Op::Recover, &ctx).await?;
        }
        Ok(())
    })
}

/// passkey を 1 回削除してから、新しいセッションを 2 つ足して `specs` の系列を置く。登録の系列は 1 回目で変わらない。
async fn removed_world<S: Lineages>(
    store: &S,
    case: u8,
    sub: u8,
    specs: &[Spec],
    ctx: &str,
) -> Result<World, String> {
    at_tail(store).await?;
    let base = applied(store).await?;
    let mut world = world(store, case, sub, base, &[]).await?;
    remove(store, &world, Op::Remove(None), base).await?;
    let first = world.sessions.len();
    for _ in 0..2 {
        let session = add_session(store, &world.seeded.flow).await?;
        world.sessions.push(session);
    }
    for spec in specs {
        let at = first + spec.session % 2;
        let session = world.sessions.get(at);
        let owner = Owner::Session(at);
        let lineage = seed_lineage(store, owner, session, None, spec.history, spec.client);
        world.lineages.push(lineage.await?);
    }
    expect_before(store, &world, ctx).await?;
    Ok(world)
}

/// 失効済みの passkey の記録つきの削除も、`keep_session` の有無によらず、後から置いた系列を失効させる。
fn revoked_passkey_removal<S: Lineages>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let ops = [Op::Remove(None), Op::Remove(Some(KEPT_AFTER_REMOVAL))];
        for (op_at, op) in (0_u8..).zip(ops) {
            for (at, specs) in (0_u8..).zip(scenarios()) {
                let ctx = format!("operation {op_at}, combination {at}");
                let sub = op_at * 16 + at;
                let world = removed_world(store, CASE_REVOKED, sub, &specs, &ctx).await?;
                let base = at_tail(store).await?;
                remove(store, &world, op, base).await?;
                expect_after(store, &world, op, &ctx).await?;
            }
        }
        Ok(())
    })
}

/// 本人の最初のセッションの失効の印だけを立てる。系列は操作の前の状態のまま。
async fn mark_first_session<S: Lineages>(
    store: &S,
    world: &World,
    ctx: &str,
) -> Result<(), String> {
    let first = world.sessions.first().ok_or("session")?;
    store
        .mark_session_revoked(first, ROTATE_AT)
        .await
        .map_err(|_| "session mark failed".to_owned())?;
    expect_before(store, world, ctx).await
}

/// 失効済みの `keep_session` は残す対象にならず、その系列も失効させる。
fn revoked_keep_removal<S: Lineages>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for (at, specs) in (0_u8..).zip(scenarios()) {
            at_tail(store).await?;
            let base = applied(store).await?;
            let ctx = format!("combination {at}");
            let world = world(store, CASE_KEPT, 64 + at, base, &specs).await?;
            mark_first_session(store, &world, &ctx).await?;
            let op = Op::RemoveKeepingRevoked(0);
            remove(store, &world, op, base).await?;
            expect_after(store, &world, op, &ctx).await?;
        }
        Ok(())
    })
}

/// 復旧の完了は、失効済みのセッションに残る系列も失効させる。
fn revoked_session_recovery<S: Lineages>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for (at, specs) in (0_u8..).zip(scenarios()) {
            at_tail(store).await?;
            let base = applied(store).await?;
            let ctx = format!("combination {at}");
            let world = world(store, CASE_RECOVERY, 64 + at, base, &specs).await?;
            mark_first_session(store, &world, &ctx).await?;
            finish_recovery(store, &world, base, &ctx).await?;
            expect_after(store, &world, Op::Recover, &ctx).await?;
        }
        Ok(())
    })
}

/// 復旧の完了は、失効済みの登録に残る系列も失効させる。
fn revoked_registration_recovery<S: Lineages>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for (at, specs) in (0_u8..).zip(scenarios()) {
            at_tail(store).await?;
            let base = applied(store).await?;
            let ctx = format!("combination {at}");
            let world = world(store, CASE_REVOKED_REGISTRATION, at, base, &specs).await?;
            store
                .mark_agent_registration_revoked(&world.registration, ROTATE_AT)
                .await
                .map_err(|_| "registration mark failed".to_owned())?;
            expect_before(store, &world, &ctx).await?;
            finish_recovery(store, &world, base, &ctx).await?;
            expect_after(store, &world, Op::Recover, &ctx).await?;
        }
        Ok(())
    })
}

/// 全部の系列を置いた形。
fn widest() -> Vec<Spec> {
    scenarios().pop().unwrap_or_default()
}

/// 削除の途中で止める形。
#[derive(Clone, Copy)]
enum Cut {
    Plain,
    /// 最初のセッションを `keep_session` にする。
    Keeping,
    /// 失効済みの passkey の削除。
    Again,
    /// 失効済みの passkey の削除に `keep_session` を付ける。
    AgainKeeping,
}

/// 削除の各注入点で止めると、系列も `jti` の記録も変わらない。ほかの状態は `effects` の表が見る。
async fn interrupted_removals<S: Lineages>(store: &S, cut: Cut) -> Result<(), String> {
    for (at, point) in (0_u8..).zip(CREDENTIAL_POINTS) {
        let label = format!("{point:?}");
        let sub = at + 16 * cut as u8;
        let (world, base) = if matches!(cut, Cut::Again | Cut::AgainKeeping) {
            let world =
                removed_world(store, CASE_INTERRUPTED_REMOVAL, sub, &widest(), &label).await?;
            (world, at_tail(store).await?)
        } else {
            at_tail(store).await?;
            let base = applied(store).await?;
            let world = world(store, CASE_INTERRUPTED_REMOVAL, sub, base, &widest()).await?;
            (world, base)
        };
        let keep = match cut {
            Cut::Keeping => world.sessions.first().cloned(),
            Cut::AgainKeeping => world.sessions.get(KEPT_AFTER_REMOVAL).cloned(),
            Cut::Plain | Cut::Again => None,
        };
        let record = removal_record(store, &world, base).await?;
        let change = removal_of(&world, keep, &record)?;
        let result = store.revoke_credential_interrupted(change, point).await;
        expect_interrupted(result, &label)?;
        expect_before(store, &world, &label).await?;
    }
    Ok(())
}

fn interrupted_removal<S: Lineages>(store: &S) -> CaseFuture<'_> {
    Box::pin(interrupted_removals(store, Cut::Plain))
}

fn interrupted_kept_removal<S: Lineages>(store: &S) -> CaseFuture<'_> {
    Box::pin(interrupted_removals(store, Cut::Keeping))
}

fn interrupted_again_removal<S: Lineages>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        interrupted_removals(store, Cut::Again).await?;
        interrupted_removals(store, Cut::AgainKeeping).await
    })
}

/// 復旧の完了の各注入点で止めると、系列も `jti` の記録も変わらない。ほかの状態は `effects` の表が見る。
fn interrupted_recovery<S: Lineages>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for (point, sub) in POINTS {
            let label = format!("{point:?}");
            at_tail(store).await?;
            let base = applied(store).await?;
            let world = world(store, CASE_INTERRUPTED_RECOVERY, sub, base, &widest()).await?;
            let session = started(store, &world.seeded).await?;
            let records = appended(store, base, recovery_changes(&world)).await?;
            let input = world
                .seeded
                .flow
                .input_with_records(&session, records.to_vec())
                .ok_or("finish input")?;
            let result = store.complete_recovery_interrupted(input, point).await;
            expect_interrupted(result, &label)?;
            expect_before(store, &world, &label).await?;
        }
        Ok(())
    })
}
