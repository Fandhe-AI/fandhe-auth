//! 台帳の記録を添えた通常の操作（passkey の削除・復旧の完了）と、台帳の 2 つの番号（`AUDB-68`・`AUDB-70`。仮称）。
//!
//! - 成功した操作は、適用済みの番号を続けて済んでいる所まで進め、確かめた番号は変えない。
//! - 手前に未適用の記録がある成功は、適用済みの番号を進めない（越えない）。
//! - 拒否された操作は、どちらの番号も変えず、後の確かめる操作で番号が進む記録も残さない。
//! - 欠番として済みにした番号の記録を添えた操作は `Err` になり、対象・復旧セッション・2 つの番号を変えない。
//! - 欠番の記録と同時に出す 2 件は、成功が高々一方であることを 2 通りの順で見る。
//! - 成功した操作の対象の passkey は失効する。有効な件数の読み返しと、対象への記録つきの削除をもう一度出して
//!   件数が変わらないことで見る（台帳の ID を登録した DB では、記録を添えない削除は拒否されるため）。
//!   拒否された操作の後は、有効な件数が準備した 2 件のままであることを見る。
//! - 記録を添えた削除のケースは、操作中のセッション（本人の有効な通常のもの）を残さない形と残す形の 2 通りで
//!   流す。操作中のセッションが無効な削除は拒否する（`SESS-38`。`D-2026-12-26-1` の (3)(l)）。
//! - 台帳の適用の表（`ledger_application::cases`）と境界を分け、資格情報の操作を持つ型だけが流す。
//! - 期待する適用済みの番号は、直前の番号から続く記録の所まで。欠番のある台帳では進まないことを期待する。
//!   そのため、番号を 2 つ以上飛ばして採る台帳では、番号を進めない実装を見つけられない。
//! - 表は運用担当の役で台帳の ID を登録する。台帳の ID の拒否のケースは [`lineages::lineage_cases`] にあり、
//!   未登録のケースは `factory` が ID を登録していない保存先を返すことが前提。
//! - ケースの間にほかの書き手が追記・適用をしないことが前提。不合格の理由は固定の文言だけ（SECR-23）。
//!
//! セッションの失効・途中の失敗・失効済みの passkey の削除は [`effects::effect_cases`]（境界が違うので分ける）。
//! refresh の系列と `jti` の失効は [`lineages::lineage_cases`]。
//!
//! 合格は AUDB-68・AUDB-70 の確定にならない（ACPT-7）。

use super::invitation::issue::random_hex;
use super::ledger_application::confirm::{confirm_tail, confirmed, expect_confirm};
use super::ledger_application::mark::{appended, drain};
use super::ledger_application::settle::{
    Attempt, Hidden, as_store, gaps_hiding, race, settle, settle_once,
};
use super::ledger_application::{applied, reapply};
use super::recovery_flow::{RecoveryFlowFixture, RecoveryFlowReadBack, RecoveryFlowSeed};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ActingSessionAfter, ActingSessionCondition, AuthenticatedSession, ChangeKind, CredentialId,
    CredentialRevocation, LedgerApplicationStore, LedgerApplyError, LedgerChange, LedgerRecord,
    LedgerSeq, LedgerSeqMatch, PrincipalId, Recorded, RecoveryFlowStore, Rejection,
    RevocationStore, SessionId, StoreError, TombstoneLedger,
};
use std::future::Future;

pub mod effects;
pub mod lineages;

/// `Retryable` をやり直す回数の上限（試験の値）。
const RETRIES: usize = 20;
/// 削除の時刻（固定。AUDB-16）。
const REMOVE_AT: i64 = 1_010;
/// 使えないセッションで削除する時刻。期限を過去の時刻から数えられる大きさの試験の値。
const UNUSABLE_AT: i64 = 10_000_000;
/// ケースごとの ID の先頭の印。
const CASE_REMOVAL_CONFIRMED: u8 = 0x3A;
const CASE_REMOVAL_APPLIED: u8 = 0x3B;
const CASE_REMOVAL_REFUSED: u8 = 0x3C;
const CASE_RECOVERY_CONFIRMED: u8 = 0x3D;
const CASE_RECOVERY_APPLIED: u8 = 0x3E;
const CASE_RECOVERY_REFUSED: u8 = 0x3F;
const CASE_REMOVAL_AHEAD: u8 = 0x57;
const CASE_RECOVERY_AHEAD: u8 = 0x58;
const CASE_REMOVAL_SETTLED: u8 = 0x59;
const CASE_RECOVERY_SETTLED: u8 = 0x5B;
const CASE_REMOVAL_RACED: u8 = 0x5C;
const CASE_RECOVERY_RACED: u8 = 0x5D;
const CASE_REMOVAL_ACTING: u8 = 0x5E;

/// 1 点だけが理由で使えないセッションの種類（名前は仮称）。ほかの条件は全て満たす。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum UnusableSession {
    /// `at_ms` が絶対期限ちょうど。無操作の期限の内で、`at_ms - 1` の削除は成立する。
    AbsoluteExpiry,
    /// `at_ms` が無操作の期限ちょうど。絶対期限の内で、`at_ms - 1` の削除は成立する。
    IdleExpiry,
    /// 復旧の passkey 登録のスコープ。失効も期限切れもしていない。
    RecoveryScope,
}

/// 準備専用（仮称）: 記録つきの削除に渡す、使えないセッションを 1 本置く。既定の実装は置かない（HOST-23）。
pub trait UnusableSessionSeed: Send + Sync {
    /// `who` の失効していないセッションを、`at_ms` の時点で `kind` だけが理由で使えない形に置き、ID を返す。
    /// 呼ぶたびに新しい予測できない ID で行を保存し、`who` に結び付ける。保存せずに ID だけを返さない。
    /// 期限の 2 種類は別の行にし、もう一方の期限を `at_ms` より後に置く。同じ時刻に置いた誤りは、表では見つからない。
    /// 知らない `kind` は `Err` にする。成否不明は `Err`（AUDB-28）。
    fn seed_unusable_session(
        &self,
        who: &PrincipalId,
        kind: UnusableSession,
        at_ms: i64,
    ) -> impl Future<Output = Result<SessionId, StoreError>> + Send;
}

/// 記録を添えた通常の操作のケース表が要る境界をまとめた名前。
trait Backed:
    TombstoneLedger
    + LedgerApplicationStore
    + RevocationStore
    + RecoveryFlowStore
    + RecoveryFlowSeed
    + RecoveryFlowReadBack
{
}
impl<S> Backed for S where
    S: TombstoneLedger
        + LedgerApplicationStore
        + RevocationStore
        + RecoveryFlowStore
        + RecoveryFlowSeed
        + RecoveryFlowReadBack
{
}

/// 記録を添えた通常の操作と台帳の 2 つの番号のケース表。
pub fn cases<
    S: TombstoneLedger
        + LedgerApplicationStore
        + RevocationStore
        + RecoveryFlowStore
        + RecoveryFlowSeed
        + RecoveryFlowReadBack
        + UnusableSessionSeed,
>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "AUDB-70/removal-keeps-confirmed",
            run: removal_keeps_confirmed::<S>,
        },
        Case {
            id: "AUDB-68/removal-advances-applied",
            run: removal_advances_applied::<S>,
        },
        Case {
            id: "AUDB-68/removal-stops-before-unapplied",
            run: removal_stops_before_unapplied::<S>,
        },
        Case {
            id: "AUDB-68/refused-removal-keeps-numbers",
            run: refused_removal::<S>,
        },
        Case {
            id: "AUDB-68/removal-refused-for-acting-session",
            run: removal_refused_for_acting::<S>,
        },
        Case {
            id: "AUDB-70/recovery-keeps-confirmed",
            run: recovery_keeps_confirmed::<S>,
        },
        Case {
            id: "AUDB-68/recovery-advances-applied",
            run: recovery_advances_applied::<S>,
        },
        Case {
            id: "AUDB-68/recovery-stops-before-unapplied",
            run: recovery_stops_before_unapplied::<S>,
        },
        Case {
            id: "AUDB-68/refused-recovery-keeps-numbers",
            run: refused_recovery::<S>,
        },
        Case {
            id: "AUDB-70/removal-refused-at-settled-gap",
            run: removal_at_settled_gap::<S>,
        },
        Case {
            id: "AUDB-70/recovery-refused-at-settled-gap",
            run: recovery_at_settled_gap::<S>,
        },
        Case {
            id: "AUDB-70/removal-races-settle",
            run: removal_races_settle::<S>,
        },
        Case {
            id: "AUDB-70/recovery-races-settle",
            run: recovery_races_settle::<S>,
        },
    ]
}

async fn ledger_last<S: Backed>(store: &S) -> Result<LedgerSeq, String> {
    store
        .ledger_head()
        .await
        .map_err(|_| "last seq: read failed".to_owned())?
        .last()
        .ok_or_else(|| "last seq: the ledger is empty".to_owned())
}

/// 2 つの番号（適用済み, 確かめた）。
async fn numbers<S: Backed>(store: &S) -> Result<(Option<LedgerSeq>, Option<LedgerSeq>), String> {
    Ok((applied(store).await?, confirmed(store).await?))
}

/// 印を 1 件足して末尾まで適用する。以後の記録は直後の番号から始まる（欠番のない台帳の場合）。
async fn at_tail<S: Backed>(store: &S) -> Result<Option<LedgerSeq>, String> {
    let after = drain(store).await?;
    appended(store, after, [LedgerChange::automatic_mark()]).await?;
    drain(store).await
}

/// 1 回分の本人の入れ物。`passkeys` は台帳の記録の対象になる 2 件。
struct Seeded {
    flow: RecoveryFlowFixture,
    passkeys: [CredentialId; 2],
    /// 保存先に置いた通常のセッション。[`RecoveryFlowFixture::plan`] は呼ぶたびに違う値を作るので持っておく。
    session: SessionId,
}

/// 本人・passkey 2 件・コードを入れた入れ物を作る。`sub` と直前の番号で ID を分ける。
/// 台帳に載る passkey の ID は NUL を含めない（通常でない ID を追記の前に拒む台帳を落とさない）。
async fn seeded<S: Backed>(
    store: &S,
    case: u8,
    sub: u8,
    base: Option<LedgerSeq>,
) -> Result<Seeded, String> {
    let attempt = usize::try_from(base.map_or(0, LedgerSeq::get)).map_err(|_| "attempt")?;
    let flow = RecoveryFlowFixture::new(case, sub, attempt);
    let id = |n: u8| {
        let text = format!("audb68-backed-{case}-{sub}-{attempt}-{n}");
        CredentialId::new(text.into_bytes()).ok_or("credential id")
    };
    let passkeys = [id(0)?, id(1)?];
    let mut plan = flow.plan().ok_or("plan")?;
    plan.credentials = passkeys.to_vec();
    let session = plan.other_session.clone();
    store
        .seed_recovery_flow(plan)
        .await
        .map_err(|_| "seed failed".to_owned())?;
    // 記録を添えた操作の前に、運用担当の役で台帳の ID を登録する（AUDB-68）。
    super::ledger_application::rows::prepare_ledger_id(store, store).await?;
    Ok(Seeded {
        flow,
        passkeys,
        session,
    })
}

/// 直前の番号 `base` から続く記録の所まで進んだ番号。
fn reached(base: Option<LedgerSeq>, records: &[LedgerRecord]) -> Option<LedgerSeq> {
    let mut number = base.map_or(0, LedgerSeq::get);
    for record in records {
        if record.seq().get() == number + 1 {
            number += 1;
        }
    }
    LedgerSeq::new(number)
}

/// 成功した削除の後の、操作中のセッションの扱いの 2 通り。
const AFTERS: [ActingSessionAfter; 2] = [ActingSessionAfter::Revoke, ActingSessionAfter::Keep];

/// 本人の有効な通常のセッションをもう 1 本置く（先の削除で失効しうるので、確かめの削除は別の値で出す）。
async fn another_session<S: Backed>(store: &S, owner: &Seeded) -> Result<SessionId, String> {
    let mut plan = owner.flow.plan().ok_or("plan")?;
    plan.credentials = Vec::new();
    plan.codes = Vec::new();
    let session = plan.other_session.clone();
    store
        .seed_recovery_flow(plan)
        .await
        .map_err(|_| "seeding another session failed".to_owned())?;
    Ok(session)
}

/// `owner` が、`target` の 1 件目の passkey を、その記録を添えて削除する。
async fn remove<S: Backed>(
    store: &S,
    owner: &Seeded,
    target: &Seeded,
    after: Option<LedgerSeq>,
    kept: ActingSessionAfter,
) -> Result<(Result<(), StoreError>, Vec<LedgerRecord>), String> {
    let [id, _] = target.passkeys.clone();
    let [record] = appended(store, after, [LedgerChange::credential_removal(id.clone())]).await?;
    let result = remove_recorded(store, owner, id, &record, kept).await?;
    Ok((result, vec![record]))
}

/// 追記済みの `record` を添えて、`owner` が自分のセッションで `id` の passkey を削除する。
async fn remove_recorded<S: Backed>(
    store: &S,
    owner: &Seeded,
    id: CredentialId,
    record: &LedgerRecord,
    kept: ActingSessionAfter,
) -> Result<Result<(), StoreError>, String> {
    revoke_recorded(store, owner, id, record, &owner.session, kept).await
}

/// 追記済みの `record` を添えて、`owner` の本人として操作中のセッション `acting` で `id` の passkey を削除する。
async fn revoke_recorded<S: Backed>(
    store: &S,
    owner: &Seeded,
    id: CredentialId,
    record: &LedgerRecord,
    acting: &SessionId,
    after: ActingSessionAfter,
) -> Result<Result<(), StoreError>, String> {
    revoke_recorded_at(store, owner, id, record, acting, after, REMOVE_AT).await
}

/// [`revoke_recorded`] の、削除の時刻を選ぶ形。
async fn revoke_recorded_at<S: Backed>(
    store: &S,
    owner: &Seeded,
    id: CredentialId,
    record: &LedgerRecord,
    acting: &SessionId,
    after: ActingSessionAfter,
    at_ms: i64,
) -> Result<Result<(), StoreError>, String> {
    let principal = owner.flow.principal().ok_or("principal")?;
    let mut result = Err(StoreError::Retryable);
    for _ in 0..RETRIES {
        let session = AuthenticatedSession::new(acting.clone(), principal.clone());
        let condition = ActingSessionCondition::new(session, at_ms);
        let change = CredentialRevocation::new(condition, id.clone(), after)
            .with_ledger_entry(record.clone())
            .ok_or("the record was not accepted")?;
        result = store
            .revoke_credential_with_notice(Recorded::new(change, ChangeKind::Revocation))
            .await;
        if result != Err(StoreError::Retryable) {
            break;
        }
    }
    Ok(result)
}

/// 対象を理由にした拒否。台帳の ID と、記録が要ることの拒否は数えない。
fn refused_for_target(result: &Result<(), StoreError>) -> bool {
    matches!(result, Err(StoreError::Rejected(r))
        if !matches!(r, Rejection::DifferentLedger | Rejection::UnregisteredLedger
            | Rejection::LedgerRecordRequired))
}

/// `target` の有効な passkey の件数。
async fn valid_passkeys<S: Backed>(store: &S, target: &Seeded) -> Result<usize, String> {
    let principal = target.flow.principal().ok_or("principal")?;
    store
        .observe_recovery(&principal)
        .await
        .map(|seen| seen.valid_credentials)
        .map_err(|_| "passkey count: read back failed".to_owned())
}

/// 有効な passkey が 1 件だけであることを、副作用なしで確かめる。どれが失効したかは [`expect_revoked`] が見る。
async fn expect_one_valid<S: Backed>(store: &S, target: &Seeded) -> Result<(), String> {
    if valid_passkeys(store, target).await? == 1 {
        Ok(())
    } else {
        Err("the passkey was not revoked by the operation".to_owned())
    }
}

/// `indexes` 件目の passkey が失効したことを確かめる。有効な件数が 1 件で、対象への記録つきの削除を
/// もう一度出しても変わらないこと（残っていた passkey を指せば件数が減る）。
/// 失効済みへの削除が成功することは、ここでは求めない（専用のケースが見る）。
///
/// 削除は台帳の追記・番号の適用・セッションと系列の失効を起こすので、それらの確かめの後に呼ぶ。
async fn expect_revoked<S: Backed>(
    store: &S,
    target: &Seeded,
    indexes: &[usize],
) -> Result<(), String> {
    let not_revoked = || "the passkey was not revoked by the operation".to_owned();
    expect_one_valid(store, target).await?;
    for &index in indexes {
        let id = target.passkeys.get(index).ok_or("passkey")?.clone();
        let after = Some(ledger_last(store).await?);
        let change = LedgerChange::credential_removal(id.clone());
        let [record] = appended(store, after, [change]).await?;
        let acting = another_session(store, target).await?;
        let revoke = ActingSessionAfter::Revoke;
        let result = revoke_recorded(store, target, id, &record, &acting, revoke).await?;
        let answered = result.is_ok() || refused_for_target(&result);
        if !answered || valid_passkeys(store, target).await? != 1 {
            return Err(not_revoked());
        }
    }
    Ok(())
}

/// `target` の 1 件目の passkey を、末尾に追記した記録を添えて削除し、成功することを確かめる。
async fn remove_one<S: Backed>(store: &S, target: &Seeded) -> Result<(), String> {
    let after = Some(ledger_last(store).await?);
    let revoke = ActingSessionAfter::Revoke;
    let (result, _) = remove(store, target, target, after, revoke).await?;
    result.map_err(|_| "removal failed".to_owned())
}

/// 拒否された操作の後で、準備した 2 件の passkey がどちらも残っていることを確かめる。
async fn expect_live<S: Backed>(store: &S, target: &Seeded) -> Result<(), String> {
    if valid_passkeys(store, target).await? == 2 {
        Ok(())
    } else {
        Err("a refused operation revoked the passkey".to_owned())
    }
}

/// 確かめた番号を適用済みの番号より小さくする。拒まれた操作が確かめた番号を動かせば見える状態にする。
async fn lag_confirmed<S: Backed>(store: &S) -> Result<(), String> {
    confirm_tail(store).await?;
    at_tail(store).await?;
    Ok(())
}

/// 無関係な passkey の削除の記録を 1 件追記し、適用せずに残す。戻り値はその番号。
async fn left_unapplied<S: Backed>(
    store: &S,
    case: u8,
    base: Option<LedgerSeq>,
) -> Result<Option<LedgerSeq>, String> {
    let number = base.map_or(0, LedgerSeq::get);
    let text = format!("audb68-backed-other-{case}-{number}");
    let id = CredentialId::new(text.into_bytes()).ok_or("credential id")?;
    let [record] = appended(store, base, [LedgerChange::credential_removal(id)]).await?;
    Ok(Some(record.seq()))
}

/// 手前の記録が未適用の間は番号が `base` のままで、残りを再適用すれば末尾まで届くことを確かめる。
async fn expect_stopped<S: Backed>(store: &S, base: Option<LedgerSeq>) -> Result<(), String> {
    // 確かめた番号の扱いは `keeps-confirmed` が見るので、操作の後の値を起点にする。
    let confirmed_after = confirmed(store).await?;
    if applied(store).await? != base {
        return Err("the applied seq moved past an unapplied record".to_owned());
    }
    let last = ledger_last(store).await?;
    let unmatched = LedgerSeqMatch::Unmatched {
        confirmed: confirmed_after,
    };
    expect_confirm(store, last, unmatched, "before the rest").await?;
    if drain(store).await? != Some(last) {
        return Err("reapplying the rest did not reach the last number".to_owned());
    }
    expect_confirm(store, last, LedgerSeqMatch::Matched, "after the rest").await
}

/// 拒否の後は、台帳の末尾の番号で確かめても一致せず、どちらの番号も変わらないことを確かめる。
async fn expect_untouched<S: Backed>(
    store: &S,
    before: (Option<LedgerSeq>, Option<LedgerSeq>),
) -> Result<(), String> {
    if numbers(store).await? != before {
        return Err("a refused operation moved a ledger number".to_owned());
    }
    let last = ledger_last(store).await?;
    let unmatched = LedgerSeqMatch::Unmatched {
        confirmed: before.1,
    };
    expect_confirm(store, last, unmatched, "after a refusal").await?;
    if numbers(store).await? != before {
        return Err("a refused operation left a number to be applied".to_owned());
    }
    Ok(())
}

/// 復旧を開始して復旧セッションを返す。
async fn started<S: Backed>(store: &S, fx: &Seeded) -> Result<SessionId, String> {
    let fx = &fx.flow;
    let session = fx.recovery_session().ok_or("session")?;
    let mut result = Err(StoreError::Retryable);
    for _ in 0..RETRIES {
        result = store
            .start_recovery(fx.start(&session).ok_or("start")?)
            .await;
        if result != Err(StoreError::Retryable) {
            break;
        }
    }
    result.map_err(|_| "recovery start failed".to_owned())?;
    Ok(session)
}

/// 旧い passkey の先頭 `take` 件の記録を添えて復旧を完了する。
async fn complete<S: Backed>(
    store: &S,
    fx: &Seeded,
    session: &SessionId,
    after: Option<LedgerSeq>,
    take: usize,
) -> Result<(Result<(), StoreError>, Vec<LedgerRecord>), String> {
    let changes = fx
        .passkeys
        .clone()
        .map(LedgerChange::recovery_credential_removal);
    let mut records = appended(store, after, changes).await?.to_vec();
    records.truncate(take);
    let result = complete_recorded(store, fx, session, &records).await?;
    Ok((result, records))
}

/// 追記済みの `records` を添えて復旧を完了する。
async fn complete_recorded<S: Backed>(
    store: &S,
    fx: &Seeded,
    session: &SessionId,
    records: &[LedgerRecord],
) -> Result<Result<(), StoreError>, String> {
    let mut result = Err(StoreError::Retryable);
    for _ in 0..RETRIES {
        let input = fx
            .flow
            .input_with_records(session, records.to_vec())
            .ok_or("finish input")?;
        result = store.complete_recovery(input).await;
        if result != Err(StoreError::Retryable) {
            break;
        }
    }
    Ok(result)
}

/// 削除を 1 回成功させ、(直前の番号, 添えた記録) を返す。
async fn removed<S: Backed>(
    store: &S,
    case: u8,
    sub: u8,
    kept: ActingSessionAfter,
) -> Result<(Option<LedgerSeq>, Vec<LedgerRecord>), String> {
    let base = applied(store).await?;
    let fx = seeded(store, case, sub, base).await?;
    let (result, records) = remove(store, &fx, &fx, base, kept).await?;
    result.map_err(|_| "removal failed".to_owned())?;
    Ok((base, records))
}

/// 復旧の完了を 1 回成功させ、(直前の番号, 添えた記録) を返す。
async fn recovered<S: Backed>(
    store: &S,
    case: u8,
    sub: u8,
) -> Result<(Option<LedgerSeq>, Vec<LedgerRecord>), String> {
    let base = applied(store).await?;
    let fx = seeded(store, case, sub, base).await?;
    let session = started(store, &fx).await?;
    let (result, records) = complete(store, &fx, &session, base, 2).await?;
    result.map_err(|_| "recovery finish failed".to_owned())?;
    Ok((base, records))
}

async fn expect_confirmed<S: Backed>(
    store: &S,
    want: Option<LedgerSeq>,
    ctx: &str,
) -> Result<(), String> {
    if confirmed(store).await? == want {
        Ok(())
    } else {
        Err(format!("{ctx}: the operation moved the confirmed seq"))
    }
}

async fn expect_reached<S: Backed>(
    store: &S,
    base: Option<LedgerSeq>,
    records: &[LedgerRecord],
) -> Result<(), String> {
    if applied(store).await? == reached(base, records) {
        Ok(())
    } else {
        Err("the applied seq is not at the last contiguous record".to_owned())
    }
}

/// AUDB-70: 削除の成功は確かめた番号を変えない。出発点は、表を流す前の値と、確かめた直後の値。
fn removal_keeps_confirmed<S: Backed>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for kept in AFTERS {
            at_tail(store).await?;
            let before = confirmed(store).await?;
            removed(store, CASE_REMOVAL_CONFIRMED, 0, kept).await?;
            expect_confirmed(store, before, "first start").await?;
            let previous = confirm_tail(store).await?;
            removed(store, CASE_REMOVAL_CONFIRMED, 1, kept).await?;
            expect_confirmed(store, Some(previous), "after a confirm").await?;
        }
        Ok(())
    })
}

/// AUDB-68: 削除の成功で、適用済みの番号が記録の番号まで進み、対象は失効している。
fn removal_advances_applied<S: Backed>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for kept in AFTERS {
            at_tail(store).await?;
            let base = applied(store).await?;
            let fx = seeded(store, CASE_REMOVAL_APPLIED, 0, base).await?;
            let (result, records) = remove(store, &fx, &fx, base, kept).await?;
            result.map_err(|_| "removal failed".to_owned())?;
            expect_reached(store, base, &records).await?;
            expect_revoked(store, &fx, &[0]).await?;
        }
        Ok(())
    })
}

/// AUDB-68: 手前に未適用の記録がある削除は成功し、適用済みの番号はそれを越えない。
fn removal_stops_before_unapplied<S: Backed>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for kept in AFTERS {
            at_tail(store).await?;
            let base = applied(store).await?;
            let fx = seeded(store, CASE_REMOVAL_AHEAD, 0, base).await?;
            let skipped = left_unapplied(store, CASE_REMOVAL_AHEAD, base).await?;
            let (result, _) = remove(store, &fx, &fx, skipped, kept).await?;
            result.map_err(|_| "removal failed".to_owned())?;
            // 残りの再適用が失効を埋める前に、操作そのものが失効させたことを見る。
            expect_one_valid(store, &fx).await?;
            expect_stopped(store, base).await?;
            expect_revoked(store, &fx, &[0]).await?;
        }
        Ok(())
    })
}

/// AUDB-68: 他人の passkey と、保存先に無い passkey の削除は拒否され、どちらの番号も変わらない。
/// 他人の passkey は、その持ち主の有効なセッションを操作中のセッションとして添えた形でも流す。
fn refused_removal<S: Backed>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        // `None` は対象の持ち主のセッションを添える形（他人の passkey の拒否だけで流す）。
        let shapes = AFTERS
            .into_iter()
            .flat_map(|kept| [(Some(kept), false), (Some(kept), true)])
            .chain([(None, false)]);
        for (kept, missing) in shapes {
            lag_confirmed(store).await?;
            let base = applied(store).await?;
            let owner = seeded(store, CASE_REMOVAL_REFUSED, 0, base).await?;
            let mut target = seeded(store, CASE_REMOVAL_REFUSED, 1, base).await?;
            if missing {
                // どの本人にも置かない ID（`seeded` が置くのは末尾が 0 と 1 の 2 件）。
                let number = base.map_or(0, LedgerSeq::get);
                let text = format!("audb68-backed-missing-{number}");
                target.passkeys[0] = CredentialId::new(text.into_bytes()).ok_or("credential id")?;
            }
            let before = numbers(store).await?;
            let result = match kept {
                Some(kept) => remove(store, &owner, &target, base, kept).await?.0,
                None => {
                    let [id, _] = target.passkeys.clone();
                    let change = LedgerChange::credential_removal(id.clone());
                    let [record] = appended(store, base, [change]).await?;
                    let keep = ActingSessionAfter::Keep;
                    revoke_recorded(store, &owner, id, &record, &target.session, keep).await?
                }
            };
            if !refused_for_target(&result) {
                let what = if missing {
                    "a missing"
                } else {
                    "another principal's"
                };
                return Err(format!("removing {what} passkey was not rejected"));
            }
            expect_untouched(store, before).await?;
            if !missing {
                expect_live(store, &target).await?;
            }
        }
        Ok(())
    })
}

/// 操作中のセッションが本人の有効なものでない形。
#[derive(Clone, Copy)]
enum BadActing {
    /// 保存先に無い値。
    Unstored,
    /// 別の本人の有効な通常のセッション。
    Foreign,
    /// 先の削除で失効した本人のセッション。
    Revoked,
    /// 1 点だけが理由で使えない本人のセッション。
    Unusable(UnusableSession),
}

/// `owner` の本人の、`kind` だけが理由で [`UNUSABLE_AT`] に使えないセッションを置く。
async fn unusable_session<S: Backed + UnusableSessionSeed>(
    store: &S,
    owner: &Seeded,
    kind: UnusableSession,
) -> Result<SessionId, String> {
    let principal = owner.flow.principal().ok_or("principal")?;
    let before = recovery_sessions(store, &principal).await?;
    let id = store
        .seed_unusable_session(&principal, kind, UNUSABLE_AT)
        .await
        .map_err(|_| "seeding an unusable session failed".to_owned())?;
    // 復旧のスコープは期限で確かめられないので、行が保存されたことを件数で見る。
    if kind == UnusableSession::RecoveryScope
        && recovery_sessions(store, &principal).await? != before + 1
    {
        return Err("seeding did not store a recovery-scope session".to_owned());
    }
    Ok(id)
}

async fn recovery_sessions<S: Backed>(store: &S, who: &PrincipalId) -> Result<usize, String> {
    let seen = store.observe_recovery(who).await;
    let seen = seen.map_err(|_| "state read back failed".to_owned())?;
    Ok(seen.active_recovery_sessions)
}

/// SESS-38・AUDB-68: 本人の passkey でも、操作中のセッションが無効な記録つきの削除は拒否し、番号も件数も
/// 変えない。拒否された記録は台帳に残り、再適用（操作中のセッションが無い経路）で passkey が失効する。
fn removal_refused_for_acting<S: Backed + UnusableSessionSeed>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let shapes = [
            BadActing::Unstored,
            BadActing::Foreign,
            BadActing::Revoked,
            BadActing::Unusable(UnusableSession::AbsoluteExpiry),
            BadActing::Unusable(UnusableSession::IdleExpiry),
            BadActing::Unusable(UnusableSession::RecoveryScope),
        ];
        for (sub, shape) in (0u8..).zip(shapes) {
            for after in AFTERS {
                lag_confirmed(store).await?;
                let mut base = applied(store).await?;
                let owner = seeded(store, CASE_REMOVAL_ACTING, sub, base).await?;
                let [first, second] = owner.passkeys.clone();
                let mut id = first;
                let mut valid = 2;
                let acting = match shape {
                    BadActing::Unstored => SessionId::new(random_hex()).ok_or("session")?,
                    BadActing::Foreign => {
                        // 枝の番号の最上位ビットを立てて別の本人にする。
                        let other = seeded(store, CASE_REMOVAL_ACTING, sub | 0x80, base).await?;
                        other.session
                    }
                    BadActing::Revoked => {
                        let revoke = ActingSessionAfter::Revoke;
                        let (done, _) = remove(store, &owner, &owner, base, revoke).await?;
                        done.map_err(|_| "first removal failed".to_owned())?;
                        // 番号の飛ぶ台帳では適用済みが末尾に届かないので、末尾まで進め直す。
                        base = at_tail(store).await?;
                        id = second;
                        valid = 1;
                        owner.session.clone()
                    }
                    BadActing::Unusable(kind) => unusable_session(store, &owner, kind).await?,
                };
                let at_ms = match shape {
                    BadActing::Unusable(_) => UNUSABLE_AT,
                    _ => REMOVE_AT,
                };
                if valid_passkeys(store, &owner).await? != valid {
                    return Err("the first removal did not revoke the passkey".to_owned());
                }
                let before = numbers(store).await?;
                let change = LedgerChange::credential_removal(id.clone());
                let [record] = appended(store, base, [change]).await?;
                let result =
                    revoke_recorded_at(store, &owner, id, &record, &acting, after, at_ms).await?;
                if result != Err(StoreError::Rejected(Rejection::AlreadyConsumed)) {
                    return Err("an invalid acting session was not refused".to_owned());
                }
                expect_untouched(store, before).await?;
                if valid_passkeys(store, &owner).await? != valid {
                    return Err("a refused operation revoked the passkey".to_owned());
                }
                let record = std::slice::from_ref(&record);
                let report = reapply(store, base, record, "refused removal").await?;
                if report.halted_at_skipped().is_some() {
                    return Err("the reapply of the refused removal halted".to_owned());
                }
                if valid_passkeys(store, &owner).await? != valid - 1 {
                    return Err("reapplying did not revoke the passkey".to_owned());
                }
                // 期限の 2 種類は、1 ミリ秒前なら成立することで、狙いの 1 点だけで拒まれたことを確かめる。
                if let BadActing::Unusable(
                    UnusableSession::AbsoluteExpiry | UnusableSession::IdleExpiry,
                ) = shape
                {
                    let [_, rest] = owner.passkeys.clone();
                    let after_ms = UNUSABLE_AT - 1;
                    let last = Some(ledger_last(store).await?);
                    let change = LedgerChange::credential_removal(rest.clone());
                    let [record] = appended(store, last, [change]).await?;
                    let done =
                        revoke_recorded_at(store, &owner, rest, &record, &acting, after, after_ms)
                            .await?;
                    done.map_err(|_| "the session was unusable before its deadline".to_owned())?;
                }
            }
        }
        Ok(())
    })
}

/// AUDB-70: 復旧の完了の成功は確かめた番号を変えない。出発点は削除のケースと同じ 2 つ。
fn recovery_keeps_confirmed<S: Backed>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        at_tail(store).await?;
        let before = confirmed(store).await?;
        recovered(store, CASE_RECOVERY_CONFIRMED, 0).await?;
        expect_confirmed(store, before, "first start").await?;
        let previous = confirm_tail(store).await?;
        recovered(store, CASE_RECOVERY_CONFIRMED, 1).await?;
        expect_confirmed(store, Some(previous), "after a confirm").await
    })
}

/// AUDB-68: 復旧の完了の成功で、適用済みの番号が記録の番号まで進み、旧い passkey は失効している。
fn recovery_advances_applied<S: Backed>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        at_tail(store).await?;
        let base = applied(store).await?;
        let fx = seeded(store, CASE_RECOVERY_APPLIED, 0, base).await?;
        let session = started(store, &fx).await?;
        let (result, records) = complete(store, &fx, &session, base, 2).await?;
        result.map_err(|_| "recovery finish failed".to_owned())?;
        expect_reached(store, base, &records).await?;
        expect_revoked(store, &fx, &[0, 1]).await
    })
}

/// AUDB-68: 手前に未適用の記録がある復旧の完了は成功し、適用済みの番号はそれを越えない。
fn recovery_stops_before_unapplied<S: Backed>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        at_tail(store).await?;
        let base = applied(store).await?;
        let fx = seeded(store, CASE_RECOVERY_AHEAD, 0, base).await?;
        let session = started(store, &fx).await?;
        let skipped = left_unapplied(store, CASE_RECOVERY_AHEAD, base).await?;
        let (result, _) = complete(store, &fx, &session, skipped, 2).await?;
        result.map_err(|_| "recovery finish failed".to_owned())?;
        expect_one_valid(store, &fx).await?;
        expect_stopped(store, base).await?;
        expect_revoked(store, &fx, &[0, 1]).await
    })
}

/// ORST-16: 記録の無い passkey が残る復旧の完了は拒否され、どちらの番号も変わらない。
fn refused_recovery<S: Backed>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        lag_confirmed(store).await?;
        let base = applied(store).await?;
        let fx = seeded(store, CASE_RECOVERY_REFUSED, 0, base).await?;
        let session = started(store, &fx).await?;
        let before = numbers(store).await?;
        let (result, _) = complete(store, &fx, &session, base, 1).await?;
        if result.is_ok() {
            return Err("recovery without a record for every passkey succeeded".to_owned());
        }
        expect_untouched(store, before).await?;
        expect_recovery_intact(store, &fx, &session).await
    })
}

/// `hidden` を欠番として済みにする。後ろに記録がある前提。
async fn settle_hidden<S: Backed>(
    store: &S,
    hidden: LedgerSeq,
    after: Option<LedgerSeq>,
) -> Result<(), String> {
    let view = Hidden {
        inner: store,
        hidden: vec![hidden],
    };
    settle(&view, store, after).await.map(|_| ())
}

/// `record` を添えた操作の `Err` の後に、番号が変わらず、後の確かめる操作で進む行も無いことを確かめる。
async fn expect_refused_as_gap<S: Backed>(
    store: &S,
    result: Result<(), StoreError>,
    before: (Option<LedgerSeq>, Option<LedgerSeq>),
) -> Result<(), String> {
    match result {
        Err(StoreError::Retryable) => return Err("settled number: retries exhausted".to_owned()),
        Err(_) => {}
        Ok(()) => return Err("an operation at a settled number succeeded".to_owned()),
    }
    expect_untouched(store, before).await
}

/// AUDB-70: 欠番として済みにした番号の記録を添えた削除は拒まれ、対象の passkey は残る。番号が欠番を
/// 越えた後と、手前に未適用の記録があって越えていない間の 2 通り。後の方では、同じ番号の記録を含む
/// 再適用も拒まれ、手前の記録の passkey も残ることを見る。
fn removal_at_settled_gap<S: Backed>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for (unapplied_before, kept) in [false, true]
            .into_iter()
            .flat_map(|u| AFTERS.map(|k| (u, k)))
        {
            lag_confirmed(store).await?;
            let base = applied(store).await?;
            let sub = u8::from(unapplied_before);
            let fx = seeded(store, CASE_REMOVAL_SETTLED, sub, base).await?;
            // 手前の記録の対象は別の本人にする。1 人の passkey を全部消すと、最後の 1 件を守る実装が落ちる。
            let other = seeded(store, CASE_REMOVAL_SETTLED, sub + 2, base).await?;
            let [id, _] = fx.passkeys.clone();
            let front = if unapplied_before {
                let [front_id, _] = other.passkeys.clone();
                let change = LedgerChange::credential_removal(front_id);
                let [front] = appended(store, base, [change]).await?;
                Some(front)
            } else {
                None
            };
            let change = LedgerChange::credential_removal(id.clone());
            let previous = front.as_ref().map(LedgerRecord::seq).or(base);
            let [record] = appended(store, previous, [change]).await?;
            // 後ろの記録は未適用のまま残し、拒否の後の確かめが一致しない状態にする。
            let mark = [LedgerChange::automatic_mark()];
            let [_] = appended(store, Some(record.seq()), mark).await?;
            settle_hidden(store, record.seq(), base).await?;
            let before = numbers(store).await?;
            let result = remove_recorded(store, &fx, id, &record, kept).await?;
            expect_refused_as_gap(store, result, before).await?;
            if let Some(front) = &front {
                let result = reapplied(store, base, vec![front.clone(), record]).await?;
                expect_refused_as_gap(store, result, before).await?;
                expect_live(store, &other).await?;
                // ほかの本人の削除を 1 件成功させ、下の確かめで `fx` に及ばないことも見る。
                remove_one(store, &other).await?;
            }
            expect_live(store, &fx).await?;
            // 次のケースの読み直しに欠番の番号を含めないよう、手前の記録を適用して番号を越えさせる。
            if let Some(front) = &front {
                expect_not_a_gap(store, base, std::slice::from_ref(front)).await?;
            }
        }
        Ok(())
    })
}

/// 再適用を 1 回出し、操作の結果だけを返す。
async fn reapplied<S: Backed>(
    store: &S,
    after: Option<LedgerSeq>,
    records: Vec<LedgerRecord>,
) -> Result<Result<(), StoreError>, String> {
    let id = super::ledger_application::rows::prepare_ledger_id(store, store).await?;
    let batch = super::ledger_application::rows::batch_of(id, after, &records)
        .await
        .ok_or("batch")?;
    let mut result = Err(LedgerApplyError::Store(StoreError::Retryable));
    for _ in 0..RETRIES {
        result = store.reapply_ledger_records(&batch).await.map(|_| ());
        if result != Err(LedgerApplyError::Store(StoreError::Retryable)) {
            break;
        }
    }
    // 台帳の ID の拒否は、欠番の拒否に数えない。
    match result {
        Ok(()) => Ok(Ok(())),
        Err(LedgerApplyError::Store(e)) => Ok(Err(e)),
        Err(_) => Err("reapply: refused for the ledger id".to_owned()),
    }
}

/// AUDB-70: 添える記録の 1 つが欠番として済みにした番号なら、復旧の完了は全体が拒まれる。
/// 旧い passkey は残り、復旧セッションは使える。欠番は後ろの記録と手前の記録の 2 通り。
fn recovery_at_settled_gap<S: Backed>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for hidden in [1, 0] {
            lag_confirmed(store).await?;
            let base = applied(store).await?;
            let sub = u8::from(hidden == 0);
            let fx = seeded(store, CASE_RECOVERY_SETTLED, sub, base).await?;
            let session = started(store, &fx).await?;
            let changes = fx
                .passkeys
                .clone()
                .map(LedgerChange::recovery_credential_removal);
            let records = appended(store, base, changes).await?;
            let [first, second] = &records;
            let mark = [LedgerChange::automatic_mark()];
            let [_] = appended(store, Some(second.seq()), mark).await?;
            let settled = records.get(hidden).ok_or("record")?;
            settle_hidden(store, settled.seq(), base).await?;
            let before = numbers(store).await?;
            let result = complete_recorded(store, &fx, &session, &records).await?;
            expect_refused_as_gap(store, result, before).await?;
            expect_recovery_intact(store, &fx, &session).await?;
            // 欠番にした番号を後の読み直しに含めないよう、手前の記録を適用して番号を越えさせる。
            if hidden == 1 {
                expect_not_a_gap(store, base, std::slice::from_ref(first)).await?;
            }
        }
        Ok(())
    })
}

/// 拒否された復旧の完了の後で、旧い passkey が残り、復旧セッションが使えることを確かめる。
///
/// 片方の記録だけの完了が拒否されれば、もう片方の passkey は残っている。記録つきの削除は
/// 復旧セッションも失効させるので、ここでは使わない。
async fn expect_recovery_intact<S: Backed>(
    store: &S,
    fx: &Seeded,
    session: &SessionId,
) -> Result<(), String> {
    let changes = fx
        .passkeys
        .clone()
        .map(LedgerChange::recovery_credential_removal);
    let probes = appended(store, Some(ledger_last(store).await?), changes).await?;
    for one in &probes {
        let one = std::slice::from_ref(one);
        let result = complete_recorded(store, fx, session, one).await?;
        if !refused_for_target(&result) {
            return Err("a refused recovery revoked an old passkey".to_owned());
        }
    }
    let after = Some(ledger_last(store).await?);
    let (result, _) = complete(store, fx, session, after, 2).await?;
    result.map_err(|_| "the recovery session was not usable after a refusal".to_owned())
}

/// 成功した側の操作の後に、番号が `want` で確かめた番号が変わらないことを確かめる。
async fn expect_numbers<S: Backed>(
    store: &S,
    want: Option<LedgerSeq>,
    confirmed_before: Option<LedgerSeq>,
) -> Result<(), String> {
    if numbers(store).await? == (want, confirmed_before) {
        Ok(())
    } else {
        Err("race: the ledger numbers are not the expected ones".to_owned())
    }
}

/// 成功した操作の番号は欠番として残らない（その番号を含む再適用が拒まれない）。
async fn expect_not_a_gap<S: Backed>(
    store: &S,
    base: Option<LedgerSeq>,
    records: &[LedgerRecord],
) -> Result<(), String> {
    let report = reapply(store, base, records, "race: after the operation").await?;
    match report.halted_at_skipped() {
        None => Ok(()),
        Some(_) => Err("race: reapplying after the operation halted".to_owned()),
    }
}

/// AUDB-70: 同じ番号の欠番の記録と、記録を添えた削除を同時に出すと、成功は高々一方。削除の成功は
/// passkey を失効させて番号を欠番として残さず、欠番の成功は passkey と確かめた番号を変えない。
/// 出す順は 2 通り。実際の DB では重なりが確率的で、合格は重なりの証明にならない。
fn removal_races_settle<S: Backed>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for (settle_first, kept) in [true, false]
            .into_iter()
            .flat_map(|s| AFTERS.map(|k| (s, k)))
        {
            lag_confirmed(store).await?;
            let (base, confirmed_before) = numbers(store).await?;
            let sub = u8::from(settle_first);
            let fx = seeded(store, CASE_REMOVAL_RACED, sub, base).await?;
            let [id, _] = fx.passkeys.clone();
            let change = LedgerChange::credential_removal(id.clone());
            let [record] = appended(store, base, [change]).await?;
            let mark = [LedgerChange::automatic_mark()];
            let [mark] = appended(store, Some(record.seq()), mark).await?;
            let gaps = gaps_hiding(store, base, &[record.seq()]).await?;
            let principal = fx.flow.principal().ok_or("principal")?;
            let session = AuthenticatedSession::new(fx.session.clone(), principal);
            let condition = ActingSessionCondition::new(session, REMOVE_AT);
            let change = CredentialRevocation::new(condition, id, kept)
                .with_ledger_entry(record.clone())
                .ok_or("the record was not accepted")?;
            let attempt = |settling| -> Attempt<'_, ()> {
                let (gaps, change) = (&gaps, change.clone());
                if settling {
                    Box::pin(async move { as_store(store.settle_ledger_gaps(gaps).await) })
                } else {
                    let change = Recorded::new(change, ChangeKind::Revocation);
                    Box::pin(store.revoke_credential_with_notice(change))
                }
            };
            let records = std::slice::from_ref(&record);
            match race(attempt, settle_first).await? {
                (Ok(()), Ok(())) => return Err("race: both succeeded".to_owned()),
                (_, Ok(())) => {
                    expect_numbers(store, reached(base, records), confirmed_before).await?;
                    // 再適用が失効を埋める前に、操作そのものが失効させたことを見る。
                    expect_one_valid(store, &fx).await?;
                    expect_not_a_gap(store, base, records).await?;
                    expect_revoked(store, &fx, &[0]).await?;
                }
                (settled, Err(_)) => {
                    if settled.is_err() {
                        settle_once(store, &gaps)
                            .await
                            .map_err(|_| "race: nothing succeeded".to_owned())?;
                    }
                    let want = LedgerSeq::new(mark.seq().get() - 1);
                    expect_numbers(store, want, confirmed_before).await?;
                    expect_live(store, &fx).await?;
                }
            }
        }
        Ok(())
    })
}

/// AUDB-70: 添える記録の 1 つの番号の欠番の記録と、記録を添えた復旧の完了を同時に出すと、成功は高々一方。
/// 完了の成功は旧い passkey を失効させて番号を欠番として残さず、欠番の成功は passkey・復旧セッション・
/// 確かめた番号を変えない。出す順と欠番の位置の組は 4 通り。実際の DB では重なりが確率的で、合格は重なりの証明にならない。
fn recovery_races_settle<S: Backed>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        // 出す順と欠番の位置（手前の記録・後ろの記録）の全ての組を流す。
        for (settle_first, hidden) in [(true, 0), (true, 1), (false, 0), (false, 1)] {
            lag_confirmed(store).await?;
            let (base, confirmed_before) = numbers(store).await?;
            let sub = u8::from(settle_first) * 2 + u8::from(hidden == 1);
            let fx = seeded(store, CASE_RECOVERY_RACED, sub, base).await?;
            let session = started(store, &fx).await?;
            let changes = fx
                .passkeys
                .clone()
                .map(LedgerChange::recovery_credential_removal);
            let records = appended(store, base, changes).await?;
            let [_, second] = &records;
            let mark = [LedgerChange::automatic_mark()];
            let [_] = appended(store, Some(second.seq()), mark).await?;
            let settled_record = records.get(hidden).ok_or("record")?;
            let other = records.get(1 - hidden).ok_or("record")?;
            let gaps = gaps_hiding(store, base, &[settled_record.seq()]).await?;
            if fx
                .flow
                .input_with_records(&session, records.to_vec())
                .is_none()
            {
                return Err("finish input".to_owned());
            }
            let attempt = |settling| -> Attempt<'_, ()> {
                let (gaps, fx, session) = (&gaps, &fx, &session);
                let records = records.to_vec();
                if settling {
                    Box::pin(async move { as_store(store.settle_ledger_gaps(gaps).await) })
                } else {
                    Box::pin(async move {
                        match fx.flow.input_with_records(session, records) {
                            Some(input) => store.complete_recovery(input).await,
                            None => Err(StoreError::Unknown),
                        }
                    })
                }
            };
            match race(attempt, settle_first).await? {
                (Ok(()), Ok(())) => return Err("race: both succeeded".to_owned()),
                (_, Ok(())) => {
                    expect_numbers(store, reached(base, &records), confirmed_before).await?;
                    // 再適用が失効を埋める前に、操作そのものが失効させたことを見る。
                    expect_one_valid(store, &fx).await?;
                    expect_not_a_gap(store, base, &records).await?;
                    expect_revoked(store, &fx, &[0, 1]).await?;
                }
                (settled, Err(_)) => {
                    if settled.is_err() {
                        settle_once(store, &gaps)
                            .await
                            .map_err(|_| "race: nothing succeeded".to_owned())?;
                    }
                    // もう一方の記録は未適用なので、番号はその直前まで（元からの欠番は欠番の記録が埋める）。
                    let want = LedgerSeq::new(other.seq().get() - 1);
                    expect_numbers(store, want, confirmed_before).await?;
                    expect_recovery_intact(store, &fx, &session).await?;
                    // もう一方の記録の番号の行が残っていれば、上の完了の成功で番号が越えて進む。
                    expect_numbers(store, want, confirmed_before).await?;
                    // 次の順の回に欠番の番号を残さないよう、手前の記録を適用して番号を越えさせる。
                    if hidden == 1 {
                        expect_not_a_gap(store, base, std::slice::from_ref(other)).await?;
                    }
                }
            }
        }
        Ok(())
    })
}
