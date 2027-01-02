//! 記録を添えた passkey の削除・復旧の完了の、セッションと refresh の系列・`jti` の失効（`AUDB-18`・`AUDB-68`・`ORST-16`。仮称）。
//!
//! - 系列の数 × 消費・期限切れ・回転してから失効済み × 発行先の組を機械的に作る。登録は 2 件で、系列の発行先は登録のクライアント。
//! - 期待は操作と持ち主だけから出す（`targeted`）。削除は残す操作中のセッション以外の本人のセッション（失効済みを
//!   含む。`D-2026-12-31-3` の (3)(t)）と系列を失効させ、残すセッションとその系列、登録に属する系列は変えない。
//!   操作中のセッションが無効な削除は拒否し、何も変えない（`D-2026-12-26-1` の (3)(l)）。
//!   復旧の完了は本人のセッション（失効済みを含む）と
//!   登録の系列を全部失効させる（`RecoveryFlowStore::complete_recovery` の doc。LIFE-32）。復旧で失効済みの
//!   持ち主を含むのは、推奨で進めた扱い（利用者の最後の確認の前で、spec の決定ではない）。
//! - 系列の通知は、新しく失効した系列ごとに 1 件増え、ほかの系列は増えないことを見る（同 (3)(s)）。
//! - 成功の後は本人の有効な passkey の数、失効したのが指定した passkey であること、適用済みの番号が記録まで進み確かめた番号が
//!   変わらないことを見る。削除は通知と変更の記録が増えたことも見る（件数は決めない）。復旧の完了は `effects` と同じ確かめを使う。
//!   失効させるものの無い削除のやり直しは、通知を足さないことを見る。
//! - 手前に未適用の記録がある成功は、残りを再適用する前に同じ確かめをする。欠番の番号で拒む削除は系列とセッションを変えない。
//! - 途中で止めた後は、`effects` と同じく本人の状態の全部と 2 つの番号が変わらないことを見る。
//! - セッションは読み返しの件数で見て、残った 1 件が残す操作中のセッションであることは系列の回転で見る。別の本人は変えない。
//! - 失効は置いた `jti` の全件の記録で見て、残った値の回転が拒否されることでも見る。失効した系列の消費済みの値は
//!   再利用と判定されることを最後に見る（`TokenStore::rotate_refresh` の doc）。未消費の行を消すかは契約に無いので問わない。
//! - 記録つきの削除で残す操作中のセッションの作成時刻と絶対期限は変わらないことを見る（`SESS-34`）。
//! - 記録を示さない復旧の完了（未登録の DB）でも、系列・消費済みの値・通知を同じように見る。
//! - 見ないもの: 通知の宛先と中身。確定の後に系列だけを別の書き込みで失効させる形のうち、注入の口がその書き込みに
//!   届かない作り（組込み先がコードで確かめる。`RevocationStore` の doc）。回転と記録つきの削除・復旧の同時実行（追跡 #1563）。
//!   系列の失効と `jti` の記録の時刻の値と二重（追跡 #8304）。ほかの失効操作の後の消費済みの値の再利用の判定は
//!   `contract/token/` の `revoked_reuse.rs` と `exchange_lineage.rs` の表が見る。
//! - 記録を添えない削除・復旧の完了は、登録した DB で拒まれ何も変えないこと、未登録の DB で成功すること、ID を読めなければ
//!   拒否でない失敗になることを見る（`D-2026-12-31-2` の (3)(a)）。見ないもの: 確かめを書き込みと別のトランザクションで行う形、
//!   登録済みの ID を覚える形（読めないケースで落ちることはあるが、狙って見てはいない）、呼び出しと同時の ID の登録。
//! - 前提はケースの間にほかの書き手がいないこと。不合格の理由は固定の文言と件数だけで、値・ID を出さない（SECR-23）。
//!
//! 合格は上の ID の確定にならない（ACPT-7）。

use super::super::ledger_application::applied;
use super::super::ledger_application::mark::appended;
use super::super::ledger_application::rows::prepare_ledger_id;
use super::super::recovery_flow::RecoveryObservation;
use super::super::recovery_flow::{
    CompleteInjection, POINTS, RecoveryFlowFixture, RecoveryFlowInterruptedComplete,
    RecoveryFlowReadBack,
};
use super::super::revocation::credential_delete::CredentialDeleteSessionTimesReadBack;
use super::super::revocation::principal_injection::{
    CREDENTIAL_POINTS, PrincipalInterruptedRevoke, PrincipalRevokeInjection,
};
use super::super::token::agent_reuse::AgentLineageSeed;
use super::super::token::session_validity::SessionOwnedRefreshSeed;
use super::super::token::{RefreshReuseEffects, RefreshReuseReadBack};
use super::effects::{
    expect_interrupted, expect_recovered_counts, expect_unchanged, expect_untouched,
};
use super::expect_untouched as expect_no_number_left;
use super::{
    Backed, REMOVE_AT, RETRIES, UNUSABLE_AT, UnusableSession, UnusableSessionSeed, at_tail,
    complete_recorded, expect_confirmed, expect_reached, expect_refused_as_gap, expect_revoked,
    lag_confirmed, left_unapplied, numbers, revoke_recorded, settle_hidden, started,
    unusable_session,
};
use crate::contract::invitation::issue::random_hex;
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ActingSessionAfter, ActingSessionCondition, AgentRegistrationId, AuthCodeClientId,
    AuthenticatedSession, ChangeKind, CredentialId, CredentialRevocation, LedgerChange, LedgerId,
    LedgerRecord, LedgerSeq, NewRefresh, PresentedRefresh, PrincipalId, Recorded, RefreshJti,
    RefreshLineageRevocation, RefreshRotation, RefreshRotationOutcome, Rejection, SessionId,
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
const CASE_REMOVAL_OTHER_LEDGER: u8 = 0x67;
const CASE_REMOVAL_UNREGISTERED: u8 = 0x68;
const CASE_RECOVERY_OTHER_LEDGER: u8 = 0x69;
const CASE_RECOVERY_UNREGISTERED: u8 = 0x6A;
/// 失効済みの passkey のケースで残すセッションの番号（削除の後に足す 2 つのうちの 2 つ目）。
const KEPT_AFTER_REMOVAL: usize = 3;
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

/// 試験の準備専用（仮称。名前は最初の版の公開の前に人が確定する。#8304）。契約の操作ではない。
/// 既定の実装は置かない（HOST-23）。
///
/// どちらも登録した ID・2 つの番号・本人の状態を書き換えない。読めない間の操作の書き込みは、戻した後も残る。
/// 本番の DB に向けて実装・実行しない。ID の読み取りだけを失敗させ、保存先の全体を失敗させない（全体が失敗すると、
/// 通す実装も合格する）。この準備では、行が 0 件のときに未登録とみなして通す実装を見つけられない。
/// その形は、実装の側の試験かコードで確かめる。
pub trait LedgerIdUnreadableSeed: Send + Sync {
    /// 記録を示さない削除・復旧の完了が、登録した台帳の ID を読めない状態にする。
    fn make_ledger_id_unreadable(&self) -> impl Future<Output = Result<(), StoreError>> + Send;
    /// 読める状態へ戻す。
    fn restore_ledger_id(&self) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// 試験の読み返し専用（仮称。#8304）。契約の操作ではない。既定の実装は置かない（HOST-23）。
pub trait RefreshLineageNoticeReadBack: Send + Sync {
    /// 渡した `jti` の系列を宛先とする通知の数。
    /// - 同じ系列への二重の通知も数え、送信済みも含める。
    /// - 未消費の行を消す保存先でも、消した後に同じ系列を数えられる形で実装する。
    /// - 失効の印や `jti` の記録から数を作らず、保存した通知の記録そのものを数える（通知を書かない保存先を見つけるため）。
    fn count_lineage_notices(
        &self,
        jtis: &[RefreshJti],
    ) -> impl Future<Output = Result<usize, StoreError>> + Send;
}

/// 系列のケース表が要る境界をまとめた名前。
trait Lineages:
    Backed
    + CredentialDeleteSessionTimesReadBack
    + RecoveryFlowReadBack
    + RecoveryFlowInterruptedComplete
    + PrincipalInterruptedRevoke
    + TokenStore
    + SessionOwnedRefreshSeed
    + SessionRevocationMarkSeed
    + AgentLineageSeed
    + AgentRevocationMarkSeed
    + RefreshReuseReadBack
    + LedgerIdUnreadableSeed
    + RefreshLineageNoticeReadBack
    + UnusableSessionSeed
{
}
impl<S> Lineages for S where
    S: Backed
        + CredentialDeleteSessionTimesReadBack
        + RecoveryFlowReadBack
        + RecoveryFlowInterruptedComplete
        + PrincipalInterruptedRevoke
        + TokenStore
        + SessionOwnedRefreshSeed
        + SessionRevocationMarkSeed
        + AgentLineageSeed
        + AgentRevocationMarkSeed
        + RefreshReuseReadBack
        + LedgerIdUnreadableSeed
        + RefreshLineageNoticeReadBack
        + UnusableSessionSeed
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
        + RefreshReuseReadBack
        + LedgerIdUnreadableSeed
        + RefreshLineageNoticeReadBack
        + UnusableSessionSeed
        + CredentialDeleteSessionTimesReadBack,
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
            id: "AUDB-18/recorded-removal-refused-for-acting-session-keeps-lineages",
            run: refused_acting_removal::<S>,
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
            id: "AUDB-18/recorded-removal-revokes-revoked-session-lineages",
            run: revoked_session_removal::<S>,
        },
        Case {
            id: "AUDB-68/removal-refused-for-other-ledger",
            run: removal_for_other_ledger::<S>,
        },
        Case {
            id: "AUDB-68/removal-refused-while-unregistered",
            run: removal_while_unregistered::<S>,
        },
        Case {
            id: "AUDB-68/recovery-refused-for-other-ledger",
            run: recovery_for_other_ledger::<S>,
        },
        Case {
            id: "AUDB-68/recovery-refused-while-unregistered",
            run: recovery_while_unregistered::<S>,
        },
        Case {
            id: "AUDB-18/recorded-recovery-revokes-revoked-registration-lineages",
            run: revoked_registration_recovery::<S>,
        },
        Case {
            id: "AUDB-68/removal-refused-without-record",
            run: removal_without_record::<S>,
        },
        Case {
            id: "AUDB-68/recovery-refused-without-record",
            run: recovery_without_record::<S>,
        },
        Case {
            id: "AUDB-68/recovery-without-record-needs-zero-stated",
            run: recovery_needs_zero_stated::<S>,
        },
        Case {
            id: "AUDB-68/recovery-stating-zero-refused-with-old-passkeys",
            run: recovery_stating_zero_with_passkeys::<S>,
        },
        Case {
            id: "AUDB-68/removal-without-record-while-unregistered",
            run: removal_without_record_unregistered::<S>,
        },
        Case {
            id: "AUDB-68/recovery-without-record-while-unregistered",
            run: recovery_without_record_unregistered::<S>,
        },
        Case {
            id: "AUDB-68/refused-without-record-when-ledger-id-unreadable",
            run: without_record_unreadable::<S>,
        },
        Case {
            id: "SESS-34/recorded-removal-keeps-acting-session-times",
            run: kept_session_times::<S>,
        },
        Case {
            id: "AUDB-18/recovery-without-record-revokes-lineages",
            run: recovery_without_record_lineages::<S>,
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
    /// 1 回回転して消費済みの `jti` を持ち、系列 1 本の失効の口で失効済み。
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
    /// 削除。`Some` は本人の番号のセッションを操作中として残し、`None` は末尾のセッションを操作中として残さない。
    Remove(Option<usize>),
    Recover,
}

/// 操作がその持ち主の系列を失効させるか。
fn targeted(op: Op, owner: Owner) -> bool {
    match (op, owner) {
        (_, Owner::Bystander) => false,
        (Op::Recover, _) => true,
        (_, Owner::Agent) => false,
        (Op::Remove(keep), Owner::Session(at)) => keep != Some(at),
    }
}

/// 本人 1 人と、置いた系列。
struct World {
    seeded: super::Seeded,
    principal: PrincipalId,
    sessions: Vec<SessionId>,
    lineages: Vec<Lineage>,
    foreign: SessionId,
    /// 別の本人の passkey。
    foreign_passkey: CredentialId,
    /// 変わらないことを見る別の本人と、置いた直後の状態。
    bystander: (PrincipalId, RecoveryObservation),
    /// 1 件目の passkey を削除済みか。
    removed: bool,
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
    if matches!(history, History::Rotated | History::Revoked) {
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

/// 台帳の ID を登録してから [`unregistered_world`] を置く（記録を添えた操作の前の、運用担当の役。AUDB-68）。
async fn world<S: Lineages>(
    store: &S,
    case: u8,
    sub: u8,
    base: Option<LedgerSeq>,
    specs: &[Spec],
) -> Result<World, String> {
    prepare_ledger_id(store, store).await?;
    unregistered_world(store, case, sub, base, specs).await
}

/// 本人のセッションに `specs` の系列、登録 2 件の系列 3 本、別の本人のセッションと登録の系列を置く。
/// 台帳の ID は登録しない。
async fn unregistered_world<S: Lineages>(
    store: &S,
    case: u8,
    sub: u8,
    base: Option<LedgerSeq>,
    specs: &[Spec],
) -> Result<World, String> {
    let (other, other_passkeys, foreign) =
        seed_owner(store, CASE_BYSTANDER, case ^ sub, base).await?;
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
    let mut sessions = vec![first.clone()];
    // 系列が無くても 2 件以上置く。残すセッションのほかが失効することを、件数で見るため。
    let needed = specs
        .iter()
        .map(|s| s.session + 1)
        .max()
        .unwrap_or(1)
        .max(2);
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
    let other_state = observe_state(store, &other).await?;
    Ok(World {
        seeded: super::Seeded {
            flow,
            passkeys,
            session: first.clone(),
        },
        principal,
        sessions,
        lineages,
        foreign,
        foreign_passkey: other_passkeys[0].clone(),
        bystander: (other, other_state),
        removed: false,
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

/// 系列ごとの通知の数（`world.lineages` の順）。
async fn lineage_notices<S: Lineages>(store: &S, world: &World) -> Result<Vec<usize>, String> {
    let mut counts = Vec::new();
    'lineages: for lineage in &world.lineages {
        for _ in 0..RETRIES {
            match store.count_lineage_notices(&lineage.jtis).await {
                Ok(count) => {
                    counts.push(count);
                    continue 'lineages;
                }
                Err(StoreError::Retryable) => crate::contract::yield_once().await,
                Err(_) => break,
            }
        }
        return Err("lineage notice read back failed".to_owned());
    }
    Ok(counts)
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

/// 本人の状態の件数。
async fn observe_state<S: Lineages>(
    store: &S,
    principal: &PrincipalId,
) -> Result<RecoveryObservation, String> {
    store
        .observe_recovery(principal)
        .await
        .map_err(|_| "state read back failed".to_owned())
}

/// 本人の有効な（通常, 復旧）セッションの件数。
async fn live_sessions<S: Lineages>(
    store: &S,
    principal: &PrincipalId,
) -> Result<(usize, usize), String> {
    let seen = observe_state(store, principal).await?;
    Ok((seen.active_other_sessions, seen.active_recovery_sessions))
}

/// 本人の件数が `own`、別の本人は置いた通常の 1 件のまま。
async fn expect_sessions<S: Lineages>(
    store: &S,
    world: &World,
    own: (usize, usize),
    ctx: &str,
) -> Result<(), String> {
    let (normal, recovery) = live_sessions(store, &world.principal).await?;
    if (normal, recovery) != own {
        return Err(format!(
            "{ctx}: live sessions {normal}, recovery sessions {recovery}"
        ));
    }
    if live_sessions(store, &world.bystander.0).await? != (1, 0) {
        return Err(format!("{ctx}: another principal's sessions changed"));
    }
    Ok(())
}

/// 復旧セッションも開き、通常の `live` 件と復旧の 1 件が有効で、系列が変わらないことを確かめる。
/// 有効なセッションが無いままの合格を作らない（AUDB-6）。
async fn open_recovery<S: Lineages>(
    store: &S,
    world: &World,
    live: usize,
    ctx: &str,
) -> Result<SessionId, String> {
    let session = started(store, &world.seeded).await?;
    expect_sessions(store, world, (live, 1), ctx).await?;
    expect_before(store, world, ctx).await?;
    Ok(session)
}

/// 成功する操作の直前の状態と、添えた記録。
struct LineagePreState {
    state: RecoveryObservation,
    /// （適用済み, 確かめた）の番号。
    numbers: (Option<LedgerSeq>, Option<LedgerSeq>),
    records: Vec<LedgerRecord>,
    /// 系列ごとの通知の数。
    lineage_notices: Vec<usize>,
}

async fn pre_state<S: Lineages>(
    store: &S,
    world: &World,
    records: Vec<LedgerRecord>,
) -> Result<LineagePreState, String> {
    Ok(LineagePreState {
        state: observe_state(store, &world.principal).await?,
        numbers: numbers(store).await?,
        records,
        lineage_notices: lineage_notices(store, world).await?,
    })
}

/// 操作の後の本人の passkey・通知・変更の記録・2 つの番号と、別の本人。
async fn expect_state<S: Lineages>(
    store: &S,
    world: &World,
    op: Op,
    done: &LineagePreState,
    ctx: &str,
) -> Result<(), String> {
    let at = |why: String| format!("{ctx}: {why}");
    if matches!(op, Op::Recover) {
        let seen = observe_state(store, &world.principal).await?;
        expect_recovered_counts(&seen, &done.state).map_err(at)?;
    } else {
        let seen = observe_state(store, &world.principal).await?;
        let gone = usize::from(!world.removed);
        if seen.valid_credentials + gone != done.state.valid_credentials {
            return Err(at(format!("valid passkeys {}", seen.valid_credentials)));
        }
        // 失効済みへの削除も、復旧セッションなどを新しく失効させるので、どの削除でも増える。
        let noticed = seen.notices > done.state.notices;
        let recorded = seen.records > done.state.records;
        if !(noticed && recorded) {
            return Err(at(format!(
                "notice added {noticed}, record added {recorded}"
            )));
        }
    }
    expect_reached(store, done.numbers.0, &done.records)
        .await
        .map_err(at)?;
    expect_confirmed(store, done.numbers.1, ctx).await?;
    expect_untouched(store, &world.bystander).await.map_err(at)
}

/// 失効したのが指定した passkey（復旧は旧い passkey の全部）であること。記録つきの削除がセッションと系列を
/// 失効させるので、ほかの確かめの後に呼ぶ。
async fn expect_targets_revoked<S: Lineages>(
    store: &S,
    world: &World,
    op: Op,
    ctx: &str,
) -> Result<(), String> {
    let targets: &[usize] = if matches!(op, Op::Recover) {
        &[0, 1]
    } else {
        &[0]
    };
    expect_revoked(store, &world.seeded, targets)
        .await
        .map_err(|why| format!("{ctx}: {why}"))
}

/// 操作の後の状態を見る。系列は件数と回転の両方で見る。回転は値を消費するので後に呼ぶ。
async fn expect_after<S: Lineages>(
    store: &S,
    world: &World,
    op: Op,
    done: &LineagePreState,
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
    // 系列の数は回転の前に読み、判定は最後に置く（ほかの不合格の理由を先に出す）。
    let noticed = lineage_notices(store, world).await?;
    let kept = usize::from(matches!(op, Op::Remove(Some(_))));
    expect_sessions(store, world, (kept, 0), ctx).await?;
    expect_state(store, world, op, done, ctx).await?;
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
    expect_lineage_notices(world, op, done, &noticed, ctx)
}

/// 新しく失効した系列は通知が 1 件増え、ほかの系列は増えない（`D-2026-12-31-3` の (3)(s)）。
/// 期限切れで未失効の系列も新しい失効に数える（Claude の案）。
fn expect_lineage_notices(
    world: &World,
    op: Op,
    done: &LineagePreState,
    noticed: &[usize],
    ctx: &str,
) -> Result<(), String> {
    let (mut missing, mut extra) = (0, 0);
    let counts = done.lineage_notices.iter().zip(noticed);
    for (lineage, (&before, &after)) in world.lineages.iter().zip(counts) {
        let newly = targeted(op, lineage.owner) && lineage.history != History::Revoked;
        let expected = before + usize::from(newly);
        missing += expected.saturating_sub(after);
        extra += after.saturating_sub(expected);
    }
    if missing + extra != 0 {
        return Err(format!(
            "{ctx}: lineage notices missing {missing}, extra {extra}"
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

/// 本人の末尾のセッション（置き方により有効）。
fn last_session(world: &World) -> Result<SessionId, String> {
    world
        .sessions
        .last()
        .cloned()
        .ok_or_else(|| "session".to_owned())
}

fn removal_of(
    world: &World,
    acting: &SessionId,
    after: ActingSessionAfter,
    record: &LedgerRecord,
) -> Result<Recorded<CredentialRevocation>, String> {
    removal_at(world, acting, after, record, REMOVE_AT)
}

/// [`removal_of`] の、削除の時刻を選ぶ形。
fn removal_at(
    world: &World,
    acting: &SessionId,
    after: ActingSessionAfter,
    record: &LedgerRecord,
    at_ms: i64,
) -> Result<Recorded<CredentialRevocation>, String> {
    let [id, _] = world.seeded.passkeys.clone();
    let session = AuthenticatedSession::new(acting.clone(), world.principal.clone());
    let condition = ActingSessionCondition::new(session, at_ms);
    let change = CredentialRevocation::new(condition, id, after)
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
) -> Result<LineagePreState, String> {
    let (acting, after) = match op {
        Op::Remove(Some(at)) => {
            let acting = world.sessions.get(at).cloned().ok_or("session")?;
            (acting, ActingSessionAfter::Keep)
        }
        Op::Remove(None) => (last_session(world)?, ActingSessionAfter::Revoke),
        Op::Recover => return Err("not a removal".to_owned()),
    };
    let record = removal_record(store, world, base).await?;
    let done = pre_state(store, world, vec![record.clone()]).await?;
    let mut result = Err(StoreError::Retryable);
    for _ in 0..RETRIES {
        let change = removal_of(world, &acting, after, &record)?;
        result = store.revoke_credential_with_notice(change).await;
        if result != Err(StoreError::Retryable) {
            break;
        }
    }
    result.map_err(|_| "removal failed".to_owned())?;
    Ok(done)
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
            open_recovery(store, &world, world.sessions.len(), &ctx).await?;
            let done = remove(store, &world, *op, base).await?;
            expect_after(store, &world, *op, &done, &ctx).await?;
            expect_targets_revoked(store, &world, *op, &ctx).await?;
        }
    }
    Ok(())
}

fn removal<S: Lineages>(store: &S) -> CaseFuture<'_> {
    Box::pin(removals(store, CASE_REMOVAL, &[Op::Remove(None)]))
}

fn kept_removal<S: Lineages>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let op = Op::Remove(Some(0));
        removals(store, CASE_KEPT, &[op]).await?;
        behind_unapplied(store, CASE_KEPT, op).await?;
        kept_removal_at_gap(store).await
    })
}

/// SESS-34: 記録つきの削除で残す操作中のセッションは、作成時刻と絶対期限が変わらない。
/// 失効済みの passkey の削除でも同じ。
fn kept_session_times<S: Lineages>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        at_tail(store).await?;
        let base = applied(store).await?;
        let ctx = "first removal";
        let first = world(store, CASE_KEPT_TIMES, 0, base, &widest()).await?;
        open_recovery(store, &first, first.sessions.len(), ctx).await?;
        expect_kept_times(store, &first, 0, base, ctx).await?;

        let ctx = "removal of a revoked passkey";
        let again = removed_world(store, CASE_KEPT_TIMES, 1, &widest(), ctx).await?;
        let base = at_tail(store).await?;
        open_recovery(store, &again, 2, ctx).await?;
        expect_kept_times(store, &again, KEPT_AFTER_REMOVAL, base, ctx).await
    })
}

/// `at` 番目のセッションを残す削除の前後で、その時刻が同じであることを見る。
async fn expect_kept_times<S: Lineages>(
    store: &S,
    world: &World,
    at: usize,
    base: Option<LedgerSeq>,
    ctx: &str,
) -> Result<(), String> {
    let kept = world.sessions.get(at).ok_or("session")?;
    let failed = |_| format!("{ctx}: session times read back failed");
    let before = store.read_session_times(kept).await.map_err(failed)?;
    // 同じ値どうしの比べで通る準備を作らない。
    if before.created_at_ms >= before.expires_at_ms {
        return Err(format!("{ctx}: precondition: session times"));
    }
    remove(store, world, Op::Remove(Some(at)), base).await?;
    expect_sessions(store, world, (1, 0), ctx).await?;
    if store.read_session_times(kept).await.map_err(failed)? != before {
        return Err(format!("{ctx}: the kept session times changed"));
    }
    Ok(())
}

/// 手前に未適用の記録がある成功でも、系列・セッション・通知・変更の記録は操作そのものが書く。
/// 残りを再適用する前に見る。
async fn behind_unapplied<S: Lineages>(store: &S, case: u8, op: Op) -> Result<(), String> {
    at_tail(store).await?;
    let base = applied(store).await?;
    let ctx = "behind an unapplied record";
    let world = world(store, case, 128, base, &widest()).await?;
    let live = world.sessions.len();
    let skipped = left_unapplied(store, case, base).await?;
    let done = if matches!(op, Op::Recover) {
        finish_recovery(store, &world, live, skipped, ctx).await?
    } else {
        open_recovery(store, &world, live, ctx).await?;
        remove(store, &world, op, skipped).await?
    };
    expect_after(store, &world, op, &done, ctx).await?;
    expect_targets_revoked(store, &world, op, ctx).await
}

/// 欠番の番号で拒む削除は、残す操作中のセッションが有効でも系列とセッションを変えない。
async fn kept_removal_at_gap<S: Lineages>(store: &S) -> Result<(), String> {
    at_tail(store).await?;
    let base = applied(store).await?;
    let ctx = "at a settled gap";
    let world = world(store, CASE_KEPT, 129, base, &widest()).await?;
    let live = world.sessions.len();
    open_recovery(store, &world, live, ctx).await?;
    let record = removal_record(store, &world, base).await?;
    let mark = [LedgerChange::automatic_mark()];
    let [_] = appended(store, Some(record.seq()), mark).await?;
    settle_hidden(store, record.seq(), base).await?;
    let acting = world.sessions.first().cloned().ok_or("session")?;
    let numbers_before = numbers(store).await?;
    let mut result = Err(StoreError::Retryable);
    for _ in 0..RETRIES {
        let change = removal_of(&world, &acting, ActingSessionAfter::Keep, &record)?;
        result = store.revoke_credential_with_notice(change).await;
        if result != Err(StoreError::Retryable) {
            break;
        }
    }
    expect_refused_as_gap(store, result, numbers_before).await?;
    expect_before(store, &world, ctx).await?;
    expect_sessions(store, &world, (live, 1), ctx).await
}

/// 復旧を開始し、記録つきで完了する。開始では系列が変わらないことも見る。`live` は有効な通常のセッションの件数。
async fn finish_recovery<S: Lineages>(
    store: &S,
    world: &World,
    live: usize,
    base: Option<LedgerSeq>,
    ctx: &str,
) -> Result<LineagePreState, String> {
    let session = open_recovery(store, world, live, ctx).await?;
    let records = appended(store, base, recovery_changes(world)).await?;
    let done = pre_state(store, world, records.to_vec()).await?;
    complete_recorded(store, &world.seeded, &session, &records)
        .await?
        .map_err(|_| "recovery finish failed".to_owned())?;
    Ok(done)
}

/// 全部の組み合わせで、記録つきの復旧の完了の後の系列を見る。
fn recovery<S: Lineages>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for (at, specs) in (0_u8..).zip(scenarios()) {
            at_tail(store).await?;
            let base = applied(store).await?;
            let ctx = format!("combination {at}");
            let world = world(store, CASE_RECOVERY, at, base, &specs).await?;
            let done = finish_recovery(store, &world, world.sessions.len(), base, &ctx).await?;
            expect_after(store, &world, Op::Recover, &done, &ctx).await?;
            expect_targets_revoked(store, &world, Op::Recover, &ctx).await?;
        }
        behind_unapplied(store, CASE_RECOVERY, Op::Recover).await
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
    world.removed = true;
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

/// 失効済みの passkey の記録つきの削除も、操作中のセッションを残すかによらず、後から置いた系列を失効させる。
fn revoked_passkey_removal<S: Lineages>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let ops = [Op::Remove(None), Op::Remove(Some(KEPT_AFTER_REMOVAL))];
        for (op_at, op) in (0_u8..).zip(ops) {
            for (at, specs) in (0_u8..).zip(scenarios()) {
                let ctx = format!("operation {op_at}, combination {at}");
                let sub = op_at * 16 + at;
                let mut world = removed_world(store, CASE_REVOKED, sub, &specs, &ctx).await?;
                let base = at_tail(store).await?;
                open_recovery(store, &world, 2, &ctx).await?;
                let done = remove(store, &world, op, base).await?;
                expect_after(store, &world, op, &done, &ctx).await?;
                expect_no_new_notice(store, &mut world, op, &ctx).await?;
                expect_targets_revoked(store, &world, op, &ctx).await?;
            }
        }
        Ok(())
    })
}

/// 失効させるものが残っていない同じ削除のやり直しは、通知を足さない（削除の doc の「通知は二重にしない」）。
async fn expect_no_new_notice<S: Lineages>(
    store: &S,
    world: &mut World,
    op: Op,
    ctx: &str,
) -> Result<(), String> {
    // 残さない削除の後は操作中のセッションも失効しているので、新しいセッションを残す形でやり直す。
    let op = match op {
        Op::Remove(None) => {
            let session = add_session(store, &world.seeded.flow).await?;
            world.sessions.push(session);
            Op::Remove(Some(world.sessions.len() - 1))
        }
        other => other,
    };
    let base = at_tail(store).await?;
    let done = remove(store, world, op, base).await?;
    let seen = observe_state(store, &world.principal).await?;
    if seen.notices != done.state.notices {
        return Err(format!(
            "{ctx}: a removal with nothing to revoke added a notice"
        ));
    }
    Ok(())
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

/// 操作中のセッションが本人の有効なものでない形。
#[derive(Clone, Copy)]
enum Invalid {
    /// 別の本人の有効なセッション。
    Foreign,
    /// 保存先に無い値。
    Unknown,
    /// 失効済みの本人のセッション。
    Revoked,
    /// 1 点だけが理由で使えない本人のセッション。
    Unusable(UnusableSession),
}

/// 操作中のセッションが無効な記録つきの削除は、残すかによらず拒否し、系列・セッション・本人の状態・番号を
/// 変えない（`SESS-38`・`THRT-25`）。失効済みの passkey の削除（やり直し）も同じ。
fn refused_acting_removal<S: Lineages>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let shapes = [
            Invalid::Foreign,
            Invalid::Unknown,
            Invalid::Revoked,
            Invalid::Unusable(UnusableSession::AbsoluteExpiry),
            Invalid::Unusable(UnusableSession::IdleExpiry),
            Invalid::Unusable(UnusableSession::RecoveryScope),
        ];
        for again in [false, true] {
            for (shape_at, shape) in (0_u8..).zip(shapes) {
                for (at, specs) in (0_u8..).zip(scenarios()) {
                    let ctx = format!("again {again}, shape {shape_at}, combination {at}");
                    let sub = 64 + shape_at * 16 + at;
                    let after =
                        [ActingSessionAfter::Keep, ActingSessionAfter::Revoke][usize::from(at % 2)];
                    refused_acting_once(store, again, shape, after, sub, &specs, &ctx).await?;
                }
            }
        }
        Ok(())
    })
}

async fn refused_acting_once<S: Lineages>(
    store: &S,
    again: bool,
    shape: Invalid,
    after: ActingSessionAfter,
    sub: u8,
    specs: &[Spec],
    ctx: &str,
) -> Result<(), String> {
    let (world, base, live) = if again {
        // 1 回目の削除で、最初のセッションは失効している。
        let world = removed_world(store, CASE_REVOKED, sub | 128, specs, ctx).await?;
        (world, at_tail(store).await?, 2)
    } else {
        at_tail(store).await?;
        let base = applied(store).await?;
        let mut world = world(store, CASE_KEPT, sub, base, specs).await?;
        let mut live = world.sessions.len();
        if matches!(shape, Invalid::Revoked) {
            // 有効なセッションが無いままの合格を作らないよう 1 件足す。
            let spare = add_session(store, &world.seeded.flow).await?;
            world.sessions.push(spare);
            mark_first_session(store, &world, ctx).await?;
            live = world.sessions.len() - 1;
        }
        (world, base, live)
    };
    open_recovery(store, &world, live, ctx).await?;
    let acting = match shape {
        Invalid::Foreign => world.foreign.clone(),
        Invalid::Unknown => SessionId::new(random_hex()).ok_or("unknown session")?,
        Invalid::Revoked => world.sessions.first().cloned().ok_or("session")?,
        Invalid::Unusable(kind) => unusable_session(store, &world.seeded, kind).await?,
    };
    // 使えない行を有効な件数に数えるかは実装で違うため、置いた後の件数を基準にする。
    let (at_ms, expected) = match shape {
        Invalid::Unusable(_) => (UNUSABLE_AT, live_sessions(store, &world.principal).await?),
        _ => (REMOVE_AT, (live, 1)),
    };
    let record = removal_record(store, &world, base).await?;
    let before = observe_state(store, &world.principal).await?;
    let numbers_before = numbers(store).await?;
    let mut result = Err(StoreError::Retryable);
    for _ in 0..RETRIES {
        let change = removal_at(&world, &acting, after, &record, at_ms)?;
        result = store.revoke_credential_with_notice(change).await;
        if result != Err(StoreError::Retryable) {
            break;
        }
    }
    if result != Err(StoreError::Rejected(Rejection::AlreadyConsumed)) {
        return Err(format!("{ctx}: an invalid acting session was not refused"));
    }
    expect_sessions(store, &world, expected, ctx).await?;
    expect_before(store, &world, ctx).await?;
    let own = &world.principal;
    expect_unchanged(store, own, &before, numbers_before, &[record], ctx).await?;
    expect_untouched(store, &world.bystander).await
}

/// 削除は、操作中でない失効済みのセッションに残る系列も失効させる
/// （`D-2026-12-31-3` の (3)(t)）。
fn revoked_session_removal<S: Lineages>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let ops = [Op::Remove(None), Op::Remove(Some(1))];
        for (op_at, op) in (0_u8..).zip(ops) {
            for (at, specs) in (0_u8..).zip(scenarios()) {
                at_tail(store).await?;
                let base = applied(store).await?;
                let ctx = format!("operation {op_at}, combination {at}");
                let sub = 64 + op_at * 16 + at;
                let mut world = world(store, CASE_REMOVAL, sub, base, &specs).await?;
                // 番号 1 を残す形でも、削除が新しく失効させる通常のセッションが残るように 1 件足す。
                let spare = add_session(store, &world.seeded.flow).await?;
                world.sessions.push(spare);
                mark_first_session(store, &world, &ctx).await?;
                open_recovery(store, &world, world.sessions.len() - 1, &ctx).await?;
                let done = remove(store, &world, op, base).await?;
                expect_after(store, &world, op, &done, &ctx).await?;
                expect_targets_revoked(store, &world, op, &ctx).await?;
            }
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
            let live = world.sessions.len() - 1;
            let done = finish_recovery(store, &world, live, base, &ctx).await?;
            expect_after(store, &world, Op::Recover, &done, &ctx).await?;
            expect_targets_revoked(store, &world, Op::Recover, &ctx).await?;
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
            let done = finish_recovery(store, &world, world.sessions.len(), base, &ctx).await?;
            expect_after(store, &world, Op::Recover, &done, &ctx).await?;
            expect_targets_revoked(store, &world, Op::Recover, &ctx).await?;
        }
        Ok(())
    })
}

/// 全部の系列を置いた形。
fn widest() -> Vec<Spec> {
    scenarios().pop().unwrap_or_default()
}

/// 削除の途中で止める形。`Again` の付く形は失効済みの passkey の削除。
#[derive(Clone, Copy)]
enum Cut {
    Plain,
    /// 最初のセッションを操作中として残す。
    Keeping,
    Again,
    /// 失効済みの passkey の削除で、操作中のセッションを残す。
    AgainKeeping,
    /// 本人の失効済みのセッションがある状態。
    Revoked,
    /// 保存先に無いセッションを操作中にする（拒否か途中の失敗。`SESS-38`）。
    Stranger,
    /// 失効済みの passkey の削除で、同じ形。
    AgainStranger,
}

/// 失効済みのセッションがある形は、コミットの直前の 1 点だけで止める（試験の時間を増やさないため）。
const COMMIT_ONLY: [PrincipalRevokeInjection; 1] = [PrincipalRevokeInjection::BeforeCommit];

/// 削除の各注入点で止めると、系列と `jti` の記録、本人の状態の全部、2 つの番号、別の本人が変わらない。
async fn interrupted_removals<S: Lineages>(store: &S, cut: Cut) -> Result<(), String> {
    let again = matches!(cut, Cut::Again | Cut::AgainKeeping | Cut::AgainStranger);
    let stranger = matches!(cut, Cut::Stranger | Cut::AgainStranger);
    let points: &[PrincipalRevokeInjection] = match cut {
        Cut::Revoked | Cut::Stranger | Cut::AgainStranger => &COMMIT_ONLY,
        _ => &CREDENTIAL_POINTS,
    };
    for (at, &point) in (0_u8..).zip(points) {
        let label = format!("{point:?}");
        let sub = at + 16 * cut as u8;
        let (mut world, base) = if again {
            let world =
                removed_world(store, CASE_INTERRUPTED_REMOVAL, sub, &widest(), &label).await?;
            (world, at_tail(store).await?)
        } else {
            at_tail(store).await?;
            let base = applied(store).await?;
            let world = world(store, CASE_INTERRUPTED_REMOVAL, sub, base, &widest()).await?;
            (world, base)
        };
        let mut live = if again { 2 } else { world.sessions.len() };
        if matches!(cut, Cut::Revoked) {
            let spare = add_session(store, &world.seeded.flow).await?;
            world.sessions.push(spare);
            mark_first_session(store, &world, &label).await?;
            live = world.sessions.len() - 1;
        }
        open_recovery(store, &world, live, &label).await?;
        let (acting, after) = match cut {
            Cut::Keeping => (world.sessions.first().cloned(), ActingSessionAfter::Keep),
            Cut::AgainKeeping => (
                world.sessions.get(KEPT_AFTER_REMOVAL).cloned(),
                ActingSessionAfter::Keep,
            ),
            Cut::Plain | Cut::Again | Cut::Revoked => {
                (world.sessions.last().cloned(), ActingSessionAfter::Revoke)
            }
            Cut::Stranger | Cut::AgainStranger => {
                (SessionId::new(random_hex()), ActingSessionAfter::Keep)
            }
        };
        let acting = acting.ok_or("session")?;
        let record = removal_record(store, &world, base).await?;
        let change = removal_of(&world, &acting, after, &record)?;
        let before = observe_state(store, &world.principal).await?;
        let numbers_before = numbers(store).await?;
        let result = store.revoke_credential_interrupted(change, point).await;
        // 無効なセッションは、注入点より先の条件の拒否でもよい。
        if stranger {
            if result.is_ok() {
                return Err(format!("{label}: an invalid acting session succeeded"));
            }
        } else {
            expect_interrupted(result, &label)?;
        }
        expect_sessions(store, &world, (live, 1), &label).await?;
        expect_before(store, &world, &label).await?;
        let records = [record];
        let own = &world.principal;
        expect_unchanged(store, own, &before, numbers_before, &records, &label).await?;
        expect_untouched(store, &world.bystander).await?;
    }
    Ok(())
}

fn interrupted_removal<S: Lineages>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for cut in [Cut::Plain, Cut::Revoked, Cut::Stranger] {
            interrupted_removals(store, cut).await?;
        }
        Ok(())
    })
}

fn interrupted_kept_removal<S: Lineages>(store: &S) -> CaseFuture<'_> {
    Box::pin(interrupted_removals(store, Cut::Keeping))
}

fn interrupted_again_removal<S: Lineages>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for cut in [Cut::Again, Cut::AgainKeeping, Cut::AgainStranger] {
            interrupted_removals(store, cut).await?;
        }
        Ok(())
    })
}

/// 復旧の完了の前に失効の印を立てる持ち主。
#[derive(Clone, Copy)]
enum Holder {
    None,
    Session,
    Registration,
}

/// 復旧の完了を `point` で止めると、系列と `jti` の記録、本人の状態の全部、2 つの番号、別の本人が変わらない。
async fn interrupted_finish<S: Lineages>(
    store: &S,
    point: CompleteInjection,
    sub: u8,
    holder: Holder,
) -> Result<(), String> {
    let label = format!("{point:?}");
    at_tail(store).await?;
    let base = applied(store).await?;
    let world = world(store, CASE_INTERRUPTED_RECOVERY, sub, base, &widest()).await?;
    let mut live = world.sessions.len();
    match holder {
        Holder::None => {}
        Holder::Session => {
            mark_first_session(store, &world, &label).await?;
            live -= 1;
        }
        Holder::Registration => {
            store
                .mark_agent_registration_revoked(&world.registration, ROTATE_AT)
                .await
                .map_err(|_| "registration mark failed".to_owned())?;
        }
    }
    let session = open_recovery(store, &world, live, &label).await?;
    let records = appended(store, base, recovery_changes(&world)).await?;
    let input = world
        .seeded
        .flow
        .input_with_records(&session, records.to_vec())
        .ok_or("finish input")?;
    let before = observe_state(store, &world.principal).await?;
    let numbers_before = numbers(store).await?;
    let result = store.complete_recovery_interrupted(input, point).await;
    expect_interrupted(result, &label)?;
    expect_sessions(store, &world, (live, 1), &label).await?;
    expect_before(store, &world, &label).await?;
    let own = &world.principal;
    expect_unchanged(store, own, &before, numbers_before, &records, &label).await?;
    expect_untouched(store, &world.bystander).await
}

/// 復旧の完了の各注入点で止める。失効済みのセッションか登録がある形は、コミットの直前の 1 点だけで止める。
fn interrupted_recovery<S: Lineages>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for (point, sub) in POINTS {
            interrupted_finish(store, point, sub, Holder::None).await?;
        }
        let point = CompleteInjection::BeforeCommit;
        interrupted_finish(store, point, 64, Holder::Session).await?;
        interrupted_finish(store, point, 65, Holder::Registration).await
    })
}

/// 台帳の ID が違う記録・ID を登録していない保存先への、記録を添えた削除か復旧の完了（AUDB-68）。
/// - 拒否の種類が一致し、本人の状態・系列・2 つの番号・登録した ID が変わらない。番号の行も残さない。
/// - 対照は、同じ操作が正しい ID の記録で成功する。
/// - `registered` が偽のケースは、`factory` が ID を登録していない保存先を返すことが前提。
async fn refused_for_ledger_id<S: Lineages>(
    store: &S,
    case: u8,
    recovery: bool,
    registered: bool,
) -> Result<(), String> {
    let ctx = "refused for the ledger id";
    let (base, world) = if registered {
        prepare_ledger_id(store, store).await?;
        lag_confirmed(store).await?;
        let base = applied(store).await?;
        (base, world(store, case, 0, base, &widest()).await?)
    } else {
        if registered_id(store).await?.is_some() {
            return Err("precondition: the store already has a ledger id".to_owned());
        }
        let base = applied(store).await?;
        (
            base,
            unregistered_world(store, case, 0, base, &widest()).await?,
        )
    };
    let live = world.sessions.len();
    let session = open_recovery(store, &world, live, ctx).await?;
    let records = if recovery {
        appended(store, base, recovery_changes(&world))
            .await?
            .to_vec()
    } else {
        vec![removal_record(store, &world, base).await?]
    };
    let (sent, want) = if registered {
        (other_ledger(&records), Rejection::DifferentLedger)
    } else {
        (records.clone(), Rejection::UnregisteredLedger)
    };
    let before = observe_state(store, &world.principal).await?;
    let numbers_before = numbers(store).await?;
    let id_before = registered_id(store).await?;
    let result = recorded(store, &world, &session, recovery, &sent).await?;
    if result != Err(StoreError::Rejected(want)) {
        return Err(format!("{ctx}: not refused with the expected rejection"));
    }
    if observe_state(store, &world.principal).await? != before {
        return Err(format!("{ctx}: the state changed"));
    }
    if numbers(store).await? != numbers_before || registered_id(store).await? != id_before {
        return Err(format!("{ctx}: a number or the registered id changed"));
    }
    expect_before(store, &world, ctx).await?;
    expect_sessions(store, &world, (live, 1), ctx).await?;
    expect_untouched(store, &world.bystander).await?;
    prepare_ledger_id(store, store).await?;
    // 番号の行が残っていれば、番号の比較で適用済みの番号が進む。
    expect_no_number_left(store, numbers_before).await?;
    recorded(store, &world, &session, recovery, &records)
        .await?
        .map_err(|_| format!("{ctx}: control: the operation failed"))?;
    expect_reached(store, base, &records).await?;
    // 適用済みの番号の記録でも、別の台帳の ID は拒む。
    if registered {
        let result = recorded(store, &world, &session, recovery, &sent).await?;
        if result != Err(StoreError::Rejected(want)) {
            return Err(format!("{ctx}: an applied number was not checked"));
        }
    }
    Ok(())
}

async fn registered_id<S: Lineages>(store: &S) -> Result<Option<LedgerId>, String> {
    store
        .registered_ledger_id()
        .await
        .map_err(|_| "registered id: read failed".to_owned())
}

/// 台帳の ID の 1 バイトだけを変えた記録。
fn other_ledger(records: &[LedgerRecord]) -> Vec<LedgerRecord> {
    records
        .iter()
        .map(|r| {
            let mut bytes = r.ledger().to_bytes();
            bytes[0] ^= 0xff;
            LedgerRecord::new(
                LedgerId::new(bytes),
                r.seq(),
                r.change().clone(),
                r.actor().cloned(),
                r.at_ms(),
                r.writer(),
            )
        })
        .collect()
}

/// 記録を添えた復旧の完了か削除を呼ぶ。
async fn recorded<S: Lineages>(
    store: &S,
    world: &World,
    session: &SessionId,
    recovery: bool,
    records: &[LedgerRecord],
) -> Result<Result<(), StoreError>, String> {
    if recovery {
        return complete_recorded(store, &world.seeded, session, records).await;
    }
    let [id, _] = world.seeded.passkeys.clone();
    let record = records.first().ok_or("record")?;
    // 成功の後の照合でも操作中のセッションが有効なように、残す形で呼ぶ。
    let acting = last_session(world)?;
    let keep = ActingSessionAfter::Keep;
    revoke_recorded(store, &world.seeded, id, record, &acting, keep).await
}

fn removal_for_other_ledger<S: Lineages>(store: &S) -> CaseFuture<'_> {
    Box::pin(refused_for_ledger_id(
        store,
        CASE_REMOVAL_OTHER_LEDGER,
        false,
        true,
    ))
}

fn removal_while_unregistered<S: Lineages>(store: &S) -> CaseFuture<'_> {
    Box::pin(refused_for_ledger_id(
        store,
        CASE_REMOVAL_UNREGISTERED,
        false,
        false,
    ))
}

fn recovery_for_other_ledger<S: Lineages>(store: &S) -> CaseFuture<'_> {
    Box::pin(refused_for_ledger_id(
        store,
        CASE_RECOVERY_OTHER_LEDGER,
        true,
        true,
    ))
}

fn recovery_while_unregistered<S: Lineages>(store: &S) -> CaseFuture<'_> {
    Box::pin(refused_for_ledger_id(
        store,
        CASE_RECOVERY_UNREGISTERED,
        true,
        false,
    ))
}

const CASE_REMOVAL_WITHOUT_RECORD: u8 = 0x18;
const CASE_RECOVERY_WITHOUT_RECORD: u8 = 0x19;
const CASE_RECOVERY_NO_PASSKEY: u8 = 0x1A;
const CASE_RECOVERY_STATED_ZERO: u8 = 0x1B;
const CASE_REMOVAL_WITHOUT_RECORD_UNREGISTERED: u8 = 0x1C;
const CASE_RECOVERY_WITHOUT_RECORD_UNREGISTERED: u8 = 0x1D;
const CASE_WITHOUT_RECORD_UNREADABLE: u8 = 0x1E;
const CASE_RECOVERY_WITHOUT_RECORD_LINEAGES: u8 = 0x1F;
const CASE_KEPT_TIMES: u8 = 0x20;

/// 記録を添えずに `id` の passkey の削除を呼ぶ。
async fn remove_without_record<S: Lineages>(
    store: &S,
    principal: &PrincipalId,
    id: &CredentialId,
    acting: &SessionId,
    after: ActingSessionAfter,
) -> Result<Result<(), StoreError>, String> {
    let mut result = Err(StoreError::Retryable);
    for _ in 0..RETRIES {
        let session = AuthenticatedSession::new(acting.clone(), principal.clone());
        let condition = ActingSessionCondition::new(session, REMOVE_AT);
        let change = CredentialRevocation::new(condition, id.clone(), after);
        result = store
            .revoke_credential_with_notice(Recorded::new(change, ChangeKind::Revocation))
            .await;
        if result != Err(StoreError::Retryable) {
            break;
        }
    }
    Ok(result)
}

/// 記録を示さずに復旧の完了を呼ぶ。
async fn complete_without_record<S: Lineages>(
    store: &S,
    flow: &RecoveryFlowFixture,
    session: &SessionId,
) -> Result<Result<(), StoreError>, String> {
    let mut result = Err(StoreError::Retryable);
    for _ in 0..RETRIES {
        let input = flow.completion(session).ok_or("finish input")?;
        result = store.complete_recovery(input).await;
        if result != Err(StoreError::Retryable) {
            break;
        }
    }
    Ok(result)
}

/// 拒否の前後で変わらないことを見る値。
struct Untouched {
    state: RecoveryObservation,
    numbers: (Option<LedgerSeq>, Option<LedgerSeq>),
    id: Option<LedgerId>,
}

async fn untouched<S: Lineages>(store: &S, principal: &PrincipalId) -> Result<Untouched, String> {
    Ok(Untouched {
        state: observe_state(store, principal).await?,
        numbers: numbers(store).await?,
        id: registered_id(store).await?,
    })
}

async fn expect_same_as<S: Lineages>(
    store: &S,
    principal: &PrincipalId,
    before: &Untouched,
    ctx: &str,
) -> Result<(), String> {
    let after = untouched(store, principal).await?;
    if after.state != before.state {
        return Err(format!("{ctx}: the state changed"));
    }
    if after.numbers != before.numbers || after.id != before.id {
        return Err(format!("{ctx}: a number or the registered id changed"));
    }
    Ok(())
}

fn expect_record_required(result: Result<(), StoreError>, ctx: &str) -> Result<(), String> {
    if result == Err(StoreError::Rejected(Rejection::LedgerRecordRequired)) {
        Ok(())
    } else {
        Err(format!("{ctx}: not refused with the expected rejection"))
    }
}

/// 台帳の ID を登録した保存先に本人の入れ物を置く。適用済みの番号は、確かめた番号より先に進めておく。
async fn registered_world<S: Lineages>(
    store: &S,
    case: u8,
) -> Result<(Option<LedgerSeq>, World), String> {
    prepare_ledger_id(store, store).await?;
    lag_confirmed(store).await?;
    let base = applied(store).await?;
    Ok((base, world(store, case, 0, base, &widest()).await?))
}

/// AUDB-68: 台帳の ID を登録した DB では、記録を添えない passkey の削除を拒み、何も変えない
/// （`D-2026-12-31-2` の (3)(a)）。保存先に無い passkey・別の本人の passkey でも、操作中のセッションを残すかによらず同じ拒否。
/// 対照は、同じ passkey の記録つきの削除が成功する。
fn removal_without_record<S: Lineages>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let ctx = "removal without a record";
        let (base, world) = registered_world(store, CASE_REMOVAL_WITHOUT_RECORD).await?;
        let live = world.sessions.len();
        open_recovery(store, &world, live, ctx).await?;
        let [id, _] = world.seeded.passkeys.clone();
        let number = base.map_or(0, LedgerSeq::get);
        let unknown = format!("audb68-backed-unrecorded-{number}");
        let unknown = CredentialId::new(unknown.into_bytes()).ok_or("credential id")?;
        let before = untouched(store, &world.principal).await?;
        for target in [&unknown, &world.foreign_passkey, &id] {
            let first = world.sessions.first().ok_or("session")?;
            for after in [ActingSessionAfter::Revoke, ActingSessionAfter::Keep] {
                let own = &world.principal;
                let result = remove_without_record(store, own, target, first, after).await?;
                expect_record_required(result, ctx)?;
                expect_same_as(store, &world.principal, &before, ctx).await?;
            }
        }
        expect_before(store, &world, ctx).await?;
        expect_sessions(store, &world, (live, 1), ctx).await?;
        expect_untouched(store, &world.bystander).await?;
        let record = removal_record(store, &world, base).await?;
        let acting = last_session(&world)?;
        let keep = ActingSessionAfter::Keep;
        revoke_recorded(store, &world.seeded, id, &record, &acting, keep)
            .await?
            .map_err(|_| format!("{ctx}: control: the operation failed"))?;
        expect_reached(store, base, std::slice::from_ref(&record)).await
    })
}

/// AUDB-68: 台帳の ID を登録した DB では、記録を示さない復旧の完了を拒み、何も変えない
/// （`D-2026-12-31-2` の (3)(a)）。対照は、同じ復旧セッションの記録つきの完了が成功する。
fn recovery_without_record<S: Lineages>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let ctx = "recovery without a record";
        let (base, world) = registered_world(store, CASE_RECOVERY_WITHOUT_RECORD).await?;
        let live = world.sessions.len();
        let session = open_recovery(store, &world, live, ctx).await?;
        let before = untouched(store, &world.principal).await?;
        let result = complete_without_record(store, &world.seeded.flow, &session).await?;
        expect_record_required(result, ctx)?;
        expect_same_as(store, &world.principal, &before, ctx).await?;
        expect_before(store, &world, ctx).await?;
        expect_sessions(store, &world, (live, 1), ctx).await?;
        expect_untouched(store, &world.bystander).await?;
        let records = appended(store, base, recovery_changes(&world)).await?;
        complete_recorded(store, &world.seeded, &session, &records)
            .await?
            .map_err(|_| format!("{ctx}: control: the operation failed"))?;
        expect_reached(store, base, &records).await
    })
}

/// AUDB-68: 旧い passkey が 0 件でも、記録を示さない完了は拒み、0 件と示した同じ復旧は通す
/// （`D-2026-12-31-2` の (3)(a)）。
fn recovery_needs_zero_stated<S: Lineages>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let ctx = "recovery with no old passkey";
        prepare_ledger_id(store, store).await?;
        lag_confirmed(store).await?;
        let base = applied(store).await?;
        let attempt = usize::try_from(base.map_or(0, LedgerSeq::get)).map_err(|_| "attempt")?;
        let flow = RecoveryFlowFixture::new(CASE_RECOVERY_NO_PASSKEY, 0, attempt);
        let mut plan = flow.plan().ok_or("plan")?;
        plan.credentials = Vec::new();
        let principal = plan.principal.clone();
        let other = plan.other_session.clone();
        store
            .seed_recovery_flow(plan)
            .await
            .map_err(|_| "seed failed".to_owned())?;
        let id = CredentialId::new(b"audb68-backed-none".to_vec()).ok_or("credential id")?;
        let seeded = super::Seeded {
            flow,
            passkeys: [id.clone(), id],
            session: other,
        };
        let owner = Owner::Session(0);
        let session = Some(&seeded.session);
        let lineage = seed_lineage(store, owner, session, None, History::Fresh, 0).await?;
        let histories: [&[History]; 2] = [&[History::Fresh], &[History::Rotated]];
        let (agents, _) = seed_agent_lineages(store, &principal, Owner::Agent, histories).await?;
        let session = started(store, &seeded).await?;
        let before = untouched(store, &principal).await?;
        if before.state.valid_credentials != 0 || before.state.active_recovery_sessions == 0 {
            return Err(format!(
                "{ctx}: precondition: unexpected state before the operation"
            ));
        }
        let result = complete_without_record(store, &seeded.flow, &session).await?;
        expect_record_required(result, ctx)?;
        expect_same_as(store, &principal, &before, ctx).await?;
        complete_recorded(store, &seeded, &session, &[])
            .await?
            .map_err(|_| format!("{ctx}: a recovery stating zero passkeys failed"))?;
        let seen = observe_state(store, &principal).await?;
        expect_recovered_counts(&seen, &before.state).map_err(|why| format!("{ctx}: {why}"))?;
        for lineage in std::iter::once(&lineage).chain(&agents) {
            let effects = effects_of(store, lineage).await?;
            if effects.active != 0 || effects.revoked_records != lineage.jtis.len() {
                return Err(format!("{ctx}: a lineage is still live"));
            }
        }
        if numbers(store).await? != before.numbers {
            return Err(format!("{ctx}: a ledger number changed"));
        }
        Ok(())
    })
}

/// ORST-16: 旧い passkey が残るのに 0 件と示した復旧の完了は拒み、何も変えない。対照は記録つきの完了。
fn recovery_stating_zero_with_passkeys<S: Lineages>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let ctx = "stating zero with old passkeys";
        let (base, world) = registered_world(store, CASE_RECOVERY_STATED_ZERO).await?;
        let live = world.sessions.len();
        let session = open_recovery(store, &world, live, ctx).await?;
        let before = untouched(store, &world.principal).await?;
        match complete_recorded(store, &world.seeded, &session, &[]).await? {
            Ok(()) => return Err(format!("{ctx}: the recovery succeeded")),
            Err(StoreError::Retryable) => return Err(format!("{ctx}: retries exhausted")),
            Err(_) => {}
        }
        expect_same_as(store, &world.principal, &before, ctx).await?;
        expect_before(store, &world, ctx).await?;
        expect_sessions(store, &world, (live, 1), ctx).await?;
        expect_untouched(store, &world.bystander).await?;
        let records = appended(store, base, recovery_changes(&world)).await?;
        complete_recorded(store, &world.seeded, &session, &records)
            .await?
            .map_err(|_| format!("{ctx}: control: the operation failed"))?;
        expect_reached(store, base, &records).await
    })
}

/// 台帳の ID を登録していない保存先に本人の入れ物を置く。`factory` が未登録の保存先を返すことが前提。
async fn unregistered_prepared<S: Lineages>(store: &S, case: u8) -> Result<World, String> {
    if registered_id(store).await?.is_some() {
        return Err("precondition: the store already has a ledger id".to_owned());
    }
    let base = applied(store).await?;
    unregistered_world(store, case, 0, base, &widest()).await
}

/// 未登録の DB では、記録を添えない削除は今のまま成功する（登録した DB だけを拒む対照）。
fn removal_without_record_unregistered<S: Lineages>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let ctx = "removal without a record while unregistered";
        let world = unregistered_prepared(store, CASE_REMOVAL_WITHOUT_RECORD_UNREGISTERED).await?;
        let [id, _] = world.seeded.passkeys.clone();
        let acting = last_session(&world)?;
        let keep = ActingSessionAfter::Keep;
        remove_without_record(store, &world.principal, &id, &acting, keep)
            .await?
            .map_err(|_| format!("{ctx}: the operation was refused"))?;
        let seen = observe_state(store, &world.principal).await?;
        if seen.valid_credentials != 1 {
            return Err(format!("{ctx}: the passkey was not revoked"));
        }
        // 登録した直後（適用済みの番号がまだ無い）でも拒む。未登録を覚えた実装もここで落ちる。
        prepare_ledger_id(store, store).await?;
        let [_, second] = world.seeded.passkeys.clone();
        let before = untouched(store, &world.principal).await?;
        let own = &world.principal;
        let result = remove_without_record(store, own, &second, &acting, keep).await?;
        expect_record_required(result, ctx)?;
        expect_same_as(store, &world.principal, &before, ctx).await
    })
}

/// 未登録の DB では、記録を示さない復旧の完了は今のまま成功する。
fn recovery_without_record_unregistered<S: Lineages>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let ctx = "recovery without a record while unregistered";
        let world = unregistered_prepared(store, CASE_RECOVERY_WITHOUT_RECORD_UNREGISTERED).await?;
        let session = open_recovery(store, &world, world.sessions.len(), ctx).await?;
        complete_without_record(store, &world.seeded.flow, &session)
            .await?
            .map_err(|_| format!("{ctx}: the operation was refused"))?;
        let seen = observe_state(store, &world.principal).await?;
        if seen.valid_credentials != 1 || seen.active_recovery_sessions != 0 {
            return Err(format!("{ctx}: the recovery did nothing"));
        }
        // 登録の後は、使用済みの復旧セッションでも、セッションの確かめより先に拒む。
        prepare_ledger_id(store, store).await?;
        let before = untouched(store, &world.principal).await?;
        let result = complete_without_record(store, &world.seeded.flow, &session).await?;
        expect_record_required(result, ctx)?;
        expect_same_as(store, &world.principal, &before, ctx).await
    })
}

/// AUDB-18: 記録を示さない復旧の完了（未登録の DB。本番では使わない）でも、記録つきと同じく系列を失効させる。
/// 消費済みの値は再利用と判定し、新しく失効した系列ごとに通知が 1 件増える。
fn recovery_without_record_lineages<S: Lineages>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let ctx = "lineages after a recovery without a record";
        let world = unregistered_prepared(store, CASE_RECOVERY_WITHOUT_RECORD_LINEAGES).await?;
        let session = open_recovery(store, &world, world.sessions.len(), ctx).await?;
        let done = pre_state(store, &world, Vec::new()).await?;
        complete_without_record(store, &world.seeded.flow, &session)
            .await?
            .map_err(|_| format!("{ctx}: the operation was refused"))?;
        expect_after(store, &world, Op::Recover, &done, ctx).await
    })
}

/// AUDB-68: 登録した ID を読めないときは、記録を添えない削除と完了を、拒否の種類にせず保存の失敗にして何も変えない。
/// 対照は、読める状態へ戻した後の記録つきの完了。
fn without_record_unreadable<S: Lineages>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let ctx = "without a record while the ledger id is unreadable";
        let (base, world) = registered_world(store, CASE_WITHOUT_RECORD_UNREADABLE).await?;
        let live = world.sessions.len();
        let session = open_recovery(store, &world, live, ctx).await?;
        let [id, _] = world.seeded.passkeys.clone();
        let before = untouched(store, &world.principal).await?;
        store
            .make_ledger_id_unreadable()
            .await
            .map_err(|_| format!("{ctx}: precondition: seeding failed"))?;
        let acting = last_session(&world)?;
        let own = &world.principal;
        let keep = ActingSessionAfter::Keep;
        let removed = remove_without_record(store, own, &id, &acting, keep).await;
        let completed = complete_without_record(store, &world.seeded.flow, &session).await;
        store
            .restore_ledger_id()
            .await
            .map_err(|_| format!("{ctx}: precondition: restoring failed"))?;
        for result in [removed?, completed?] {
            match result {
                Ok(()) => return Err(format!("{ctx}: the operation succeeded")),
                Err(StoreError::Rejected(_)) => {
                    return Err(format!("{ctx}: the failure was reported as a rejection"));
                }
                Err(_) => {}
            }
        }
        expect_same_as(store, &world.principal, &before, ctx).await?;
        expect_before(store, &world, ctx).await?;
        expect_sessions(store, &world, (live, 1), ctx).await?;
        expect_untouched(store, &world.bystander).await?;
        let records = appended(store, base, recovery_changes(&world)).await?;
        complete_recorded(store, &world.seeded, &session, &records)
            .await?
            .map_err(|_| format!("{ctx}: control: the operation failed"))?;
        expect_reached(store, base, &records).await
    })
}
