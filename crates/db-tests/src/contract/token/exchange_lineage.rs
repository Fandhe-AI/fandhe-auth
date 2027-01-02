//! 認可コードの交換で始まる refresh の系列の契約テスト（TASK-594。AUDB-10・AUDB-17・AUDB-18・AUDB-48・AUDB-52）。
//!
//! 判定は契約の戻り値と、試験専用の読み返し（`RefreshReuseReadBack`・`AuthCodeIssuedReadBack`）で行う。
//! 失敗の理由は段の名前・注入点・試行の番号・件数だけで、値・jti を出さない（SECR-23〜27）。
//! 表の名前と id は仮称で人の確認待ち。合格は組込み先の合格にも確定にも数えない（ACPT-7）。

use super::client_binding::{baseline, eff, others};
use super::session_renewal::insert_session_row;
use super::{
    Refresh, RefreshReuseEffects, RefreshReuseReadBack, T, grant_client, revoke_as, rotate_as,
    runtime_secret,
};
use crate::contract::auth_code::injection::{AuthCodeInterruptedExchange, ExchangeInjection};
use crate::contract::auth_code::{
    AuthCodeIssuedReadBack, binding_for, recorded_issued, test_grant,
};
use crate::contract::session::{SessionValueHashSource, assign_standard_scope};
use crate::contract::{join_all, save_retrying};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    AccessTokenJti, AuthCodeBinding, AuthCodeGrant, AuthCodeGrantId, AuthCodeStore, AuthCodeValue,
    ChangeKind, IssuedTokenSet, NewAuthCode, PresentedSession, Recorded, RefreshJti,
    RefreshRotationOutcome, Rejection, SessionId, SessionStore, StoreError, TokenStore,
};
use std::future::Future;
use std::pin::Pin;

mod lineage_notice;
/// 交換したクライアントが失効の通知の宛先に残る表（SESS-31・RVPG-1。TASK-389）。
pub mod notice;
pub use lineage_notice::code_lineage_notice_cases;

/// このケース群の印。
const TAG: u8 = 0xA1;
/// 発行先の表の jti の印と試行回数。
const TAG_CLIENT: u8 = 0x26;
const CLIENT_ATTEMPTS: u32 = 10;
/// 発行先の表のコードのクライアントの種。大小の違う値を作れる英字にする。
const LETTER_CLIENT: u8 = b'a';
/// ケースごと・注入点ごとの試行回数。
const ATTEMPTS: u32 = 100;
// 時刻は試験の値で、要件の値ではない（AUDB-16）。
const CREATED: i64 = T - 10;
const SESSION_EXP: i64 = T + 1_000_000;
const CODE_EXP: i64 = T + 1_000;
const TOKEN_EXP: i64 = T + 100_000;
const NOW: i64 = T + 1;

const BEFORE_COMMIT: [ExchangeInjection; 4] = [
    ExchangeInjection::AfterConsume,
    ExchangeInjection::AfterLineageStart,
    ExchangeInjection::AfterIssue,
    ExchangeInjection::AfterIssueRecord,
];
const ON_REPLAY: [ExchangeInjection; 3] = [
    ExchangeInjection::AfterRevoke,
    ExchangeInjection::AfterLineageRevoke,
    ExchangeInjection::AfterRevocationRecord,
];

/// 交換で始まる系列のケース表。[0] 回転と再利用、[1] コードの再提示、[2] 成立しない交換、[3] 途中の失敗、
/// [4] 保存済みの refresh と重なる交換（仮置き。人の確認待ち）、[5] コードの再提示と回転の同時。
/// 0 件を合格と読まない（AUDB-6）。
pub fn code_lineage_cases<S>() -> Vec<Case<S>>
where
    S: SessionStore
        + SessionValueHashSource
        + TokenStore
        + AuthCodeStore
        + AuthCodeIssuedReadBack
        + RefreshReuseReadBack
        + AuthCodeInterruptedExchange,
{
    vec![
        Case {
            id: "AUDB-18/exchange-lineage/rotate-and-reuse",
            run: rotate_and_reuse::<S>,
        },
        Case {
            id: "AUDB-10/exchange-lineage/code-replay",
            run: code_replay::<S>,
        },
        Case {
            id: "AUDB-48/exchange-lineage/not-established",
            run: not_established::<S>,
        },
        Case {
            id: "AUDB-52/exchange-lineage/interrupted",
            run: interrupted::<S>,
        },
        Case {
            id: "AUDB-28/exchange-lineage/duplicate-refresh",
            run: duplicate_refresh::<S>,
        },
        Case {
            id: "AUDB-18/exchange-lineage/replay-while-rotating",
            run: replay_while_rotating::<S>,
        },
    ]
}

/// 交換で始まる系列の発行先の表（OPRV-53。TASK-286）。発行先はコードに結び付いたクライアントで、他は回転も失効もできない。
pub fn client_binding_exchange_cases<S>() -> Vec<Case<S>>
where
    S: SessionStore
        + SessionValueHashSource
        + TokenStore
        + AuthCodeStore
        + AuthCodeIssuedReadBack
        + RefreshReuseReadBack,
{
    vec![Case {
        id: "OPRV-53/client-binding/exchange",
        run: code_client_only::<S>,
    }]
}

/// 交換で始まる系列は、コードに結び付いたクライアントだけが回転・失効できる。
fn code_client_only<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore
        + SessionValueHashSource
        + TokenStore
        + AuthCodeStore
        + AuthCodeIssuedReadBack
        + RefreshReuseReadBack,
{
    Box::pin(async move {
        let base = baseline(store, TAG_CLIENT).await?;
        for n in 0..CLIENT_ATTEMPTS {
            let ctx = |what: &str| format!("attempt {n}: {what}");
            let rf = |role| Refresh::numbered(TAG_CLIENT, role, n);
            let (r0, r1, x, y) = (rf(0), rf(1), rf(2), rf(3));
            let session = open(store, 0x70, n).await?;
            let code = issue_to(store, &session, 0x70, LETTER_CLIENT, n).await?;
            exchanged(store, &code, &r0, &ctx("setup")).await?;
            expect_issued(store, &code, (1, 1, 1), &ctx("setup")).await?;
            let own = code.new.grant().client().clone();
            for other in others(own.as_bytes())? {
                if rotate_as(store, &other, &r0, &x, TOKEN_EXP, T + 1)?.await != Err(base) {
                    return Err(ctx("other client rotated the exchanged lineage"));
                }
                let got = revoke_as(store, &other, &r0, ChangeKind::Revocation, T + 1)?;
                if got.await != Err(base) {
                    return Err(ctx("other client revoked the exchanged lineage"));
                }
            }
            super::expect_effects(store, &ctx("other issued"), &[&x], T + 2, eff(0, 0, 0)).await?;
            super::expect_effects(store, &ctx("after other"), &[&r0], T + 2, eff(1, 1, 0)).await?;
            expect_issued(store, &code, (1, 1, 1), &ctx("after other")).await?;
            if rotate_as(store, &own, &r0, &r1, TOKEN_EXP, T + 2)?.await
                != Ok(RefreshRotationOutcome::Rotated)
            {
                return Err(ctx("code client could not rotate"));
            }
            let other = others(own.as_bytes())?
                .into_iter()
                .next()
                .ok_or("client id")?;
            if rotate_as(store, &other, &r0, &y, TOKEN_EXP, T + 3)?.await != Err(base) {
                return Err(ctx("other replay was not the uniform rejection"));
            }
            super::expect_effects(
                store,
                &ctx("after replay"),
                &[&r0, &r1],
                T + 3,
                eff(2, 1, 0),
            )
            .await?;
            if revoke_as(store, &own, &r1, ChangeKind::Revocation, T + 4)?.await != Ok(()) {
                return Err(ctx("code client could not revoke"));
            }
            super::expect_effects(
                store,
                &ctx("after revoke"),
                &[&r0, &r1],
                T + 5,
                eff(2, 0, 2),
            )
            .await?;
        }
        Ok(())
    })
}

/// 通常のスコープのセッションを 1 件置く（回転の条件。LIFE-29）。
async fn open<S>(store: &S, role: u8, n: u32) -> Result<SessionId, String>
where
    S: SessionStore + SessionValueHashSource,
{
    let presented = PresentedSession::new(runtime_secret(TAG, role, n)).ok_or("presented")?;
    let mut id = vec![TAG, role];
    id.extend_from_slice(&n.to_be_bytes());
    let (_, session) = insert_session_row(store, &presented, id, n, CREATED, SESSION_EXP).await?;
    assign_standard_scope(store, &presented, CREATED + 1).await?;
    Ok(session)
}

fn grant(role: u8, client: u8, n: u32) -> Result<AuthCodeGrant, String> {
    let mut id = vec![TAG, role];
    id.extend_from_slice(&n.to_be_bytes());
    id.resize(32, TAG);
    let id = AuthCodeGrantId::new(id).ok_or("grant id")?;
    test_grant(id, client).ok_or_else(|| "grant".to_owned())
}

/// 交換で始めた系列の回転。提示するクライアントはコードに結び付いたもの（[`grant`] の番号 1）。
fn rotate<'a, S: TokenStore>(
    store: &'a S,
    from: &Refresh,
    to: &Refresh,
    to_expires_at_ms: i64,
    now_ms: i64,
) -> Result<
    impl Future<Output = Result<RefreshRotationOutcome, StoreError>> + Send + use<'a, S>,
    String,
> {
    let owner = grant_client(1)?;
    rotate_as(store, &owner, from, to, to_expires_at_ms, now_ms)
}

/// 発行済みのコードと、正しい提示の組。
struct Code {
    new: NewAuthCode,
    binding: AuthCodeBinding,
}

async fn issue<S: AuthCodeStore>(
    store: &S,
    session: &SessionId,
    role: u8,
    n: u32,
) -> Result<Code, String> {
    issue_to(store, session, role, 1, n).await
}

/// [`issue`] と同じで、コードのクライアントの種を指定する。
async fn issue_to<S: AuthCodeStore>(
    store: &S,
    session: &SessionId,
    role: u8,
    client: u8,
    n: u32,
) -> Result<Code, String> {
    let value = AuthCodeValue::new(runtime_secret(TAG, role, n)).ok_or("code")?;
    let grant = grant(role, client, n)?;
    let binding = binding_for(&grant);
    let new = NewAuthCode::new(value, grant, session.clone(), CODE_EXP);
    store
        .issue_auth_code(&new)
        .await
        .map_err(|_| format!("attempt {n}: setup issue not ok"))?;
    Ok(Code { new, binding })
}

/// `first` を最初の refresh にする発行物。
fn set(first: &Refresh) -> Result<IssuedTokenSet, String> {
    set_marked(first, TAG)
}

/// [`set`] と同じで、アクセストークンの `jti` を `mark` で分ける。
fn set_marked(first: &Refresh, mark: u8) -> Result<IssuedTokenSet, String> {
    let mut jti = vec![mark];
    jti.extend_from_slice(&first.jti);
    Ok(IssuedTokenSet::new(
        first.issue(TOKEN_EXP)?,
        AccessTokenJti::new(jti).ok_or("jti")?,
        TOKEN_EXP,
    ))
}

async fn exchange<S: AuthCodeStore>(
    store: &S,
    code: &Code,
    first: &Refresh,
) -> Result<Result<AuthCodeGrant, StoreError>, String> {
    let set = set(first)?;
    Ok(store
        .exchange_auth_code(code.new.value(), &code.binding, NOW, recorded_issued(&set))
        .await)
}

async fn exchanged<S: AuthCodeStore>(
    store: &S,
    code: &Code,
    first: &Refresh,
    stage: &str,
) -> Result<(), String> {
    match exchange(store, code, first).await? {
        Ok(g) if g == *code.new.grant() => Ok(()),
        _ => Err(format!("{stage}: exchange not ok")),
    }
}

/// `from` を `to` へ回転して成立すること。
async fn rotated<S: TokenStore>(
    store: &S,
    from: &Refresh,
    to: &Refresh,
    stage: &str,
) -> Result<(), String> {
    match rotate(store, from, to, TOKEN_EXP, NOW)?.await {
        Ok(RefreshRotationOutcome::Rotated) => Ok(()),
        _ => Err(format!("{stage}: rotation was not Rotated")),
    }
}

/// `from` の回転が拒否され、渡した新しい値が保存されないこと。
async fn refused<S: TokenStore + RefreshReuseReadBack>(
    store: &S,
    from: &Refresh,
    to: &Refresh,
    stage: &str,
) -> Result<(), String> {
    if !matches!(
        rotate(store, from, to, TOKEN_EXP, NOW)?.await,
        Err(StoreError::Rejected(_))
    ) {
        return Err(format!("{stage}: rotation was not rejected"));
    }
    expect_effects(store, &[to], (0, 0, 0), stage).await
}

/// 保存・有効・失効の記録の件数。
async fn expect_effects<S: RefreshReuseReadBack>(
    store: &S,
    refresh: &[&Refresh],
    want: (usize, usize, usize),
    stage: &str,
) -> Result<(), String> {
    let jtis = refresh
        .iter()
        .map(|r| RefreshJti::new(r.jti.clone()).ok_or("jti"))
        .collect::<Result<Vec<_>, _>>()?;
    let RefreshReuseEffects {
        stored,
        active,
        revoked_records,
    } = store
        .count_refresh_effects(&jtis, NOW)
        .await
        .map_err(|_| format!("{stage}: read back failed"))?;
    if (stored, active, revoked_records) == want {
        Ok(())
    } else {
        Err(format!(
            "{stage}: stored={stored} active={active} revocation_records={revoked_records}"
        ))
    }
}

/// 発行物の保存・有効な系列・有効な jti の件数。
async fn expect_issued<S: AuthCodeIssuedReadBack>(
    store: &S,
    code: &Code,
    want: (usize, usize, usize),
    stage: &str,
) -> Result<(), String> {
    let got = store
        .count_issued(code.new.value())
        .await
        .map_err(|_| format!("{stage}: read back failed"))?;
    let got = (got.stored, got.live_refresh, got.live_access_jti);
    if got == want {
        Ok(())
    } else {
        Err(format!(
            "{stage}: stored={} live_refresh={} live_jti={}",
            got.0, got.1, got.2
        ))
    }
}

async fn replayed<S: AuthCodeStore>(
    store: &S,
    code: &Code,
    with: &Refresh,
    stage: &str,
) -> Result<(), String> {
    if exchange(store, code, with).await? == Err(StoreError::Rejected(Rejection::AlreadyConsumed)) {
        Ok(())
    } else {
        Err(format!("{stage}: replay not already_consumed"))
    }
}

/// 交換の refresh は回転でき、旧い値の再提示で系列が全部失効する。
fn rotate_and_reuse<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore + SessionValueHashSource + TokenStore + AuthCodeStore + RefreshReuseReadBack,
{
    Box::pin(async move {
        for n in 0..ATTEMPTS {
            let stage = format!("attempt {n}");
            let rf = |k: u8| Refresh::numbered(TAG, 0x10 + k, n);
            let (r0, r1, r2, r3, r4) = (rf(0), rf(1), rf(2), rf(3), rf(4));
            let session = open(store, 0x10, n).await?;
            let code = issue(store, &session, 0x10, n).await?;
            exchanged(store, &code, &r0, &stage).await?;
            expect_effects(store, &[&r0], (1, 1, 0), &stage).await?;
            rotated(store, &r0, &r1, &stage).await?;
            rotated(store, &r1, &r2, &stage).await?;
            if rotate(store, &r0, &r3, TOKEN_EXP, NOW)?.await
                != Ok(RefreshRotationOutcome::ReuseDetected)
            {
                return Err(format!("{stage}: reuse was not detected"));
            }
            expect_effects(store, &[&r0, &r1, &r2], (3, 0, 3), &stage).await?;
            refused(store, &r2, &r4, &stage).await?;
        }
        Ok(())
    })
}

/// コードの再提示は、回転で増えた分も含めて系列を全部失効させ、同じセッションの別の系列には触れない。
/// 失効済みの系列への 2 回目の再提示も同じ拒否にし、消費済みの refresh の再提示は再利用と判定する。
/// 失効の通知の件数は [`code_lineage_notice_cases`] が見る。
fn code_replay<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore
        + SessionValueHashSource
        + TokenStore
        + AuthCodeStore
        + AuthCodeIssuedReadBack
        + RefreshReuseReadBack,
{
    Box::pin(async move {
        // (役の土台, 再提示の前の回転の回数)。
        for (base, rotations) in [(0x20u8, 0u8), (0x30, 2)] {
            for n in 0..ATTEMPTS {
                let stage = format!("rotations {rotations} attempt {n}");
                let rf = |k: u8| Refresh::numbered(TAG, base + k, n);
                let session = open(store, base, n).await?;
                let target = issue(store, &session, base, n).await?;
                let control = issue(store, &session, base + 1, n).await?;
                let mut lineage = vec![rf(0)];
                exchanged(store, &target, &lineage[0], &stage).await?;
                let other = rf(8);
                exchanged(store, &control, &other, &stage).await?;
                for k in 1..=rotations {
                    let next = rf(k);
                    rotated(store, &lineage[usize::from(k) - 1], &next, &stage).await?;
                    lineage.push(next);
                }
                expect_issued(store, &target, (1, 1, 1), &stage).await?;

                let again = rf(9);
                replayed(store, &target, &again, &stage).await?;
                expect_issued(store, &target, (1, 0, 0), &stage).await?;
                let all: Vec<&Refresh> = lineage.iter().collect();
                expect_effects(store, &all, (all.len(), 0, all.len()), &stage).await?;
                expect_effects(store, &[&again], (0, 0, 0), &stage).await?;
                let second = format!("{stage} second replay");
                let once_more = rf(12);
                replayed(store, &target, &once_more, &second).await?;
                expect_issued(store, &target, (1, 0, 0), &second).await?;
                expect_effects(store, &all, (all.len(), 0, all.len()), &second).await?;
                expect_effects(store, &[&once_more], (0, 0, 0), &second).await?;
                let latest = &lineage[usize::from(rotations)];
                refused(store, latest, &rf(10), &stage).await?;
                expect_issued(store, &control, (1, 1, 1), &stage).await?;
                rotated(store, &other, &rf(11), &stage).await?;
                // AUDB-18: 失効の後も、消費済みの値の再提示は再利用と判定する。最後に出す。
                for (k, old) in (13..).zip(&lineage[..usize::from(rotations)]) {
                    if rotate(store, old, &rf(k), TOKEN_EXP, NOW)?.await
                        != Ok(RefreshRotationOutcome::ReuseDetected)
                    {
                        return Err(format!(
                            "{stage}: replay of a consumed value was not detected"
                        ));
                    }
                }
            }
        }
        Ok(())
    })
}

/// 同時に出す片方。回転の側は成立したかを `Some` で返し、再提示の側は `None`。
type Raced<'a> = Pin<Box<dyn Future<Output = Result<Option<bool>, String>> + Send + 'a>>;

/// コードの再提示と回転を同時に出しても、有効な refresh が残らず、系列の全 jti の失効の記録がある。
///
/// どちらが先でもよく、回転は成立・拒否・`Retryable` のどれも通す（再利用の検知と成否不明は不合格）。
/// 再提示の `Retryable` は上限つきでやり直す。poll する順は試行ごとに入れ替える。
/// 同時性は 1 タスクの poll で出し、本物の並行は実装側の接続プールが担う。
fn replay_while_rotating<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore
        + SessionValueHashSource
        + TokenStore
        + AuthCodeStore
        + AuthCodeIssuedReadBack
        + RefreshReuseReadBack,
{
    Box::pin(async move {
        for n in 0..ATTEMPTS {
            let stage = format!("attempt {n}");
            let rf = |k: u8| Refresh::numbered(TAG, 0xC0 + k, n);
            let (r0, r1, again, after) = (rf(0), rf(1), rf(2), rf(3));
            let session = open(store, 0xC0, n).await?;
            let code = issue(store, &session, 0xC0, n).await?;
            exchanged(store, &code, &r0, &stage).await?;

            let unused = set(&again)?;
            let (code_ref, set_ref) = (&code, &unused);
            let (from, to, stage_ref) = (&r0, &r1, stage.as_str());
            let replay: Raced<'_> = Box::pin(async move {
                let r = save_retrying(|| async move {
                    store
                        .exchange_auth_code(
                            code_ref.new.value(),
                            &code_ref.binding,
                            NOW,
                            recorded_issued(set_ref),
                        )
                        .await
                        .map(|_| ())
                })
                .await;
                if r == Err(StoreError::Rejected(Rejection::AlreadyConsumed)) {
                    Ok(None)
                } else {
                    Err(format!("{stage_ref}: replay not already_consumed"))
                }
            });
            let turn: Raced<'_> = Box::pin(async move {
                match rotate(store, from, to, TOKEN_EXP, NOW)?.await {
                    Ok(RefreshRotationOutcome::Rotated) => Ok(Some(true)),
                    Err(StoreError::Rejected(_) | StoreError::Retryable) => Ok(Some(false)),
                    _ => Err(format!("{stage_ref}: racing rotation outcome not usable")),
                }
            });
            let order = if n % 2 == 0 {
                vec![replay, turn]
            } else {
                vec![turn, replay]
            };
            let mut rotated = false;
            for r in join_all(order).await {
                rotated |= r?.unwrap_or(false);
            }

            expect_issued(store, &code, (1, 0, 0), &stage).await?;
            expect_effects(store, &[&again], (0, 0, 0), &stage).await?;
            if rotated {
                expect_effects(store, &[&r0, &r1], (2, 0, 2), &stage).await?;
                refused(store, &r1, &after, &stage).await?;
            } else {
                expect_effects(store, &[&r0], (1, 0, 1), &stage).await?;
                expect_effects(store, &[&r1], (0, 0, 0), &stage).await?;
                refused(store, &r0, &after, &stage).await?;
            }
        }
        Ok(())
    })
}

/// 不一致・期限切れ・記録の種別の欠けた交換は、refresh を残さない。
fn not_established<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore + SessionValueHashSource + TokenStore + AuthCodeStore + RefreshReuseReadBack,
{
    Box::pin(async move {
        for n in 0..ATTEMPTS {
            let session = open(store, 0x40, n).await?;
            for (k, name) in [(0u8, "mismatch"), (1, "expired"), (2, "missing kind")] {
                let stage = format!("{name} attempt {n}");
                let code = issue(store, &session, 0x40 + k, n).await?;
                let first = Refresh::numbered(TAG, 0x40 + 2 * k, n);
                let set = set(&first)?;
                let wrong = binding_for(&grant(0x40 + k, 2, n)?);
                let (binding, now, records, want) = match k {
                    0 => (
                        &wrong,
                        NOW,
                        recorded_issued(&set),
                        StoreError::Rejected(Rejection::AlreadyConsumed),
                    ),
                    1 => (
                        &code.binding,
                        CODE_EXP,
                        recorded_issued(&set),
                        StoreError::Rejected(Rejection::Expired),
                    ),
                    _ => (
                        &code.binding,
                        NOW,
                        Recorded::new(&set, ChangeKind::Issuance),
                        StoreError::Unknown,
                    ),
                };
                if store
                    .exchange_auth_code(code.new.value(), binding, now, records)
                    .await
                    != Err(want)
                {
                    return Err(format!("{stage}: unexpected outcome"));
                }
                expect_effects(store, &[&first], (0, 0, 0), &stage).await?;
                let next = Refresh::numbered(TAG, 0x41 + 2 * k, n);
                refused(store, &first, &next, &stage).await?;
            }
        }
        Ok(())
    })
}

/// 途中の失敗は、消費だけ・系列だけ・失効だけを残さない。
fn interrupted<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore
        + SessionValueHashSource
        + TokenStore
        + AuthCodeStore
        + AuthCodeIssuedReadBack
        + RefreshReuseReadBack
        + AuthCodeInterruptedExchange,
{
    Box::pin(async move {
        for (base, at) in (0x60u8..).step_by(8).zip(BEFORE_COMMIT) {
            for n in 0..ATTEMPTS {
                let stage = format!("{at:?} attempt {n}");
                let session = open(store, base, n).await?;
                let code = issue(store, &session, base, n).await?;
                let (first, next) = (
                    Refresh::numbered(TAG, base, n),
                    Refresh::numbered(TAG, base + 1, n),
                );
                let set = set(&first)?;
                let r = store
                    .exchange_auth_code_interrupted(
                        code.new.value(),
                        &code.binding,
                        NOW,
                        recorded_issued(&set),
                        at,
                    )
                    .await;
                if r != Err(StoreError::Unknown) {
                    return Err(format!("{stage}: injection not effective"));
                }
                expect_issued(store, &code, (0, 0, 0), &stage).await?;
                expect_effects(store, &[&first], (0, 0, 0), &stage).await?;
                // 同じ値で再交換でき、系列も回転できる。
                exchanged(store, &code, &first, &stage).await?;
                rotated(store, &first, &next, &stage).await?;
            }
        }
        for (base, at) in (0x90u8..).step_by(8).zip(ON_REPLAY) {
            for n in 0..ATTEMPTS {
                let stage = format!("{at:?} attempt {n}");
                let session = open(store, base, n).await?;
                let code = issue(store, &session, base, n).await?;
                let first = Refresh::numbered(TAG, base, n);
                exchanged(store, &code, &first, &stage).await?;
                let set = set(&Refresh::numbered(TAG, base + 1, n))?;
                let r = store
                    .exchange_auth_code_interrupted(
                        code.new.value(),
                        &code.binding,
                        NOW,
                        recorded_issued(&set),
                        at,
                    )
                    .await;
                if r != Err(StoreError::Unknown) {
                    return Err(format!("{stage}: injection not effective"));
                }
                expect_issued(store, &code, (1, 1, 1), &stage).await?;
                expect_effects(store, &[&first], (1, 1, 0), &stage).await?;
                replayed(store, &code, &Refresh::numbered(TAG, base + 2, n), &stage).await?;
                expect_issued(store, &code, (1, 0, 0), &stage).await?;
                expect_effects(store, &[&first], (1, 0, 1), &stage).await?;
            }
        }
        Ok(())
    })
}

/// 保存済みの refresh と値か `jti` が重なる交換は `Unknown` で、何も残さず、コードは後で交換できる。
fn duplicate_refresh<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore
        + SessionValueHashSource
        + TokenStore
        + AuthCodeStore
        + AuthCodeIssuedReadBack
        + RefreshReuseReadBack,
{
    Box::pin(async move {
        for n in 0..ATTEMPTS {
            let rf = |k: u8| Refresh::numbered(TAG, 0xB0 + k, n);
            let session = open(store, 0xB0, n).await?;
            let stored = issue(store, &session, 0xB0, n).await?;
            let mut original = rf(2);
            exchanged(store, &stored, &original, &format!("setup attempt {n}")).await?;
            let code = issue(store, &session, 0xB1, n).await?;

            // 同じ jti と別の値。
            let mut same_jti = rf(3);
            same_jti.jti.clone_from(&original.jti);
            let same_jti = set_marked(&same_jti, 0xB3)?;
            // 同じ値と別の jti。jti だけを差し替えて発行物を作り、戻す。
            let jti = std::mem::replace(&mut original.jti, rf(4).jti);
            let same_value = set_marked(&original, 0xB4);
            let other_jti = std::mem::replace(&mut original.jti, jti);
            let same_value = same_value?;

            for (name, set) in [("same jti", &same_jti), ("same value", &same_value)] {
                let stage = format!("{name} attempt {n}");
                let r = store
                    .exchange_auth_code(code.new.value(), &code.binding, NOW, recorded_issued(set))
                    .await;
                if r != Err(StoreError::Unknown) {
                    return Err(format!("{stage}: duplicate was not unknown"));
                }
                expect_issued(store, &code, (0, 0, 0), &stage).await?;
                expect_effects(store, &[&original], (1, 1, 0), &stage).await?;
            }
            let stage = format!("after duplicate attempt {n}");
            let mut unused = rf(5);
            unused.jti = other_jti;
            expect_effects(store, &[&unused], (0, 0, 0), &stage).await?;
            exchanged(store, &code, &rf(6), &stage).await?;
            expect_issued(store, &code, (1, 1, 1), &stage).await?;
            rotated(store, &original, &rf(7), &stage).await?;
        }
        Ok(())
    })
}
