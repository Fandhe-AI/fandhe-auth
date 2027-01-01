//! 領域「最初の passkey の登録の許可」の契約テストの本体（TASK-796 5/6。`AUDB-79`・`IDLK-22`・`ORST-23`）。
//!
//! 発行・消費・読み取りを契約の操作の戻り値と読み返しの件数だけで判定する。
//! 途中の失敗の注入は [`injection`]。ケース id・口の名前は仮称で人の確認待ち。
//! 試行の回数は試験の値で要件の値ではない。`grant_suite` にも adapter-pg にも結線しない（`既存の cases` は変えない）。
//! `join_all` は決まった順に poll する形で、本物の並行性（複数接続・複数プロセス。`AUDB-15`）の代わりではない。
//! 〔モック〕の合格や 0 件の表を `AUDB-79`・`ORST-23` の充足の根拠にしない（AUDB-6・ACPT-7）。
//! 不合格の理由は段の名前と試行番号だけにし、ID・値を入れない（SECR-23〜27）。

pub mod injection;

use super::EnrollmentSeed;
use crate::contract::expiry_boundary::{BoundaryPoint, TimePlacement, Validity};
use crate::contract::{StoreFuture, join_all};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ChangeKind, CredentialEnrollment, CredentialId, CredentialStore, EnrollmentStore,
    ExternalIdentityKey, FirstPasskeyGrantId, FirstPasskeyGrantRedemption, FirstPasskeyGrantRoute,
    NewCredential, NewFirstPasskeyGrant, PrincipalId, Recorded, Rejection, SessionId, StoreError,
};
use fandhe_auth_core::external_assertion::{AssertionIssuer, ConnectionId, ExternalSubject};
use std::future::Future;

/// 試行の回数（試験の値）。
const ATTEMPTS: u8 = 5;
/// 同時に出す消費・発行の本数（試験の値）。
const PARALLEL: u8 = 8;
const ISSUES: u8 = 4;
/// 期限と、期限内の時刻（`TimePlacement::NearPast` の置き方）。時計を読まない（AUDB-16）。
const EXP: i64 = TimePlacement::NearPast.expires_at_ms();
const NOW: i64 = EXP - 1_000;

const AC: StoreError = StoreError::Rejected(Rejection::AlreadyConsumed);
const AR: StoreError = StoreError::Rejected(Rejection::AlreadyRegistered);
const EXPIRED: StoreError = StoreError::Rejected(Rejection::Expired);

/// ケースの印（ID の先頭から 2 番目）。
const C_ROUNDTRIP: u8 = 1;
const C_ONCE: u8 = 2;
const C_CONCURRENT: u8 = 3;
const C_EXPIRY: u8 = 4;
const C_MISMATCH: u8 = 5;
const C_ENROLLED: u8 = 6;
const C_DUPLICATE: u8 = 7;
const C_REISSUE: u8 = 8;
const C_RACE: u8 = 9;
const C_INACTIVE: u8 = 10;
const C_FIND: u8 = 11;
const C_REVOKE_ALL: u8 = 12;

/// 本人ごとの許可の件数と、書かれた行の数（観測用。値・識別子は持たない）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GrantEffects {
    /// 未消費で取り消されていない許可。
    pub pending: usize,
    /// 消費済みの許可。
    pub consumed: usize,
    /// 取り消し済みの許可。
    pub revoked: usize,
    /// 失効済みを含む credential の行。
    pub credentials: usize,
    /// 種別 `FirstPasskeyGrantIssuance` の記録。
    pub issuance_records: usize,
    /// 種別 `FirstPasskeyGrantConsumption` の記録。
    pub consumption_records: usize,
}

const fn fx(
    pending: usize,
    consumed: usize,
    revoked: usize,
    credentials: usize,
    issuance_records: usize,
    consumption_records: usize,
) -> GrantEffects {
    GrantEffects {
        pending,
        consumed,
        revoked,
        credentials,
        issuance_records,
        consumption_records,
    }
}

/// 試験専用の読み返し（仮称・観測専用）。契約の操作ではない。既定の実装は置かない（HOST-23）。
pub trait FirstPasskeyGrantReadBack: Send + Sync {
    /// 本人の許可・credential・記録の件数。読めないときは `Err` で、合格に数えない（AUDB-28）。
    fn grant_effects(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<GrantEffects, StoreError>> + Send;
}

/// 試験で行の状態を作る準備（仮称）。消費は判定材料を入力で受けず行から見る案（人の確認待ち）なので、契約の操作にしない。戻す口は置かない。
/// 既定の実装は置かない（HOST-23）。
pub trait FirstPasskeyGrantConditionSeed: Send + Sync {
    /// 外部 Identity の連結の解除の印を入れる。
    fn mark_identity_unlinked(
        &self,
        key: &ExternalIdentityKey,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// 接続が有効でない印を入れる。
    fn mark_connection_inactive(
        &self,
        connection: &ConnectionId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// 本人が有効でない印を入れる。
    fn mark_principal_inactive(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// 試験専用の準備（仮称）。復元の手順 (b) の失効し直し（組込み先が実行する。`ORST-23`・`D-2026-12-12-15`）を模す。
/// 契約の操作ではない（置き場は人の確認待ち。core の `TODO(TASK-796)`）。既定の実装は置かない（HOST-23）。
pub trait FirstPasskeyGrantRestoreRevocation: Send + Sync {
    /// 使える状態の許可（未消費で取り消されていない）を全て取り消し済みにする。登録状態の行には触れない。
    fn revoke_all_usable_first_passkey_grants(
        &self,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// 許可の契約テストが要る口の束。
pub trait GrantStore:
    EnrollmentStore
    + CredentialStore
    + EnrollmentSeed
    + FirstPasskeyGrantReadBack
    + FirstPasskeyGrantConditionSeed
    + FirstPasskeyGrantRestoreRevocation
{
}

impl<T> GrantStore for T where
    T: EnrollmentStore
        + CredentialStore
        + EnrollmentSeed
        + FirstPasskeyGrantReadBack
        + FirstPasskeyGrantConditionSeed
        + FirstPasskeyGrantRestoreRevocation
{
}

/// 許可の契約のケース表（`AUDB-79`・`ORST-23`）。
pub fn grant_cases<S: GrantStore>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "AUDB-79/consume-roundtrip",
            run: consume_roundtrip::<S>,
        },
        Case {
            id: "AUDB-79/consume-once",
            run: consume_once::<S>,
        },
        Case {
            id: "AUDB-79/concurrent-consume-exactly-one",
            run: concurrent_consume::<S>,
        },
        Case {
            id: "AUDB-79/expiry-boundary",
            run: expiry_boundary::<S>,
        },
        Case {
            id: "AUDB-79/binding-mismatch-uniform",
            run: binding_mismatch::<S>,
        },
        Case {
            id: "AUDB-79/enrolled-rejects",
            run: enrolled_rejects::<S>,
        },
        Case {
            id: "AUDB-79/duplicate-credential-rolls-back",
            run: duplicate_credential::<S>,
        },
        Case {
            id: "AUDB-79/reissue-at-most-one-pending",
            run: reissue_at_most_one::<S>,
        },
        Case {
            id: "AUDB-79/reissue-consume-race",
            run: reissue_consume_race::<S>,
        },
        Case {
            id: "AUDB-79/inactive-binding-rejects",
            run: inactive_binding::<S>,
        },
        Case {
            id: "AUDB-79/find-binding",
            run: find_binding::<S>,
        },
        Case {
            id: "ORST-23/revoke-all-then-consume-zero",
            run: revoke_all_then_consume_zero::<S>,
        },
    ]
}

// ---- 共有の補助（`injection` も使う） ----

/// ケースの印・試行・役から決まる本人・鍵・`sid`。ケースの間で重ならない。
struct Who {
    p: PrincipalId,
    key: ExternalIdentityKey,
    sid: SessionId,
}

fn who(case: u8, attempt: u8, role: u8) -> Result<Who, String> {
    let bad = |s: &str| format!("stage {s}");
    let tag = format!("{case}-{attempt}-{role}");
    Ok(Who {
        p: PrincipalId::new(vec![
            0xE7, case, attempt, role, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ])
        .ok_or_else(|| bad("principal-id"))?,
        key: ExternalIdentityKey::new(
            ConnectionId::new(format!("grant-conn-{tag}")).map_err(|_| bad("connection-id"))?,
            AssertionIssuer::new("https://issuer.example").map_err(|_| bad("issuer"))?,
            ExternalSubject::new(format!("grant-sub-{tag}")).map_err(|_| bad("subject"))?,
        ),
        sid: SessionId::new(format!("grant-sid-{tag}")).ok_or_else(|| bad("sid"))?,
    })
}

fn gid(case: u8, attempt: u8, n: u8) -> Result<FirstPasskeyGrantId, String> {
    FirstPasskeyGrantId::new(vec![0xE8, case, attempt, n, 1, 2, 3, 4, 5, 6, 7, 8])
        .ok_or_else(|| "stage grant-id".to_owned())
}

fn cid(case: u8, attempt: u8, n: u8) -> Result<CredentialId, String> {
    CredentialId::new(vec![0xE9, case, attempt, n, 1, 2, 3, 4, 5, 6, 7, 8])
        .ok_or_else(|| "stage credential-id".to_owned())
}

fn at(stage: &str, attempt: u8) -> String {
    format!("stage {stage} attempt {attempt}")
}

fn new_grant(w: &Who, g: &FirstPasskeyGrantId, exp: i64) -> Recorded<NewFirstPasskeyGrant> {
    Recorded::new(
        NewFirstPasskeyGrant::new(g.clone(), w.p.clone(), w.key.clone(), w.sid.clone(), exp),
        ChangeKind::FirstPasskeyGrantIssuance,
    )
}

fn redemption_of(
    g: &FirstPasskeyGrantId,
    key: &ExternalIdentityKey,
    sid: &SessionId,
    p: &PrincipalId,
    c: &CredentialId,
) -> Recorded<FirstPasskeyGrantRedemption> {
    Recorded::new(
        FirstPasskeyGrantRedemption::new(
            g.clone(),
            key.clone(),
            sid.clone(),
            NewCredential::new(p.clone(), c.clone()),
        ),
        ChangeKind::FirstPasskeyGrantConsumption,
    )
}

fn redemption(
    w: &Who,
    g: &FirstPasskeyGrantId,
    c: &CredentialId,
) -> Recorded<FirstPasskeyGrantRedemption> {
    redemption_of(g, &w.key, &w.sid, &w.p, c)
}

async fn seed<S: EnrollmentSeed>(s: &S, w: &Who, a: u8) -> Result<(), String> {
    s.seed_not_enrolled(&w.p).await.map_err(|_| at("seed", a))
}

async fn issue_ok<S: EnrollmentStore>(
    s: &S,
    w: &Who,
    g: &FirstPasskeyGrantId,
    stage: &str,
    a: u8,
) -> Result<(), String> {
    s.issue_first_passkey_grant(new_grant(w, g, EXP))
        .await
        .map_err(|_| at(stage, a))
}

/// 未登録の本人を作り、許可を 1 件発行する。
async fn seed_issue<S: GrantStore>(
    s: &S,
    w: &Who,
    g: &FirstPasskeyGrantId,
    a: u8,
) -> Result<(), String> {
    seed(s, w, a).await?;
    issue_ok(s, w, g, "issue", a).await
}

fn same<T: PartialEq>(got: T, want: T, stage: &str, a: u8) -> Result<(), String> {
    if got == want {
        Ok(())
    } else {
        Err(at(stage, a))
    }
}

/// 件数を確かめる。読めない（`Err`）は不合格（AUDB-28）。
async fn expect_fx<S: FirstPasskeyGrantReadBack>(
    s: &S,
    p: &PrincipalId,
    want: GrantEffects,
    stage: &str,
    a: u8,
) -> Result<(), String> {
    match s.grant_effects(p).await {
        Ok(got) => same(got, want, stage, a),
        Err(_) => Err(at(stage, a)),
    }
}

async fn expect_enrollment<S: EnrollmentStore>(
    s: &S,
    p: &PrincipalId,
    want: CredentialEnrollment,
    stage: &str,
    a: u8,
) -> Result<(), String> {
    match s.credential_enrollment(p).await {
        Ok(Some(got)) => same(got, want, stage, a),
        _ => Err(at(stage, a)),
    }
}

/// 読み取りの結果を確かめる。`Err` は `None` と読まない（fail-closed）。
async fn expect_find<S: EnrollmentStore>(
    s: &S,
    w: &Who,
    now: i64,
    want: Option<&FirstPasskeyGrantId>,
    stage: &str,
    a: u8,
) -> Result<(), String> {
    match s.find_pending_first_passkey_grant(&w.p, &w.sid, now).await {
        Ok(got) => same(got.as_ref().map(|g| g.id()), want, stage, a),
        Err(_) => Err(at(stage, a)),
    }
}

async fn consume_ok<S: EnrollmentStore>(
    s: &S,
    r: Recorded<FirstPasskeyGrantRedemption>,
    now: i64,
    stage: &str,
    a: u8,
) -> Result<(), String> {
    s.consume_first_passkey_grant(r, now)
        .await
        .map_err(|_| at(stage, a))
}

async fn consume_err<S: EnrollmentStore>(
    s: &S,
    r: Recorded<FirstPasskeyGrantRedemption>,
    now: i64,
    want: StoreError,
    stage: &str,
    a: u8,
) -> Result<(), String> {
    same(
        s.consume_first_passkey_grant(r, now).await,
        Err(want),
        stage,
        a,
    )
}

// ---- ケース ----

/// 発行の後に読め、消費で登録済みになり、1 回分の行と記録だけが残る。
fn consume_roundtrip<S: GrantStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for a in 0..ATTEMPTS {
            let (w, g, c) = (
                who(C_ROUNDTRIP, a, 0)?,
                gid(C_ROUNDTRIP, a, 0)?,
                cid(C_ROUNDTRIP, a, 0)?,
            );
            seed_issue(store, &w, &g, a).await?;
            match store
                .find_pending_first_passkey_grant(&w.p, &w.sid, NOW)
                .await
            {
                Ok(Some(f))
                    if f.id() == &g
                        && f.expires_at_ms() == EXP
                        && f.route() == FirstPasskeyGrantRoute::Reissue => {}
                _ => return Err(at("find-after-issue", a)),
            }
            expect_fx(store, &w.p, fx(1, 0, 0, 0, 1, 0), "after-issue", a).await?;
            consume_ok(store, redemption(&w, &g, &c), NOW, "consume", a).await?;
            expect_enrollment(store, &w.p, CredentialEnrollment::Enrolled, "enrolled", a).await?;
            expect_fx(store, &w.p, fx(0, 1, 0, 1, 1, 1), "after-consume", a).await?;
            expect_find(store, &w, NOW, None, "find-after-consume", a).await?;
        }
        Ok(())
    })
}

/// 2 回目の消費は `AlreadyConsumed` で、何も増えない。
fn consume_once<S: GrantStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for a in 0..ATTEMPTS {
            let (w, g) = (who(C_ONCE, a, 0)?, gid(C_ONCE, a, 0)?);
            seed_issue(store, &w, &g, a).await?;
            consume_ok(
                store,
                redemption(&w, &g, &cid(C_ONCE, a, 0)?),
                NOW,
                "first",
                a,
            )
            .await?;
            let again = redemption(&w, &g, &cid(C_ONCE, a, 1)?);
            consume_err(store, again, NOW, AC, "second", a).await?;
            expect_fx(store, &w.p, fx(0, 1, 0, 1, 1, 1), "no-extra-rows", a).await?;
        }
        Ok(())
    })
}

/// 同じ許可への同時の消費は、成功がちょうど 1 件。各々が別の credential ID を持つので、許可の条件だけが決める（`AUDB-15`）。
fn concurrent_consume<S: GrantStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for a in 0..ATTEMPTS {
            let (w, g) = (who(C_CONCURRENT, a, 0)?, gid(C_CONCURRENT, a, 0)?);
            seed_issue(store, &w, &g, a).await?;
            let mut futs: Vec<StoreFuture<'_>> = Vec::new();
            for n in 0..PARALLEL {
                let r = redemption(&w, &g, &cid(C_CONCURRENT, a, n)?);
                futs.push(Box::pin(store.consume_first_passkey_grant(r, NOW)));
            }
            let results = join_all(futs).await;
            let ok = results.iter().filter(|r| r.is_ok()).count();
            let lost = results.iter().filter(|r| **r == Err(AC)).count();
            if ok != 1 || lost != usize::from(PARALLEL) - 1 {
                return Err(at("exactly-one", a));
            }
            expect_fx(store, &w.p, fx(0, 1, 0, 1, 1, 1), "one-row", a).await?;
            expect_enrollment(store, &w.p, CredentialEnrollment::Enrolled, "enrolled", a).await?;
        }
        Ok(())
    })
}

/// 期限の境界。1 ms 前は成功、ちょうどと 1 ms 後は `Expired` で何も書かない。結果は渡した時刻だけで決まる（`AUDB-16`）。
fn expiry_boundary<S: GrantStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for a in 0..ATTEMPTS {
            for (i, placement) in TimePlacement::ALL.iter().enumerate() {
                for (j, point) in BoundaryPoint::ALL.iter().enumerate() {
                    let role = u8::try_from(i * 3 + j).map_err(|_| at("role", a))?;
                    let (w, g, c) = (
                        who(C_EXPIRY, a, role)?,
                        gid(C_EXPIRY, a, role)?,
                        cid(C_EXPIRY, a, role)?,
                    );
                    let exp = placement.expires_at_ms();
                    let now = point.now_ms(exp).ok_or_else(|| at("time", a))?;
                    seed(store, &w, a).await?;
                    store
                        .issue_first_passkey_grant(new_grant(&w, &g, exp))
                        .await
                        .map_err(|_| at("issue", a))?;
                    match point.expected() {
                        Validity::Valid => {
                            expect_find(store, &w, now, Some(&g), "find-valid", a).await?;
                            consume_ok(store, redemption(&w, &g, &c), now, "consume-valid", a)
                                .await?;
                            expect_fx(store, &w.p, fx(0, 1, 0, 1, 1, 1), "valid-rows", a).await?;
                        }
                        Validity::Expired => {
                            expect_find(store, &w, now, None, "find-expired", a).await?;
                            consume_err(store, redemption(&w, &g, &c), now, EXPIRED, "expired", a)
                                .await?;
                            expect_fx(store, &w.p, fx(1, 0, 0, 0, 1, 0), "expired-rows", a).await?;
                            expect_enrollment(
                                store,
                                &w.p,
                                CredentialEnrollment::NotEnrolled,
                                "expired-state",
                                a,
                            )
                            .await?;
                            // 渡した時刻だけで決まる: 期限内の時刻なら同じ許可が成功する。
                            let before = exp - 1;
                            consume_ok(store, redemption(&w, &g, &c), before, "retry", a).await?;
                        }
                    }
                }
            }
        }
        Ok(())
    })
}

/// 他の本人・他の鍵・他の `sid`・未知の ID は、期限切れでも一様に `AlreadyConsumed`。何も書かず、正しい消費は成功する。
fn binding_mismatch<S: GrantStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for a in 0..ATTEMPTS {
            let (w, other) = (who(C_MISMATCH, a, 0)?, who(C_MISMATCH, a, 1)?);
            let (g, unknown, c) = (
                gid(C_MISMATCH, a, 0)?,
                gid(C_MISMATCH, a, 1)?,
                cid(C_MISMATCH, a, 0)?,
            );
            seed_issue(store, &w, &g, a).await?;
            seed(store, &other, a).await?;
            for now in [NOW, EXP + 1] {
                let tries = [
                    (
                        "other-principal",
                        redemption_of(&g, &w.key, &w.sid, &other.p, &c),
                    ),
                    ("other-key", redemption_of(&g, &other.key, &w.sid, &w.p, &c)),
                    ("other-sid", redemption_of(&g, &w.key, &other.sid, &w.p, &c)),
                    (
                        "unknown-id",
                        redemption_of(&unknown, &w.key, &w.sid, &w.p, &c),
                    ),
                ];
                for (stage, r) in tries {
                    consume_err(store, r, now, AC, stage, a).await?;
                    expect_fx(store, &w.p, fx(1, 0, 0, 0, 1, 0), "unchanged", a).await?;
                    expect_fx(
                        store,
                        &other.p,
                        GrantEffects::default(),
                        "other-unchanged",
                        a,
                    )
                    .await?;
                }
            }
            consume_ok(store, redemption(&w, &g, &c), NOW, "positive-control", a).await?;
        }
        Ok(())
    })
}

/// 登録済みの本人への発行と消費は `AlreadyRegistered` で何も書かず、読み取りは `None`。
fn enrolled_rejects<S: GrantStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for a in 0..ATTEMPTS {
            let (w, late) = (who(C_ENROLLED, a, 0)?, who(C_ENROLLED, a, 1)?);
            let (g, g2) = (gid(C_ENROLLED, a, 0)?, gid(C_ENROLLED, a, 1)?);
            seed_issue(store, &w, &g, a).await?;
            store
                .register_credential(&NewCredential::new(w.p.clone(), cid(C_ENROLLED, a, 0)?))
                .await
                .map_err(|_| at("register", a))?;
            let r = store
                .issue_first_passkey_grant(new_grant(&w, &g2, EXP))
                .await;
            same(r, Err(AR), "issue-enrolled", a)?;
            let c = cid(C_ENROLLED, a, 1)?;
            consume_err(
                store,
                redemption(&w, &g, &c),
                NOW,
                AR,
                "consume-enrolled",
                a,
            )
            .await?;
            expect_find(store, &w, NOW, None, "find-enrolled", a).await?;
            expect_fx(store, &w.p, fx(1, 0, 0, 1, 1, 0), "enrolled-rows", a).await?;
            // 許可の無い登録済みの本人への発行も拒否で、何も書かない。
            seed(store, &late, a).await?;
            store
                .register_credential(&NewCredential::new(late.p.clone(), cid(C_ENROLLED, a, 2)?))
                .await
                .map_err(|_| at("register-late", a))?;
            let r = store
                .issue_first_passkey_grant(new_grant(&late, &g2, EXP))
                .await;
            same(r, Err(AR), "issue-late", a)?;
            expect_fx(store, &late.p, fx(0, 0, 0, 1, 0, 0), "late-rows", a).await?;
        }
        Ok(())
    })
}

/// 他の本人が登録済みの credential ID での消費は `AlreadyRegistered`。許可は未消費で、登録状態は未登録のまま。
fn duplicate_credential<S: GrantStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for a in 0..ATTEMPTS {
            let (winner, w) = (who(C_DUPLICATE, a, 0)?, who(C_DUPLICATE, a, 1)?);
            let (g, shared, fresh) = (
                gid(C_DUPLICATE, a, 0)?,
                cid(C_DUPLICATE, a, 0)?,
                cid(C_DUPLICATE, a, 1)?,
            );
            seed(store, &winner, a).await?;
            store
                .register_credential(&NewCredential::new(winner.p.clone(), shared.clone()))
                .await
                .map_err(|_| at("register-winner", a))?;
            seed_issue(store, &w, &g, a).await?;
            consume_err(store, redemption(&w, &g, &shared), NOW, AR, "duplicate", a).await?;
            expect_fx(store, &w.p, fx(1, 0, 0, 0, 1, 0), "rolled-back", a).await?;
            expect_enrollment(store, &w.p, CredentialEnrollment::NotEnrolled, "state", a).await?;
            consume_ok(
                store,
                redemption(&w, &g, &fresh),
                NOW,
                "positive-control",
                a,
            )
            .await?;
        }
        Ok(())
    })
}

/// 再発行を重ねても有効な許可は高々 1 件。旧い許可は使えず、同じ ID の発行は拒否して何も変えない。
fn reissue_at_most_one<S: GrantStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for a in 0..ATTEMPTS {
            // 順番に発行する。
            let w = who(C_REISSUE, a, 0)?;
            let ids: Vec<_> = (0..ISSUES)
                .map(|n| gid(C_REISSUE, a, n))
                .collect::<Result<_, _>>()?;
            seed(store, &w, a).await?;
            for g in &ids {
                issue_ok(store, &w, g, "issue-seq", a).await?;
            }
            let k = usize::from(ISSUES);
            expect_fx(store, &w.p, fx(1, 0, k - 1, 0, k, 0), "seq-rows", a).await?;
            let r = store
                .issue_first_passkey_grant(new_grant(&w, &ids[0], EXP))
                .await;
            same(r, Err(AR), "duplicate-id", a)?;
            expect_fx(store, &w.p, fx(1, 0, k - 1, 0, k, 0), "dup-unchanged", a).await?;
            expect_find(store, &w, NOW, Some(&ids[k - 1]), "seq-latest", a).await?;
            let old = redemption(&w, &ids[0], &cid(C_REISSUE, a, 0)?);
            consume_err(store, old, NOW, AC, "seq-old", a).await?;
            let new = redemption(&w, &ids[k - 1], &cid(C_REISSUE, a, 1)?);
            consume_ok(store, new, NOW, "seq-new", a).await?;

            // 同時に発行する。どれが残るかは決めず、1 件だけが残ることを見る。
            let v = who(C_REISSUE, a, 1)?;
            let cids: Vec<_> = (0..ISSUES)
                .map(|n| gid(C_REISSUE, a, 10 + n))
                .collect::<Result<_, _>>()?;
            seed(store, &v, a).await?;
            let futs: Vec<StoreFuture<'_>> = cids
                .iter()
                .map(|g| -> StoreFuture<'_> {
                    Box::pin(store.issue_first_passkey_grant(new_grant(&v, g, EXP)))
                })
                .collect();
            if join_all(futs).await.iter().any(|r| r.is_err()) {
                return Err(at("concurrent-issue", a));
            }
            expect_fx(store, &v.p, fx(1, 0, k - 1, 0, k, 0), "concurrent-rows", a).await?;
            let survivor = match store
                .find_pending_first_passkey_grant(&v.p, &v.sid, NOW)
                .await
            {
                Ok(Some(f)) => f.id().clone(),
                _ => return Err(at("concurrent-find", a)),
            };
            for (n, g) in cids.iter().enumerate() {
                let c = cid(C_REISSUE, a, 20 + u8::try_from(n).map_err(|_| at("n", a))?)?;
                if g != &survivor {
                    consume_err(store, redemption(&v, g, &c), NOW, AC, "concurrent-old", a).await?;
                }
            }
            consume_ok(
                store,
                redemption(&v, &survivor, &cid(C_REISSUE, a, 30)?),
                NOW,
                "survivor",
                a,
            )
            .await?;
        }
        Ok(())
    })
}

/// 再発行と旧い許可の消費の競合。両方の成功は 0 件で、どちらが先でも結果は直列の 2 通りのどちらか。
fn reissue_consume_race<S: GrantStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for a in 0..ATTEMPTS {
            let w = who(C_RACE, a, 0)?;
            let (g1, g2, c) = (gid(C_RACE, a, 0)?, gid(C_RACE, a, 1)?, cid(C_RACE, a, 0)?);
            seed_issue(store, &w, &g1, a).await?;
            let reissue: StoreFuture<'_> =
                Box::pin(store.issue_first_passkey_grant(new_grant(&w, &g2, EXP)));
            let consume: StoreFuture<'_> =
                Box::pin(store.consume_first_passkey_grant(redemption(&w, &g1, &c), NOW));
            // 試行の偶奇で出す順を入れ替え、どちらの向きも測る。
            let (results, consume_at) = if a % 2 == 0 {
                (join_all(vec![reissue, consume]).await, 1)
            } else {
                (join_all(vec![consume, reissue]).await, 0)
            };
            let (con, iss) = (&results[consume_at], &results[1 - consume_at]);
            if con.is_ok() && iss.is_ok() {
                return Err(at("both-succeeded", a));
            }
            if con.is_ok() {
                same(*iss, Err(AR), "reissue-after-consume", a)?;
                expect_fx(store, &w.p, fx(0, 1, 0, 1, 1, 1), "consume-won", a).await?;
            } else {
                same(*con, Err(AC), "consume-after-reissue", a)?;
                same(*iss, Ok(()), "reissue-won", a)?;
                expect_fx(store, &w.p, fx(1, 0, 1, 0, 2, 0), "reissue-won-rows", a).await?;
            }
        }
        Ok(())
    })
}

/// 連結の解除・接続の無効・本人の無効の後は、消費が `AlreadyConsumed`、読み取りが `None`で、何も書かない。
/// 印を付けない対照は成功する。順番に実行した場合だけを見る（同時の解除との競合は `TASK-794` の後）。
fn inactive_binding<S: GrantStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for a in 0..ATTEMPTS {
            for role in 0..4u8 {
                let (w, g, c) = (
                    who(C_INACTIVE, a, role)?,
                    gid(C_INACTIVE, a, role)?,
                    cid(C_INACTIVE, a, role)?,
                );
                seed_issue(store, &w, &g, a).await?;
                let marked = match role {
                    0 => store.mark_identity_unlinked(&w.key).await,
                    1 => store.mark_connection_inactive(w.key.connection_id()).await,
                    2 => store.mark_principal_inactive(&w.p).await,
                    _ => Ok(()),
                };
                marked.map_err(|_| at("mark", a))?;
                if role == 3 {
                    expect_find(store, &w, NOW, Some(&g), "control-find", a).await?;
                    consume_ok(store, redemption(&w, &g, &c), NOW, "control-consume", a).await?;
                    continue;
                }
                expect_find(store, &w, NOW, None, "find-inactive", a).await?;
                consume_err(
                    store,
                    redemption(&w, &g, &c),
                    NOW,
                    AC,
                    "consume-inactive",
                    a,
                )
                .await?;
                expect_fx(store, &w.p, fx(1, 0, 0, 0, 1, 0), "inactive-rows", a).await?;
                expect_enrollment(store, &w.p, CredentialEnrollment::NotEnrolled, "state", a)
                    .await?;
            }
        }
        Ok(())
    })
}

/// 読み取りは一致する本人と `sid` の有効な許可だけを返し、状態を変えない。
fn find_binding<S: GrantStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for a in 0..ATTEMPTS {
            let (w, other) = (who(C_FIND, a, 0)?, who(C_FIND, a, 1)?);
            let (g1, g2) = (gid(C_FIND, a, 0)?, gid(C_FIND, a, 1)?);
            seed_issue(store, &w, &g1, a).await?;
            seed(store, &other, a).await?;
            expect_find(store, &w, NOW, Some(&g1), "match", a).await?;
            // 他の本人・他の `sid`（許可の ID を知っていても渡す先が違えば返さない）・期限切れ。
            let probes = [
                ("other-principal", &other.p, &w.sid, NOW),
                ("other-sid", &w.p, &other.sid, NOW),
                ("expired", &w.p, &w.sid, EXP),
            ];
            for (stage, p, sid, now) in probes {
                match store.find_pending_first_passkey_grant(p, sid, now).await {
                    Ok(None) => {}
                    _ => return Err(at(stage, a)),
                }
            }
            expect_fx(store, &w.p, fx(1, 0, 0, 0, 1, 0), "find-reads-only", a).await?;
            // 取り消された許可は返さず、新しい許可を返す。
            issue_ok(store, &w, &g2, "reissue", a).await?;
            expect_find(store, &w, NOW, Some(&g2), "latest", a).await?;
            consume_ok(
                store,
                redemption(&w, &g2, &cid(C_FIND, a, 0)?),
                NOW,
                "consume",
                a,
            )
            .await?;
            expect_find(store, &w, NOW, None, "consumed", a).await?;
        }
        Ok(())
    })
}

/// 復元の後の失効し直し（`ORST-23`・`D-2026-12-12-15`）。使える許可を全部取り消した後の消費の成功は 0 件。
/// 登録状態の行は失効の対象ではない（記録者の読み）。消費済みは変わらず、取り消し後の発行し直しは成功する。
fn revoke_all_then_consume_zero<S: GrantStore>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for a in 0..ATTEMPTS {
            let (pa, pb, pc, pd) = (
                who(C_REVOKE_ALL, a, 0)?,
                who(C_REVOKE_ALL, a, 1)?,
                who(C_REVOKE_ALL, a, 2)?,
                who(C_REVOKE_ALL, a, 3)?,
            );
            let ids: Vec<_> = (0..5)
                .map(|n| gid(C_REVOKE_ALL, a, n))
                .collect::<Result<_, _>>()?;
            seed_issue(store, &pa, &ids[0], a).await?;
            issue_ok(store, &pa, &ids[1], "reissue", a).await?;
            seed_issue(store, &pb, &ids[2], a).await?;
            seed(store, &pc, a).await?;
            seed_issue(store, &pd, &ids[3], a).await?;
            consume_ok(
                store,
                redemption(&pd, &ids[3], &cid(C_REVOKE_ALL, a, 3)?),
                NOW,
                "done",
                a,
            )
            .await?;
            store
                .revoke_all_usable_first_passkey_grants()
                .await
                .map_err(|_| at("revoke-all", a))?;
            let c = cid(C_REVOKE_ALL, a, 0)?;
            consume_err(store, redemption(&pa, &ids[1], &c), NOW, AC, "a-latest", a).await?;
            consume_err(store, redemption(&pa, &ids[0], &c), NOW, AC, "a-old", a).await?;
            consume_err(store, redemption(&pb, &ids[2], &c), NOW, AC, "b", a).await?;
            expect_find(store, &pa, NOW, None, "find-a", a).await?;
            expect_find(store, &pb, NOW, None, "find-b", a).await?;
            expect_fx(store, &pa.p, fx(0, 0, 2, 0, 2, 0), "a-rows", a).await?;
            expect_fx(store, &pb.p, fx(0, 0, 1, 0, 1, 0), "b-rows", a).await?;
            expect_fx(store, &pc.p, GrantEffects::default(), "c-rows", a).await?;
            expect_fx(store, &pd.p, fx(0, 1, 0, 1, 1, 1), "d-rows", a).await?;
            for p in [&pa.p, &pb.p, &pc.p] {
                expect_enrollment(store, p, CredentialEnrollment::NotEnrolled, "state", a).await?;
            }
            expect_enrollment(store, &pd.p, CredentialEnrollment::Enrolled, "d-state", a).await?;
            // 発行し直すと使える。
            issue_ok(store, &pa, &ids[4], "issue-again", a).await?;
            let again = redemption(&pa, &ids[4], &cid(C_REVOKE_ALL, a, 4)?);
            consume_ok(store, again, NOW, "consume-again", a).await?;
        }
        Ok(())
    })
}
