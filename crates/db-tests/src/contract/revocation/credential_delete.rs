//! passkey の削除（認証手段の失効）が全セッション・系列の失効と 1 回の呼び出しでそろうことの契約テスト（TASK-608 5/8。AUDB-47・SESS-33）。
//!
//! 操作中のセッションを残さず全て失効させる形（`SESS-33` の確定の範囲の形）に加え、残す形（`SESS-34`・検討中）の
//! 失効の印・通知の件数・残したセッションの作成時刻と絶対期限、操作中のセッションが無効な削除の拒否（`SESS-38`）を見る。
//! 無操作の期限とスコープの境界は `credential::delete_condition` の表が見る（この表はセッションを作る口を持たない）。
//! 削除の前に失効していたセッションの系列も失効することを見る（`D-2026-12-31-3` の (3)(t)）。
//! 拒否（他人の・未知の・失効済みの認証手段）は、操作中のセッションを残すかによらず変わらない。
//! 同じトランザクションであることの契約上の証拠は、注入（`notice.rs`・6/8）と変異 M13-1 が持つ。この束は、1 回の呼び出しの結果がそろうことと、
//! 拒否のとき何も変わらないことだけを見る。ケースの id・型の名前はすべて仮称で人の確認待ち。試験の回数は要件の値ではない（AUDB-23）。
//! 参照実装・偽の実装での合格は、組込み先の合格にも `AUDB-47`・`SESS-33` の確定にも数えない（ACPT-7）。
//! 失敗の理由は段の名前・本人の番号・欄の名前だけで、ID・セッション値・`jti` を出さない（SECR-23〜27）。

use super::principal_notice::{
    PrincipalNoticeCounts, PrincipalNoticeMarks, PrincipalNoticeReadBack, PrincipalNoticeSeed,
    expected_lineage_notices, expected_session_notices,
};
use super::principal_scope::{
    PrincipalScopeFixture, PrincipalScopeMarks, PrincipalScopeReadBack, PrincipalScopeSeed,
    PrincipalScopeState, principal_scope_fixture,
};
use crate::contract::invitation::issue::random_hex;
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ActingSessionAfter, ActingSessionCondition, AuthenticatedSession, ChangeKind, CredentialId,
    CredentialRevocation, PrincipalId, Recorded, Rejection, RevocationStore, SessionId, StoreError,
};
use std::future::Future;

/// 繰り返す回数（試験の値で要件の値ではない）。
const ATTEMPTS: usize = 20;

/// 試験専用の読み返し（仮称・観測専用）。既定の実装は置かない（HOST-23）。
pub trait CredentialDeleteReadBack: Send + Sync {
    /// 束の本人 A・B の認証手段の失効の印（0 = A、1 = B）。
    fn read_credential_marks(
        &self,
        fixture: &PrincipalScopeFixture,
    ) -> impl Future<Output = Result<[bool; 2], StoreError>> + Send;
}

/// セッション 1 件の作成時刻と絶対期限（UTC ミリ秒。仮称・観測専用）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CredentialDeleteSessionTimes {
    /// 作成時刻。
    pub created_at_ms: i64,
    /// 絶対期限。
    pub expires_at_ms: i64,
}

/// 試験専用の時刻の読み返し（仮称・観測専用）。既定の実装は置かない（HOST-23）。
pub trait CredentialDeleteSessionTimesReadBack: Send + Sync {
    /// 保存した行の値を返す。行が無ければ `Err`（失効の有無は問わない）。
    fn read_session_times(
        &self,
        session: &SessionId,
    ) -> impl Future<Output = Result<CredentialDeleteSessionTimes, StoreError>> + Send;
}

trait Stores:
    RevocationStore
    + PrincipalScopeSeed
    + PrincipalScopeReadBack
    + PrincipalNoticeSeed
    + PrincipalNoticeReadBack
    + CredentialDeleteReadBack
    + CredentialDeleteSessionTimesReadBack
{
}
impl<T> Stores for T where
    T: RevocationStore
        + PrincipalScopeSeed
        + PrincipalScopeReadBack
        + PrincipalNoticeSeed
        + PrincipalNoticeReadBack
        + CredentialDeleteReadBack
        + CredentialDeleteSessionTimesReadBack
{
}

/// 認証手段の失効とセッション失効の 1 操作のケース表（`AUDB-47`・`SESS-33`・`SESS-34`）。
pub fn credential_delete_cases<
    S: RevocationStore
        + PrincipalScopeSeed
        + PrincipalScopeReadBack
        + PrincipalNoticeSeed
        + PrincipalNoticeReadBack
        + CredentialDeleteReadBack
        + CredentialDeleteSessionTimesReadBack,
>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "AUDB-47/credential-delete-all-sessions",
            run: all_sessions::<S>,
        },
        Case {
            id: "AUDB-47/credential-delete-twice",
            run: twice::<S>,
        },
        Case {
            id: "AUDB-47/credential-delete-rejected",
            run: rejected::<S>,
        },
        Case {
            id: "AUDB-47/credential-delete-keep-session",
            run: keep_session::<S>,
        },
        Case {
            id: "AUDB-47/credential-delete-revoked-keep",
            run: revoked_keep::<S>,
        },
        Case {
            id: "AUDB-47/credential-delete-acting-invalid",
            run: acting_invalid::<S>,
        },
        Case {
            id: "AUDB-47/credential-delete-revoked-session",
            run: revoked_session::<S>,
        },
    ]
}

/// 全セッション・系列が失効し、登録とその系列は変わらない A の印。
fn a_revoked() -> PrincipalScopeMarks {
    PrincipalScopeMarks {
        sessions: [true; 2],
        agent: false,
        session_lineages: [true; 2],
        agent_lineage: false,
    }
}

fn a_notices() -> PrincipalNoticeMarks {
    PrincipalNoticeMarks {
        sessions: [expected_session_notices(true); 2],
        agent: 0,
        session_lineages: [expected_lineage_notices(true); 2],
        agent_lineage: 0,
    }
}

struct Want {
    creds: [bool; 2],
    scope: PrincipalScopeState,
    notices: PrincipalNoticeCounts,
}

fn want_clean() -> Want {
    Want {
        creds: [false; 2],
        scope: PrincipalScopeState::default(),
        notices: PrincipalNoticeCounts::default(),
    }
}

fn want_deleted() -> Want {
    Want {
        creds: [true, false],
        scope: PrincipalScopeState {
            who: [a_revoked(), PrincipalScopeMarks::default()],
        },
        notices: PrincipalNoticeCounts {
            who: [a_notices(), PrincipalNoticeMarks::default()],
            records: 1,
        },
    }
}

/// A のセッション 0 を残した形。残したセッションとその系列は、失効も通知も無い。
fn want_kept() -> Want {
    let mut want = want_deleted();
    let marks = &mut want.scope.who[0];
    marks.sessions[0] = false;
    marks.session_lineages[0] = false;
    let notices = &mut want.notices.who[0];
    notices.sessions[0] = expected_session_notices(false);
    notices.session_lineages[0] = expected_lineage_notices(false);
    want
}

async fn check<S: Stores>(
    store: &S,
    fx: &PrincipalScopeFixture,
    op_at: i64,
    want: &Want,
    label: &str,
) -> Result<(), String> {
    let creds = store
        .read_credential_marks(fx)
        .await
        .map_err(|_| format!("{label}: read credentials failed"))?;
    if creds != want.creds {
        return Err(format!("{label}: credential marks differ"));
    }
    let scope = store
        .read_principal_scope(fx)
        .await
        .map_err(|_| format!("{label}: read back failed"))?;
    if let Some(who) = (0..2).find(|i| scope.who[*i] != want.scope.who[*i]) {
        return Err(format!("{label}: scope principal {who} differs"));
    }
    let got = store
        .count_principal_notices(fx, op_at)
        .await
        .map_err(|_| format!("{label}: count failed"))?;
    if let Some(who) = (0..2).find(|i| got.who[*i] != want.notices.who[*i]) {
        return Err(format!("{label}: notices principal {who} differs"));
    }
    if got.records != want.notices.records {
        return Err(format!("{label}: records differ"));
    }
    Ok(())
}

async fn setup<S: Stores>(
    store: &S,
    seq: usize,
    label: &str,
) -> Result<(PrincipalScopeFixture, i64), String> {
    let fx = principal_scope_fixture(seq).ok_or("fixture")?;
    store
        .seed_principal_scope(&fx)
        .await
        .map_err(|_| format!("{label}: seed failed"))?;
    store
        .seed_session_clients(&fx)
        .await
        .map_err(|_| format!("{label}: seed clients failed"))?;
    // 1 試行ごとに時刻を 4 つ使う（記録の時刻が次の束と重ならない）。
    let op_at = fx.at_ms() + 1;
    check(
        store,
        &fx,
        op_at,
        &want_clean(),
        &format!("{label}: fixture not clean"),
    )
    .await?;
    Ok((fx, op_at))
}

/// 認証手段の口を 1 回呼ぶ。`acting` は `principal` の操作中として渡すセッション。
async fn delete<S: RevocationStore>(
    store: &S,
    principal: &PrincipalId,
    credential: &CredentialId,
    acting: &SessionId,
    after: ActingSessionAfter,
    at_ms: i64,
) -> Result<(), StoreError> {
    let session = AuthenticatedSession::new(acting.clone(), principal.clone());
    let condition = ActingSessionCondition::new(session, at_ms);
    let r = CredentialRevocation::new(condition, credential.clone(), after);
    store
        .revoke_credential_with_notice(Recorded::new(r, ChangeKind::Revocation))
        .await
}

const AFTERS: [ActingSessionAfter; 2] = [ActingSessionAfter::Revoke, ActingSessionAfter::Keep];

fn is_rejected(r: &Result<(), StoreError>) -> bool {
    matches!(r, Err(StoreError::Rejected(_)))
}

/// 認証手段の失効 1 回で、本人 A の全セッション・系列の失効、通知、記録がそろい、登録と他の本人は変わらない。
fn all_sessions<S: Stores>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for n in 0..ATTEMPTS {
            let label = format!("credential-delete-all-sessions attempt {n}");
            let (fx, op_at) = setup(store, 20001 + 4 * n, &label).await?;
            let session = &fx.sessions(0)[0];
            let revoke = ActingSessionAfter::Revoke;
            let (who, credential) = (fx.principal(0), fx.credential(0));
            delete(store, who, credential, session, revoke, op_at)
                .await
                .map_err(|_| format!("{label}: revoke failed"))?;
            check(store, &fx, op_at, &want_deleted(), &label).await?;
        }
        Ok(())
    })
}

/// 2 回目の呼び出しに渡す操作中のセッションの形。
#[derive(Clone, Copy)]
enum Second {
    Revoking,
    Keeping,
    Unstored,
    /// 別の本人の有効なセッション。
    Foreign,
}

/// 失効済みの認証手段への 2 回目は拒否され、印も通知も増えず、2 回目の時刻の記録は 0 件。
/// 1 回目（本人 A のセッション 0 を残すか）と、2 回目の操作中のセッション（セッション 0・保存先に無い値・
/// 別の本人の有効なセッション）の組で流す。
/// 2 回目の拒否は、残したセッションを失効させない。
fn twice<S: Stores>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let unstored = SessionId::new(random_hex()).ok_or("unstored session")?;
        let pairs = [
            ("revoked then revoking", false, Second::Revoking),
            ("kept then keeping", true, Second::Keeping),
            ("revoked then keeping", false, Second::Keeping),
            ("kept then revoking", true, Second::Revoking),
            ("revoked then unstored", false, Second::Unstored),
            ("kept then unstored", true, Second::Unstored),
            ("revoked then foreign", false, Second::Foreign),
            ("kept then foreign", true, Second::Foreign),
        ];
        for (i, (shape, first, second)) in pairs.into_iter().enumerate() {
            for n in 0..ATTEMPTS {
                let label = format!("credential-delete-twice {shape} attempt {n}");
                let (fx, op_at) = setup(store, 21001 + 4 * (ATTEMPTS * i + n), &label).await?;
                let (who, credential) = (fx.principal(0), fx.credential(0));
                let session = &fx.sessions(0)[0];
                let first_after = AFTERS[usize::from(first)];
                let (acting, after) = match second {
                    Second::Revoking => (session, ActingSessionAfter::Revoke),
                    Second::Keeping => (session, ActingSessionAfter::Keep),
                    Second::Unstored => (&unstored, ActingSessionAfter::Keep),
                    Second::Foreign => (&fx.sessions(1)[0], ActingSessionAfter::Keep),
                };
                let want = if first { want_kept() } else { want_deleted() };
                delete(store, who, credential, session, first_after, op_at)
                    .await
                    .map_err(|_| format!("{label}: revoke failed"))?;
                check(store, &fx, op_at, &want, &format!("{label} first")).await?;
                let again = delete(store, who, credential, acting, after, op_at + 1).await;
                if !is_rejected(&again) {
                    return Err(format!("{label}: second revoke not rejected"));
                }
                check(store, &fx, op_at, &want, &format!("{label} after")).await?;
                let later = store
                    .count_principal_notices(&fx, op_at + 1)
                    .await
                    .map_err(|_| format!("{label}: count failed"))?;
                if later.records != 0 {
                    return Err(format!("{label}: second records differ"));
                }
            }
        }
        Ok(())
    })
}

/// 本人に属さない・未知の認証手段の指定は拒否され、認証手段もセッションも系列も通知も記録も変わらない。
/// 操作中のセッション（本人の有効なものを残さない・残す、保存先に無い値、他人の認証手段の持ち主の有効な
/// セッション）の 4 通りで流す。
fn rejected<S: Stores>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let unstored = SessionId::new(random_hex()).ok_or("unstored session")?;
        for n in 0..ATTEMPTS {
            let label = format!("credential-delete-rejected attempt {n}");
            let (fx, op_at) = setup(store, 22001 + 4 * n, &label).await?;
            let unknown_id = CredentialId::new(vec![0xD1; 16]).ok_or("credential id")?;
            // 拒否は何も変えないので、束は作り直さない。
            for (shape, acting, after) in [
                ("revoking", &fx.sessions(0)[0], ActingSessionAfter::Revoke),
                ("keeping", &fx.sessions(0)[0], ActingSessionAfter::Keep),
                ("unstored", &unstored, ActingSessionAfter::Keep),
                // 認可の主語をセッションの持ち主から取る保存先を通さない。
                ("other owner", &fx.sessions(1)[0], ActingSessionAfter::Keep),
            ] {
                for (target, credential) in [("other", fx.credential(1)), ("unknown", &unknown_id)]
                {
                    let label = format!("{label} {target} {shape}");
                    let who = fx.principal(0);
                    let r = delete(store, who, credential, acting, after, op_at).await;
                    if !is_rejected(&r) {
                        return Err(format!("{label}: not rejected"));
                    }
                    check(store, &fx, op_at, &want_clean(), &label).await?;
                }
            }
        }
        Ok(())
    })
}

/// 操作中のセッションを残すと、その `sid` と系列は失効も通知も無く、作成時刻と絶対期限は変わらない。
/// 他のセッションと系列は失効して通知が積まれる。
/// 0 件は空の確かめではない（セッション 0 にもクライアントが結び付き、`None` の形では通知が積まれる）。
fn keep_session<S: Stores>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for n in 0..ATTEMPTS {
            let label = format!("credential-delete-keep-session attempt {n}");
            let (fx, op_at) = setup(store, 23001 + 4 * n, &label).await?;
            let kept = &fx.sessions(0)[0];
            let before = store
                .read_session_times(kept)
                .await
                .map_err(|_| format!("{label}: read times failed"))?;
            // 空の一致で通さない（AUDB-6）。
            if before.created_at_ms >= before.expires_at_ms {
                return Err(format!("{label}: prepared times unusable"));
            }
            let (who, credential) = (fx.principal(0), fx.credential(0));
            delete(
                store,
                who,
                credential,
                kept,
                ActingSessionAfter::Keep,
                op_at,
            )
            .await
            .map_err(|_| format!("{label}: revoke failed"))?;
            check(store, &fx, op_at, &want_kept(), &label).await?;
            let after = store
                .read_session_times(kept)
                .await
                .map_err(|_| format!("{label}: read times failed"))?;
            if after != before {
                return Err(format!("{label}: kept session times differ"));
            }
        }
        Ok(())
    })
}

/// 操作中のセッションが失効済みの削除は、残すかによらず拒否し、認証手段もほかのセッションと系列も変えない。
fn revoked_keep<S: Stores>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for n in 0..ATTEMPTS {
            let label = format!("credential-delete-revoked-keep attempt {n}");
            let (fx, op_at) = setup(store, 24001 + 4 * n, &label).await?;
            store
                .revoke_session_mark_only(&fx, 0, 0, fx.at_ms())
                .await
                .map_err(|_| format!("{label}: prepare failed"))?;
            let mut pre = want_clean();
            pre.scope.who[0].sessions[0] = true;
            check(store, &fx, op_at, &pre, &format!("{label} pre")).await?;
            for after in AFTERS {
                let (who, credential) = (fx.principal(0), fx.credential(0));
                let r = delete(store, who, credential, &fx.sessions(0)[0], after, op_at).await;
                expect_refused(r, &label)?;
                check(store, &fx, op_at, &pre, &label).await?;
            }
        }
        Ok(())
    })
}

/// 操作中の条件の拒否は、理由を区別しない同じ拒否（`THRT-25`）。
fn expect_refused(result: Result<(), StoreError>, label: &str) -> Result<(), String> {
    if result == Err(StoreError::Rejected(Rejection::AlreadyConsumed)) {
        Ok(())
    } else {
        Err(format!("{label}: not refused"))
    }
}

/// 本人の認証手段でも、操作中のセッションが保存先に無い・別の本人の・失効済み・絶対期限ちょうどなら拒否し、
/// 認証手段・セッション・系列・通知・変更の記録は変わらない（`SESS-38`・`D-2026-12-26-1` の (3)(l)）。
/// 対照は、同じ認証手段の有効なセッションでの削除。
fn acting_invalid<S: Stores>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let unstored = SessionId::new(random_hex()).ok_or("unstored session")?;
        for n in 0..ATTEMPTS {
            let label = format!("credential-delete-acting-invalid attempt {n}");
            let (fx, op_at) = setup(store, 26001 + 4 * n, &label).await?;
            let (who, credential) = (fx.principal(0), fx.credential(0));
            let valid = &fx.sessions(0)[0];
            let expires = store
                .read_session_times(valid)
                .await
                .map_err(|_| format!("{label}: read times failed"))?
                .expires_at_ms;
            store
                .revoke_session_mark_only(&fx, 0, 1, fx.at_ms())
                .await
                .map_err(|_| format!("{label}: prepare failed"))?;
            let mut pre = want_clean();
            pre.scope.who[0].sessions[1] = true;
            for (shape, acting, at_ms) in [
                ("unstored", &unstored, op_at),
                ("other principal", &fx.sessions(1)[0], op_at),
                ("revoked", &fx.sessions(0)[1], op_at),
                ("at the expiry", valid, expires),
            ] {
                for after in AFTERS {
                    let label = format!("{label} {shape}");
                    let r = delete(store, who, credential, acting, after, at_ms).await;
                    expect_refused(r, &label)?;
                    check(store, &fx, op_at, &pre, &label).await?;
                    check(store, &fx, at_ms, &pre, &label).await?;
                }
            }
            delete(
                store,
                who,
                credential,
                valid,
                ActingSessionAfter::Keep,
                op_at,
            )
            .await
            .map_err(|_| format!("{label}: control failed"))?;
            let mut want = want_kept();
            want.notices.who[0].sessions[1] = expected_session_notices(false);
            check(store, &fx, op_at, &want, &format!("{label} control")).await?;
        }
        Ok(())
    })
}

/// 削除の前に失効していたセッションの系列も失効し、通知は系列の分だけ積む（`D-2026-12-31-3` の (3)(s)(t)）。
/// 操作中のセッションを残さない形と残す形で流す。
fn revoked_session<S: Stores>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for n in 0..ATTEMPTS {
            for (at, kept) in [(0, false), (1, true)] {
                let label = format!("credential-delete-revoked-session kept {kept} attempt {n}");
                let (fx, op_at) = setup(store, 25001 + 4 * (2 * n + at), &label).await?;
                store
                    .revoke_session_mark_only(&fx, 0, 1, fx.at_ms())
                    .await
                    .map_err(|_| format!("{label}: prepare failed"))?;
                // 準備が系列まで失効させると、削除の確かめが空になる（AUDB-6）。
                let mut pre = want_clean();
                pre.scope.who[0].sessions[1] = true;
                check(store, &fx, op_at, &pre, &format!("{label} pre")).await?;
                let after = AFTERS[usize::from(kept)];
                let (who, credential) = (fx.principal(0), fx.credential(0));
                delete(store, who, credential, &fx.sessions(0)[0], after, op_at)
                    .await
                    .map_err(|_| format!("{label}: revoke failed"))?;
                let mut want = if kept { want_kept() } else { want_deleted() };
                want.notices.who[0].sessions[1] = expected_session_notices(false);
                check(store, &fx, op_at, &want, &label).await?;
            }
        }
        Ok(())
    })
}
