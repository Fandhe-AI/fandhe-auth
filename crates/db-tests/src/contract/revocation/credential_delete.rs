//! passkey の削除（認証手段の失効）が全セッション・系列の失効と 1 回の呼び出しでそろうことの契約テスト（TASK-608 5/8。AUDB-47・SESS-33）。
//!
//! `keep_session = None`（全て失効させる形。`SESS-33` の確定の範囲の形）に加え、操作中のセッションを残す形（`SESS-34`・検討中）の
//! 失効の印・通知の件数・残したセッションの作成時刻と絶対期限、失効済みの `keep_session` を残さないことを見る。
//! 削除の前に失効していたセッションの系列も失効することを見る（`D-2026-12-31-3` の (3)(t)）。
//! 拒否（他人の・未知の・失効済みの認証手段）は `keep_session` の有無で変わらない。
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
    ChangeKind, CredentialId, CredentialRevocation, Recorded, RevocationStore, SessionId,
    StoreError,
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

/// 認証手段の口を 1 回呼ぶ。`keep` は残す操作中のセッション。
async fn delete<S: RevocationStore>(
    store: &S,
    principal: &fandhe_auth_core::db_contract::PrincipalId,
    credential: &CredentialId,
    keep: Option<&SessionId>,
    at_ms: i64,
) -> Result<(), StoreError> {
    let r = CredentialRevocation::new(principal.clone(), credential.clone(), keep.cloned(), at_ms);
    store
        .revoke_credential_with_notice(Recorded::new(r, ChangeKind::Revocation))
        .await
}

fn is_rejected(r: &Result<(), StoreError>) -> bool {
    matches!(r, Err(StoreError::Rejected(_)))
}

/// 認証手段の失効 1 回で、本人 A の全セッション・系列の失効、通知、記録がそろい、登録と他の本人は変わらない。
fn all_sessions<S: Stores>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for n in 0..ATTEMPTS {
            let label = format!("credential-delete-all-sessions attempt {n}");
            let (fx, op_at) = setup(store, 20001 + 4 * n, &label).await?;
            delete(store, fx.principal(0), fx.credential(0), None, op_at)
                .await
                .map_err(|_| format!("{label}: revoke failed"))?;
            check(store, &fx, op_at, &want_deleted(), &label).await?;
        }
        Ok(())
    })
}

/// 2 回目の呼び出しに渡す `keep_session`。
#[derive(Clone, Copy)]
enum Second {
    Absent,
    Session,
    Unstored,
    /// 別の本人の有効なセッション。
    Foreign,
}

/// 失効済みの認証手段への 2 回目は拒否され、印も通知も増えず、2 回目の時刻の記録は 0 件。
/// 1 回目の `keep_session`（なし・本人 A のセッション 0）と、2 回目の `keep_session`（なし・セッション 0・保存先に無い値・
/// 別の本人の有効なセッション）の組で流す。
/// 2 回目の拒否は、残したセッションを失効させない。
fn twice<S: Stores>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let unstored = SessionId::new(random_hex()).ok_or("unstored session")?;
        let pairs = [
            ("none then none", false, Second::Absent),
            ("kept then kept", true, Second::Session),
            ("none then session", false, Second::Session),
            ("kept then none", true, Second::Absent),
            ("none then unstored", false, Second::Unstored),
            ("kept then unstored", true, Second::Unstored),
            ("none then foreign", false, Second::Foreign),
            ("kept then foreign", true, Second::Foreign),
        ];
        for (i, (shape, first, second)) in pairs.into_iter().enumerate() {
            for n in 0..ATTEMPTS {
                let label = format!("credential-delete-twice {shape} attempt {n}");
                let (fx, op_at) = setup(store, 21001 + 4 * (ATTEMPTS * i + n), &label).await?;
                let session = &fx.sessions(0)[0];
                let first_keep = first.then_some(session);
                let second_keep = match second {
                    Second::Absent => None,
                    Second::Session => Some(session),
                    Second::Unstored => Some(&unstored),
                    Second::Foreign => Some(&fx.sessions(1)[0]),
                };
                let want = if first { want_kept() } else { want_deleted() };
                delete(store, fx.principal(0), fx.credential(0), first_keep, op_at)
                    .await
                    .map_err(|_| format!("{label}: revoke failed"))?;
                check(store, &fx, op_at, &want, &format!("{label} first")).await?;
                let again = delete(
                    store,
                    fx.principal(0),
                    fx.credential(0),
                    second_keep,
                    op_at + 1,
                )
                .await;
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
/// `keep_session` が無い・本人の有効なセッション・保存先に無い値・別の本人（他人の認証手段の持ち主）の
/// 有効なセッションの 4 通りで流す。
fn rejected<S: Stores>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let unstored = SessionId::new(random_hex()).ok_or("unstored session")?;
        for n in 0..ATTEMPTS {
            let label = format!("credential-delete-rejected attempt {n}");
            let (fx, op_at) = setup(store, 22001 + 4 * n, &label).await?;
            let unknown_id = CredentialId::new(vec![0xD1; 16]).ok_or("credential id")?;
            // 拒否は何も変えないので、束は作り直さない。
            for (shape, keep) in [
                ("without keep", None),
                ("live keep", Some(&fx.sessions(0)[0])),
                ("unstored keep", Some(&unstored)),
                // 認可の主語を `keep_session` の持ち主から取る保存先を通さない。
                ("other owner keep", Some(&fx.sessions(1)[0])),
            ] {
                for (target, credential) in [("other", fx.credential(1)), ("unknown", &unknown_id)]
                {
                    let label = format!("{label} {target} {shape}");
                    let r = delete(store, fx.principal(0), credential, keep, op_at).await;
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
            delete(store, fx.principal(0), fx.credential(0), Some(kept), op_at)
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

/// 失効済みの `keep_session` は残す対象にならず、その系列も失効する。先に失効していた `sid` の通知は積まない。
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
            let keep = Some(&fx.sessions(0)[0]);
            delete(store, fx.principal(0), fx.credential(0), keep, op_at)
                .await
                .map_err(|_| format!("{label}: revoke failed"))?;
            let mut want = want_deleted();
            want.notices.who[0].sessions[0] = expected_session_notices(false);
            check(store, &fx, op_at, &want, &label).await?;
        }
        Ok(())
    })
}

/// 削除の前に失効していたセッションの系列も失効し、通知は系列の分だけ積む（`D-2026-12-31-3` の (3)(s)(t)）。
/// `keep_session` が無い形と、別の有効なセッションを残す形で流す。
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
                let keep = kept.then(|| &fx.sessions(0)[0]);
                delete(store, fx.principal(0), fx.credential(0), keep, op_at)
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
