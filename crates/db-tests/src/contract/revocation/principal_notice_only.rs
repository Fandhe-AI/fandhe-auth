//! 本人単位・認証手段の失効が失敗したとき、通知の記録だけが残り対象が失効していない状態が 0 件であることの契約テスト（TASK-608 7/8。AUDB-47）。
//!
//! 出典は `TASK-608` の記録の 1/8 節 5 と PoC-15 手順 15 (b) の「通知だけ」の状態 0 件。
//! 判定は「操作の前後で通知（または記録）が増えた対象が、その操作で新しく失効していない」ことだけで、
//! 系列の通知の件数には依存しない。「一部だけの失効」は 6/8 が持つ。
//! 名前・型・ケースの id はすべて仮称で人の確認待ち。試験の回数は要件の値ではない（AUDB-23）。
//! 参照実装・偽の実装での合格は、組込み先の合格にも `AUDB-47` の確定にも数えない（ACPT-7）。
//! 失敗の理由は口・点・本人の番号・欄の名前だけで、ID・セッション値・`jti` を出さない（SECR-23〜27）。

use super::credential_delete::CredentialDeleteReadBack;
use super::principal_injection::{
    CREDENTIAL_POINTS, Op, PRINCIPAL_POINTS, PrincipalInterruptedRevoke, SESSIONS_POINTS, Stores,
    finish, interrupted, point_name,
};
use super::principal_notice::{
    PrincipalNoticeCounts, PrincipalNoticeMarks, PrincipalNoticeReadBack, PrincipalNoticeSeed,
};
use super::principal_scope::{
    PrincipalScopeFixture, PrincipalScopeMarks, PrincipalScopeReadBack, PrincipalScopeSeed,
    PrincipalScopeState, principal_scope_fixture,
};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ActingSessionAfter, ActingSessionCondition, AuthenticatedSession, ChangeKind, CredentialId,
    CredentialRevocation, PrincipalId, PrincipalRevocation, PrincipalSessionsRevocation, Recorded,
    RevocationStore, StoreError,
};

/// 点・束ごとの試行の回数（試験の値で要件の値ではない）。
const ATTEMPTS: usize = 10;

/// 通知だけが残る状態のケース表（`AUDB-47`）。
pub fn principal_notice_only_cases<
    S: RevocationStore
        + PrincipalScopeSeed
        + PrincipalScopeReadBack
        + PrincipalNoticeSeed
        + PrincipalNoticeReadBack
        + CredentialDeleteReadBack
        + PrincipalInterruptedRevoke,
>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "AUDB-47/notice-only-principal",
            run: principal::<S>,
        },
        Case {
            id: "AUDB-47/notice-only-principal-sessions",
            run: sessions::<S>,
        },
        Case {
            id: "AUDB-47/notice-only-credential-delete",
            run: credential::<S>,
        },
        Case {
            id: "AUDB-47/notice-only-rejected",
            run: rejected::<S>,
        },
    ]
}

/// 操作の前後を比べるための観測の組。
#[derive(Clone, PartialEq, Eq)]
struct Snapshot {
    scope: PrincipalScopeState,
    notices: PrincipalNoticeCounts,
    creds: [bool; 2],
}

async fn snapshot<S: Stores>(
    store: &S,
    fx: &PrincipalScopeFixture,
    op_at: i64,
    label: &str,
) -> Result<Snapshot, String> {
    Ok(Snapshot {
        scope: store
            .read_principal_scope(fx)
            .await
            .map_err(|_| format!("{label}: read back failed"))?,
        notices: store
            .count_principal_notices(fx, op_at)
            .await
            .map_err(|_| format!("{label}: count failed"))?,
        creds: store
            .read_credential_marks(fx)
            .await
            .map_err(|_| format!("{label}: read credentials failed"))?,
    })
}

/// 本人 1 人分の 6 対象を (欄の名前, 通知の件数, 失効済みか) に並べる。
fn targets(s: PrincipalScopeMarks, n: PrincipalNoticeMarks) -> [(&'static str, usize, bool); 6] {
    [
        ("sessions", n.sessions[0], s.sessions[0]),
        ("sessions", n.sessions[1], s.sessions[1]),
        ("agent", n.agent, s.agent),
        (
            "session_lineages",
            n.session_lineages[0],
            s.session_lineages[0],
        ),
        (
            "session_lineages",
            n.session_lineages[1],
            s.session_lineages[1],
        ),
        ("agent_lineage", n.agent_lineage, s.agent_lineage),
    ]
}

/// 通知か記録が増えたのに、その対象が新しく失効していない状態（「通知だけ」）を探す。
///
/// 件数の期待値を使わない（件数は `principal_notice.rs` が見る）。
fn notice_only(before: &Snapshot, after: &Snapshot) -> Option<String> {
    let mut any_new = before
        .creds
        .iter()
        .zip(after.creds.iter())
        .any(|(b, a)| !*b && *a);
    for who in 0..2 {
        let b = targets(before.scope.who[who], before.notices.who[who]);
        let a = targets(after.scope.who[who], after.notices.who[who]);
        for (bt, at) in b.iter().zip(a.iter()) {
            let newly = at.2 && !bt.2;
            any_new |= newly;
            if at.1 > bt.1 && !newly {
                return Some(format!("notice without revoke: principal {who} {}", at.0));
            }
        }
    }
    (after.notices.records > before.notices.records && !any_new)
        .then(|| "record without revoke".to_string())
}

fn total(n: PrincipalNoticeMarks) -> usize {
    n.sessions.iter().sum::<usize>()
        + n.agent
        + n.session_lineages.iter().sum::<usize>()
        + n.agent_lineage
}

fn seq_base(op: Op) -> usize {
    match op {
        Op::Principal => 60001,
        Op::Sessions => 64001,
        Op::Credential => 68001,
    }
}

/// 先に印だけで失効させるセッション（`keep_session` を残す形は全セッションの口の 0 番）。
fn premark_slot(op: Op) -> usize {
    match op {
        Op::Sessions => 0,
        Op::Principal | Op::Credential => 1,
    }
}

/// 各点で止めた後と、呼び直した後で、通知だけが残らないこと。素の束と、先に印だけ立てた束の 2 通り。
fn run_op<'a, S: Stores>(
    store: &'a S,
    op: Op,
    points: &'static [super::principal_injection::PrincipalRevokeInjection],
) -> CaseFuture<'a> {
    Box::pin(async move {
        for variant in 0..2 {
            for (pi, at) in points.iter().enumerate() {
                for n in 0..ATTEMPTS {
                    let label = format!(
                        "{} {} variant {variant} attempt {n}",
                        op.name(),
                        point_name(*at)
                    );
                    // 1 試行ごとに時刻を 4 つ使う（記録の時刻が次の束と重ならない）。
                    let seq = seq_base(op) + 4 * ((variant * points.len() + pi) * ATTEMPTS + n);
                    let fx = principal_scope_fixture(seq).ok_or("fixture")?;
                    store
                        .seed_principal_scope(&fx)
                        .await
                        .map_err(|_| format!("{label}: seed failed"))?;
                    store
                        .seed_session_clients(&fx)
                        .await
                        .map_err(|_| format!("{label}: seed clients failed"))?;
                    if variant == 1 {
                        store
                            .revoke_session_mark_only(&fx, 0, premark_slot(op), fx.at_ms())
                            .await
                            .map_err(|_| format!("{label}: prepare failed"))?;
                    }
                    let op_at = fx.at_ms() + 1;
                    let before = snapshot(store, &fx, op_at, &label).await?;
                    match interrupted(store, &fx, op, *at, op_at).await {
                        Ok(()) | Err(StoreError::Rejected(_)) => {
                            return Err(format!("{label}: injection not effective"));
                        }
                        Err(_) => {}
                    }
                    let mid = snapshot(store, &fx, op_at, &label).await?;
                    if let Some(d) = notice_only(&before, &mid) {
                        return Err(format!("{label} stopped: {d}"));
                    }
                    finish(store, &fx, op, op_at)
                        .await
                        .map_err(|_| format!("{label}: revoke failed"))?;
                    let after = snapshot(store, &fx, op_at, &label).await?;
                    if let Some(d) = notice_only(&before, &after) {
                        return Err(format!("{label} redo: {d}"));
                    }
                    // 0 件の通知を合格と読まない（AUDB-6）。
                    if total(after.notices.who[0]) == 0 {
                        return Err(format!("{label}: no notice after redo"));
                    }
                }
            }
        }
        Ok(())
    })
}

fn principal<S: Stores>(store: &S) -> CaseFuture<'_> {
    run_op(store, Op::Principal, &PRINCIPAL_POINTS)
}

fn sessions<S: Stores>(store: &S) -> CaseFuture<'_> {
    run_op(store, Op::Sessions, &SESSIONS_POINTS)
}

fn credential<S: Stores>(store: &S) -> CaseFuture<'_> {
    run_op(store, Op::Credential, &CREDENTIAL_POINTS)
}

/// 本人 A の有効なセッションを操作中にして、残したまま削除する。
async fn credential_call<S: RevocationStore>(
    store: &S,
    fx: &PrincipalScopeFixture,
    credential: &CredentialId,
    at_ms: i64,
) -> Result<(), StoreError> {
    let session = AuthenticatedSession::new(fx.sessions(0)[0].clone(), fx.principal(0).clone());
    let acting = ActingSessionCondition::new(session, at_ms);
    let r = CredentialRevocation::new(acting, credential.clone(), ActingSessionAfter::Keep);
    store
        .revoke_credential_with_notice(Recorded::new(r, ChangeKind::Revocation))
        .await
}

/// 拒否の経路（未知の本人・他の本人の認証手段・未知の認証手段・失効済みの認証手段への 2 回目）で、通知も記録も積まれない。
fn rejected<S: Stores>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        for n in 0..ATTEMPTS {
            let label = format!("rejected attempt {n}");
            let seq = 72001 + 8 * n;
            let fx = principal_scope_fixture(seq).ok_or("fixture")?;
            store
                .seed_principal_scope(&fx)
                .await
                .map_err(|_| format!("{label}: seed failed"))?;
            store
                .seed_session_clients(&fx)
                .await
                .map_err(|_| format!("{label}: seed clients failed"))?;
            let at = fx.at_ms();
            let unknown_principal = PrincipalId::new(vec![0xD7; 16]).ok_or("principal id")?;
            let unknown_credential = CredentialId::new(vec![0xD8; 16]).ok_or("credential id")?;

            // 1. 未知の本人（本人の口）。
            let l = format!("{label} unknown principal");
            let b = snapshot(store, &fx, at + 1, &l).await?;
            let r = PrincipalRevocation::new(unknown_principal.clone(), at + 1);
            let res = store
                .revoke_principal_with_notice(Recorded::new(r, ChangeKind::Revocation))
                .await;
            check(store, &fx, at + 1, &l, &b, res).await?;

            // 2. 未知の本人（全セッションの口）。
            let l = format!("{label} unknown principal sessions");
            let b = snapshot(store, &fx, at + 2, &l).await?;
            let r = PrincipalSessionsRevocation::new(
                unknown_principal,
                Some(fx.sessions(0)[0].clone()),
                at + 2,
            );
            let res = store
                .revoke_principal_sessions_with_notice(Recorded::new(r, ChangeKind::Revocation))
                .await;
            check(store, &fx, at + 2, &l, &b, res).await?;

            // 3. 他の本人の認証手段。
            let l = format!("{label} other credential");
            let b = snapshot(store, &fx, at + 3, &l).await?;
            let res = credential_call(store, &fx, fx.credential(1), at + 3).await;
            check(store, &fx, at + 3, &l, &b, res).await?;

            // 4. 未知の認証手段。
            let l = format!("{label} unknown credential");
            let b = snapshot(store, &fx, at + 4, &l).await?;
            let res = credential_call(store, &fx, &unknown_credential, at + 4).await;
            check(store, &fx, at + 4, &l, &b, res).await?;

            // 5. 失効済みの認証手段への 2 回目。結果は未決で問わず、通知・記録・印が増えないことだけを見る。
            credential_call(store, &fx, fx.credential(0), at + 5)
                .await
                .map_err(|_| format!("{label}: prepare failed"))?;
            let l = format!("{label} repeated credential");
            let b = snapshot(store, &fx, at + 6, &l).await?;
            let _ = credential_call(store, &fx, fx.credential(0), at + 6).await;
            let a = snapshot(store, &fx, at + 6, &l).await?;
            if let Some(d) = notice_only(&b, &a) {
                return Err(format!("{l}: {d}"));
            }
            if a != b {
                return Err(format!("{l}: state changed"));
            }
        }
        Ok(())
    })
}

/// 拒否を確かめ、前後の観測が同じで通知だけの状態も無いことを見る。
async fn check<S: Stores>(
    store: &S,
    fx: &PrincipalScopeFixture,
    op_at: i64,
    label: &str,
    before: &Snapshot,
    res: Result<(), StoreError>,
) -> Result<(), String> {
    if !matches!(res, Err(StoreError::Rejected(_))) {
        return Err(format!("{label}: not rejected"));
    }
    let after = snapshot(store, fx, op_at, label).await?;
    if let Some(d) = notice_only(before, &after) {
        return Err(format!("{label}: {d}"));
    }
    if &after != before {
        return Err(format!("{label}: state changed"));
    }
    Ok(())
}
