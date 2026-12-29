//! 再利用の 1 操作の全段に失敗を注入し、系列だけ・登録だけ・通知なしが 0 件であることの契約テスト（TASK-622 4/6。AUDB-55）。
//!
//! 判定は戻り値と試験専用の読み返し（件数と真偽だけ。jti・ID・値を持たない。SECR-23）で行う。
//! AUDB-55 は検討中のままで、参照実装の合格は組込み先の合格に数えない（ACPT-7）。

use super::{
    AgentLineageSeed, AgentReuseEffects, AgentReuseReadBack, CLIENT, EXP, eff, rotate_outcome,
};
use crate::contract::token::Refresh;
use crate::contract::token::{RefreshSeed, T, client_of};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    AgentRegistrationId, ChangeKind, PrincipalId, Recorded, RefreshJti, RefreshRotation,
    RefreshRotationOutcome, StoreError, TokenStore,
};
use std::future::Future;

/// 注入の試行回数（点ごと。AUDB-17。試験の値で要件の値ではない）。
const ATTEMPTS: u32 = 100;
/// 点ごとの印の起点（`TAG0 + 点の番号`）。
const TAG0: u8 = 0xD0;

/// 失敗を注入する位置（仮称・人の確認待ち）。位置は文の番号でなく契約の意味で決める。
///
/// 注入点を足したとき、実装する側が網羅の誤りで気付けるよう `non_exhaustive` にしない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentReuseInjection {
    /// 系列の失効の後。
    AfterLineageRevoke,
    /// 系列の jti の失効の記録の後。
    AfterJtiRecords,
    /// 系列の失効の通知の記録の後。
    AfterLineageNotice,
    /// 登録の失効の後。
    AfterRegistrationRevoke,
    /// 登録に属する他の系列の失効の印の後、jti の記録の前。
    AfterSiblingLineages,
    /// 他の系列の jti の記録の後、変更記録の前。
    AfterSiblingRecords,
    /// 変更記録の後、outbox の前。
    AfterChangeRecord,
    /// 登録の失効の通知の記録の後。
    AfterRegistrationNotice,
    /// 全部を書いた後、commit の直前。
    BeforeCommit,
}

/// 注入点の全部。順序は契約の操作の文の並び。
pub const ALL_POINTS: [AgentReuseInjection; 9] = [
    AgentReuseInjection::AfterLineageRevoke,
    AgentReuseInjection::AfterJtiRecords,
    AgentReuseInjection::AfterLineageNotice,
    AgentReuseInjection::AfterRegistrationRevoke,
    AgentReuseInjection::AfterSiblingLineages,
    AgentReuseInjection::AfterSiblingRecords,
    AgentReuseInjection::AfterChangeRecord,
    AgentReuseInjection::AfterRegistrationNotice,
    AgentReuseInjection::BeforeCommit,
];

/// 試験専用の注入つきの再提示（仮称）。契約の操作と同じ文の並びを同じトランザクションで流し、
/// `at` の位置で失敗させる。rollback の完了を待ってから `Unknown` を返す。既定の実装は置かない（HOST-23）。
pub trait AgentReuseInterrupted: Send + Sync {
    /// `at` で失敗させる再提示。成功を返さず、全てを無かったことにする。
    fn rotate_refresh_reuse_interrupted(
        &self,
        rotation: Recorded<RefreshRotation>,
        at: AgentReuseInjection,
    ) -> impl Future<Output = Result<RefreshRotationOutcome, StoreError>> + Send;
}

/// 再利用の全段の失敗の注入のケース表（AUDB-55。仮称の ID は ADB の番号の割当前）。0 件を合格と読まない（AUDB-6）。
pub fn agent_reuse_injection_cases<S>() -> Vec<Case<S>>
where
    S: TokenStore + RefreshSeed + AgentLineageSeed + AgentReuseReadBack + AgentReuseInterrupted,
{
    vec![Case {
        id: "AUDB-55/reuse-injection",
        run: injected_reuse::<S>,
    }]
}

/// 「系列だけ・登録だけ・通知なし」の判定。完全に未変更、または完全に確定した状態だけが `None`。
///
/// - `live_before`: 注入前の有効な refresh の件数
/// - `lineages`: 登録に属する系列の数（確定後の系列の通知の件数）
pub fn partial_state(
    e: &AgentReuseEffects,
    live_before: usize,
    lineages: usize,
) -> Option<&'static str> {
    let unchanged = !e.registration_revoked
        && e.active == live_before
        && e.registration_notices == 0
        && e.lineage_notices == 0;
    let committed = e.registration_revoked
        && e.active == 0
        && e.registration_notices == 1
        && e.lineage_notices == lineages;
    if unchanged || committed {
        return None;
    }
    Some(if !e.registration_revoked && e.active < live_before {
        "lineage_only"
    } else if e.registration_revoked && e.active > 0 {
        "registration_only"
    } else if e.registration_revoked && e.active == 0 {
        "notice_missing"
    } else {
        "other"
    })
}

fn rotation(
    from: &Refresh,
    to: &Refresh,
    now_ms: i64,
) -> Result<Recorded<RefreshRotation>, String> {
    let client = client_of(CLIENT)?;
    let r =
        RefreshRotation::new(from.present()?, client, to.issue(EXP)?, now_ms).ok_or("rotation")?;
    Ok(Recorded::new(r, ChangeKind::Issuance).with_kind(ChangeKind::Revocation))
}

/// 読み返して `partial_state` と期待に照らす。不合格の理由は点・試行・件数だけ（SECR-23）。
async fn observe<S: AgentReuseReadBack>(
    store: &S,
    ctx: &str,
    reg: &AgentRegistrationId,
    jtis: &[&Refresh],
    now_ms: i64,
    want: AgentReuseEffects,
) -> Result<(), String> {
    let list = jtis
        .iter()
        .map(|r| RefreshJti::new(r.jti.clone()).ok_or("jti"))
        .collect::<Result<Vec<_>, _>>()?;
    let Ok(got) = store.agent_reuse_effects(reg, &list, now_ms).await else {
        return Err(format!("{ctx}: read-back failed"));
    };
    if let Some(kind) = partial_state(&got, 2, 2) {
        return Err(format!("{ctx}: partial state {kind}"));
    }
    if got != want {
        return Err(format!(
            "{ctx}: revoked={} active={} reg_notices={} lineage_notices={}",
            got.registration_revoked, got.active, got.registration_notices, got.lineage_notices
        ));
    }
    Ok(())
}

/// 注入点ごとに 100 回: 注入つきの再提示は `Unknown` だけを合格にし、読み返しは注入前と同じ。
/// 注入なしの再提示は `ReuseDetected` で登録・系列・通知が揃って確定し、もう一度の再提示でも通知が増えない。
fn injected_reuse<S>(store: &S) -> CaseFuture<'_>
where
    S: TokenStore + RefreshSeed + AgentLineageSeed + AgentReuseReadBack + AgentReuseInterrupted,
{
    Box::pin(async move {
        for (p, at) in ALL_POINTS.into_iter().enumerate() {
            let tag = TAG0 + u8::try_from(p).map_err(|_| "point")?;
            for n in 0..ATTEMPTS {
                let ctx = |what: &str| format!("{at:?} attempt {n}: {what}");
                let mut id = vec![tag, 0xE1];
                id.extend_from_slice(&n.to_be_bytes());
                let reg = AgentRegistrationId::new(id.clone()).ok_or("registration id")?;
                id[1] = 0xE2;
                let principal = PrincipalId::new(id).ok_or("principal")?;
                let (r0, r1, s0) = (
                    Refresh::numbered(tag, 0, n),
                    Refresh::numbered(tag, 1, n),
                    Refresh::numbered(tag, 2, n),
                );
                if store.seed_agent(&reg, &principal, CLIENT).await.is_err()
                    || store
                        .seed_agent_lineage(&reg, &r0.issue(EXP)?, &client_of(CLIENT)?)
                        .await
                        .is_err()
                    || store
                        .seed_agent_lineage(&reg, &s0.issue(EXP)?, &client_of(CLIENT)?)
                        .await
                        .is_err()
                {
                    return Err(ctx("seed failed"));
                }
                if rotate_outcome(store, &r0, &r1, T).await != Ok(RefreshRotationOutcome::Rotated) {
                    return Err(ctx("rotation was not Rotated"));
                }
                let all = [&r0, &r1, &s0];
                let untouched = eff(false, 2, 0, 0);
                observe(store, &ctx("before"), &reg, &all, T + 1, untouched).await?;

                let probe = Refresh::numbered(tag, 7, n);
                match store
                    .rotate_refresh_reuse_interrupted(rotation(&r0, &probe, T + 2)?, at)
                    .await
                {
                    Err(StoreError::Unknown) => {}
                    _ => return Err(ctx("not interrupted")),
                }
                observe(store, &ctx("after injection"), &reg, &all, T + 3, untouched).await?;

                let again = Refresh::numbered(tag, 8, n);
                if rotate_outcome(store, &r0, &again, T + 4).await
                    != Ok(RefreshRotationOutcome::ReuseDetected)
                {
                    return Err(ctx("replay was not ReuseDetected"));
                }
                let done = eff(true, 0, 1, 2);
                observe(store, &ctx("after replay"), &reg, &all, T + 5, done).await?;
                let third = Refresh::numbered(tag, 9, n);
                if rotate_outcome(store, &r0, &third, T + 6).await
                    != Ok(RefreshRotationOutcome::ReuseDetected)
                {
                    return Err(ctx("second replay was not ReuseDetected"));
                }
                observe(store, &ctx("after second replay"), &reg, &all, T + 7, done).await?;
            }
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e(revoked: bool, active: usize, reg_n: usize, lin_n: usize) -> AgentReuseEffects {
        eff(revoked, active, reg_n, lin_n)
    }

    /// 0 件の確認が空振りでないことを示す自己試験（AUDB-6）。
    #[test]
    fn only_unchanged_and_committed_are_not_partial() {
        assert_eq!(partial_state(&e(false, 2, 0, 0), 2, 2), None);
        assert_eq!(partial_state(&e(true, 0, 1, 2), 2, 2), None);
    }

    #[test]
    fn partial_states_are_classified() {
        assert_eq!(
            partial_state(&e(false, 1, 0, 0), 2, 2),
            Some("lineage_only")
        );
        assert_eq!(
            partial_state(&e(false, 0, 0, 1), 2, 2),
            Some("lineage_only")
        );
        assert_eq!(
            partial_state(&e(true, 2, 1, 2), 2, 2),
            Some("registration_only")
        );
        assert_eq!(
            partial_state(&e(true, 1, 0, 0), 2, 2),
            Some("registration_only")
        );
        assert_eq!(
            partial_state(&e(true, 0, 0, 2), 2, 2),
            Some("notice_missing")
        );
        assert_eq!(
            partial_state(&e(true, 0, 1, 1), 2, 2),
            Some("notice_missing")
        );
        assert_eq!(
            partial_state(&e(true, 0, 2, 2), 2, 2),
            Some("notice_missing")
        );
        assert_eq!(partial_state(&e(false, 2, 1, 0), 2, 2), Some("other"));
    }

    #[test]
    fn points_are_distinct_and_nine() {
        for (i, a) in ALL_POINTS.iter().enumerate() {
            assert!(ALL_POINTS[i + 1..].iter().all(|b| a != b));
        }
        assert_eq!(ALL_POINTS.len(), 9);
    }
}
