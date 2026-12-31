//! 再利用の検知で、系列の失効・登録の失効・通知の記録が 1 つの単位で確定することの契約テスト（TASK-622 2/6。AUDB-55）。
//!
//! 判定は戻り値と、試験専用の読み返し（件数だけ。jti・ID・値を持たない。SECR-23）で行う。
//! 不合格の理由は段の名前だけ。AUDB-55 は検討中のままで、参照実装の合格は組込み先の合格に数えない（ACPT-7）。

use super::{Refresh, RefreshSeed, T, client_of};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    AgentRegistrationId, AuthCodeClientId, ChangeKind, PrincipalId, Recorded, RefreshJti,
    RefreshRotation, RefreshRotationOutcome, StoreError, TokenStore,
};
use std::future::Future;

pub mod injection;

/// 系列の失効の印（`token.rs` の `TAG_LINEAGE`）と同じ DB で jti が重ならない値。
const TAG_AGENT: u8 = 0xCA;
const CLIENT: &[u8] = b"agent-reuse-client";

/// 試験の準備専用（仮称・人の確認待ち）。契約の操作ではない。既定の実装は置かない（HOST-23）。
pub trait AgentLineageSeed: Send + Sync {
    /// 登録を 1 件入れる（本人つき）。
    fn seed_agent(
        &self,
        registration: &AgentRegistrationId,
        principal: &PrincipalId,
        client_id: &[u8],
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// 登録に属し `client` を発行先とする新しい系列と、未消費の refresh を 1 件入れる。
    fn seed_agent_lineage(
        &self,
        registration: &AgentRegistrationId,
        first: &fandhe_auth_core::db_contract::NewRefresh,
        client: &AuthCodeClientId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// `jti` の系列だけを失効させる（登録は触れない）。系列だけ失効して登録が生きている状態を作る。
    fn revoke_lineage_only(
        &self,
        jti: &RefreshJti,
        at_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// 読み返しの結果（件数と真偽だけ）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgentReuseEffects {
    /// 登録が失効済みか。
    pub registration_revoked: bool,
    /// 渡した jti のうち有効なもの（未消費・系列が未失効・`now_ms` < 期限）の件数。
    pub active: usize,
    /// その登録の失効の通知の件数。
    pub registration_notices: usize,
    /// 渡した jti の系列の失効の通知の件数（系列ごとに数える）。
    pub lineage_notices: usize,
}

/// 試験専用の読み返し（仮称・人の確認待ち）。観測専用で、既定の実装は置かない（HOST-23）。成否不明は `Err`（AUDB-28）。
pub trait AgentReuseReadBack: Send + Sync {
    /// 登録と `jtis` の系列の状態を数える。
    fn agent_reuse_effects(
        &self,
        registration: &AgentRegistrationId,
        jtis: &[RefreshJti],
        now_ms: i64,
    ) -> impl Future<Output = Result<AgentReuseEffects, StoreError>> + Send;
}

/// 登録つきの再利用の契約のケース表（AUDB-55）。0 件を合格と読まない（AUDB-6）。
/// ID の ADB の番号は未割当で、TASK-624 の決定の後に付ける。
pub fn agent_reuse_cases<S>() -> Vec<Case<S>>
where
    S: TokenStore + RefreshSeed + AgentLineageSeed + AgentReuseReadBack,
{
    vec![
        Case {
            id: "AUDB-55/reuse-registration",
            run: registration_revoked::<S>,
        },
        Case {
            id: "AUDB-55/reuse-sibling-lineage",
            run: sibling_lineage_revoked::<S>,
        },
        Case {
            id: "AUDB-55/reuse-idempotent",
            run: idempotent::<S>,
        },
        Case {
            id: "AUDB-55/reuse-unowned",
            run: unowned_untouched::<S>,
        },
        Case {
            id: "AUDB-55/reuse-lineage-only-revoked",
            run: lineage_only_revoked::<S>,
        },
    ]
}

const EXP: i64 = T + 10_000;

struct Fixture {
    reg: AgentRegistrationId,
    r0: Refresh,
    r1: Refresh,
}

fn reg_id(case: u8, role: u8) -> Result<AgentRegistrationId, String> {
    AgentRegistrationId::new(vec![TAG_AGENT, case, role, 1, 2, 3, 4, 5])
        .ok_or("registration id".to_owned())
}

/// 登録と、その系列の r0 を入れ、r0 から r1 へ回転して r0 を消費済みにする。
async fn fixture<S>(store: &S, case: u8) -> Result<Fixture, String>
where
    S: TokenStore + AgentLineageSeed,
{
    let reg = reg_id(case, 0)?;
    let principal = PrincipalId::new(vec![TAG_AGENT, case, 9, 9]).ok_or("principal")?;
    let (r0, r1) = (
        Refresh::numbered(TAG_AGENT, 0, u32::from(case)),
        Refresh::numbered(TAG_AGENT, 1, u32::from(case)),
    );
    if store.seed_agent(&reg, &principal, CLIENT).await.is_err() {
        return Err("seed registration failed".to_owned());
    }
    if store
        .seed_agent_lineage(&reg, &r0.issue(EXP)?, &client_of(CLIENT)?)
        .await
        .is_err()
    {
        return Err("seed lineage failed".to_owned());
    }
    if rotate_outcome(store, &r0, &r1, T).await != Ok(RefreshRotationOutcome::Rotated) {
        return Err("rotation was not Rotated".to_owned());
    }
    Ok(Fixture { reg, r0, r1 })
}

fn rotate_outcome<'a, S: TokenStore>(
    store: &'a S,
    from: &Refresh,
    to: &Refresh,
    now_ms: i64,
) -> impl Future<Output = Result<RefreshRotationOutcome, StoreError>> + Send + 'a {
    let rec = RefreshRotation::new(
        from.present().expect("presented"),
        client_of(CLIENT).expect("client"),
        to.issue(EXP).expect("next"),
        now_ms,
    )
    .map(|r| Recorded::new(r, ChangeKind::Issuance).with_kind(ChangeKind::Revocation));
    async move {
        match rec {
            Some(r) => store.rotate_refresh(r).await,
            None => Err(StoreError::Unknown),
        }
    }
}

pub(super) async fn expect<S: AgentReuseReadBack>(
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
    match store.agent_reuse_effects(reg, &list, now_ms).await {
        Ok(got) if got == want => Ok(()),
        Ok(got) => Err(format!(
            "{ctx}: revoked={} active={} reg_notices={} lineage_notices={} (want {} {} {} {})",
            got.registration_revoked,
            got.active,
            got.registration_notices,
            got.lineage_notices,
            want.registration_revoked,
            want.active,
            want.registration_notices,
            want.lineage_notices
        )),
        Err(_) => Err(format!("{ctx}: read-back failed")),
    }
}

pub(super) fn eff(revoked: bool, active: usize, reg_n: usize, lin_n: usize) -> AgentReuseEffects {
    AgentReuseEffects {
        registration_revoked: revoked,
        active,
        registration_notices: reg_n,
        lineage_notices: lin_n,
    }
}

async fn replay<S: TokenStore>(store: &S, f: &Fixture, now_ms: i64) -> Result<(), String> {
    let probe = Refresh::numbered(TAG_AGENT, 7, 0);
    if rotate_outcome(store, &f.r0, &probe, now_ms).await
        != Ok(RefreshRotationOutcome::ReuseDetected)
    {
        return Err("replay was not ReuseDetected".to_owned());
    }
    Ok(())
}

/// (a) 消費済みの再提示で、登録が失効し、系列と登録の通知が 1 件ずつ書かれる。再提示の前は登録が生きている。
fn registration_revoked<S>(store: &S) -> CaseFuture<'_>
where
    S: TokenStore + RefreshSeed + AgentLineageSeed + AgentReuseReadBack,
{
    Box::pin(async move {
        let f = fixture(store, 1).await?;
        let all = [&f.r0, &f.r1];
        expect(
            store,
            "before replay",
            &f.reg,
            &all,
            T + 1,
            eff(false, 1, 0, 0),
        )
        .await?;
        replay(store, &f, T + 2).await?;
        expect(
            store,
            "after replay",
            &f.reg,
            &all,
            T + 3,
            eff(true, 0, 1, 1),
        )
        .await
    })
}

/// (b) 同じ登録の別の系列も失効し、通知は系列ごとに 1 件。
fn sibling_lineage_revoked<S>(store: &S) -> CaseFuture<'_>
where
    S: TokenStore + RefreshSeed + AgentLineageSeed + AgentReuseReadBack,
{
    Box::pin(async move {
        let f = fixture(store, 2).await?;
        let (s0, s1) = (
            Refresh::numbered(TAG_AGENT, 2, 2),
            Refresh::numbered(TAG_AGENT, 3, 2),
        );
        if store
            .seed_agent_lineage(&f.reg, &s0.issue(EXP)?, &client_of(CLIENT)?)
            .await
            .is_err()
        {
            return Err("seed sibling failed".to_owned());
        }
        if rotate_outcome(store, &s0, &s1, T).await != Ok(RefreshRotationOutcome::Rotated) {
            return Err("sibling rotation was not Rotated".to_owned());
        }
        let all = [&f.r0, &f.r1, &s0, &s1];
        expect(
            store,
            "before replay",
            &f.reg,
            &all,
            T + 1,
            eff(false, 2, 0, 0),
        )
        .await?;
        replay(store, &f, T + 2).await?;
        expect(
            store,
            "after replay",
            &f.reg,
            &all,
            T + 3,
            eff(true, 0, 1, 2),
        )
        .await?;
        // AUDB-18: 巻き込まれて失効した系列でも、消費済みの値の再提示は再利用と判定する。
        let probe = Refresh::numbered(TAG_AGENT, 4, 2);
        if rotate_outcome(store, &s0, &probe, T + 4).await
            != Ok(RefreshRotationOutcome::ReuseDetected)
        {
            return Err("replay of a consumed sibling value was not ReuseDetected".to_owned());
        }
        Ok(())
    })
}

/// (c) 2 回目の再提示も `ReuseDetected` で、通知の件数が増えない（変更記録の件数は読み返さない）。
fn idempotent<S>(store: &S) -> CaseFuture<'_>
where
    S: TokenStore + RefreshSeed + AgentLineageSeed + AgentReuseReadBack,
{
    Box::pin(async move {
        let f = fixture(store, 3).await?;
        let all = [&f.r0, &f.r1];
        replay(store, &f, T + 2).await?;
        replay(store, &f, T + 4).await?;
        expect(
            store,
            "after second replay",
            &f.reg,
            &all,
            T + 5,
            eff(true, 0, 1, 1),
        )
        .await
    })
}

/// (d) 持ち主の無い系列の再提示は、ほかの登録に触れない。
fn unowned_untouched<S>(store: &S) -> CaseFuture<'_>
where
    S: TokenStore + RefreshSeed + AgentLineageSeed + AgentReuseReadBack,
{
    Box::pin(async move {
        let reg = reg_id(4, 0)?;
        let principal = PrincipalId::new(vec![TAG_AGENT, 4, 9, 9]).ok_or("principal")?;
        let own = Refresh::numbered(TAG_AGENT, 0, 4);
        let (u0, u1) = (
            Refresh::numbered(TAG_AGENT, 1, 4),
            Refresh::numbered(TAG_AGENT, 2, 4),
        );
        if store.seed_agent(&reg, &principal, CLIENT).await.is_err()
            || store
                .seed_agent_lineage(&reg, &own.issue(EXP)?, &client_of(CLIENT)?)
                .await
                .is_err()
            || store
                .seed_refresh(&u0.issue(EXP)?, &client_of(CLIENT)?)
                .await
                .is_err()
        {
            return Err("seed failed".to_owned());
        }
        if rotate_outcome(store, &u0, &u1, T).await != Ok(RefreshRotationOutcome::Rotated) {
            return Err("rotation was not Rotated".to_owned());
        }
        let probe = Refresh::numbered(TAG_AGENT, 7, 4);
        if rotate_outcome(store, &u0, &probe, T + 2).await
            != Ok(RefreshRotationOutcome::ReuseDetected)
        {
            return Err("replay was not ReuseDetected".to_owned());
        }
        expect(
            store,
            "registration untouched",
            &reg,
            &[&own],
            T + 3,
            eff(false, 1, 0, 0),
        )
        .await?;
        expect(
            store,
            "unowned revoked",
            &reg,
            &[&u0, &u1],
            T + 3,
            eff(false, 0, 0, 1),
        )
        .await
    })
}

/// (e) 系列だけ失効して登録が生きている状態への再提示で、登録が失効する（fail-closed）。
fn lineage_only_revoked<S>(store: &S) -> CaseFuture<'_>
where
    S: TokenStore + RefreshSeed + AgentLineageSeed + AgentReuseReadBack,
{
    Box::pin(async move {
        let f = fixture(store, 5).await?;
        let jti = RefreshJti::new(f.r0.jti.clone()).ok_or("jti")?;
        if store.revoke_lineage_only(&jti, T + 1).await.is_err() {
            return Err("revoke lineage failed".to_owned());
        }
        let all = [&f.r0, &f.r1];
        expect(
            store,
            "before replay",
            &f.reg,
            &all,
            T + 2,
            eff(false, 0, 0, 0),
        )
        .await?;
        replay(store, &f, T + 3).await?;
        expect(
            store,
            "after replay",
            &f.reg,
            &all,
            T + 4,
            eff(true, 0, 1, 0),
        )
        .await
    })
}
