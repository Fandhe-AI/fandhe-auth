//! 個別失効が同じ単位で書くもの（失効の記録・通知・系列の失効・失効時刻）の件数の契約テストの本体（TASK-231。SESS-29・AUDB-62）。
//!
//! 成立は指した 1 件だけに記録 1・通知 1・系列の失効を残し、拒否と競合の負けた側は何も書かないことを求める。
//! 通知はセッション宛てだけを数える（系列宛ての通知の数え方は仮置き）。戻り値の条件は `own_session_revocation_cases` が持つ。
//! 同時の失効は同じタスクの中で順に進める形で、複数接続・複数プロセスの並行（`AUDB-15`）の代わりではない。
//! 失敗の理由は段の名前と件数だけで、提示値・識別子・セッション ID・本人を出さない（SECR-23〜27）。
//! 名前・ケース id は仮称で人の確認待ち。合格は組込み先の合格にも `SESS-29` の確定にも数えない（ACPT-7）。

use super::authenticate::presented;
use super::{
    SessionLineageSeed, SessionNoticeTargetSeed, SessionRevocationEffects,
    SessionRevocationReadBack, SessionValueHashSource, assign_standard_scope,
};
use crate::contract::join_all;
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ChangeKind, OwnSessionRevocation, OwnSessionRevoked, PrincipalId, Recorded, RevocationStore,
    SessionHandle, SessionId, SessionLineageId, SessionRecord, SessionRevocation, SessionStore,
    StoreError,
};
use std::future::Future;
use std::pin::Pin;

// 時刻は試験の値で、要件の値ではない。時計は読まない（AUDB-16）。
// 記録は時刻で数えるので、ほかの表・ケース・段と重ならない時刻を使う。
const CREATED: i64 = 810_000_000;
const LIFETIME: i64 = 3_300_000;
const OTHER_AT: i64 = CREATED + 1_001;
const CURRENT_AT: i64 = CREATED + 1_002;
const UNKNOWN_AT: i64 = CREATED + 2_001;
const FOREIGN_AT: i64 = CREATED + 2_002;
const REVOKED_AT: i64 = CREATED + 2_003;
const BAD_CURRENT_AT: i64 = CREATED + 2_004;
const CONCURRENT_AT: i64 = CREATED + 3_001;
/// 同じ対象を同時に指す操作中のセッションの数（試験の値で、要件の値ではない）。
const CALLERS: u8 = 4;
const TAG: u8 = 0xEC;
const P: u8 = 1;
const Q: u8 = 2;

/// 個別失効が書くものの契約のケース表（SESS-29）。
/// [0] 成立した失効は指した 1 件だけに記録・通知・系列の失効を残す、[1] 拒否した失効は何も書かない、
/// [2] 同じ対象への同時の失効は 1 回分だけを書く。
pub fn own_session_revocation_effect_cases<S>() -> Vec<Case<S>>
where
    S: SessionStore
        + RevocationStore
        + SessionValueHashSource
        + SessionNoticeTargetSeed
        + SessionLineageSeed
        + SessionRevocationReadBack,
{
    vec![
        Case {
            id: "SESS-29/own-revoke-writes-its-effects",
            run: writes_effects::<S>,
        },
        Case {
            id: "SESS-29/refused-own-revoke-writes-nothing",
            run: refused_writes_nothing::<S>,
        },
        Case {
            id: "SESS-29/concurrent-own-revokes-write-once",
            run: concurrent_writes_once::<S>,
        },
    ]
}

/// 準備した行。`handle_n` は識別子を作った番号。
struct Login {
    id: SessionId,
    handle_n: u8,
}

fn principal(case: u8, who: u8) -> Result<PrincipalId, String> {
    PrincipalId::new(vec![TAG, case, who]).ok_or_else(|| "principal".to_owned())
}

fn handle(case: u8, n: u8) -> Result<SessionHandle, String> {
    // 本体が作る形（22 文字の正準な base64url）に合わせる。
    let text = format!("{:0>21}A", format!("own-{TAG}-{case}-{n}"));
    SessionHandle::new(text).ok_or_else(|| "handle".to_owned())
}

/// 通常のスコープの行を置き、通知の宛先 1 件と系列 1 件を結び付ける。
async fn login<S>(store: &S, case: u8, who: u8, n: u8) -> Result<Login, String>
where
    S: SessionStore + SessionValueHashSource + SessionNoticeTargetSeed + SessionLineageSeed,
{
    let value = presented(TAG, usize::from(case), n).ok_or("presented")?;
    let record = SessionRecord::at_login(
        SessionLineageId::new(vec![TAG, case, n]).ok_or("lineage")?,
        principal(case, who)?,
        store.session_value_hash(&value),
        CREATED,
        CREATED + LIFETIME,
        crate::contract::SEED_IDLE_TIMEOUT,
        CREATED,
    )
    .map_err(|_| "record".to_owned())?
    .with_handle(handle(case, n)?);
    store
        .insert_session(Recorded::new(record, ChangeKind::Issuance))
        .await
        .map_err(|_| "setup insert not ok".to_owned())?;
    assign_standard_scope(store, &value, CREATED).await?;
    let id = match store.authenticate_session(&value, CREATED).await {
        Ok(Some(a)) => a.session().clone(),
        _ => return Err("setup authenticate not ok".to_owned()),
    };
    store
        .seed_notice_target(&id)
        .await
        .map_err(|_| "setup notice target not ok".to_owned())?;
    store
        .seed_lineage_credential(&id)
        .await
        .map_err(|_| "setup lineage not ok".to_owned())?;
    Ok(Login { id, handle_n: n })
}

async fn revoke<S: RevocationStore>(
    store: &S,
    case: u8,
    who: u8,
    handle_n: u8,
    current: &SessionId,
    at_ms: i64,
) -> Result<Result<OwnSessionRevoked, StoreError>, String> {
    let target = OwnSessionRevocation::new(
        principal(case, who)?,
        handle(case, handle_n)?,
        current.clone(),
        at_ms,
    );
    Ok(store
        .revoke_own_session_with_notice(Recorded::new(target, ChangeKind::Revocation))
        .await)
}

/// 1 時点の件数と、行ごとの系列の失効。
struct Seen {
    effects: SessionRevocationEffects,
    lineages: Vec<bool>,
}

/// 読み返しの失敗は不合格にする（AUDB-28）。
async fn observe<S>(store: &S, stage: &str, rows: &[&Login], at_ms: i64) -> Result<Seen, String>
where
    S: SessionLineageSeed + SessionRevocationReadBack,
{
    let ids: Vec<SessionId> = rows.iter().map(|r| r.id.clone()).collect();
    let effects = store
        .revocation_effects(&ids, at_ms)
        .await
        .map_err(|_| format!("{stage}: read back indeterminate"))?;
    if effects.revoked_at.len() != ids.len() {
        return Err(format!("{stage}: read back wrong length"));
    }
    let mut lineages = Vec::with_capacity(ids.len());
    for id in &ids {
        lineages.push(
            store
                .lineage_credential_revoked(id)
                .await
                .map_err(|_| format!("{stage}: lineage unreadable"))?,
        );
    }
    Ok(Seen { effects, lineages })
}

fn report(stage: &str, seen: &Seen) -> String {
    let revoked = seen.effects.revoked_at.iter().filter(|t| t.is_some());
    format!(
        "{stage}: records={} notices={} revoked={} lineages={}",
        seen.effects.records,
        seen.effects.notices,
        revoked.count(),
        seen.lineages.iter().filter(|r| **r).count()
    )
}

/// `target` だけに 1 回分（記録 1・通知 1・系列・時刻）が残っていること。
async fn expect_one_revocation<S>(
    store: &S,
    stage: &str,
    target: &Login,
    at_ms: i64,
) -> Result<(), String>
where
    S: SessionLineageSeed + SessionRevocationReadBack,
{
    let seen = observe(store, stage, &[target], at_ms).await?;
    let e = &seen.effects;
    if (e.records, e.notices) != (1, 1) || e.revoked_at != [Some(at_ms)] || seen.lineages != [true]
    {
        return Err(report(stage, &seen));
    }
    Ok(())
}

/// `rows` に通知・失効時刻・系列の失効が無いこと（記録は時刻で数えるので見ない）。
async fn expect_untouched<S>(
    store: &S,
    stage: &str,
    rows: &[&Login],
    at_ms: i64,
) -> Result<(), String>
where
    S: SessionLineageSeed + SessionRevocationReadBack,
{
    let seen = observe(store, stage, rows, at_ms).await?;
    if seen.effects.notices != 0
        || seen.effects.revoked_at.iter().any(Option::is_some)
        || seen.lineages.iter().any(|r| *r)
    {
        return Err(report(stage, &seen));
    }
    Ok(())
}

fn writes_effects<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore
        + RevocationStore
        + SessionValueHashSource
        + SessionNoticeTargetSeed
        + SessionLineageSeed
        + SessionRevocationReadBack,
{
    Box::pin(async move {
        let current = login(store, 0, P, 1).await?;
        let target = login(store, 0, P, 2).await?;
        let bystander = login(store, 0, P, 3).await?;
        let foreign = login(store, 0, Q, 4).await?;
        expect_untouched(store, "setup", &[&current, &target], OTHER_AT).await?;

        let got = revoke(store, 0, P, target.handle_n, &current.id, OTHER_AT).await?;
        if got != Ok(OwnSessionRevoked::Other) {
            return Err("other: not revoked".to_owned());
        }
        expect_one_revocation(store, "other", &target, OTHER_AT).await?;
        let rest = [&current, &bystander, &foreign];
        expect_untouched(store, "other: rest", &rest, OTHER_AT).await?;

        let got = revoke(store, 0, P, current.handle_n, &current.id, CURRENT_AT).await?;
        if got != Ok(OwnSessionRevoked::Current) {
            return Err("current: not revoked".to_owned());
        }
        expect_one_revocation(store, "current", &current, CURRENT_AT).await?;
        let rest = [&bystander, &foreign];
        expect_untouched(store, "current: rest", &rest, CURRENT_AT).await
    })
}

fn refused_writes_nothing<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore
        + RevocationStore
        + SessionValueHashSource
        + SessionNoticeTargetSeed
        + SessionLineageSeed
        + SessionRevocationReadBack,
{
    Box::pin(async move {
        let current = login(store, 1, P, 1).await?;
        let target = login(store, 1, P, 2).await?;
        let revoked = login(store, 1, P, 3).await?;
        let foreign = login(store, 1, Q, 4).await?;
        let revocation = SessionRevocation::new(revoked.id.clone(), CREATED);
        store
            .revoke_session(Recorded::new(revocation, ChangeKind::Revocation))
            .await
            .map_err(|_| "setup revoke not ok".to_owned())?;

        let all = [&current, &target, &revoked, &foreign];
        // (段, 指す識別子の番号, 操作中のセッション, 時刻)。番号 9 は未知。
        let refusals = [
            ("unknown", 9, &current, UNKNOWN_AT),
            ("other principal", foreign.handle_n, &current, FOREIGN_AT),
            ("already revoked", revoked.handle_n, &current, REVOKED_AT),
            (
                "current not held",
                target.handle_n,
                &revoked,
                BAD_CURRENT_AT,
            ),
        ];
        for (stage, handle_n, acting, at_ms) in refusals {
            let before = observe(store, stage, &all, at_ms).await?;
            match revoke(store, 1, P, handle_n, &acting.id, at_ms).await? {
                Err(StoreError::Rejected(_)) => {}
                Ok(_) => return Err(format!("{stage}: revoked")),
                Err(_) => return Err(format!("{stage}: indeterminate")),
            }
            let after = observe(store, stage, &all, at_ms).await?;
            if after.effects.records != 0
                || after.effects.notices != before.effects.notices
                || after.effects.revoked_at != before.effects.revoked_at
                || after.lineages != before.lineages
            {
                return Err(report(stage, &after));
            }
        }
        Ok(())
    })
}

fn concurrent_writes_once<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore
        + RevocationStore
        + SessionValueHashSource
        + SessionNoticeTargetSeed
        + SessionLineageSeed
        + SessionRevocationReadBack,
{
    Box::pin(async move {
        let target = login(store, 2, P, 1).await?;
        let mut callers = Vec::with_capacity(usize::from(CALLERS));
        for n in 0..CALLERS {
            callers.push(login(store, 2, P, n + 2).await?);
        }
        let mut calls: Vec<Pin<Box<dyn Future<Output = _> + Send + '_>>> = Vec::new();
        for c in &callers {
            let call = revoke(store, 2, P, target.handle_n, &c.id, CONCURRENT_AT);
            calls.push(Box::pin(call));
        }
        let got = join_all(calls).await;
        let mut won = 0;
        for outcome in got {
            match outcome? {
                Ok(OwnSessionRevoked::Other) => won += 1,
                // 負けた側は拒否か、何も反映しない `Retryable`（件数は下で確かめる）。
                Err(StoreError::Rejected(_) | StoreError::Retryable) => {}
                _ => return Err("concurrent: unexpected outcome".to_owned()),
            }
        }
        if won != 1 {
            return Err(format!("concurrent: won={won}"));
        }
        expect_one_revocation(store, "concurrent", &target, CONCURRENT_AT).await?;
        let rest: Vec<&Login> = callers.iter().collect();
        expect_untouched(store, "concurrent: callers", &rest, CONCURRENT_AT).await
    })
}
