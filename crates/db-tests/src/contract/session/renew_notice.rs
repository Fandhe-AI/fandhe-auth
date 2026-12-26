//! 引き継ぐ再認証の値の入れ替え（`renew_session_value`）が失効の通知を出さないことの契約テスト（TASK-219 4/8。SESS-12）。
//!
//! 見るのは、送出に回る通知（送信者として貸出が `None` になるまで取り出して数える）・失効の記録・系列の失効。
//! 0 件を空の合格にしないため、宛先と系列を置き、同じセッションを失効させて通知が出ることを陽性対照にする（AUDB-6）。
//! 拒否のケースは対照の後に、失効済みの値の再提示が失効の記録と通知を積み直さないことも見る。
//! 見ないもの: 変更のフィード、`logout_token` の実際の送出、記録の種別、同時実行、途中失敗。
//! 失敗の理由は段の名前と件数だけで、提示値・ハッシュ・ID・`jti` を出さない（SECR-23〜27）。
//! 名前・ケース id は仮称で人の確認待ち。合格は `SESS-12` の確定にも組込み先の合格にも数えない（ACPT-7）。

use super::assign_standard_scope;
use super::authenticate::presented;
use super::{
    SessionLineageSeed, SessionNoticeTargetSeed, SessionRevocationEffects,
    SessionRevocationReadBack, SessionValueHashSource,
};
use crate::contract::revocation::{OutboxSendStep, run_outbox_sender};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ChangeKind, OutboxSenderId, PresentedSession, PrincipalId, Recorded, RevocationStore,
    SessionId, SessionLineageId, SessionRecord, SessionRenewal, SessionRevocation, SessionStore,
    StoreError,
};
use std::num::NonZeroU32;

// 回数・時刻・件数の上限は試験の値で、要件の値ではない。時計は読まない（AUDB-16）。
/// 1 つのセッションで値の入れ替えを続ける回数。
const RENEWALS: u16 = 100;
pub(super) const TAG: u8 = 0xC4;
/// 失効の記録は時刻で数えるので、ケースと操作ごとに重ならない値にする。
const NO_NOTICE_BASE: i64 = 250_000_000;
const REJECTED_BASE: i64 = 500_000_000;
const STEP: i64 = 1_000;
/// 行の寿命。24 時間の上限より短い（SESS-18）。
const LIFETIME: i64 = 3_600_000;
const SHORT_EXPIRES: i64 = REJECTED_BASE + 100 * STEP;
/// 取り出しの時刻。ほかの表が持つ貸出の期限より後にする。
const DRAIN_AT: i64 = 1_900_000_000_000;
const LEASE_MS: u32 = 600_000;
/// 測定の前にほかの表の残りを除くときの上限。
pub(super) const FLUSH_LIMIT: usize = 4_096;
/// 測定の取り出しの上限（終わらない実装を止める）。
pub(super) const DRAIN_LIMIT: usize = 16;

/// 再認証の値の入れ替えが失効の通知を出さないことの契約のケース表（SESS-12）。
/// [0] 100 回の入れ替えで通知・失効の記録が増えない、[1] 拒否される入れ替えでも増えない。
pub fn session_renewal_notice_cases<S>() -> Vec<Case<S>>
where
    S: SessionStore
        + RevocationStore
        + SessionValueHashSource
        + SessionLineageSeed
        + SessionNoticeTargetSeed
        + SessionRevocationReadBack,
{
    vec![
        Case {
            id: "SESS-12/renew-adds-no-notice",
            run: no_notice::<S>,
        },
        Case {
            id: "SESS-12/rejected-renew-adds-no-notice",
            run: rejected_no_notice::<S>,
        },
    ]
}

pub(super) fn value(case: u8, n: u16) -> Result<PresentedSession, String> {
    presented(TAG, usize::from(n), case).ok_or_else(|| "presented".to_owned())
}

/// 値が通ればそのセッション ID。
pub(super) async fn session_of<S: SessionStore>(
    store: &S,
    stage: &str,
    p: &PresentedSession,
    now_ms: i64,
) -> Result<SessionId, String> {
    match store.authenticate_session(p, now_ms).await {
        Ok(Some(a)) => Ok(a.session().clone()),
        _ => Err(format!("{stage}: value not accepted")),
    }
}

/// 行を足し、通知の宛先と系列を置く。
async fn login<S>(
    store: &S,
    case: u8,
    n: u16,
    created_at_ms: i64,
    expires_at_ms: i64,
) -> Result<(PresentedSession, SessionId), String>
where
    S: SessionStore + SessionValueHashSource + SessionLineageSeed + SessionNoticeTargetSeed,
{
    let p = value(case, n)?;
    let [hi, lo] = n.to_be_bytes();
    let mark = vec![TAG, case, hi, lo];
    let record = SessionRecord::at_login(
        SessionLineageId::new(mark.clone()).ok_or("lineage")?,
        PrincipalId::new(mark).ok_or("principal")?,
        store.session_value_hash(&p),
        created_at_ms,
        expires_at_ms,
        crate::contract::SEED_IDLE_TIMEOUT,
        created_at_ms,
    )
    .map_err(|_| "record".to_owned())?;
    store
        .insert_session(Recorded::new(record, ChangeKind::Issuance))
        .await
        .map_err(|_| "setup insert not ok".to_owned())?;
    assign_standard_scope(store, &p, created_at_ms).await?;
    let id = session_of(store, "setup", &p, created_at_ms).await?;
    store
        .seed_notice_target(&id)
        .await
        .map_err(|_| "setup notice target not ok".to_owned())?;
    store
        .seed_lineage_credential(&id)
        .await
        .map_err(|_| "setup lineage not ok".to_owned())?;
    Ok((p, id))
}

pub(super) async fn renew<S: SessionStore + SessionValueHashSource>(
    store: &S,
    old: &PresentedSession,
    new: &PresentedSession,
    at_ms: i64,
) -> Result<(), StoreError> {
    let renewal = SessionRenewal::new(store.session_value_hash(new), at_ms);
    store
        .renew_session_value(old, Recorded::new(renewal, ChangeKind::Reauthentication))
        .await
}

/// 送信者として貸出が `None` になるまで取り出し、貸し出された件数を返す。
pub(super) async fn drain<S: RevocationStore>(
    store: &S,
    stage: &str,
    case: u8,
    limit: usize,
) -> Result<usize, String> {
    let sender = OutboxSenderId::new(vec![TAG, case]).ok_or("sender")?;
    let lease_ms = NonZeroU32::new(LEASE_MS).ok_or("lease")?;
    let out = run_outbox_sender(store, &sender, &|| DRAIN_AT, lease_ms, limit, &mut |_| {
        OutboxSendStep::Complete
    })
    .await;
    if out.errors() + out.over_limit() + out.complete_false() > 0 {
        return Err(format!("{stage}: drain failed ({out:?})"));
    }
    Ok(out.sent())
}

pub(super) async fn effects<S: SessionRevocationReadBack>(
    store: &S,
    stage: &str,
    ids: &[SessionId],
    at_ms: i64,
) -> Result<SessionRevocationEffects, String> {
    let e = store
        .revocation_effects(ids, at_ms)
        .await
        .map_err(|_| format!("{stage}: read back indeterminate"))?;
    if e.revoked_at.len() != ids.len() {
        return Err(format!("{stage}: read back wrong length"));
    }
    Ok(e)
}

/// `at_ms` の失効の記録・渡したセッション宛ての通知・失効時刻がどれも無いこと。
async fn expect_no_effects<S: SessionRevocationReadBack>(
    store: &S,
    stage: &str,
    ids: &[SessionId],
    at_ms: i64,
) -> Result<(), String> {
    let e = effects(store, stage, ids, at_ms).await?;
    let revoked = e.revoked_at.iter().filter(|t| t.is_some()).count();
    if (e.records, e.notices, revoked) != (0, 0, 0) {
        return Err(format!(
            "{stage}: records={} notices={} revoked={revoked}",
            e.records, e.notices
        ));
    }
    Ok(())
}

pub(super) async fn expect_lineage<S: SessionLineageSeed>(
    store: &S,
    stage: &str,
    id: &SessionId,
    revoked: bool,
) -> Result<(), String> {
    match store.lineage_credential_revoked(id).await {
        Ok(got) if got == revoked => Ok(()),
        Ok(_) => Err(format!("{stage}: lineage revoked={}", !revoked)),
        Err(_) => Err(format!("{stage}: lineage unreadable")),
    }
}

/// 値を入れ替え、入れ替え後の `SessionId` で失効の効果が無いことを確かめて返す。
///
/// `SessionId` を値から導く実装があるので、旧い ID では数えない。
async fn renew_without_effects<S>(
    store: &S,
    stage: &str,
    old: &PresentedSession,
    new: &PresentedSession,
    at_ms: i64,
) -> Result<SessionId, String>
where
    S: SessionStore + SessionValueHashSource + SessionRevocationReadBack,
{
    renew(store, old, new, at_ms)
        .await
        .map_err(|_| format!("{stage}: renew not ok"))?;
    let id = session_of(store, stage, new, at_ms).await?;
    expect_no_effects(store, stage, std::slice::from_ref(&id), at_ms).await?;
    Ok(id)
}

/// 陽性対照: 同じセッションを失効させると、同じ数え方で通知が出ること。
pub(super) async fn revocation_is_noticed<S>(
    store: &S,
    case: u8,
    id: &SessionId,
    at_ms: i64,
) -> Result<(), String>
where
    S: SessionStore + RevocationStore + SessionLineageSeed + SessionRevocationReadBack,
{
    let revocation = SessionRevocation::new(id.clone(), at_ms);
    store
        .revoke_session_with_notice(Recorded::new(revocation, ChangeKind::Revocation))
        .await
        .map_err(|_| "control: revoke not ok".to_owned())?;
    let e = effects(store, "control", std::slice::from_ref(id), at_ms).await?;
    if e.records != 1 || e.notices == 0 || e.revoked_at != [Some(at_ms)] {
        return Err(format!(
            "control: records={} notices={}",
            e.records, e.notices
        ));
    }
    // 系列の通知の数え方は仮置きなので、総数は固定しない。
    if drain(store, "control", case, DRAIN_LIMIT).await? == 0 {
        return Err("control: no notice to send".to_owned());
    }
    expect_lineage(store, "control", id, true).await
}

fn no_notice<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore
        + RevocationStore
        + SessionValueHashSource
        + SessionLineageSeed
        + SessionNoticeTargetSeed
        + SessionRevocationReadBack,
{
    Box::pin(async move {
        const CASE: u8 = 0;
        let (mut current, mut id) =
            login(store, CASE, 0, NO_NOTICE_BASE, NO_NOTICE_BASE + LIFETIME).await?;
        drain(store, "flush", CASE, FLUSH_LIMIT).await?;

        for n in 1..=RENEWALS {
            let next = value(CASE, n)?;
            let at_ms = NO_NOTICE_BASE + i64::from(n) * STEP;
            let stage = format!("renewal {n}");
            id = renew_without_effects(store, &stage, &current, &next, at_ms).await?;
            current = next;
        }
        expect_lineage(store, "after renewals", &id, false).await?;
        let sent = drain(store, "after renewals", CASE, DRAIN_LIMIT).await?;
        if sent != 0 {
            return Err(format!("after renewals: {sent} notices to send"));
        }

        let at_ms = NO_NOTICE_BASE + i64::from(RENEWALS + 1) * STEP;
        revocation_is_noticed(store, CASE, &id, at_ms).await
    })
}

fn rejected_no_notice<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore
        + RevocationStore
        + SessionValueHashSource
        + SessionLineageSeed
        + SessionNoticeTargetSeed
        + SessionRevocationReadBack,
{
    Box::pin(async move {
        const CASE: u8 = 1;
        let at = |n: i64| REJECTED_BASE + n * STEP;
        let (used, _) = login(store, CASE, 0, at(0), at(0) + LIFETIME).await?;
        // 期限ちょうどの試みは、陽性対照の行と分けた短い期限の行で出す。
        let (short, short_id) = login(store, CASE, 1, at(0), SHORT_EXPIRES).await?;
        let (other, other_id) = login(store, CASE, 2, at(0), at(0) + LIFETIME).await?;
        drain(store, "flush", CASE, FLUSH_LIMIT).await?;

        // 旧い値を使い終えた状態を作る。
        let current = value(CASE, 10)?;
        let id = renew_without_effects(store, "setup renewal", &used, &current, at(1)).await?;
        let ids = [id.clone(), short_id.clone(), other_id.clone()];

        let unknown = value(CASE, 11)?;
        let fresh = [value(CASE, 12)?, value(CASE, 13)?, value(CASE, 14)?];
        let attempts = [
            ("used value", &used, &fresh[0], at(2)),
            ("unknown value", &unknown, &fresh[1], at(3)),
            ("at expiry", &short, &fresh[2], SHORT_EXPIRES),
            ("duplicate hash", &current, &other, at(4)),
        ];
        for (stage, old, new, at_ms) in attempts {
            if !matches!(
                renew(store, old, new, at_ms).await,
                Err(StoreError::Rejected(_))
            ) {
                return Err(format!("{stage}: not rejected"));
            }
            expect_no_effects(store, stage, &ids, at_ms).await?;
        }
        expect_lineage(store, "after rejections", &id, false).await?;
        expect_lineage(store, "after rejections, short", &short_id, false).await?;
        expect_lineage(store, "after rejections, other", &other_id, false).await?;
        let sent = drain(store, "after rejections", CASE, DRAIN_LIMIT).await?;
        if sent != 0 {
            return Err(format!("after rejections: {sent} notices to send"));
        }

        revocation_is_noticed(store, CASE, &id, at(5)).await?;
        let again = value(CASE, 15)?;
        rejected_revoked_adds_nothing(store, CASE, &id, &current, &again, at(6)).await
    })
}

/// 失効済みのセッションの値の入れ替えが拒否され、失効の記録と通知が積み直されないこと。
///
/// 対照の失効の分が残るので、通知の件数と失効時刻は試みの前と比べる。
async fn rejected_revoked_adds_nothing<S>(
    store: &S,
    case: u8,
    id: &SessionId,
    old: &PresentedSession,
    new: &PresentedSession,
    at_ms: i64,
) -> Result<(), String>
where
    S: SessionStore + RevocationStore + SessionValueHashSource + SessionRevocationReadBack,
{
    const STAGE: &str = "revoked value";
    let ids = std::slice::from_ref(id);
    let before = effects(store, STAGE, ids, at_ms).await?;
    if !matches!(
        renew(store, old, new, at_ms).await,
        Err(StoreError::Rejected(_))
    ) {
        return Err(format!("{STAGE}: not rejected"));
    }
    let after = effects(store, STAGE, ids, at_ms).await?;
    if after.records != 0
        || after.notices != before.notices
        || after.revoked_at != before.revoked_at
    {
        return Err(format!(
            "{STAGE}: records={} notices={} before={}",
            after.records, after.notices, before.notices
        ));
    }
    let sent = drain(store, STAGE, case, DRAIN_LIMIT).await?;
    if sent != 0 {
        return Err(format!("{STAGE}: {sent} notices to send"));
    }
    Ok(())
}
