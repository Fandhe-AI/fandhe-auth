//! 引き継ぐ再認証の 1 回の前後で、行・`auth_time`・通知・監査の記録の件数をまとめて比べる契約テストの本体
//! （TASK-219 7/8。SESS-12・OPRV-25・OPRV-26）。
//!
//! 期待する差は、行の `auth_time` の更新と再認証の記録 1 件だけ。失効・発行の記録と通知は増えない。
//! 0 件を空の合格にしないため、準備で書いた発行の記録が読めること（0 件でないこと）と、最後に同じセッションを失効させて
//! 同じ数え方で増えることを見る（AUDB-6）。
//! 見ないもの: `max_age` の判定と認可コードの発行の有無、画面、署名カウンタ（`TASK-281`）、変更のフィード、
//! `logout_token` の実際の送出、拒否される入れ替え、同時実行、途中失敗、渡した時刻以外で書かれた記録
//! （記録は `Subject::times` の時刻だけを読むので、別の時刻で余分に書く実装は検知しない）。
//! 失敗の理由は段の名前と件数だけで、提示値・ハッシュ・ID を出さない（SECR-23〜27）。
//! 名前・ケース id は仮称で人の確認待ち。合格は各行の確定にも組込み先の合格にも数えない（ACPT-7）。

use super::renew::{expect_states, states, with_auth_time};
use super::renew_notice::{
    DRAIN_LIMIT, FLUSH_LIMIT, TAG, drain, effects, expect_lineage, renew, revocation_is_noticed,
    session_of, value,
};
use super::{
    SessionIssuanceReadBack, SessionLineageSeed, SessionNoticeTargetSeed,
    SessionReauthRecordReadBack, SessionRevocationReadBack, SessionStateReadBack,
    SessionStateSnapshot, SessionValueHashSource, assign_standard_scope,
};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ChangeKind, PresentedSession, PrincipalId, Recorded, RevocationStore, SessionId,
    SessionLineageId, SessionRecord, SessionStore,
};

// 回数・時刻は試験の値で、要件の値ではない。時計は読まない（AUDB-16）。
// 記録は時刻で数えるので、ほかの表と重ならない帯を使う。
const REPEAT_CREATED: i64 = 600_000_000;
const LATER_CREATED: i64 = 700_000_000;
const STEP: i64 = 1_000;
/// 絶対期限までの長さ。無操作の期限（`SEED_IDLE_TIMEOUT`）より短くし、期限の拒否が絶対期限だけで決まるようにする（SESS-19）。
const LIFETIME: i64 = 3_300_000;
/// 作成から再認証までの長さ。
const LATER_AFTER: i64 = 1_800_000;
/// 再認証の後に `auth_time` を読み直すまでの長さ。
const READ_AGAIN_AFTER: i64 = 601_000;
const REPEATS: u16 = 3;

/// 再認証の前後の行・通知・監査の件数の契約のケース表（SESS-12）。
/// [0] 続けて再認証しても毎回 `auth_time` が進み、記録が 1 件ずつ増え、通知は 0 件（OPRV-25）。
/// [1] 作成の後の再認証で、`auth_time` が作成時刻と別に保存され、作成時刻と絶対期限は変わらない（OPRV-26）。
pub fn session_renewal_count_cases<S>() -> Vec<Case<S>>
where
    S: SessionStore
        + RevocationStore
        + SessionValueHashSource
        + SessionLineageSeed
        + SessionNoticeTargetSeed
        + SessionRevocationReadBack
        + SessionStateReadBack
        + SessionReauthRecordReadBack
        + SessionIssuanceReadBack,
{
    vec![
        Case {
            id: "OPRV-25/reauth-advances-auth-time-with-one-record-and-no-notice",
            run: repeated::<S>,
        },
        Case {
            id: "OPRV-26/reauth-keeps-created-and-expiry-with-one-record-and-no-notice",
            run: later::<S>,
        },
    ]
}

/// 測る対象。`times` は記録を読む時刻の全て（先頭が作成時刻、後が再認証の時刻）。
struct Subject {
    who: PrincipalId,
    created_at_ms: i64,
    times: Vec<i64>,
}

/// 1 時点の監査の記録の件数。
#[derive(Clone, Copy, PartialEq, Eq)]
struct Records {
    reauthentication: usize,
    revocation: usize,
    issuance: usize,
}

struct Observed {
    states: Vec<SessionStateSnapshot>,
    notices: usize,
    /// [`Subject::times`] の順。
    records: Vec<Records>,
}

async fn observe<S>(
    store: &S,
    stage: &str,
    subject: &Subject,
    id: &SessionId,
) -> Result<Observed, String>
where
    S: SessionStateReadBack
        + SessionRevocationReadBack
        + SessionReauthRecordReadBack
        + SessionIssuanceReadBack,
{
    let states = states(store, &subject.who).await?;
    let mut notices = 0;
    let mut records = Vec::with_capacity(subject.times.len());
    for &at_ms in &subject.times {
        let e = effects(store, stage, std::slice::from_ref(id), at_ms).await?;
        // 通知の件数は時刻によらない。
        notices = e.notices;
        records.push(Records {
            reauthentication: store
                .reauthentication_records(at_ms)
                .await
                .map_err(|_| format!("{stage}: reauthentication read back indeterminate"))?,
            revocation: e.records,
            issuance: store
                .issuance_records(at_ms)
                .await
                .map_err(|_| format!("{stage}: issuance read back indeterminate"))?,
        });
    }
    Ok(Observed {
        states,
        notices,
        records,
    })
}

async fn auth_time<S: SessionStore>(
    store: &S,
    stage: &str,
    id: &SessionId,
    now_ms: i64,
) -> Result<i64, String> {
    match store.session_authentication(id, now_ms).await {
        Ok(Some(a)) => a
            .auth_time_ms()
            .ok_or_else(|| format!("{stage}: auth_time absent")),
        _ => Err(format!("{stage}: authentication unreadable")),
    }
}

async fn expect_denied<S: SessionStore>(
    store: &S,
    stage: &str,
    p: &PresentedSession,
    now_ms: i64,
) -> Result<(), String> {
    match store.authenticate_session(p, now_ms).await {
        Ok(None) => Ok(()),
        _ => Err(format!("{stage}: value not denied")),
    }
}

/// `subject.times[index]` の時刻に 1 回再認証し、前後の差が期待どおりなら新しい値の ID を返す。
async fn reauth_and_compare<S>(
    store: &S,
    case: u8,
    subject: &Subject,
    index: usize,
    old: (&PresentedSession, &SessionId),
    new: &PresentedSession,
) -> Result<SessionId, String>
where
    S: SessionStore
        + RevocationStore
        + SessionValueHashSource
        + SessionLineageSeed
        + SessionRevocationReadBack
        + SessionStateReadBack
        + SessionReauthRecordReadBack
        + SessionIssuanceReadBack,
{
    let at_ms = *subject.times.get(index).ok_or("time")?;
    let stage = format!("renewal {index}");
    let before = observe(store, &stage, subject, old.1).await?;
    // 発行の記録の陽性対照。準備の記録が読めなければ、後の「増えない」は空の合格になる。
    // 準備の書き込みは複数あるので、件数は固定しない。
    if before.records.first().is_none_or(|r| r.issuance == 0) {
        return Err(format!("{stage}: setup issuance record not read back"));
    }
    if auth_time(store, &stage, old.1, at_ms).await? >= at_ms {
        return Err(format!("{stage}: auth_time already at the new time"));
    }
    renew(store, old.0, new, at_ms)
        .await
        .map_err(|_| format!("{stage}: renew not ok"))?;
    // `SessionId` を値から導く実装があるので、新しい値から引き直す。
    let id = session_of(store, &stage, new, at_ms).await?;
    let after = observe(store, &stage, subject, &id).await?;

    let want = with_auth_time(&before.states, subject.created_at_ms, at_ms)?;
    expect_states(store, &subject.who, &want, &stage).await?;
    if auth_time(store, &stage, &id, at_ms).await? != at_ms {
        return Err(format!("{stage}: auth_time differs from the new time"));
    }
    if after.notices != before.notices {
        return Err(format!(
            "{stage}: notices={} before={}",
            after.notices, before.notices
        ));
    }
    let mut expected = before.records.clone();
    let slot = expected.get_mut(index).ok_or("time")?;
    if slot.reauthentication != 0 {
        return Err(format!("{stage}: setup record already present"));
    }
    slot.reauthentication = 1;
    for (n, (got, want)) in after.records.iter().zip(&expected).enumerate() {
        if got != want {
            return Err(format!(
                "{stage}: records at time {n}: reauthentication={} revocation={} issuance={}",
                got.reauthentication, got.revocation, got.issuance
            ));
        }
    }
    expect_lineage(store, &stage, &id, false).await?;
    let sent = drain(store, &stage, case, DRAIN_LIMIT).await?;
    if sent != 0 {
        return Err(format!("{stage}: {sent} notices to send"));
    }
    expect_denied(store, &stage, old.0, at_ms).await?;
    Ok(id)
}

/// 行と標準のスコープ、通知の宛先と系列を置き、送信待ちを空にして、測る対象を返す。
async fn prepare<S>(
    store: &S,
    case: u8,
    times: Vec<i64>,
) -> Result<(Subject, PresentedSession, SessionId), String>
where
    S: SessionStore
        + RevocationStore
        + SessionValueHashSource
        + SessionLineageSeed
        + SessionNoticeTargetSeed,
{
    let created_at_ms = *times.first().ok_or("time")?;
    let presented = value(case, 0)?;
    // 通知の表と同じ `TAG` を使い、ケース番号で分ける。
    let mark = vec![TAG, case];
    let who = PrincipalId::new(mark.clone()).ok_or("principal")?;
    let record = SessionRecord::at_login(
        SessionLineageId::new(mark).ok_or("lineage")?,
        who.clone(),
        store.session_value_hash(&presented),
        created_at_ms,
        created_at_ms + LIFETIME,
        crate::contract::SEED_IDLE_TIMEOUT,
        created_at_ms,
    )
    .map_err(|_| "record".to_owned())?;
    store
        .insert_session(Recorded::new(record, ChangeKind::Issuance))
        .await
        .map_err(|_| "setup insert not ok".to_owned())?;
    assign_standard_scope(store, &presented, created_at_ms).await?;
    let id = session_of(store, "setup", &presented, created_at_ms).await?;
    store
        .seed_notice_target(&id)
        .await
        .map_err(|_| "setup notice target not ok".to_owned())?;
    store
        .seed_lineage_credential(&id)
        .await
        .map_err(|_| "setup lineage not ok".to_owned())?;
    drain(store, "flush", case, FLUSH_LIMIT).await?;
    let subject = Subject {
        who,
        created_at_ms,
        times,
    };
    Ok((subject, presented, id))
}

fn repeated<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore
        + RevocationStore
        + SessionValueHashSource
        + SessionLineageSeed
        + SessionNoticeTargetSeed
        + SessionRevocationReadBack
        + SessionStateReadBack
        + SessionReauthRecordReadBack
        + SessionIssuanceReadBack,
{
    Box::pin(async move {
        const CASE: u8 = 2;
        let times = (0..=i64::from(REPEATS))
            .map(|n| REPEAT_CREATED + n * STEP)
            .collect();
        let (subject, mut current, mut id) = prepare(store, CASE, times).await?;
        for n in 1..=REPEATS {
            let next = value(CASE, n)?;
            let old = (&current, &id);
            let index = usize::from(n);
            id = reauth_and_compare(store, CASE, &subject, index, old, &next).await?;
            current = next;
        }
        let end = observe(store, "end", &subject, &id).await?;
        let total: usize = end.records.iter().map(|r| r.reauthentication).sum();
        if (end.states.len(), total) != (1, usize::from(REPEATS)) {
            return Err(format!(
                "end: {} rows and {total} reauthentication records",
                end.states.len()
            ));
        }
        let control = REPEAT_CREATED + i64::from(REPEATS + 1) * STEP;
        revocation_is_noticed(store, CASE, &id, control).await
    })
}

fn later<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore
        + RevocationStore
        + SessionValueHashSource
        + SessionLineageSeed
        + SessionNoticeTargetSeed
        + SessionRevocationReadBack
        + SessionStateReadBack
        + SessionReauthRecordReadBack
        + SessionIssuanceReadBack,
{
    Box::pin(async move {
        const CASE: u8 = 3;
        let at_ms = LATER_CREATED + LATER_AFTER;
        let expires = LATER_CREATED + LIFETIME;
        let (subject, current, id) = prepare(store, CASE, vec![LATER_CREATED, at_ms]).await?;
        let next = value(CASE, 1)?;
        let id = reauth_and_compare(store, CASE, &subject, 1, (&current, &id), &next).await?;
        if auth_time(store, "read again", &id, at_ms + READ_AGAIN_AFTER).await? != at_ms {
            return Err("read again: auth_time differs".to_owned());
        }
        // 絶対期限は延びない（SESS-18）。
        session_of(store, "before expiry", &next, expires - 1).await?;
        expect_denied(store, "at expiry", &next, expires).await?;
        let control = at_ms + 2 * READ_AGAIN_AFTER;
        revocation_is_noticed(store, CASE, &id, control).await
    })
}
