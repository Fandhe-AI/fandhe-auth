//! 操作中のセッションの無操作の期限（`SESS-19`・`SESS-38`・`AUDB-2`）の、書き込みの操作に共通の場面。
//!
//! 条件は `ActingSessionCondition` の doc。準備は契約の操作だけで行う。名前は仮称で人の確認待ち。
//! 拒否の時刻は、絶対期限と失効では拒否にならない所を選ぶ。期限ちょうどとその 1 ミリ秒後の 2 回を呼ぶので、
//! 拒否で最後の操作の時刻を進める実装は 2 回目で通ってしまう。
//! 成立した書き込みが最後の操作の時刻を進めるかは見ない（契約が定めていない）。

use crate::contract::session::{
    ONE_MINUTE_INTERVAL, SessionValueHashSource, assign_standard_scope, touch_interval,
};
use fandhe_auth_core::db_contract::{
    AuthenticatedSession, ChangeKind, PresentedSession, PrincipalId, Recorded, SessionLineageId,
    SessionRecord, SessionStore, SessionTouchOutcome,
};
use std::time::Duration;

// 時刻と長さは試験の値で、要件の値ではない。時計は読まない（AUDB-16）。
const CREATED: i64 = 1_000;
const MINUTE_MS: i64 = 60_000;
/// 期限の和を表せなくする行の作成時刻。
const FAR: i64 = i64::MAX - 60 * MINUTE_MS;

/// 操作中の行の形と、書き込みを呼ぶ時刻。
pub(crate) struct IdleScene {
    /// 失敗の理由の先頭に付ける名前。
    pub(crate) name: &'static str,
    /// 場面の番号。本人・行の番号を分ける。
    pub(crate) n: u8,
    /// 行の作成時刻。準備の書き込みはこの時刻に行う。
    pub(crate) created: i64,
    idle: Duration,
    pub(crate) expires: i64,
    /// 拒否しなければならない時刻。順に呼ぶ。
    pub(crate) refused_at: [i64; 2],
    /// 成立しなければならない時刻（期限の直前）。`None` は成立する時刻を置かない。
    pub(crate) accepted_at: Option<i64>,
    /// 行を置いた後に延長する時刻。順に呼び、全て記録されなければ準備の失敗。
    touches: &'static [i64],
}

/// 期限の和を表せなくする延長の時刻。
const FAR_TOUCHES: &[i64] = &[FAR + 29 * MINUTE_MS, i64::MAX - 2 * MINUTE_MS];
/// 長さ 10 分の行を、元の期限の 1 分前に延長する時刻。
const EXTEND_TOUCHES: &[i64] = &[CREATED + 9 * MINUTE_MS];

/// 長さ 30 分・10 分の行、期限の和を表せない行、延長した行。
///
/// 延長した行は、作成時刻や認証時刻を起点にする実装を、元の期限の後の成立で落とす。
pub(crate) fn idle_scenes() -> [IdleScene; 4] {
    let bounded = |name, n, minutes: u32| {
        let deadline = CREATED + i64::from(minutes) * MINUTE_MS;
        IdleScene {
            name,
            n,
            created: CREATED,
            idle: Duration::from_secs(u64::from(minutes) * 60),
            expires: CREATED + 24 * 60 * MINUTE_MS,
            refused_at: [deadline, deadline + 1],
            accepted_at: Some(deadline - 1),
            touches: &[],
        }
    };
    [
        bounded("idle 30 minutes", 1, 30),
        bounded("idle 10 minutes", 2, 10),
        IdleScene {
            name: "unrepresentable deadline",
            n: 3,
            created: FAR,
            idle: Duration::from_secs(30 * 60),
            expires: i64::MAX,
            refused_at: [i64::MAX - MINUTE_MS, i64::MAX - MINUTE_MS + 1],
            accepted_at: None,
            touches: FAR_TOUCHES,
        },
        IdleScene {
            name: "extended deadline",
            n: 4,
            created: CREATED,
            idle: Duration::from_secs(10 * 60),
            expires: CREATED + 24 * 60 * MINUTE_MS,
            refused_at: [CREATED + 19 * MINUTE_MS, CREATED + 19 * MINUTE_MS + 1],
            accepted_at: Some(CREATED + 19 * MINUTE_MS - 1),
            touches: EXTEND_TOUCHES,
        },
    ]
}

/// `scene` の形の通常のスコープの行を置き、操作中のセッションの識別子を返す。
pub(crate) async fn acting_in_scene<S: SessionStore + SessionValueHashSource>(
    store: &S,
    value: &PresentedSession,
    lineage: Vec<u8>,
    who: PrincipalId,
    scene: &IdleScene,
) -> Result<AuthenticatedSession, String> {
    scene_row(store, value, lineage, who, scene, true).await
}

/// [`acting_in_scene`] の、スコープを保存するかを選べる形。
pub(crate) async fn scene_row<S: SessionStore + SessionValueHashSource>(
    store: &S,
    value: &PresentedSession,
    lineage: Vec<u8>,
    who: PrincipalId,
    scene: &IdleScene,
    scoped: bool,
) -> Result<AuthenticatedSession, String> {
    let record = SessionRecord::at_login(
        SessionLineageId::new(lineage).ok_or("setup: lineage")?,
        who,
        store.session_value_hash(value),
        scene.created,
        scene.expires,
        scene.idle,
        scene.created,
    )
    .map_err(|_| "setup: record".to_owned())?;
    store
        .insert_session(Recorded::new(record, ChangeKind::Issuance))
        .await
        .map_err(|_| "setup: insert not ok".to_owned())?;
    let Ok(Some(found)) = store.authenticate_session(value, scene.created).await else {
        return Err("setup: session not accepted".to_owned());
    };
    if scoped {
        assign_standard_scope(store, value, scene.created).await?;
    }
    let interval = touch_interval(ONE_MINUTE_INTERVAL)?;
    for &at in scene.touches {
        let got = store.touch_session(found.session(), at, interval).await;
        if got != Ok(SessionTouchOutcome::Recorded) {
            return Err("setup: touch not recorded".to_owned());
        }
    }
    Ok(found)
}
