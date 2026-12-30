//! 引き継ぐ再認証の値の入れ替え（`renew_session_value`）の契約テストの本体（TASK-219 2/8。SESS-12・SESS-18）。
//!
//! 変わるのは値のハッシュと `auth_time` だけで、行・系譜 ID・作成時刻・絶対期限が前後で同じことを読み返しで比べる。
//! 記録の種別、復旧のスコープの拒否、途中失敗、同時実行は判定しない。
//! 失敗の理由は段の名前と件数だけで、提示値・ハッシュ・セッション ID・系譜 ID を出さない（SECR-23〜27）。
//! 参照実装・偽の実装の合格は、組込み先の合格にも `SESS-12` の確定にも数えない（ACPT-7）。

use super::authenticate::presented;
use super::{SessionRecoveryScopeSeed, assign_standard_scope, seed_recovery_scope};
use super::{SessionValueHashSource, idle_rest};
use crate::contract::session::{ONE_MINUTE_INTERVAL, touch_interval};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ChangeKind, PresentedSession, PrincipalId, Recorded, Rejection, SessionId, SessionLineageId,
    SessionReauthentication, SessionRecord, SessionRenewal, SessionRevocation, SessionScope,
    SessionStore, SessionTouchOutcome, StoreError,
};
use std::fmt;
use std::future::Future;

// 時刻は試験の値で、要件の値ではない。時計は読まない（AUDB-16）。
const CREATED: i64 = 1_000;
const CREATED_OTHER: i64 = CREATED + 60_000;
const FIRST_AUTH: i64 = CREATED + 300_000;
const TOUCHED: i64 = CREATED + 600_000;
const RENEWED: i64 = CREATED + 1_800_000;
/// 絶対期限は無操作の期限（`SEED_IDLE_TIMEOUT`）より短くし、期限の拒否が絶対期限だけで決まるようにする（SESS-19）。
const EXPIRES: i64 = CREATED + 3_300_000;
const TAG: u8 = 0xE8;

/// 保存されている 1 件のセッションの状態（試験の読み返し専用。仮称・人の確認待ち）。
///
/// 値・ハッシュ・セッション ID は持たない。`Debug` は固定の文字列。
#[derive(Clone, PartialEq, Eq)]
pub struct SessionStateSnapshot {
    marker: Vec<u8>,
    lineage: Vec<u8>,
    created_at_ms: i64,
    auth_time_ms: Option<i64>,
    last_active_at_ms: i64,
    expires_at_ms: i64,
    revoked_at_ms: Option<i64>,
}

impl SessionStateSnapshot {
    /// - `marker`: 保存先が行ごとに付ける不透明な印。作り直した行は別の印にする。値やハッシュから作らない。
    /// - `lineage`: 系譜 ID のバイト列。時刻は UTC ミリ秒。
    /// - `auth_time_ms`: 行に無ければ `None`。作成時刻などで埋めない。
    pub fn new(
        marker: Vec<u8>,
        lineage: Vec<u8>,
        created_at_ms: i64,
        auth_time_ms: Option<i64>,
        last_active_at_ms: i64,
        expires_at_ms: i64,
        revoked_at_ms: Option<i64>,
    ) -> Self {
        Self {
            marker,
            lineage,
            created_at_ms,
            auth_time_ms,
            last_active_at_ms,
            expires_at_ms,
            revoked_at_ms,
        }
    }

    /// `auth_time`（UTC ミリ秒）。
    pub(super) fn auth_time_ms(&self) -> Option<i64> {
        self.auth_time_ms
    }

    /// `auth_time` 以外の全ての欄（行の印を含む）が等しいか。
    pub(super) fn same_except_auth_time(&self, other: &Self) -> bool {
        let mut other = other.clone();
        other.auth_time_ms = self.auth_time_ms;
        *self == other
    }
}

impl fmt::Debug for SessionStateSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionStateSnapshot(..)")
    }
}

/// 試験の読み返し専用（仮称・人の確認待ち。契約の操作ではない）。既定の実装は置かない（HOST-23）。
pub trait SessionStateReadBack: Send + Sync {
    /// 本人の全てのセッション（失効済み・期限切れを含む。順は問わない）。状態は変えない。
    fn session_states(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<Vec<SessionStateSnapshot>, StoreError>> + Send;
}

/// 引き継ぐ再認証の値の入れ替えの契約のケース表（SESS-12）。
/// [0] 値と `auth_time` だけが変わる、[1] 古い時刻でも `auth_time` が戻らない、
/// [2] 対象にならない場合は何も変えない、[3] 新しいハッシュの重複は何も変えない、
/// [4] `auth_time` の無い行は入れ替えでその時刻になる（`IDLK-24`）、
/// [5] 無操作の期限が切れた行は入れ替えない（`SESS-19`）。
pub fn session_renewal_cases<S>() -> Vec<Case<S>>
where
    S: SessionStore + SessionValueHashSource + SessionRecoveryScopeSeed + SessionStateReadBack,
{
    vec![
        Case {
            id: "SESS-12/renew-changes-only-value-and-auth-time",
            run: changes_only::<S>,
        },
        Case {
            id: "SESS-12/renew-older-time-keeps-auth-time",
            run: older_time::<S>,
        },
        Case {
            id: "SESS-12/renew-dead-changes-nothing",
            run: dead::<S>,
        },
        Case {
            id: "SESS-12/renew-duplicate-changes-nothing",
            run: duplicate::<S>,
        },
        Case {
            id: "SESS-12/renew-sets-absent-auth-time",
            run: sets_absent::<S>,
        },
        Case {
            id: "SESS-19/renew-idle",
            run: idle_rest::renew_idle::<S>,
        },
    ]
}

/// ケースと本人の番号ごとの本人 ID（同じ保存先に流しても混ざらない）。
fn principal(case: u8, who: u8) -> Result<PrincipalId, String> {
    PrincipalId::new(vec![TAG, case, who]).ok_or_else(|| "principal".to_owned())
}

fn value(case: u8, n: u8) -> Result<PresentedSession, String> {
    presented(TAG, usize::from(case), n).ok_or_else(|| "presented".to_owned())
}

/// ログインの行を足し、`Standard` のスコープを保存する。
async fn login<S: SessionStore + SessionValueHashSource>(
    store: &S,
    case: u8,
    n: u8,
    who: &PrincipalId,
    created_at_ms: i64,
) -> Result<PresentedSession, String> {
    let p = insert(store, case, n, who, created_at_ms).await?;
    assign_standard_scope(store, &p, created_at_ms).await?;
    Ok(p)
}

/// スコープを保存せずに行を足す。
async fn insert<S: SessionStore + SessionValueHashSource>(
    store: &S,
    case: u8,
    n: u8,
    who: &PrincipalId,
    created_at_ms: i64,
) -> Result<PresentedSession, String> {
    let p = value(case, n)?;
    let record = SessionRecord::at_login(
        SessionLineageId::new(vec![TAG, case, n]).ok_or("lineage")?,
        who.clone(),
        store.session_value_hash(&p),
        created_at_ms,
        EXPIRES,
        crate::contract::SEED_IDLE_TIMEOUT,
        created_at_ms,
    )
    .map_err(|_| "record".to_owned())?;
    store
        .insert_session(Recorded::new(record, ChangeKind::Issuance))
        .await
        .map_err(|_| "insert not ok".to_owned())?;
    Ok(p)
}

async fn renew<S: SessionStore + SessionValueHashSource>(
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

/// 値が本人のセッションとして通ればその ID、拒否なら `None`。読めなければ失敗。
async fn lookup<S: SessionStore>(
    store: &S,
    p: &PresentedSession,
    who: &PrincipalId,
    now_ms: i64,
    stage: &str,
) -> Result<Option<SessionId>, String> {
    match store.authenticate_session(p, now_ms).await {
        Ok(Some(a)) if a.principal().as_bytes() == who.as_bytes() => Ok(Some(a.session().clone())),
        Ok(None) => Ok(None),
        _ => Err(format!("{stage}: authenticate not usable")),
    }
}

async fn expect_live<S: SessionStore>(
    store: &S,
    p: &PresentedSession,
    who: &PrincipalId,
    now_ms: i64,
    stage: &str,
) -> Result<SessionId, String> {
    lookup(store, p, who, now_ms, stage)
        .await?
        .ok_or_else(|| format!("{stage}: value denied"))
}

async fn expect_denied<S: SessionStore>(
    store: &S,
    p: &PresentedSession,
    who: &PrincipalId,
    now_ms: i64,
    stage: &str,
) -> Result<(), String> {
    match lookup(store, p, who, now_ms, stage).await? {
        None => Ok(()),
        Some(_) => Err(format!("{stage}: value accepted")),
    }
}

/// 読み返しを印の順にそろえる。
pub(super) async fn states<S: SessionStateReadBack>(
    store: &S,
    who: &PrincipalId,
) -> Result<Vec<SessionStateSnapshot>, String> {
    let mut all = store
        .session_states(who)
        .await
        .map_err(|_| "read back failed".to_owned())?;
    all.sort_by(|a, b| a.marker.cmp(&b.marker));
    Ok(all)
}

pub(super) async fn expect_states<S: SessionStateReadBack>(
    store: &S,
    who: &PrincipalId,
    want: &[SessionStateSnapshot],
    stage: &str,
) -> Result<(), String> {
    let got = states(store, who).await?;
    if got != want {
        let differing = got.iter().filter(|g| !want.contains(g)).count();
        return Err(format!(
            "{stage}: state differs ({} expected, {} found, {differing} unexpected)",
            want.len(),
            got.len()
        ));
    }
    Ok(())
}

/// 作成時刻が `created_at_ms` の 1 件だけ `auth_time` を差し替えた期待の状態。
pub(super) fn with_auth_time(
    before: &[SessionStateSnapshot],
    created_at_ms: i64,
    auth_time_ms: i64,
) -> Result<Vec<SessionStateSnapshot>, String> {
    let mut want = before.to_vec();
    let mut hits = 0;
    for s in want
        .iter_mut()
        .filter(|s| s.created_at_ms == created_at_ms && s.revoked_at_ms.is_none())
    {
        s.auth_time_ms = Some(auth_time_ms);
        hits += 1;
    }
    if hits != 1 {
        return Err(format!("setup: {hits} target states"));
    }
    Ok(want)
}

async fn reauth<S: SessionStore>(store: &S, id: &SessionId, at_ms: i64) -> Result<(), String> {
    let change = SessionReauthentication::new(id.clone(), at_ms);
    store
        .record_session_reauthentication(Recorded::new(change, ChangeKind::Issuance))
        .await
        .map_err(|_| "setup reauth not ok".to_owned())
}

fn changes_only<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore + SessionValueHashSource + SessionStateReadBack,
{
    Box::pin(async move {
        const CASE: u8 = 0;
        let who = principal(CASE, 0)?;
        let other = principal(CASE, 1)?;
        let old = login(store, CASE, 0, &who, CREATED).await?;
        let sibling = login(store, CASE, 1, &who, CREATED_OTHER).await?;
        login(store, CASE, 2, &other, CREATED).await?;

        // 4 時刻と入れ替えの時刻を全て違う値にして、欄の取り違えを見えるようにする。
        let id = expect_live(store, &old, &who, CREATED + 1, "setup").await?;
        reauth(store, &id, FIRST_AUTH).await?;
        let interval = touch_interval(ONE_MINUTE_INTERVAL)?;
        if store.touch_session(&id, TOUCHED, interval).await != Ok(SessionTouchOutcome::Recorded) {
            return Err("setup touch not recorded".to_owned());
        }
        let before = states(store, &who).await?;
        let others = states(store, &other).await?;
        if before.len() != 2 || others.len() != 1 {
            return Err(format!(
                "setup: {} and {} states",
                before.len(),
                others.len()
            ));
        }

        let new = value(CASE, 10)?;
        if renew(store, &old, &new, RENEWED).await.is_err() {
            return Err("renew not ok".to_owned());
        }
        let after = with_auth_time(&before, CREATED, RENEWED)?;
        expect_states(store, &who, &after, "after renew").await?;
        expect_states(store, &other, &others, "after renew, other principal").await?;
        let new_id = expect_live(store, &new, &who, RENEWED, "new value").await?;
        expect_denied(store, &old, &who, RENEWED, "old value").await?;
        expect_live(store, &sibling, &who, RENEWED, "sibling value").await?;
        match store.session_authentication(&new_id, RENEWED).await {
            Ok(Some(a))
                if a.auth_time_ms() == Some(RENEWED)
                    && a.scope() == Some(SessionScope::Standard) => {}
            _ => return Err("after renew: authentication state differs".to_owned()),
        }

        let again = value(CASE, 11)?;
        if !matches!(
            renew(store, &old, &again, RENEWED + 1).await,
            Err(StoreError::Rejected(Rejection::Expired))
        ) {
            return Err("second renew with old value not rejected".to_owned());
        }
        expect_states(store, &who, &after, "after second renew").await?;
        expect_denied(store, &again, &who, RENEWED + 1, "second new value").await
    })
}

fn older_time<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore + SessionValueHashSource + SessionStateReadBack,
{
    Box::pin(async move {
        const CASE: u8 = 1;
        let who = principal(CASE, 0)?;
        let old = login(store, CASE, 0, &who, CREATED).await?;
        let id = expect_live(store, &old, &who, CREATED + 1, "setup").await?;
        reauth(store, &id, RENEWED).await?;
        let before = states(store, &who).await?;

        let new = value(CASE, 10)?;
        if renew(store, &old, &new, FIRST_AUTH).await.is_err() {
            return Err("renew not ok".to_owned());
        }
        expect_states(store, &who, &before, "after older renew").await?;
        expect_live(store, &new, &who, RENEWED, "new value").await?;
        expect_denied(store, &old, &who, RENEWED, "old value").await
    })
}

fn dead<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore + SessionValueHashSource + SessionRecoveryScopeSeed + SessionStateReadBack,
{
    Box::pin(async move {
        const CASE: u8 = 2;
        let who = principal(CASE, 0)?;
        let live = login(store, CASE, 0, &who, CREATED).await?;
        let revoked = login(store, CASE, 1, &who, CREATED_OTHER).await?;
        let id = expect_live(store, &revoked, &who, CREATED_OTHER + 1, "setup").await?;
        let revocation = SessionRevocation::new(id, CREATED_OTHER + 2);
        store
            .revoke_session(Recorded::new(revocation, ChangeKind::Revocation))
            .await
            .map_err(|_| "setup revoke not ok".to_owned())?;
        // LIFE-29・AUDB-49: 復旧のスコープとスコープ未保存の行は、有効でも入れ替えない。
        let unscoped = insert(store, CASE, 3, &who, CREATED_OTHER).await?;
        let recovery = insert(store, CASE, 4, &who, CREATED_OTHER).await?;
        let id = expect_live(store, &recovery, &who, CREATED_OTHER + 1, "setup").await?;
        seed_recovery_scope(store, &id, CREATED_OTHER + 1).await?;
        let unknown = value(CASE, 2)?;
        let before = states(store, &who).await?;
        if before.len() != 4 {
            return Err(format!("setup: {} states", before.len()));
        }

        let attempts = [
            ("unknown value", &unknown, TOUCHED),
            ("revoked", &revoked, TOUCHED),
            ("at expiry", &live, EXPIRES),
            ("after expiry", &live, EXPIRES + 1),
            ("unassigned scope", &unscoped, TOUCHED),
            ("recovery scope", &recovery, TOUCHED),
        ];
        for (n, (stage, old, at_ms)) in (10u8..).zip(attempts) {
            let new = value(CASE, n)?;
            if !matches!(
                renew(store, old, &new, at_ms).await,
                Err(StoreError::Rejected(Rejection::Expired))
            ) {
                return Err(format!("{stage}: not rejected as expired"));
            }
            expect_states(store, &who, &before, stage).await?;
            expect_denied(store, &new, &who, TOUCHED, stage).await?;
        }

        // 陽性対照: 期限の 1 ms 前は成功し、期限は延びない（SESS-18）。
        let new = value(CASE, 20)?;
        if renew(store, &live, &new, EXPIRES - 1).await.is_err() {
            return Err("before expiry: renew not ok".to_owned());
        }
        let after = with_auth_time(&before, CREATED, EXPIRES - 1)?;
        expect_states(store, &who, &after, "before expiry").await?;
        expect_live(store, &new, &who, EXPIRES - 1, "before expiry").await?;
        expect_denied(store, &new, &who, EXPIRES, "new value at expiry").await
    })
}

fn duplicate<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore + SessionValueHashSource + SessionStateReadBack,
{
    Box::pin(async move {
        const CASE: u8 = 3;
        let who = principal(CASE, 0)?;
        let other = principal(CASE, 1)?;
        let old = login(store, CASE, 0, &who, CREATED).await?;
        let taken = login(store, CASE, 1, &other, CREATED).await?;
        let before = states(store, &who).await?;
        let others = states(store, &other).await?;

        if !matches!(
            renew(store, &old, &taken, TOUCHED).await,
            Err(StoreError::Rejected(Rejection::AlreadyRegistered))
        ) {
            return Err("another value: not rejected as registered".to_owned());
        }
        expect_states(store, &who, &before, "another value").await?;
        expect_states(store, &other, &others, "another value, owner").await?;
        // 提示値と同じハッシュは旧い値が残るので拒否する。拒否の種別は問わない。
        if !matches!(
            renew(store, &old, &old, TOUCHED).await,
            Err(StoreError::Rejected(_))
        ) {
            return Err("same value: not rejected".to_owned());
        }
        expect_states(store, &who, &before, "same value").await?;
        expect_live(store, &old, &who, TOUCHED, "old value").await?;
        expect_live(store, &taken, &other, TOUCHED, "owner value").await?;
        Ok(())
    })
}

/// IDLK-24: 能動的な認証の無い行は、引き継ぐ再認証で初めて `auth_time` を持つ。
fn sets_absent<S>(store: &S) -> CaseFuture<'_>
where
    S: SessionStore + SessionValueHashSource + SessionStateReadBack,
{
    Box::pin(async move {
        const CASE: u8 = 4;
        let who = principal(CASE, 0)?;
        let old = value(CASE, 0)?;
        let record = SessionRecord::at_login_without_active_auth(
            SessionLineageId::new(vec![TAG, CASE, 0]).ok_or("lineage")?,
            who.clone(),
            store.session_value_hash(&old),
            CREATED,
            EXPIRES,
            crate::contract::SEED_IDLE_TIMEOUT,
            CREATED,
        )
        .map_err(|_| "record".to_owned())?;
        store
            .insert_session(Recorded::new(record, ChangeKind::Issuance))
            .await
            .map_err(|_| "insert not ok".to_owned())?;
        assign_standard_scope(store, &old, CREATED).await?;
        let before = states(store, &who).await?;
        if before.len() != 1 || before.iter().any(|s| s.auth_time_ms.is_some()) {
            return Err("setup: auth time is not absent".to_owned());
        }

        let new = value(CASE, 10)?;
        if renew(store, &old, &new, RENEWED).await.is_err() {
            return Err("renew not ok".to_owned());
        }
        let after = with_auth_time(&before, CREATED, RENEWED)?;
        expect_states(store, &who, &after, "after renew").await?;
        expect_live(store, &new, &who, RENEWED, "new value").await?;
        expect_denied(store, &old, &who, RENEWED, "old value").await
    })
}
