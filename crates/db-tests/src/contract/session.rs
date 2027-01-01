//! 領域「認証セッション」の契約テストの本体（TASK-795 4/6。ケースの残りは TASK-598 で足す）。
//!
//! 接続 ID での失効（AUDB-78 の操作 (1)(2)(4) と失効直後の可視性）は戻り値だけで判定する。
//! 失効したかは、失効の直後に各セッションへ `revoke_session` を 1 回ずつ出して読む（失効済みは `Rejected`、未失効は `Ok`）。
//! 系譜の資格情報の失効は `lineage_revocation_cases` が持ち、変異 `A-C1` の検知は `tests/mutation/session_a_c1.rs`（TASK-795 5/6）。
//! 操作 (3)（失敗の注入。TASK-602）は範囲外。
//! 失敗の理由は段の名前と件数だけで、接続 ID・本人・セッション ID を出さない（SECR-23〜27）。

mod authenticate;
pub(crate) use authenticate::presented;
mod idle;
mod idle_rest;
mod insert;
mod lifetime;
mod list;
mod own_revoke;
mod own_revoke_effects;
mod race;
mod reauth;
mod recovery_scope;
mod renew;
mod renew_counts;
mod renew_notice;
mod renew_record;
mod renew_tabs;
mod revocation_records;
mod rotate;
mod times;
mod touch;
mod write_record;

pub use authenticate::{SessionPresentedSeed, revoked_authentication_cases};
pub use idle::session_idle_cases;
pub use insert::insertion_cases;
pub use lifetime::session_lifetime_cases;
pub use list::session_list_cases;
pub use own_revoke::{OwnRevocationInterleavedChange, own_session_revocation_cases};
pub use own_revoke_effects::own_session_revocation_effect_cases;
pub use race::{SessionExpirySeed, SessionPausedTouch, TouchPause, revocation_race_cases};
pub use reauth::reauthentication_cases;
pub use recovery_scope::SessionRecoveryScopeSeed;
pub(crate) use recovery_scope::seed_recovery_scope;
pub use renew::{SessionStateReadBack, SessionStateSnapshot, session_renewal_cases};
pub use renew_counts::session_renewal_count_cases;
pub use renew_notice::session_renewal_notice_cases;
pub use renew_record::{SessionReauthRecordReadBack, session_renewal_record_cases};
pub use renew_tabs::{
    DEFAULT_TAB_TRIALS, MAX_TAB_JITTER_MS, ReauthTab, TabAttempt, TabDelay, TabJitter, TabOutcome,
    TabRace, TabRaceConfig, race_tabs_all, race_tabs_keep_confirmed_auth_time,
    race_tabs_keep_one_value, race_tabs_once, race_tabs_send_invalid_to_sign_in,
};
pub use revocation_records::{
    SessionRevocationEffects, SessionRevocationReadBack, connection_revocation_record_cases,
};
pub use rotate::{
    SessionInterruptedRotate, SessionIssuanceReadBack, SessionNoticeTargetSeed,
    SessionRotateInjection, SessionRotationFixture, session_rotation_cases,
};
pub use times::{SessionValueHashSource, session_times_cases};
pub use touch::session_touch_cases;
pub use write_record::{SessionRecordFailure, session_write_record_cases};

use super::{StoreFuture, join_all};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::auth_config::AuthConfig;
use fandhe_auth_core::db_contract::SessionTouchInterval;
use fandhe_auth_core::db_contract::{
    ChangeKind, PrincipalId, Recorded, SessionId, SessionOrigin, SessionOriginRevocation,
    SessionRevocation, SessionStore, StoreError,
};
use fandhe_auth_core::external_login::ConnectionId;
use std::future::Future;
use std::time::Duration;

/// 同じ失効を同時に出す本数（試験の値で、要件の値ではない。AUDB-23）。
const PARALLEL: usize = 64;
/// 失効の時刻（固定。時計は読まない。AUDB-16）。
const AT_MS: i64 = 1_000;
/// 1 つの接続・手段ごとに置くセッションの件数。
const PER_GROUP: usize = 3;

/// ケースが延長に渡す間引きの間隔を、設定の値から作る。
pub(crate) fn touch_interval(value: Duration) -> Result<SessionTouchInterval, String> {
    let config = AuthConfig::new().with_session_touch_interval(value);
    SessionTouchInterval::from_config(&config).ok_or_else(|| "touch interval".to_owned())
}

/// 時刻の差が小さいケースが使う最小の間隔。
pub(crate) const SHORTEST_INTERVAL: Duration = Duration::from_millis(1);
/// 前回の記録から 1 分以上離して延長するケースが使う間隔（上限と同じ）。
pub(crate) const ONE_MINUTE_INTERVAL: Duration = Duration::from_secs(60);

// TODO(TASK-598): ケースを足す。
/// 認証セッションの契約のケース表。0 件の間は実測なしで、契約の充足の根拠にならない（AUDB-6）。
pub fn cases<S: SessionStore>() -> Vec<Case<S>> {
    Vec::new()
}

/// 試験の準備専用の登録（仮称・人の確認待ち）。
///
/// セッションの確立の契約の操作ではない。未失効のセッションを 1 件置く。同じ ID が既にあれば上書きしない。
/// 既定の実装は置かない（HOST-23）。
///
/// 置く行の無操作の期限の長さは上限（1 時間）以下にし、ケースが認証の通りを期待する時刻で切れないようにする（`SESS-19`）。
/// `token` の入口の表（`revoked_reuse_connection_cases`）は、置いた行を持ち主にして refresh を回転する。その入口に渡す型では、
/// 通常のスコープかスコープ未保存（後から割り当てられる）にし、表の時刻で無操作の期限も絶対期限も切れないようにする。
pub trait SessionSeed: Send + Sync {
    /// 未失効のセッションを 1 件保存する（確立の手段 `origin` と本人つき）。
    fn seed_session(
        &self,
        id: &SessionId,
        principal: &PrincipalId,
        origin: &SessionOrigin,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// 系譜の資格情報（refresh の系列など）の試験の準備と読み出し専用の口（仮称・人の確認待ち）。
///
/// 契約の操作ではない。core の `TokenStore` は TASK-594 の範囲で、失効の範囲は `Q-2026-10-30-11` で未決のため、core には足さない。
/// 既定の実装は置かない（HOST-23）。
// TODO(TASK-594): refresh の契約の操作が入ったら、その戻り値（回転・使用の拒否）で読む形に置き換える。
pub trait SessionLineageSeed: Send + Sync {
    /// 置いたセッション 1 件から派生した、未失効の系譜の資格情報を 1 件置く。
    fn seed_lineage_credential(
        &self,
        session: &SessionId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// 系譜の資格情報そのものの失効の印を読む。セッションの失効の状態から導いてはならない
    /// （導くと、セッションの失効に連動しただけの実装と区別できず、変異 `A-C1` を見逃す）。
    fn lineage_credential_revoked(
        &self,
        session: &SessionId,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;
}

/// 接続 ID での失効（AUDB-78）の契約のケース表（名前・id は仮称で人の確認待ち。`AUDB-78` に `ADB-N` は未割り当て）。
///
/// 系譜の資格情報の失効は `lineage_revocation_cases` の表が持つ。AUDB-78 の契約テストは両方の表を流して成り立つ。
pub fn connection_revocation_cases<S: SessionStore + SessionSeed>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "AUDB-78/connection",
            run: by_connection::<S>,
        },
        Case {
            id: "AUDB-78/principal",
            run: by_principal::<S>,
        },
        Case {
            id: "AUDB-78/repeat",
            run: repeat::<S>,
        },
        Case {
            id: "AUDB-78/concurrent",
            run: concurrent::<S>,
        },
    ]
}

/// 系譜の資格情報の失効（AUDB-78。変異 `A-C1` を検知する）の契約のケース表（名前・id は仮称で人の確認待ち）。
///
/// `connection_revocation_cases` と合わせて流す。
pub fn lineage_revocation_cases<S: SessionStore + SessionSeed + SessionLineageSeed>() -> Vec<Case<S>>
{
    vec![Case {
        id: "AUDB-78/lineage",
        run: lineage::<S>,
    }]
}

/// ケースごとの印。表を共有する実装でもケースどうしで衝突させない。
const TAG_CONNECTION: &str = "s78c";
const TAG_PRINCIPAL: &str = "s78p";
const TAG_REPEAT: &str = "s78r";
const TAG_CONCURRENT: &str = "s78x";
const TAG_LINEAGE: &str = "s78l";

fn principal(tag: &str, n: u8) -> Result<PrincipalId, String> {
    let mut v = tag.as_bytes().to_vec();
    v.push(n);
    PrincipalId::new(v).ok_or_else(|| "principal".to_owned())
}

fn conn(tag: &str, name: &str) -> Result<ConnectionId, String> {
    ConnectionId::new(format!("{tag}-{name}")).map_err(|_| "connection".to_owned())
}

fn session_id(tag: &str, group: &str, i: usize) -> Result<SessionId, String> {
    SessionId::new(format!("{tag}-{group}-{i}")).ok_or_else(|| "session id".to_owned())
}

/// 置いたセッションの束。`should_revoke` は失効の対象になるべきものか。
struct Seeded {
    name: &'static str,
    ids: Vec<SessionId>,
    should_revoke: bool,
}

async fn seed_group<S: SessionSeed>(
    store: &S,
    tag: &str,
    name: &'static str,
    count: usize,
    who: &PrincipalId,
    origin: &SessionOrigin,
    should_revoke: bool,
) -> Result<Seeded, String> {
    let mut ids = Vec::with_capacity(count);
    for i in 0..count {
        let id = session_id(tag, name, i)?;
        if store.seed_session(&id, who, origin).await.is_err() {
            return Err(format!("seed {name}: failed"));
        }
        ids.push(id);
    }
    Ok(Seeded {
        name,
        ids,
        should_revoke,
    })
}

fn revocation(
    origin: SessionOrigin,
    who: Option<PrincipalId>,
    at_ms: i64,
) -> Result<Recorded<SessionOriginRevocation>, String> {
    let r = SessionOriginRevocation::new(origin, who, at_ms).ok_or("revocation")?;
    Ok(Recorded::new(r, ChangeKind::Revocation))
}

/// 各束の全セッションに `revoke_session` を 1 回ずつ出し、失効の対象は全て `Rejected`（失効済み）、
/// 対象外は全て `Ok`（未失効だった）であることを確かめる。確かめた行は失効するので、ケースの最後に 1 回だけ行う。
/// 拒否の種別は仮置きで必須要件ではないので問わない。`Unknown`・`Retryable` はどちらにも数えず不合格にする（AUDB-28・AUDB-30）。
async fn probe<S: SessionStore>(store: &S, groups: &[Seeded]) -> Result<(), String> {
    for g in groups {
        let (mut ok, mut rejected) = (0usize, 0usize);
        for id in &g.ids {
            let r = Recorded::new(
                SessionRevocation::new(id.clone(), AT_MS + 1),
                ChangeKind::Revocation,
            );
            match store.revoke_session(r).await {
                Ok(()) => ok += 1,
                Err(StoreError::Rejected(_)) => rejected += 1,
                Err(_) => return Err(format!("probe {}: indeterminate", g.name)),
            }
        }
        let total = g.ids.len();
        let (want_ok, want_rejected) = if g.should_revoke {
            (0, total)
        } else {
            (total, 0)
        };
        if ok != want_ok || rejected != want_rejected {
            return Err(format!(
                "probe {}: unrevoked={ok} revoked={rejected} of {total}",
                g.name
            ));
        }
    }
    Ok(())
}

async fn seed_standard<S: SessionSeed>(
    store: &S,
    tag: &str,
) -> Result<(ConnectionId, Vec<Seeded>), String> {
    let who = principal(tag, 1)?;
    let c = conn(tag, "c")?;
    let d = conn(tag, "d")?;
    let groups = vec![
        seed_group(
            store,
            tag,
            "c",
            PER_GROUP,
            &who,
            &SessionOrigin::ExternalLogin(c.clone()),
            true,
        )
        .await?,
        seed_group(
            store,
            tag,
            "d",
            PER_GROUP,
            &who,
            &SessionOrigin::ExternalLogin(d),
            false,
        )
        .await?,
        seed_group(
            store,
            tag,
            "passkey",
            PER_GROUP,
            &who,
            &SessionOrigin::OtherMethod,
            false,
        )
        .await?,
    ];
    Ok((c, groups))
}

/// AUDB-78 (1): 接続 C の失効は C のセッションだけを失効させ、別の接続 D と passkey（別の確立の手段）は失効させない。
/// 失効の呼び出しが返った直後に、C の全件が失効済み・ほかの全件が未失効と読めること。
fn by_connection<S: SessionStore + SessionSeed>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let (c, groups) = seed_standard(store, TAG_CONNECTION).await?;
        let r = revocation(SessionOrigin::ExternalLogin(c), None, AT_MS)?;
        if store.revoke_sessions_by_connection(r).await.is_err() {
            return Err("revoke: not ok".to_owned());
        }
        probe(store, &groups).await
    })
}

/// AUDB-78 (2): 本人 P を渡すと、接続 C の P のセッションだけが失効し、C の別の本人と D の P は失効しない。
fn by_principal<S: SessionStore + SessionSeed>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let tag = TAG_PRINCIPAL;
        let (p, q) = (principal(tag, 1)?, principal(tag, 2)?);
        let (c, d) = (conn(tag, "c")?, conn(tag, "d")?);
        let origin_c = SessionOrigin::ExternalLogin(c.clone());
        let groups = vec![
            seed_group(store, tag, "c-p", 2, &p, &origin_c, true).await?,
            seed_group(store, tag, "c-q", 2, &q, &origin_c, false).await?,
            seed_group(
                store,
                tag,
                "d-p",
                1,
                &p,
                &SessionOrigin::ExternalLogin(d),
                false,
            )
            .await?,
        ];
        let r = revocation(SessionOrigin::ExternalLogin(c), Some(p), AT_MS)?;
        if store.revoke_sessions_by_connection(r).await.is_err() {
            return Err("revoke: not ok".to_owned());
        }
        probe(store, &groups).await
    })
}

/// AUDB-78 (4): 同じ失効を時刻を変えて 2 回続けて出しても、対象が 0 件の接続を失効させても `Ok` で、
/// 失効したものは有効に戻らず（単調）、ほかは失効しないこと。
fn repeat<S: SessionStore + SessionSeed>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let (c, groups) = seed_standard(store, TAG_REPEAT).await?;
        let unknown = conn(TAG_REPEAT, "z")?;
        for (stage, origin, at) in [
            ("first", c.clone(), AT_MS),
            ("second", c, AT_MS + 10),
            ("unknown connection", unknown, AT_MS + 20),
        ] {
            let r = revocation(SessionOrigin::ExternalLogin(origin), None, at)?;
            if store.revoke_sessions_by_connection(r).await.is_err() {
                return Err(format!("revoke {stage}: not ok"));
            }
        }
        probe(store, &groups).await
    })
}

/// AUDB-78 (4): 同じ失効を 64 本で同時に出すと、全本が `Ok` で、結果は 1 本のときと同じであること。
fn concurrent<S: SessionStore + SessionSeed>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let (c, groups) = seed_standard(store, TAG_CONCURRENT).await?;
        let mut futs: Vec<StoreFuture<'_>> = Vec::with_capacity(PARALLEL);
        for _ in 0..PARALLEL {
            let r = revocation(SessionOrigin::ExternalLogin(c.clone()), None, AT_MS)?;
            futs.push(Box::pin(store.revoke_sessions_by_connection(r)));
        }
        let results = join_all(futs).await;
        let ok = results.iter().filter(|r| r.is_ok()).count();
        if ok != PARALLEL {
            return Err(format!("revoke parallel: ok={ok} of {PARALLEL}"));
        }
        probe(store, &groups).await
    })
}

/// AUDB-78 (1)・手順 16 に当たる観測: 接続 C の失効の後、C の系譜の資格情報は全て失効の印が立ち、D・passkey の系譜は立たないこと。
/// 系譜は資格情報そのものの印で読み、セッションの失効からは導かない。系譜を先に読んでからセッションを確かめる。
fn lineage<S: SessionStore + SessionSeed + SessionLineageSeed>(store: &S) -> CaseFuture<'_> {
    Box::pin(async move {
        let (c, groups) = seed_standard(store, TAG_LINEAGE).await?;
        for g in &groups {
            for id in &g.ids {
                if store.seed_lineage_credential(id).await.is_err() {
                    return Err(format!("seed lineage {}: failed", g.name));
                }
            }
        }
        // 失効の前は全て未失効と読めること（常に失効と答える実装の誤検知を防ぐ）。
        for g in &groups {
            lineage_count(store, g, false).await?;
        }
        let r = revocation(SessionOrigin::ExternalLogin(c), None, AT_MS)?;
        if store.revoke_sessions_by_connection(r).await.is_err() {
            return Err("revoke: not ok".to_owned());
        }
        for g in &groups {
            lineage_count(store, g, g.should_revoke).await?;
        }
        probe(store, &groups).await
    })
}

/// 束の系譜の資格情報が全て `want_revoked` と読めることを確かめる。`Err` は成否不明で不合格（AUDB-28・AUDB-30）。
async fn lineage_count<S: SessionLineageSeed>(
    store: &S,
    g: &Seeded,
    want_revoked: bool,
) -> Result<(), String> {
    let mut revoked = 0usize;
    for id in &g.ids {
        match store.lineage_credential_revoked(id).await {
            Ok(true) => revoked += 1,
            Ok(false) => {}
            Err(_) => return Err(format!("lineage {}: indeterminate", g.name)),
        }
    }
    let total = g.ids.len();
    let want = if want_revoked { total } else { 0 };
    if revoked != want {
        return Err(format!("lineage {}: revoked={revoked} of {total}", g.name));
    }
    Ok(())
}

/// 準備専用: 削除の呼び出しに渡す操作中のセッションを 1 本置く。契約の操作ではない（名前は仮称で人の確認待ち）。
///
/// `at_ms` に `who` の通常のスコープの有効なセッションがある状態にし、その ID を返す。成否不明は `Err`。
/// [`SessionStore`](fandhe_auth_core::db_contract::SessionStore) と [`SessionValueHashSource`] を実装する型は、
/// 下の実装がそのまま使われる。
pub trait ActingSessionSeed: Send + Sync {
    /// 操作中のセッションを置く。
    fn seed_acting_session(
        &self,
        who: &fandhe_auth_core::db_contract::PrincipalId,
        at_ms: i64,
    ) -> impl std::future::Future<
        Output = Result<
            fandhe_auth_core::db_contract::SessionId,
            fandhe_auth_core::db_contract::StoreError,
        >,
    > + Send;
}

impl<T> ActingSessionSeed for T
where
    T: fandhe_auth_core::db_contract::SessionStore + SessionValueHashSource,
{
    fn seed_acting_session(
        &self,
        who: &fandhe_auth_core::db_contract::PrincipalId,
        at_ms: i64,
    ) -> impl std::future::Future<
        Output = Result<
            fandhe_auth_core::db_contract::SessionId,
            fandhe_auth_core::db_contract::StoreError,
        >,
    > + Send {
        use fandhe_auth_core::db_contract::{
            ChangeKind, Recorded, SessionLineageId, SessionRecord, StoreError,
        };
        async move {
            let value = presented(0xEA, 0, 0).ok_or(StoreError::Unknown)?;
            let lineage = crate::contract::invitation::issue::random_hex().into_bytes();
            let record = SessionRecord::at_login(
                SessionLineageId::new(lineage).ok_or(StoreError::Unknown)?,
                who.clone(),
                self.session_value_hash(&value),
                at_ms,
                at_ms.saturating_add(3_600_000),
                crate::contract::SEED_IDLE_TIMEOUT,
                at_ms,
            )
            .map_err(|_| StoreError::Unknown)?;
            self.insert_session(Recorded::new(record, ChangeKind::Issuance))
                .await?;
            assign_standard_scope(self, &value, at_ms)
                .await
                .map_err(|_| StoreError::Unknown)?;
            let found = self.authenticate_session(&value, at_ms).await?;
            let found = found.ok_or(StoreError::Unknown)?;
            Ok(found.session().clone())
        }
    }
}

/// 提示値の行へ `Standard` のスコープを保存する準備（再認証の 2 操作は通常のスコープの行だけを書く。LIFE-29）。
pub(crate) async fn assign_standard_scope<S: fandhe_auth_core::db_contract::SessionStore>(
    store: &S,
    presented: &fandhe_auth_core::db_contract::PresentedSession,
    at_ms: i64,
) -> Result<(), String> {
    use fandhe_auth_core::db_contract::{ChangeKind, Recorded, SessionScopeAssignment};
    let Ok(Some(a)) = store.authenticate_session(presented, at_ms).await else {
        return Err("setup: value not accepted".to_owned());
    };
    let scope = SessionScopeAssignment::standard(a.session().clone(), at_ms);
    store
        .assign_session_scope(Recorded::new(scope, ChangeKind::Issuance))
        .await
        .map_err(|_| "setup scope not ok".to_owned())
}
