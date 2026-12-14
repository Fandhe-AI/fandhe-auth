//! 領域「認証セッション」の契約テストの本体（TASK-795 4/6。ケースの残りは TASK-598 で足す）。
//!
//! 接続 ID での失効（AUDB-78 の操作 (1)(2)(4) と失効直後の可視性）は戻り値だけで判定する。
//! 失効したかは、失効の直後に各セッションへ `revoke_session` を 1 回ずつ出して読む（失効済みは `Rejected`、未失効は `Ok`）。
//! 操作 (3)（失敗の注入。TASK-602）と (5)（変異・系譜の資格情報。TASK-795 5/6）は範囲外。
//! 失敗の理由は段の名前と件数だけで、接続 ID・本人・セッション ID を出さない（SECR-23〜27）。

mod race;

pub use race::{SessionExpirySeed, SessionPausedTouch, TouchPause, revocation_race_cases};

use super::{StoreFuture, join_all};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{
    ChangeKind, PrincipalId, Recorded, SessionId, SessionOrigin, SessionOriginRevocation,
    SessionRevocation, SessionStore, StoreError,
};
use fandhe_auth_core::external_login::ConnectionId;
use std::future::Future;

/// 同じ失効を同時に出す本数（試験の値で、要件の値ではない。AUDB-23）。
const PARALLEL: usize = 64;
/// 失効の時刻（固定。時計は読まない。AUDB-16）。
const AT_MS: i64 = 1_000;
/// 1 つの接続・手段ごとに置くセッションの件数。
const PER_GROUP: usize = 3;

// TODO(TASK-598): ケースを足す。
/// 認証セッションの契約のケース表。0 件の間は実測なしで、契約の充足の根拠にならない（AUDB-6）。
pub fn cases<S: SessionStore>() -> Vec<Case<S>> {
    Vec::new()
}

/// 試験の準備専用の登録（仮称・人の確認待ち）。
///
/// セッションの確立の契約の操作ではない。未失効のセッションを 1 件置く。同じ ID が既にあれば上書きしない。
/// 既定の実装は置かない（HOST-23）。
pub trait SessionSeed: Send + Sync {
    /// 未失効のセッションを 1 件保存する（確立の手段 `origin` と本人つき）。
    fn seed_session(
        &self,
        id: &SessionId,
        principal: &PrincipalId,
        origin: &SessionOrigin,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// 接続 ID での失効（AUDB-78）の契約のケース表（名前・id は仮称で人の確認待ち。`AUDB-78` に `ADB-N` は未割り当て）。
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

/// ケースごとの印。表を共有する実装でもケースどうしで衝突させない。
const TAG_CONNECTION: &str = "s78c";
const TAG_PRINCIPAL: &str = "s78p";
const TAG_REPEAT: &str = "s78r";
const TAG_CONCURRENT: &str = "s78x";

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
