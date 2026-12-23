//! 接続 ID での失効を呼び直しても、記録・通知・失効時刻が二重にならないことの契約テスト（`AUDB-78` の操作 (4)・TASK-754 5/6）。
//!
//! 記録と通知の件数、失効時刻を試験専用の口で読み返す。読み返しの `Err` は成否不明で不合格（`AUDB-28`）。
//! 通知の記録を書くことは求めず、書く実装でも呼び直しで増えないことだけを確かめる（`TODO(TASK-376)`）。
//! 合格は再実行を認めた根拠にも、`AUDB-78` の充足の根拠にもしない（`ACPT-7`）。失敗の理由は段の名前と件数だけ（`SECR-23`〜`SECR-27`）。
//! 名前・ケース id は仮称で人の確認待ち。

use super::{
    PARALLEL, PER_GROUP, SessionSeed, conn, principal, revocation, seed_group, seed_standard,
};
use crate::contract::{StoreFuture, join_all};
use crate::runner::{Case, CaseFuture};
use fandhe_auth_core::db_contract::{SessionId, SessionOrigin, SessionStore, StoreError};
use fandhe_auth_core::external_login::ConnectionId;
use std::future::Future;

/// 呼び直しのケースの時刻。表を共有する実装でも他の表の失効の時刻と重ならない値にする。
const FIRST_MS: i64 = 20_000;
const SECOND_MS: i64 = 20_010;
const UNKNOWN_MS: i64 = 20_020;
/// 同時のケースの時刻と、比べる 1 回だけの失効の時刻。
const PARALLEL_MS: i64 = 30_000;
const SINGLE_MS: i64 = 40_000;

const TAG_REPEAT: &str = "s78rr";
const TAG_CONCURRENT: &str = "s78rx";

/// 失効の呼び出しで残ったもの（観測用）。
///
/// non_exhaustive を付けない理由: 実装する側が組み立てて返す型のため。欄を足したときは網羅の誤りで気付ける。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRevocationEffects {
    /// 指定した時刻の失効の記録の数。
    pub records: usize,
    /// 渡したセッション宛ての通知の記録の数（時刻で絞らない）。通知を書かない実装は 0。
    pub notices: usize,
    /// 渡した順の失効時刻（未失効は `None`）。
    pub revoked_at: Vec<Option<i64>>,
}

/// 試験専用の読み返し（仮称・観測専用）。既定の実装は置かない（HOST-23）。
pub trait SessionRevocationReadBack: Send + Sync {
    /// `at_ms` の失効の記録の数と、`sessions` の通知の数・失効時刻。状態は変えない。
    fn revocation_effects(
        &self,
        sessions: &[SessionId],
        at_ms: i64,
    ) -> impl Future<Output = Result<SessionRevocationEffects, StoreError>> + Send;
}

/// 接続 ID での失効の呼び直しと同時実行で、記録・通知・失効時刻が二重にならないことの契約のケース表。
///
/// `connection_revocation_cases` と合わせて流す。
pub fn connection_revocation_record_cases<
    S: SessionStore + SessionSeed + SessionRevocationReadBack,
>() -> Vec<Case<S>> {
    vec![
        Case {
            id: "AUDB-78/repeat-records",
            run: repeat_records::<S>,
        },
        Case {
            id: "AUDB-78/concurrent-records",
            run: concurrent_records::<S>,
        },
    ]
}

async fn read<S: SessionRevocationReadBack>(
    store: &S,
    stage: &str,
    ids: &[SessionId],
    at_ms: i64,
) -> Result<SessionRevocationEffects, String> {
    let e = store
        .revocation_effects(ids, at_ms)
        .await
        .map_err(|_| format!("read {stage}: indeterminate"))?;
    if e.revoked_at.len() != ids.len() {
        return Err(format!("read {stage}: wrong length"));
    }
    Ok(e)
}

/// 失効時刻が全て `want` か。違えば件数だけを返す。
fn all_at(stage: &str, e: &SessionRevocationEffects, want: Option<i64>) -> Result<(), String> {
    let n = e.revoked_at.iter().filter(|&&t| t != want).count();
    if n == 0 {
        Ok(())
    } else {
        Err(format!(
            "{stage}: unexpected revoked_at={n} of {}",
            e.revoked_at.len()
        ))
    }
}

fn expect_count(stage: &str, got: usize, want: usize) -> Result<(), String> {
    if got == want {
        Ok(())
    } else {
        Err(format!("{stage}: got={got} want={want}"))
    }
}

async fn revoke_once<S: SessionStore>(
    store: &S,
    stage: &str,
    connection: &ConnectionId,
    at_ms: i64,
) -> Result<(), String> {
    let r = revocation(
        SessionOrigin::ExternalLogin(connection.clone()),
        None,
        at_ms,
    )?;
    store
        .revoke_sessions_by_connection(r)
        .await
        .map_err(|_| format!("revoke {stage}: not ok"))
}

/// 同じ接続を 2 回、対象の無い接続を 1 回失効させても、記録は 1 回目の 1 件だけで、通知と失効時刻は変わらないこと。
fn repeat_records<S: SessionStore + SessionSeed + SessionRevocationReadBack>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let (c, groups) = seed_standard(store, TAG_REPEAT).await?;
        let unknown = conn(TAG_REPEAT, "z")?;
        let (mut target, mut others) = (Vec::new(), Vec::new());
        for g in &groups {
            let to = if g.should_revoke {
                &mut target
            } else {
                &mut others
            };
            to.extend(g.ids.iter().cloned());
        }

        revoke_once(store, "first", &c, FIRST_MS).await?;
        let first = read(store, "first", &target, FIRST_MS).await?;
        expect_count("first records", first.records, 1)?;
        all_at("first target", &first, Some(FIRST_MS))?;

        for (stage, connection, at) in [
            ("second", &c, SECOND_MS),
            ("unknown connection", &unknown, UNKNOWN_MS),
        ] {
            revoke_once(store, stage, connection, at).await?;
            let now = read(store, stage, &target, at).await?;
            expect_count(&format!("{stage} records"), now.records, 0)?;
            expect_count(&format!("{stage} notices"), now.notices, first.notices)?;
            all_at(stage, &now, Some(FIRST_MS))?;
            let kept = read(store, stage, &target, FIRST_MS).await?;
            expect_count(&format!("{stage} first records"), kept.records, 1)?;
            let rest = read(store, stage, &others, at).await?;
            expect_count(&format!("{stage} other notices"), rest.notices, 0)?;
            all_at(&format!("{stage} other"), &rest, None)?;
        }
        Ok(())
    })
}

/// 同じ失効を 64 本で同時に出しても、記録は 1 件で、通知は 1 回だけ流した同じ件数の束と同じであること。
fn concurrent_records<S: SessionStore + SessionSeed + SessionRevocationReadBack>(
    store: &S,
) -> CaseFuture<'_> {
    Box::pin(async move {
        let tag = TAG_CONCURRENT;
        let who = principal(tag, 1)?;
        let (c, single) = (conn(tag, "c")?, conn(tag, "e")?);
        let mut bundles = Vec::new();
        for (name, connection) in [("c", &c), ("e", &single)] {
            let origin = SessionOrigin::ExternalLogin(connection.clone());
            bundles.push(seed_group(store, tag, name, PER_GROUP, &who, &origin, true).await?);
        }

        let mut futs: Vec<StoreFuture<'_>> = Vec::with_capacity(PARALLEL);
        for _ in 0..PARALLEL {
            let r = revocation(SessionOrigin::ExternalLogin(c.clone()), None, PARALLEL_MS)?;
            futs.push(Box::pin(store.revoke_sessions_by_connection(r)));
        }
        let results = join_all(futs).await;
        let ok = results.iter().filter(|r| r.is_ok()).count();
        expect_count("parallel ok", ok, PARALLEL)?;
        revoke_once(store, "single", &single, SINGLE_MS).await?;

        let many = read(store, "parallel", &bundles[0].ids, PARALLEL_MS).await?;
        let one = read(store, "single", &bundles[1].ids, SINGLE_MS).await?;
        expect_count("parallel records", many.records, 1)?;
        expect_count("single records", one.records, 1)?;
        expect_count("parallel notices", many.notices, one.notices)?;
        all_at("parallel", &many, Some(PARALLEL_MS))?;
        all_at("single", &one, Some(SINGLE_MS))
    })
}
