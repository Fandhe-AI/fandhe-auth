//! 参照実装の実際の操作を、commit の前で止めて書き込みと重ねる（試験専用。`SESS-38`・`AUDB-2`）。
//!
//! 門は固定の鍵の advisory lock。試験の DB にだけ入れるトリガーが、通常のスコープの行の失効・値の入れ替えの
//! UPDATE の後で共有ロックを取り、排他ロックを持つ間はその操作が確定しない。

use fandhe_auth_core::db_contract::StoreError;
use fandhe_auth_db_tests::contract::acting_change::{InterleavedOperation, InterleavedOutcome};
use sqlx::PgPool;
use std::future::Future;
use std::time::Duration;

/// 待ちの上限（10 ms を 500 回）。
const ROUNDS: usize = 500;
const PAUSE: Duration = Duration::from_millis(10);

const GATE: &str = "CREATE OR REPLACE FUNCTION acting_change_gate() RETURNS trigger \
    LANGUAGE plpgsql AS $$ BEGIN \
    IF OLD.scope = 'standard' AND ((OLD.revoked_at_ms IS NULL AND NEW.revoked_at_ms IS NOT NULL) \
        OR OLD.session_id_sha256 IS DISTINCT FROM NEW.session_id_sha256) THEN \
        PERFORM pg_advisory_xact_lock_shared(8065); \
    END IF; RETURN NULL; END $$; \
    CREATE TRIGGER acting_change_gate AFTER UPDATE ON auth_sessions \
    FOR EACH ROW EXECUTE FUNCTION acting_change_gate()";
const CLOSE_GATE: &str = "SELECT pg_advisory_xact_lock(8065)";
const BLOCKED_BY: &str =
    "SELECT pid FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid)) LIMIT 1";

/// 門のトリガーを入れる。`auth_sessions` を作った後に 1 回だけ呼ぶ。
pub async fn install_gate(pool: &PgPool) {
    sqlx::raw_sql(GATE)
        .execute(pool)
        .await
        .expect("install gate");
}

/// `holder` の接続に待たされている接続の 1 つ。
pub async fn blocked_by(pool: &PgPool, holder: i32) -> Result<Option<i32>, StoreError> {
    sqlx::query_scalar(BLOCKED_BY)
        .bind(holder)
        .fetch_optional(pool)
        .await
        .map_err(|_| StoreError::Unknown)
}

/// `change` を行の更新の後・commit の前で止め、`write` がその接続を待ち始めたことを確かめてから確定させる。
///
/// - 前提: [`install_gate`] 済みで、接続を同時に 4 本使える。
/// - 戻り値: `write` が待たなければ `change_committed_first` は `false`。`change` の失敗は外側の `Err`。
pub async fn drive<T>(
    pool: &PgPool,
    mut change: InterleavedOperation<'_>,
    write: impl Future<Output = Result<T, StoreError>>,
) -> Result<InterleavedOutcome<T>, StoreError> {
    let failed = |_: sqlx::Error| StoreError::Unknown;
    let mut gate = pool.begin().await.map_err(failed)?;
    let holder: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *gate)
        .await
        .map_err(failed)?;
    sqlx::query(CLOSE_GATE)
        .execute(&mut *gate)
        .await
        .map_err(failed)?;

    let mut changed = None;
    let mut changer = None;
    for _ in 0..ROUNDS {
        tokio::select! {
            r = &mut change => { changed = Some(r); }
            () = tokio::time::sleep(PAUSE) => {}
        }
        if changed.is_some() {
            break;
        }
        changer = blocked_by(pool, holder).await?;
        if changer.is_some() {
            break;
        }
    }

    tokio::pin!(write);
    let mut written = None;
    let mut waiting = false;
    if let Some(changer) = changer {
        for _ in 0..ROUNDS {
            tokio::select! {
                r = &mut write => { written = Some(r); }
                () = tokio::time::sleep(PAUSE) => {}
            }
            if written.is_some() {
                break;
            }
            waiting = blocked_by(pool, changer).await?.is_some();
            if waiting {
                break;
            }
        }
    }

    gate.commit().await.map_err(failed)?;
    let (changed, outcome) = tokio::join!(
        async {
            match changed {
                Some(r) => r,
                None => change.await,
            }
        },
        async {
            match written {
                Some(r) => r,
                None => write.await,
            }
        },
    );
    changed?;
    Ok(InterleavedOutcome {
        change_committed_first: waiting,
        outcome,
    })
}
