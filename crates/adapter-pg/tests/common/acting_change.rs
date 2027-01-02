//! 参照実装の実際の操作を、commit の前で止めて書き込みと重ねる（試験専用。`SESS-38`・`AUDB-2`）。
//!
//! 門は固定の鍵の advisory lock。試験の DB にだけ入れるトリガーが、通常のスコープの行の失効・値の入れ替えの
//! UPDATE の後で共有ロックを取り、排他ロックを持つ間はその操作が確定しない。
//! [`drive`] は操作を先に始める。確認と書き込みを 2 つのトランザクションに分けた実装は見分けないので、
//! 書き込みを先に始める [`drive_write_first`] の試験も持つ。

use fandhe_auth_core::db_contract::StoreError;
use fandhe_auth_db_tests::contract::acting_change::{InterleavedOperation, InterleavedOutcome};
use sqlx::PgPool;
use std::future::Future;
use std::time::Duration;

/// 待ちの上限（10 ms を 500 回）。
const ROUNDS: usize = 500;
const PAUSE: Duration = Duration::from_millis(10);
/// 確定させた後の両方の終了を待つ上限。超えたら不合格。
const JOIN_LIMIT: Duration = Duration::from_secs(30);

const GATE: &str = "CREATE OR REPLACE FUNCTION acting_change_gate() RETURNS trigger \
    LANGUAGE plpgsql AS $$ BEGIN \
    IF OLD.scope = 'standard' AND ((OLD.revoked_at_ms IS NULL AND NEW.revoked_at_ms IS NOT NULL) \
        OR OLD.session_id_sha256 IS DISTINCT FROM NEW.session_id_sha256) THEN \
        PERFORM pg_advisory_xact_lock_shared(8065); \
    END IF; RETURN NULL; END $$; \
    CREATE TRIGGER acting_change_gate AFTER UPDATE ON auth_sessions \
    FOR EACH ROW EXECUTE FUNCTION acting_change_gate()";
/// 復旧コードの消費・失効の UPDATE の後で同じ鍵の共有ロックを取る門（開始と再発行を止める）。
const CODE_GATE: &str = "CREATE OR REPLACE FUNCTION acting_change_code_gate() RETURNS trigger \
    LANGUAGE plpgsql AS $$ BEGIN \
    IF OLD.consumed IS DISTINCT FROM NEW.consumed OR OLD.revoked IS DISTINCT FROM NEW.revoked THEN \
        PERFORM pg_advisory_xact_lock_shared(8065); \
    END IF; RETURN NULL; END $$; \
    CREATE TRIGGER acting_change_code_gate AFTER UPDATE ON recovery_codes \
    FOR EACH ROW EXECUTE FUNCTION acting_change_code_gate()";
const CLOSE_GATE: &str = "SELECT pg_advisory_xact_lock(8065)";
const BLOCKED_BY: &str = "SELECT pid FROM pg_stat_activity WHERE datname = current_database() \
    AND wait_event_type = 'Lock' AND $1 = ANY(pg_blocking_pids(pid))";
/// 門の advisory lock を待つ接続（割り込ませる操作の接続）。
const AT_GATE: &str = "SELECT pid FROM pg_stat_activity WHERE datname = current_database() \
    AND wait_event = 'advisory' AND $1 = ANY(pg_blocking_pids(pid))";

/// 門のトリガーを入れる。`auth_sessions` を作った後に 1 回だけ呼ぶ。
pub async fn install_gate(pool: &PgPool) {
    sqlx::raw_sql(GATE)
        .execute(pool)
        .await
        .expect("install gate");
}

/// `recovery_codes` の門を入れる。表を作った後に 1 回だけ呼ぶ。
pub async fn install_code_gate(pool: &PgPool) {
    sqlx::raw_sql(CODE_GATE)
        .execute(pool)
        .await
        .expect("install code gate");
}

/// `holder` の接続を直接の相手にして待つ接続。無ければ `None`。2 本以上は対象を特定できないので `Err`。
pub async fn blocked_by(pool: &PgPool, holder: i32) -> Result<Option<i32>, StoreError> {
    only_waiter(pool, BLOCKED_BY, holder).await
}

async fn only_waiter(
    pool: &PgPool,
    query: &'static str,
    holder: i32,
) -> Result<Option<i32>, StoreError> {
    let waiters: Vec<i32> = sqlx::query_scalar(query)
        .bind(holder)
        .fetch_all(pool)
        .await
        .map_err(|_| StoreError::Unknown)?;
    match waiters.as_slice() {
        [] => Ok(None),
        [pid] => Ok(Some(*pid)),
        _ => Err(StoreError::Unknown),
    }
}

/// `change` を行の更新の後・commit の前で止め、`write` の接続が `change` の接続を待ち始めたことを確かめてから確定させる。
///
/// - 前提: [`install_gate`]（コードの操作は [`install_code_gate`]）済みで、接続を同時に 4 本使える。
/// - 戻り値: `write` が待たなければ `change_committed_first` は `false`。`change` の失敗と、確定の後に
///   [`JOIN_LIMIT`] を超えて終わらないことは、外側の `Err`。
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
        changer = only_waiter(pool, AT_GATE, holder).await?;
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
    let both = async {
        tokio::join!(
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
        )
    };
    let (changed, outcome) = tokio::time::timeout(JOIN_LIMIT, both)
        .await
        .map_err(|_| StoreError::Unknown)?;
    changed?;
    Ok(InterleavedOutcome {
        change_committed_first: waiting,
        outcome,
    })
}

/// `write` を `gate`（表の排他ロックを取る固定の文）で止め、`operation` の接続が `write` の接続を待つことを確かめてから確定させる。
///
/// - 前提: `gate` が押さえる表は、`write` が操作中の行を確かめた後に書き、`operation` は触れない表。
/// - 戻り値: (`write` の結果, `operation` の結果)。
/// - panic: `write` が門で止まらない・`operation` が `write` を待たずに終わるか待たない・確定の後に終わらない場合。
pub async fn drive_write_first<T>(
    pool: &PgPool,
    gate_lock: &'static str,
    write: impl Future<Output = Result<T, StoreError>>,
    mut operation: InterleavedOperation<'_>,
) -> (Result<T, StoreError>, Result<(), StoreError>) {
    let mut gate = pool.begin().await.expect("begin");
    let holder: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *gate)
        .await
        .expect("pid");
    sqlx::query(gate_lock)
        .execute(&mut *gate)
        .await
        .expect("gate");

    tokio::pin!(write);
    let mut writer = None;
    for _ in 0..ROUNDS {
        tokio::select! {
            _ = &mut write => panic!("the write finished before the gate"),
            () = tokio::time::sleep(PAUSE) => {}
        }
        writer = blocked_by(pool, holder).await.expect("activity");
        if writer.is_some() {
            break;
        }
    }
    let writer = writer.expect("the write stops at the gate");

    let mut waited = false;
    for _ in 0..ROUNDS {
        tokio::select! {
            r = &mut operation => panic!("the operation finished before the write: {r:?}"),
            _ = &mut write => panic!("the write finished before the gate opened"),
            () = tokio::time::sleep(PAUSE) => {}
        }
        waited = blocked_by(pool, writer).await.expect("activity").is_some();
        if waited {
            break;
        }
    }
    assert!(waited, "the operation does not wait for the write");

    gate.commit().await.expect("commit");
    tokio::time::timeout(JOIN_LIMIT, async { tokio::join!(write, operation) })
        .await
        .expect("both finish after the gate")
}

/// 発行者の停止・削除（状態が有効以外になる）・降格・役割の行の削除の後で、同じ鍵の共有ロックを取る門。
/// 名前は `zz_` で始め、失効の trigger の後に動かす。状態が `NULL` の行の用意では発火しない。
const ISSUER_GATE: &str = "CREATE OR REPLACE FUNCTION acting_change_issuer_gate() RETURNS trigger \
    LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_advisory_xact_lock_shared(8065); RETURN NULL; END $$; \
    CREATE TRIGGER zz_gate_issuer_stopped AFTER INSERT OR UPDATE ON public.principal_ledger_states \
    FOR EACH ROW WHEN (NEW.state <> 'active') EXECUTE FUNCTION acting_change_issuer_gate(); \
    CREATE TRIGGER zz_gate_issuer_demoted AFTER UPDATE ON principal_roles FOR EACH ROW \
    WHEN (OLD.role = 'administrator' AND NEW.role <> 'administrator') \
    EXECUTE FUNCTION acting_change_issuer_gate(); \
    CREATE TRIGGER zz_gate_issuer_role_removed AFTER DELETE ON principal_roles \
    FOR EACH ROW WHEN (OLD.role = 'administrator') EXECUTE FUNCTION acting_change_issuer_gate()";

/// 発行者の変化の門を入れる。状態と役割の表を作った後に 1 回だけ呼ぶ。
pub async fn install_issuer_gate(pool: &PgPool) {
    sqlx::raw_sql(ISSUER_GATE)
        .execute(pool)
        .await
        .expect("install issuer gate");
}
