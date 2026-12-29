//! 成功を受け取っていない発行の再送の駆動部（試験専用。TASK-555 9/10。AVLB-33・AUDB-10・AUDB-18・AUDB-52）。
//!
//! 止めて数えるまでは `issuance_stop_run::stop_phase` と同じ。その後、起動し直した新しい子から同じ入力を再送する。
//! 同じ事象・同じ要求が 2 回届きうるので、受け手が `jti` で冪等に扱う前提（再送は seed から導いた同じ `jti` で送る）。
//! commit されなかった要求の再送は全件成功。commit 済みで成功を受け取っていない要求の再送は拒否され、二重の発行にならない。
//! 子に signal の handler は無く、起動し直す単位は試行ごとの新しい子で同じサービスの再起動ではない。
//! 合図の受け取りは作らない。進行中の流れを待つ停止は `minimal_host_drain_pg.rs` が見る。
//! 参照実装での結果で、`AVLB-33` の確定にも組込み先の合格にも数えない（ACPT-7・CG-2）。回数は試験の条件（THRT-29）。
//! 出力は件数だけで、値・jti・ハッシュを出さない（SECR-23〜27）。

use fandhe_auth_secret::SecretString;
use sqlx::PgPool;

use super::issuance_double::{
    exchange_double_sessions, exchange_session_counts, rotate_double_lineages,
    rotate_lineage_counts,
};
use super::issuance_stop::{
    AFTER_RETURN, POINTS, Route, StopChild, derive, prepare, run_op, spawn_child,
    wait_backends_gone,
};
use super::issuance_stop_run::{
    StopCfg, StopSignal, TRIALS, WAIT, assert_no_unrecorded_with, done, start, state, stop_phase,
};
use super::{rand_secret, sha256};
use fandhe_auth_it_harness::DatabaseEndpoint;

/// 起動し直した子で同じ入力を再送し、その結果（子の `returned` の印）を返す。子は正常に終わるのを確かめる。
async fn resend(
    child_name: &str,
    pool: &PgPool,
    ep: &DatabaseEndpoint,
    route: Route,
    seed: &SecretString,
    ctx: &str,
) -> bool {
    let mut child: StopChild = spawn_child(child_name, ep, route, seed);
    let outcome = child.wait_outcome(WAIT).await;
    child.close_stdin();
    let exit = child.handle.wait_exit(WAIT).expect("child exits");
    assert_eq!(
        (exit.signal, exit.code),
        (None, Some(0)),
        "{ctx}: resend exit"
    );
    child.join_reader();
    assert!(
        wait_backends_gone(pool, WAIT).await,
        "{ctx}: resend backend remains"
    );
    outcome.unwrap_or_else(|| panic!("{ctx}: resend gave no outcome"))
}

/// このセッション・系列の発行の数え（AVLB-33）。
async fn issue_counts(pool: &PgPool, route: Route, seed: &str) -> Vec<i64> {
    match route {
        Route::Exchange => {
            let (a, b, c) = exchange_session_counts(pool, &sha256(&derive(seed, "code"))).await;
            vec![a, b, c]
        }
        Route::Rotate => {
            let (a, b) = rotate_lineage_counts(pool, &sha256(&derive(seed, "cur"))).await;
            vec![a, b]
        }
    }
}

/// 再提示による失効が確定している。交換は発行物の失効と失効の記録、回転は系列の失効。
async fn assert_revoked(pool: &PgPool, route: Route, seed: &str, ctx: &str) {
    let hash = sha256(&derive(
        seed,
        if route == Route::Exchange {
            "code"
        } else {
            "cur"
        },
    ));
    let (revoked, recorded): (bool, bool) = match route {
        Route::Exchange => sqlx::query_as(concat!(
            "SELECT (SELECT revoked_at_ms IS NOT NULL FROM auth_code_issued_tokens WHERE code_sha256 = $1), ",
            "EXISTS (SELECT 1 FROM auth_code_change_records WHERE code_sha256 = $1 AND kind = 'revocation')",
        ))
        .bind(hash)
        .fetch_one(pool)
        .await
        .expect("revoked"),
        Route::Rotate => (
            sqlx::query_scalar(concat!(
                "SELECT l.revoked_at_ms IS NOT NULL FROM refresh_lineages l ",
                "JOIN refresh_tokens t ON t.lineage_id = l.lineage_id WHERE t.refresh_sha256 = $1",
            ))
            .bind(hash)
            .fetch_one(pool)
            .await
            .expect("revoked"),
            true,
        ),
    };
    assert!(revoked && recorded, "{ctx}: revocation not settled");
}

fn one_each(route: Route) -> Vec<i64> {
    match route {
        Route::Exchange => vec![1, 1, 1],
        Route::Rotate => vec![1, 1],
    }
}

pub async fn run_resend(signal: StopSignal, child_name: &str, route: Route) {
    let (running, pool, ep) = start().await;
    let mut prepared: i64 = 0;
    let (mut resent, mut resend_ok, mut lost, mut received) = (0u32, 0u32, 0u32, 0u32);
    for point in POINTS.into_iter().chain([AFTER_RETURN]) {
        let (mut p_resent, mut p_ok, mut p_lost, mut p_recv) = (0u32, 0u32, 0u32, 0u32);
        for _ in 0..TRIALS {
            prepared += 1;
            let s = stop_phase(
                StopCfg {
                    signal,
                    child_name,
                    revoked_ok: true,
                },
                &pool,
                &ep,
                route,
                point,
                prepared,
            )
            .await;
            if s.received {
                p_recv += 1;
                continue;
            }
            p_resent += 1;
            let ctx = format!("{} resend", s.ctx);
            let ok = resend(child_name, &pool, &ep, route, &s.seed, &ctx).await;
            let rows_after = state(&pool, route, s.seed.expose()).await;
            if s.committed {
                // 成功を受け取っていない発行: 再送は拒否され、発行は増えない。
                assert!(!ok, "{ctx}: resend of committed issuance succeeded");
                assert_eq!(rows_after, s.after, "{ctx}: state moved");
                p_lost += 1;
            } else {
                assert!(ok, "{ctx}: resend failed");
                assert_eq!(rows_after, done(s.before), "{ctx}: state");
                p_ok += 1;
            }
            assert_eq!(
                issue_counts(&pool, route, s.seed.expose()).await,
                one_each(route),
                "{ctx}: issue count"
            );
            if s.committed {
                // 再提示による失効が確定している（AUDB-10・AUDB-18）。
                assert_revoked(&pool, route, s.seed.expose(), &ctx).await;
            }
            assert_no_unrecorded_with(&pool, route, prepared, &ctx, true).await;
        }
        println!(
            "{signal:?} {route:?} point={point} resent={p_resent} resend_ok={p_ok} lost_response={p_lost} received={p_recv}"
        );
        resent += p_resent;
        resend_ok += p_ok;
        lost += p_lost;
        received += p_recv;
    }
    assert!(resent > 0 && resend_ok > 0, "resend set is empty");
    assert_eq!(resend_ok + lost, resent);
    println!(
        "{signal:?} {route:?} total resent={resent} resend_ok={resend_ok} lost_response={lost} received={received}"
    );
    match route {
        Route::Exchange => assert_eq!(exchange_double_sessions(&pool).await, (0, 0, 0)),
        Route::Rotate => assert_eq!(rotate_double_lineages(&pool).await, (0, 0)),
    }

    // 陰性対照: 親で commit 済みの入力を子が再送すると拒否され、数えは 1 のまま。成功の数えはこの違いを区別できる。
    let seed = SecretString::new(rand_secret());
    prepare(&pool, route, seed.expose()).await;
    assert!(run_op(&pool, route, seed.expose()).await, "control: first");
    assert!(
        !resend(child_name, &pool, &ep, route, &seed, "control committed").await,
        "control: committed resend must not count as success"
    );
    assert_eq!(
        issue_counts(&pool, route, seed.expose()).await,
        one_each(route)
    );
    // 陰性対照: 準備していない入力の再送は成功にならない。
    let blank = SecretString::new(rand_secret());
    assert!(
        !resend(child_name, &pool, &ep, route, &blank, "control unprepared").await,
        "control: unprepared resend must not succeed"
    );

    pool.close().await;
    running.stop().expect("stops");
}
