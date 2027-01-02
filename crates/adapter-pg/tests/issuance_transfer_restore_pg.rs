//! 停止と失敗を注入しながら発行した後、業務の DB だけをバックアップから戻し、commit 済みの発行の記録が
//! 追記専用の保存先に欠けないかを照合する（TASK-483 5/6・AAUD-11・AAUD-2）。保存先は戻さない。
//! Docker が要るものは `#[ignore]`。回数は試験の条件で要件の値ではない（THRT-29）。
//! 参照実装の合格で、組込み先の合格にも `AAUD-11` の確定にも数えない（ACPT-7）。

#![cfg(unix)]

mod common;

use std::collections::BTreeSet;
use std::time::Duration;

use common::issuance_record_fault::{
    CODE_POINTS, REFRESH_POINTS, install_record_faults, set_fault,
};
use common::issuance_stop::{
    AFTER_RETURN, CHILD_APP, OpOutcome, Route, derive, hold, release, run_op, run_op_on, set_point,
    wait_backends_gone, wait_parked,
};
use common::issuance_stop_run::{StopSignal, WAIT};
use common::transfer_stop_run::{
    Env, SINK_AT_COMMIT, SINK_BEFORE_WRITE, prepare_linked, principal_of, run_transfer_child,
    store, trial,
};
use common::transfer_store::{
    Copied, committed_issuances, compare, reconcile, stored_copies, writer_pool,
};
use common::{client, rand_secret, sha256};
use fandhe_auth_core::db_contract::StoreError;
use fandhe_auth_secret::SecretString;

const CHILD: &str = "issuance_transfer_restore_child";
/// 点ごとの停止の回数。
const ROUNDS: u32 = 3;
const POINTS: [&str; 5] = [
    "after_record",
    "at_commit",
    SINK_BEFORE_WRITE,
    SINK_AT_COMMIT,
    AFTER_RETURN,
];

/// 控え（commit 済みの記録）が保存先に全件あり、中身も一致するか。違えば (欠け, 食い違い) の件数。
fn judge(committed: &[Copied], stored: &[Copied]) -> Result<(), (usize, usize)> {
    let diff = reconcile(committed, stored);
    match (diff.missing.len(), diff.mismatched.len()) {
        (0, 0) => Ok(()),
        counts => Err(counts),
    }
}

fn ids(list: &[Copied]) -> BTreeSet<String> {
    list.iter().map(|c| c.id.clone()).collect()
}

#[test]
fn judge_fails_on_one_missing_or_mismatched_record() {
    let copy = |id: &str| Copied {
        id: id.to_owned(),
        route: "exchange".to_owned(),
        at_ms: 1,
        principal: b"p".to_vec(),
        client: b"c".to_vec(),
        lineage: "l".to_owned(),
    };
    let committed = [copy("a"), copy("b")];
    assert_eq!(judge(&committed, &committed), Ok(()));
    assert_eq!(judge(&committed, &committed[..1]), Err((1, 0)));
    let mut other = committed.clone();
    other[1].principal = b"x".to_vec();
    assert_eq!(judge(&committed, &other), Err((0, 1)));
}

#[test]
#[ignore = "child entry: run only by the restore tests"]
fn issuance_transfer_restore_child() {
    run_transfer_child(CHILD);
}

/// 全ての点で signal の停止を注入しながら発行する。戻り値は後送りの前に届いていなかった記録の ID。
async fn stop_round(env: &Env, route: Route, prepared: &mut i64) -> BTreeSet<String> {
    let mut missing = BTreeSet::new();
    for point in POINTS {
        for round in 0..ROUNDS {
            let signal = if round % 2 == 0 {
                StopSignal::Term
            } else {
                StopSignal::Kill
            };
            missing.extend(
                trial(env, signal, CHILD, route, point, prepared)
                    .await
                    .missing,
            );
        }
    }
    missing
}

/// 記録の `INSERT` の失敗と、保存先の上限（1 秒）を超える停止を 1 回ずつ注入する。
async fn failure_round(env: &Env, route: Route, prepared: &mut i64) {
    let points = match route {
        Route::Exchange => CODE_POINTS,
        Route::Rotate => REFRESH_POINTS,
    };
    let transferred = store(&env.pool, &env.sink_writer, None);
    for point in points {
        let seed = SecretString::new(rand_secret());
        prepare_linked(&env.pool, route, seed.expose()).await;
        *prepared += 1;
        set_fault(&env.pool, point, true).await;
        let out = run_op_on(&transferred, &transferred, route, seed.expose()).await;
        set_fault(&env.pool, point, false).await;
        assert_eq!(out, Err(StoreError::Unknown), "{point}");
    }

    let parked_pool = writer_pool(&env.sink_ep, CHILD_APP).await;
    let parked = store(&env.pool, &parked_pool, Some(Duration::from_secs(1)));
    let seed = SecretString::new(rand_secret());
    prepare_linked(&env.pool, route, seed.expose()).await;
    *prepared += 1;
    let mut lock = env.sink_admin.acquire().await.expect("acquire");
    set_point(&env.sink_admin, SINK_BEFORE_WRITE, true).await;
    hold(&mut lock).await;
    let (out, was_parked) = tokio::join!(
        run_op_on(&parked, &parked, route, seed.expose()),
        wait_parked(&env.sink_admin, WAIT),
    );
    assert!(was_parked, "{route:?}: did not park");
    assert_eq!(out, Err(StoreError::Unknown), "{route:?}: over the limit");
    set_point(&env.sink_admin, SINK_BEFORE_WRITE, false).await;
    release(&mut lock).await;
    drop(lock);
    parked_pool.close().await;
    assert!(wait_backends_gone(&env.sink_admin, WAIT).await);
}

/// 成功を返して保存先に届く発行を 1 件行い、seed を返す。
async fn issue_returned(env: &Env, route: Route, prepared: &mut i64) -> SecretString {
    let seed = SecretString::new(rand_secret());
    prepare_linked(&env.pool, route, seed.expose()).await;
    *prepared += 1;
    let transferred = store(&env.pool, &env.sink_writer, None);
    let out = run_op_on(&transferred, &transferred, route, seed.expose()).await;
    assert_eq!(out, Ok(OpOutcome::Issued), "{route:?}");
    seed
}

/// `seed` の発行の系列の (連番, ID)。
async fn lineage_of(env: &Env, route: Route, seed: &str) -> (i64, String) {
    let (sql, label) = match route {
        Route::Exchange => (
            concat!(
                "SELECT l.lineage_id, l.lineage_uid::text FROM auth_code_issued_tokens i ",
                "JOIN refresh_lineages l ON l.lineage_id = i.lineage_id WHERE i.code_sha256 = $1",
            ),
            "code",
        ),
        Route::Rotate => (
            concat!(
                "SELECT l.lineage_id, l.lineage_uid::text FROM refresh_tokens t ",
                "JOIN refresh_lineages l ON l.lineage_id = t.lineage_id WHERE t.refresh_sha256 = $1",
            ),
            "cur",
        ),
    };
    sqlx::query_as(sql)
        .bind(sha256(&derive(seed, label)))
        .fetch_one(&env.pool)
        .await
        .expect("lineage")
}

async fn lineage_numbers(env: &Env) -> BTreeSet<i64> {
    let list: Vec<i64> = sqlx::query_scalar("SELECT lineage_id FROM refresh_lineages")
        .fetch_all(&env.pool)
        .await
        .expect("lineages");
    list.into_iter().collect()
}

/// 後送りの後に業務の DB を戻し、失われた行の記録も保存先に全件あることを照合する。
async fn restore_after_backfill(route: Route) {
    let mut env = Env::start().await;
    install_record_faults(&env.pool).await;
    let mut prepared = 0;
    stop_round(&env, route, &mut prepared).await;

    // 停止点も lock も無い時点で取る。
    let archive = env.backup();
    let before_backup = ids(&committed_issuances(&env.pool).await);
    let numbers_before = lineage_numbers(&env).await;

    let unsent = stop_round(&env, route, &mut prepared).await;
    failure_round(&env, route, &mut prepared).await;
    let known = issue_returned(&env, route, &mut prepared).await;
    let (_, known_lineage) = lineage_of(&env, route, known.expose()).await;

    assert_eq!(env.backfill().await, Ok(()));
    let committed = committed_issuances(&env.pool).await;
    let stored_before = stored_copies(&env.sink_admin).await.len();
    let lost: BTreeSet<String> = ids(&committed)
        .difference(&before_backup)
        .cloned()
        .collect();
    // 控えは、記録の `INSERT` を失敗させた 2 件を除く全件で、後送り前の未到達を含む。
    assert_eq!(
        i64::try_from(committed.len()).expect("count"),
        prepared - 2,
        "{route:?}: committed count"
    );
    assert!(
        !unsent.is_empty() && unsent.is_subset(&lost),
        "{route:?}: unsent records are not in the lost set"
    );
    let lost_numbers: BTreeSet<i64> = lineage_numbers(&env)
        .await
        .difference(&numbers_before)
        .copied()
        .collect();

    env.restore(&archive).await;

    let stored = stored_copies(&env.sink_admin).await;
    assert_eq!(judge(&committed, &stored), Ok(()), "{route:?}");
    assert!(stored.len() >= stored_before, "{route:?}: sink shrank");
    let diff = compare(&env.pool, &env.sink_admin).await;
    assert_eq!((diff.missing.len(), diff.mismatched.len()), (0, 0));
    assert!(!lost.is_empty(), "{route:?}: nothing was lost");
    // 復元で消えた行の集合が、バックアップの後に commit した集合と一致する。
    assert!(diff.extra == lost, "{route:?}: lost set differs");

    // 保存先だけを読んで、失われた発行の本人・クライアント・系列を言える。
    let owner = principal_of(known.expose());
    let expected_client = match route {
        Route::Exchange => vec![0xD1; 8],
        Route::Rotate => client().as_bytes().to_vec(),
    };
    let found: Vec<&Copied> = stored
        .iter()
        .filter(|c| c.lineage == known_lineage)
        .collect();
    assert_eq!(found.len(), 1, "{route:?}: one copy for the lineage");
    assert!(lost.contains(&found[0].id), "{route:?}: not a lost one");
    assert!(found[0].principal == owner.as_bytes(), "principal");
    assert!(found[0].client == expected_client, "client");

    assert_eq!(env.backfill().await, Ok(()));
    assert_eq!(stored_copies(&env.sink_admin).await.len(), stored.len());

    // 復元の後は連番が戻り、失われた系列と同じ番号が出る。保存先の系列の ID は重ならない。
    let known_ids: BTreeSet<String> = stored.iter().map(|c| c.lineage.clone()).collect();
    let mut reused = 0;
    for _ in 0..ROUNDS {
        let seed = issue_returned(&env, route, &mut prepared).await;
        let (number, uid) = lineage_of(&env, route, seed.expose()).await;
        reused += u32::from(lost_numbers.contains(&number));
        assert!(!known_ids.contains(&uid), "{route:?}: lineage id reused");
    }
    assert!(reused > 0, "{route:?}: no lineage number reused");
    assert_eq!(
        stored_copies(&env.sink_admin).await.len(),
        stored.len() + ROUNDS as usize
    );

    println!(
        "restore-after-backfill {route:?} committed={} lost_rows={} missing=0 mismatched=0 sink={} reused_numbers={reused}",
        committed.len(),
        lost.len(),
        stored.len()
    );
    env.stop().await;
}

/// 後送りをしないで戻すと、バックアップの後の未到達の記録は欠ける。`AAUD-11` の期待との差で、
/// 欠けを正しいと認める試験ではない（扱いを決めるのは利用者）。
async fn restore_without_backfill(route: Route) {
    let mut env = Env::start().await;
    let mut prepared = 0;

    // バックアップの前からの未到達 1 件。
    let seed = SecretString::new(rand_secret());
    prepare_linked(&env.pool, route, seed.expose()).await;
    prepared += 1;
    assert!(run_op(&env.pool, route, seed.expose()).await);
    let old_unsent = compare(&env.pool, &env.sink_admin).await.missing;
    assert_eq!(old_unsent.len(), 1);
    let archive = env.backup();

    issue_returned(&env, route, &mut prepared).await;
    let mut unsent = BTreeSet::new();
    for signal in [StopSignal::Term, StopSignal::Kill] {
        let stopped = trial(&env, signal, CHILD, route, SINK_BEFORE_WRITE, &mut prepared).await;
        unsent.extend(stopped.missing);
    }
    assert_eq!(unsent.len(), 2);
    let committed = committed_issuances(&env.pool).await;

    env.restore(&archive).await;
    assert_eq!(env.backfill().await, Ok(()));

    let stored = stored_copies(&env.sink_admin).await;
    let diff = reconcile(&committed, &stored);
    assert_eq!(diff.mismatched.len(), 0);
    // 欠けは未到達の分だけで、成功を返した発行の欠けは 0 件。
    assert!(diff.missing == unsent, "{route:?}: missing set differs");
    assert!(
        old_unsent.is_subset(&ids(&stored)),
        "{route:?}: old record not delivered"
    );
    assert_eq!(judge(&committed, &stored), Err((2, 0)));

    println!(
        "restore-without-backfill {route:?} committed={} lost_unreturned={} lost_returned=0",
        committed.len(),
        unsent.len()
    );
    env.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn exchange_records_survive_a_restore_after_backfill() {
    restore_after_backfill(Route::Exchange).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn rotation_records_survive_a_restore_after_backfill() {
    restore_after_backfill(Route::Rotate).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn exchange_restore_without_backfill_loses_only_unreturned_records() {
    restore_without_backfill(Route::Exchange).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn rotation_restore_without_backfill_loses_only_unreturned_records() {
    restore_without_backfill(Route::Rotate).await;
}
