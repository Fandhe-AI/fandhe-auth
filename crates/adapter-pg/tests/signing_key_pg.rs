//! PostgreSQL 参照実装の署名鍵の確認（TASK-600 2/6。AUDB-24）。Docker が要るので `#[ignore]`。
//! 逐次の確認と、部分一意索引の形・素の SQL での拒否・有効鍵のある方式への同時の切替の確認まで（4/6）。退役した行が残る確認は 100 回の試験で行う。64 並列 x 100 試行の同時の切替は 5/6（末尾の試験）、模擬の変異は db-tests の `signing_key_m17`、PG 上の変異の全数は TASK-627。
//! 参照実装での合格で、組込み先の実装の合格に数えない（ACPT-7）。

use fandhe_auth_adapter_pg::{PgSigningKeyStore, install_signing_key_schema};
use fandhe_auth_core::db_contract::{
    NewSigningKey, Rejection, SigningKeyId, SigningKeyStore, StoreError,
};
use fandhe_auth_core::signing_alg::SigningAlg;
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

const ALREADY: Result<(), StoreError> = Err(StoreError::Rejected(Rejection::AlreadyRegistered));

fn key(kid: &str, alg: SigningAlg) -> NewSigningKey {
    NewSigningKey::new(SigningKeyId::new(kid.to_owned()).expect("kid"), alg)
}

fn kids(v: Vec<SigningKeyId>) -> Vec<String> {
    v.iter().map(|k| k.as_str().to_owned()).collect()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn kid_is_unique_and_retired_rows_are_kept() {
    let db = Database::new(DatabaseConfig::new());
    let handle = db.endpoint_handle();
    let running = Harness::start(HarnessConfig::new().with(Box::new(db))).expect("harness starts");
    let ep = handle.get().expect("endpoint");

    let opts = PgConnectOptions::new()
        .host(&ep.host)
        .port(ep.port)
        .username(&ep.user)
        .database(&ep.dbname)
        .password(ep.password.expose())
        .ssl_mode(PgSslMode::Require);
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect_with(opts)
        .await
        .expect("connect");
    install_signing_key_schema(&pool).await.expect("schema");
    let store = PgSigningKeyStore::new(pool.clone());

    // 制約と列の型。
    let n: i64 = sqlx::query_scalar(concat!(
        "SELECT count(*) FROM information_schema.table_constraints ",
        "WHERE table_name = 'signing_keys' AND constraint_name = 'signing_keys_kid_key' ",
        "AND constraint_type = 'UNIQUE'"
    ))
    .fetch_one(&pool)
    .await
    .expect("constraint");
    assert_eq!(n, 1);
    let ty: String = sqlx::query_scalar(concat!(
        "SELECT data_type FROM information_schema.columns ",
        "WHERE table_name = 'signing_keys' AND column_name = 'retired_at'"
    ))
    .fetch_one(&pool)
    .await
    .expect("type");
    assert_eq!(ty, "bigint");

    // 登録の重複は行を変えない。
    assert_eq!(
        store
            .register_signing_key(&key("s", SigningAlg::Es256))
            .await,
        Ok(())
    );
    assert_eq!(
        store
            .register_signing_key(&key("s", SigningAlg::Rs256))
            .await,
        ALREADY
    );
    let (alg, state): (String, String) =
        sqlx::query_as("SELECT alg, state FROM signing_keys WHERE kid = 's'")
            .fetch_one(&pool)
            .await
            .expect("row");
    assert_eq!((alg.as_str(), state.as_str()), ("ES256", "standby"));

    // 切替: 退役の行が残り、時刻が入る。
    assert_eq!(
        store
            .switch_active_signing_key(&key("a", SigningAlg::Es256), 10)
            .await,
        Ok(())
    );
    assert_eq!(
        store
            .switch_active_signing_key(&key("b", SigningAlg::Es256), 20)
            .await,
        Ok(())
    );
    let (state, at): (String, Option<i64>) =
        sqlx::query_as("SELECT state, retired_at FROM signing_keys WHERE kid = 'a'")
            .fetch_one(&pool)
            .await
            .expect("retired row");
    assert_eq!((state.as_str(), at), ("retired", Some(20)));
    let total: i64 = sqlx::query_scalar("SELECT count(*) FROM signing_keys")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(total, 3);
    assert_eq!(
        kids(
            store
                .active_signing_keys(SigningAlg::Es256)
                .await
                .expect("active")
        ),
        ["b"]
    );

    // 退役した kid の登録・切替は拒否され、巻き戻って今の有効な鍵は退役にならない。
    assert_eq!(
        store
            .register_signing_key(&key("a", SigningAlg::Es256))
            .await,
        ALREADY
    );
    assert_eq!(
        store
            .switch_active_signing_key(&key("a", SigningAlg::Es256), 30)
            .await,
        ALREADY
    );
    assert_eq!(
        store
            .switch_active_signing_key(&key("s", SigningAlg::Es256), 30)
            .await,
        ALREADY
    );
    assert_eq!(
        kids(
            store
                .active_signing_keys(SigningAlg::Es256)
                .await
                .expect("active")
        ),
        ["b"]
    );
    let total: i64 = sqlx::query_scalar("SELECT count(*) FROM signing_keys")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(total, 3);

    // 方式ごとに独立。
    assert_eq!(
        store
            .switch_active_signing_key(&key("r", SigningAlg::Rs256), 40)
            .await,
        Ok(())
    );
    assert_eq!(
        kids(
            store
                .active_signing_keys(SigningAlg::Rs256)
                .await
                .expect("active")
        ),
        ["r"]
    );
    assert_eq!(
        kids(
            store
                .active_signing_keys(SigningAlg::Es256)
                .await
                .expect("active")
        ),
        ["b"]
    );

    // 有効鍵のない方式への同時の切替: 有効鍵は 1 件だけ残り、負けた側は AlreadyRegistered（AUDB-24。64 並列の本試験は末尾の試験）。
    sqlx::query("DELETE FROM signing_keys WHERE alg = 'RS256'")
        .execute(&pool)
        .await
        .expect("reset");
    let (ka, kb) = (key("c1", SigningAlg::Rs256), key("c2", SigningAlg::Rs256));
    let (ra, rb) = tokio::join!(
        store.switch_active_signing_key(&ka, 50),
        store.switch_active_signing_key(&kb, 50)
    );
    assert!(
        matches!(
            (ra, rb),
            (Ok(()), Ok(())) | (Ok(()), ALREADY) | (ALREADY, Ok(()))
        ),
        "racing switches"
    );
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM signing_keys WHERE alg = 'RS256' AND state = 'active'",
    )
    .fetch_one(&pool)
    .await
    .expect("active count");
    assert_eq!(n, 1);

    pool.close().await;
    running.stop().expect("stops");
}

/// 退役した kid の再登録が 100/100 で拒否され、退役の行が残る（TASK-600 3/6。ADB-17・AUDB-24・SIGN-23）。
/// 参照実装での合格で、組込み先の実装の合格にも `AUDB-24` の確定にも数えない（ACPT-7）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn retired_kids_stay_as_rows_and_reregistration_fails_100_of_100() {
    const N: usize = 100;
    let db = Database::new(DatabaseConfig::new());
    let handle = db.endpoint_handle();
    let running = Harness::start(HarnessConfig::new().with(Box::new(db))).expect("harness starts");
    let ep = handle.get().expect("endpoint");
    let opts = PgConnectOptions::new()
        .host(&ep.host)
        .port(ep.port)
        .username(&ep.user)
        .database(&ep.dbname)
        .password(ep.password.expose())
        .ssl_mode(PgSslMode::Require);
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect_with(opts)
        .await
        .expect("connect");
    install_signing_key_schema(&pool).await.expect("schema");
    let store = PgSigningKeyStore::new(pool.clone());

    for i in 0..N {
        let old = key(&format!("ret-old-{i}"), SigningAlg::Es256);
        let new = key(&format!("ret-new-{i}"), SigningAlg::Es256);
        let t = 1_000 + (i as i64) * 10;
        assert_eq!(store.switch_active_signing_key(&old, t).await, Ok(()));
        assert_eq!(store.switch_active_signing_key(&new, t + 1).await, Ok(()));
        assert_eq!(
            store.register_signing_key(&old).await,
            ALREADY,
            "attempt {i}"
        );
        let (state, at, alg): (String, Option<i64>, String) =
            sqlx::query_as("SELECT state, retired_at, alg FROM signing_keys WHERE kid = $1")
                .bind(format!("ret-old-{i}"))
                .fetch_one(&pool)
                .await
                .expect("retired row");
        assert_eq!(
            (state.as_str(), at, alg.as_str()),
            ("retired", Some(t + 1), "ES256")
        );
    }
    let retired: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM signing_keys WHERE state = 'retired' AND retired_at IS NOT NULL",
    )
    .fetch_one(&pool)
    .await
    .expect("retired count");
    assert_eq!(retired, (2 * N - 1) as i64);
    let total: i64 = sqlx::query_scalar("SELECT count(*) FROM signing_keys")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(total, (2 * N) as i64);
    assert_eq!(
        kids(
            store
                .active_signing_keys(SigningAlg::Es256)
                .await
                .expect("active")
        ),
        [format!("ret-new-{}", N - 1)]
    );

    pool.close().await;
    running.stop().expect("stops");
}

/// 方式ごとの有効な鍵は部分一意索引が DB で 1 つに限る（TASK-600 4/6。AUDB-24）。
/// 参照実装での合格で、組込み先の実装の合格にも `AUDB-24` の確定にも数えない（ACPT-7）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn active_alg_index_is_partial_unique_and_backs_the_switch() {
    let db = Database::new(DatabaseConfig::new());
    let handle = db.endpoint_handle();
    let running = Harness::start(HarnessConfig::new().with(Box::new(db))).expect("harness starts");
    let ep = handle.get().expect("endpoint");
    let opts = PgConnectOptions::new()
        .host(&ep.host)
        .port(ep.port)
        .username(&ep.user)
        .database(&ep.dbname)
        .password(ep.password.expose())
        .ssl_mode(PgSslMode::Require);
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect_with(opts)
        .await
        .expect("connect");
    install_signing_key_schema(&pool).await.expect("schema");
    let store = PgSigningKeyStore::new(pool.clone());

    // (a) 索引の形: 一意・列は alg だけ・述語は state = 'active'。
    let rows: Vec<(bool, i16, String, String)> = sqlx::query_as(concat!(
        "SELECT i.indisunique, i.indnkeyatts, pg_get_indexdef(i.indexrelid, 1, true), ",
        "pg_get_expr(i.indpred, i.indrelid) FROM pg_index i ",
        "JOIN pg_class c ON c.oid = i.indexrelid ",
        "WHERE c.relname = 'signing_keys_active_alg_key' ",
        "AND i.indrelid = 'signing_keys'::regclass"
    ))
    .fetch_all(&pool)
    .await
    .expect("index");
    assert_eq!(rows.len(), 1);
    let (unique, nkeys, col, pred) = &rows[0];
    assert!(*unique);
    assert_eq!(*nkeys, 1);
    assert_eq!(col, "alg");
    assert!(pred.contains("state = 'active'"), "{pred}");

    // (b) ストアを通さない素の SQL でも DB が拒む。
    const INS: &str = "INSERT INTO signing_keys (kid, alg, state) VALUES ($1, $2, $3)";
    for kid in ["p1", "p2"] {
        let r = sqlx::query(INS)
            .bind(kid)
            .bind("ES256")
            .bind("active")
            .execute(&pool)
            .await;
        if kid == "p1" {
            r.expect("first active");
        } else {
            match r.expect_err("second active") {
                sqlx::Error::Database(e) => {
                    assert_eq!(e.code().as_deref(), Some("23505"));
                    assert_eq!(e.constraint(), Some("signing_keys_active_alg_key"));
                }
                other => panic!("unexpected error: {other:?}"),
            }
        }
    }
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM signing_keys WHERE alg = 'ES256' AND state = 'active'",
    )
    .fetch_one(&pool)
    .await
    .expect("count");
    assert_eq!(n, 1);
    sqlx::query(INS)
        .bind("p3")
        .bind("RS256")
        .bind("active")
        .execute(&pool)
        .await
        .expect("other alg active");
    for kid in ["s1", "s2"] {
        sqlx::query(INS)
            .bind(kid)
            .bind("ES256")
            .bind("standby")
            .execute(&pool)
            .await
            .expect("standby rows are not limited");
    }
    for (kid, at) in [("r1", 1_i64), ("r2", 2)] {
        sqlx::query(
            "INSERT INTO signing_keys (kid, alg, state, retired_at) VALUES ($1, $2, 'retired', $3)",
        )
        .bind(kid)
        .bind("ES256")
        .bind(at)
        .execute(&pool)
        .await
        .expect("retired rows are not limited");
    }

    // (c) 有効鍵のある方式への同時の切替。64 並列 x 100 試行は末尾の試験。
    sqlx::query("DELETE FROM signing_keys")
        .execute(&pool)
        .await
        .expect("reset");
    for i in 0..10 {
        let (a, b, c) = (
            key(&format!("x{i}-a"), SigningAlg::Es256),
            key(&format!("x{i}-b"), SigningAlg::Es256),
            key(&format!("x{i}-c"), SigningAlg::Es256),
        );
        let t = 100 * (i as i64 + 1);
        assert_eq!(store.switch_active_signing_key(&a, t).await, Ok(()));
        let (rb, rc) = tokio::join!(
            store.switch_active_signing_key(&b, t + 1),
            store.switch_active_signing_key(&c, t + 1)
        );
        let both = rb == Ok(()) && rc == Ok(());
        assert!(
            matches!(
                (rb, rc),
                (Ok(()), Ok(())) | (Ok(()), ALREADY) | (ALREADY, Ok(()))
            ),
            "racing switches: {rb:?} {rc:?}"
        );
        let active: Vec<String> = kids(
            store
                .active_signing_keys(SigningAlg::Es256)
                .await
                .expect("active"),
        );
        assert_eq!(active.len(), 1);
        let raw: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM signing_keys WHERE alg = 'ES256' AND state = 'active'",
        )
        .fetch_one(&pool)
        .await
        .expect("raw count");
        assert_eq!(raw, 1);
        let loser_rows: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM signing_keys WHERE kid = ANY($1) AND state <> 'retired'",
        )
        .bind(vec![format!("x{i}-b"), format!("x{i}-c")])
        .fetch_one(&pool)
        .await
        .expect("loser rows");
        assert_eq!(loser_rows, 1);
        let (state, at): (String, Option<i64>) =
            sqlx::query_as("SELECT state, retired_at FROM signing_keys WHERE kid = $1")
                .bind(format!("x{i}-a"))
                .fetch_one(&pool)
                .await
                .expect("a row");
        assert_eq!((state.as_str(), at), ("retired", Some(t + 1)));
        let (winner, other) = if rb == Ok(()) { ("b", "c") } else { ("c", "b") };
        if both {
            // 直列 2 回の並び: 先に勝った側が退役し、後の側が有効。
            let n: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM signing_keys WHERE kid LIKE $1 AND state = 'retired'",
            )
            .bind(format!("x{i}-%"))
            .fetch_one(&pool)
            .await
            .expect("retired count");
            assert_eq!(n, 2);
        } else {
            assert_eq!(active, [format!("x{i}-{winner}")]);
            let gone: i64 = sqlx::query_scalar("SELECT count(*) FROM signing_keys WHERE kid = $1")
                .bind(format!("x{i}-{other}"))
                .fetch_one(&pool)
                .await
                .expect("loser");
            assert_eq!(gone, 0);
        }
    }

    pool.close().await;
    running.stop().expect("stops");
}

/// 64 並列 x 100 試行の同時の切替（TASK-600 5/6。ADB-17・AUDB-24）。
/// 方式ごとに有効な行は 1 件で、成功した切替は `retired_at` で一本の鎖になる（直列に成功した並び）。
/// 参照実装での合格で、組込み先の実装の合格にも `AUDB-24` の確定にも数えない（ACPT-7）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn concurrent_switches_keep_one_active_key_and_form_a_serial_chain_64x100() {
    const N: usize = 100;
    const P: usize = 64;
    let db = Database::new(DatabaseConfig::new());
    let handle = db.endpoint_handle();
    let running = Harness::start(HarnessConfig::new().with(Box::new(db))).expect("harness starts");
    let ep = handle.get().expect("endpoint");
    let opts = PgConnectOptions::new()
        .host(&ep.host)
        .port(ep.port)
        .username(&ep.user)
        .database(&ep.dbname)
        .password(ep.password.expose())
        .ssl_mode(PgSslMode::Require);
    let pool = PgPoolOptions::new()
        .max_connections(64)
        .connect_with(opts)
        .await
        .expect("connect");
    install_signing_key_schema(&pool).await.expect("schema");
    let store = PgSigningKeyStore::new(pool.clone());

    for i in 0..N {
        let alg = SigningAlg::ALL[i % 2];
        let t0 = 1_000_000 + (i as i64) * 1_000;
        let base = format!("chain-{i}-base");
        assert_eq!(
            store.switch_active_signing_key(&key(&base, alg), t0).await,
            Ok(())
        );
        let mut tasks = Vec::with_capacity(P);
        for j in 0..P {
            let s = PgSigningKeyStore::new(pool.clone());
            let k = key(&format!("chain-{i}-{j}"), alg);
            let now = t0 + 1 + j as i64;
            tasks.push(tokio::spawn(async move {
                s.switch_active_signing_key(&k, now).await
            }));
        }
        let mut won: Vec<usize> = Vec::new();
        for (j, t) in tasks.into_iter().enumerate() {
            match t.await.expect("task") {
                Ok(()) => won.push(j),
                r if r == ALREADY => {}
                r => panic!("attempt {i}: unexpected result {r:?}"),
            }
        }
        assert!(!won.is_empty(), "attempt {i}: no switch succeeded");

        // 有効な行はその方式で 1 件だけで、成功した走者のもの。
        let active: Vec<String> = kids(store.active_signing_keys(alg).await.expect("active"));
        let raw: Vec<String> =
            sqlx::query_scalar("SELECT kid FROM signing_keys WHERE alg = $1 AND state = 'active'")
                .bind(alg.header_name())
                .fetch_all(&pool)
                .await
                .expect("raw active");
        assert_eq!(raw.len(), 1, "attempt {i}");
        assert_eq!(active, raw);
        let last = raw[0]
            .strip_prefix(&format!("chain-{i}-"))
            .and_then(|x| x.parse::<usize>().ok())
            .expect("active is a runner");
        assert!(won.contains(&last), "attempt {i}: active is not a winner");

        // 負けた走者の行は無い。
        let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM signing_keys WHERE kid LIKE $1")
            .bind(format!("chain-{i}-%"))
            .fetch_one(&pool)
            .await
            .expect("rows");
        assert_eq!(
            rows as usize,
            won.len() + 1,
            "attempt {i}: loser left a row"
        );

        // 退役の行: 件数は成功の件数と同じで、retired_at は成功した走者の now と 1 対 1。
        let retired: Vec<(String, i64)> = sqlx::query_as(
            "SELECT kid, retired_at FROM signing_keys WHERE kid LIKE $1 AND state = 'retired'",
        )
        .bind(format!("chain-{i}-%"))
        .fetch_all(&pool)
        .await
        .expect("retired");
        assert_eq!(retired.len(), won.len(), "attempt {i}");
        let mut expect: Vec<i64> = won.iter().map(|j| t0 + 1 + *j as i64).collect();
        expect.sort_unstable();
        let mut got: Vec<i64> = retired.iter().map(|(_, at)| *at).collect();
        got.sort_unstable();
        assert_eq!(got, expect, "attempt {i}: retired_at set");

        // 鎖: 基準の鍵を退役させた走者へ、その走者が退役させた走者へと辿ると、
        // 成功した全部を 1 回ずつ通って有効な鍵に着く（直列に成功した並び）。
        let at_of: std::collections::HashMap<&str, i64> =
            retired.iter().map(|(k, at)| (k.as_str(), *at)).collect();
        let mut cur = base.clone();
        let mut steps = 0;
        while let Some(at) = at_of.get(cur.as_str()) {
            cur = format!("chain-{i}-{}", *at - t0 - 1);
            steps += 1;
            assert!(steps <= won.len(), "attempt {i}: chain loops");
        }
        assert_eq!(steps, won.len(), "attempt {i}: chain skips a switch");
        assert_eq!(
            cur, raw[0],
            "attempt {i}: chain does not end at the active key"
        );
    }

    let over: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM (SELECT alg FROM signing_keys WHERE state = 'active' GROUP BY alg HAVING count(*) > 1) t",
    )
    .fetch_one(&pool)
    .await
    .expect("over");
    assert_eq!(over, 0);

    pool.close().await;
    running.stop().expect("stops");
}
