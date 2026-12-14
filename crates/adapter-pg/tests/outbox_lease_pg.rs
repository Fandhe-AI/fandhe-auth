//! outbox の貸出の PostgreSQL 参照実装の確認（TASK-599 2/8。AUDB-22）。Docker が要るので `#[ignore]`。
//! 参照実装での合格で、組込み先の実装の合格に数えない（ACPT-7）。多送信者の本試験は `outbox_lease_contract_pg.rs`、SIGKILL からの回復は `outbox_lease_sigkill_pg.rs`（#788）、変異は #789。

use std::collections::HashSet;
use std::num::NonZeroU32;
use std::sync::Arc;

use fandhe_auth_adapter_pg::{PgRevocationStore, install_revocation_schema};
use fandhe_auth_core::db_contract::{OutboxEntryId, OutboxJti, OutboxSenderId, RevocationStore};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

fn eid(n: u16) -> OutboxEntryId {
    OutboxEntryId::new(n.to_be_bytes().to_vec()).expect("id")
}

fn jti(n: u16) -> OutboxJti {
    OutboxJti::new(vec![7, n.to_be_bytes()[0], n.to_be_bytes()[1]]).expect("jti")
}

fn sender(n: u8) -> OutboxSenderId {
    OutboxSenderId::new(vec![n; 4]).expect("sender")
}

fn lease(ms: u32) -> NonZeroU32 {
    NonZeroU32::new(ms).expect("nonzero")
}

async fn leased_by(pool: &PgPool, n: u16) -> Option<Vec<u8>> {
    sqlx::query_scalar("SELECT leased_by FROM outbox_notices WHERE entry_id = $1")
        .bind(n.to_be_bytes().to_vec())
        .fetch_one(pool)
        .await
        .expect("leased_by")
}

async fn clear(pool: &PgPool) {
    sqlx::query("DELETE FROM outbox_notices")
        .execute(pool)
        .await
        .expect("clear");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn outbox_lease_on_postgres() {
    let db = Database::new(DatabaseConfig::new());
    let handle = db.endpoint_handle();
    let running = Harness::start(HarnessConfig::new().with(Box::new(db))).expect("harness starts");
    let ep = handle.get().expect("endpoint");

    let opts = || {
        PgConnectOptions::new()
            .host(&ep.host)
            .port(ep.port)
            .username(&ep.user)
            .database(&ep.dbname)
            .password(ep.password.expose())
            .ssl_mode(PgSslMode::Require)
    };
    let pool = PgPoolOptions::new()
        .max_connections(12)
        .connect_with(opts())
        .await
        .expect("connect");
    install_revocation_schema(&pool).await.expect("schema");

    // T1 列の型。
    for (col, want) in [
        ("entry_id", "bytea"),
        ("jti", "bytea"),
        ("leased_by", "bytea"),
        ("lease_expires_at_ms", "bigint"),
        ("completed_at_ms", "bigint"),
    ] {
        let ty: String = sqlx::query_scalar(concat!(
            "SELECT data_type FROM information_schema.columns ",
            "WHERE table_name = 'outbox_notices' AND column_name = $1"
        ))
        .bind(col)
        .fetch_one(&pool)
        .await
        .expect("column type");
        assert_eq!(ty, want);
    }

    let store = PgRevocationStore::new(pool.clone());

    // T2 単独の貸出と完了。
    store
        .seed_outbox_notice(&eid(1), &jti(1))
        .await
        .expect("seed");
    let got = store
        .lease_outbox_notice(&sender(1), 1000, lease(500))
        .await
        .expect("lease")
        .expect("some");
    assert_eq!(got.entry_id(), &eid(1));
    assert_eq!(got.jti(), &jti(1));
    assert_eq!(got.lease_expires_at_ms(), 1500);
    assert_eq!(leased_by(&pool, 1).await, Some(vec![1; 4]));
    assert_eq!(store.complete_outbox_notice(&eid(1), 1100).await, Ok(true));
    assert_eq!(store.complete_outbox_notice(&eid(1), 1200).await, Ok(false));
    assert_eq!(
        store.complete_outbox_notice(&eid(99), 1200).await,
        Ok(false)
    );
    for now in [1500, 1_000_000] {
        assert!(
            store
                .lease_outbox_notice(&sender(2), now, lease(500))
                .await
                .expect("lease")
                .is_none()
        );
    }

    // T3 期限切れの取り直し。
    clear(&pool).await;
    store
        .seed_outbox_notice(&eid(2), &jti(2))
        .await
        .expect("seed");
    store
        .lease_outbox_notice(&sender(1), 1000, lease(500))
        .await
        .expect("lease")
        .expect("some");
    assert!(
        store
            .lease_outbox_notice(&sender(2), 1499, lease(500))
            .await
            .expect("lease")
            .is_none()
    );
    let again = store
        .lease_outbox_notice(&sender(2), 1500, lease(500))
        .await
        .expect("lease")
        .expect("expired lease is taken");
    assert_eq!(again.entry_id(), &eid(2));
    assert_eq!(again.lease_expires_at_ms(), 2000);
    assert_eq!(leased_by(&pool, 2).await, Some(vec![2; 4]));

    // T4 同時の貸出: 8 送信者で取りこぼしも重複も 0。
    clear(&pool).await;
    const N: u16 = 200;
    for n in 0..N {
        store
            .seed_outbox_notice(&eid(n), &jti(n))
            .await
            .expect("seed");
    }
    let shared = Arc::new(store);
    let mut tasks = Vec::new();
    for s in 0..8u8 {
        let st = Arc::clone(&shared);
        tasks.push(tokio::spawn(async move {
            let mut ids = Vec::new();
            while let Some(l) = st
                .lease_outbox_notice(&sender(s + 1), 10_000, lease(60_000))
                .await
                .expect("lease")
            {
                ids.push(l.entry_id().clone());
            }
            ids
        }));
    }
    let mut all = Vec::new();
    for t in tasks {
        all.extend(t.await.expect("join"));
    }
    let uniq: HashSet<_> = all.iter().cloned().collect();
    assert_eq!(all.len(), usize::from(N), "total leased count");
    assert_eq!(uniq.len(), usize::from(N), "duplicate-free count");

    // T5 SKIP LOCKED: 別の接続が握っている行を待たずに飛ばす。待つ実装は lock_timeout で失敗する。
    clear(&pool).await;
    let store = PgRevocationStore::new(
        PgPoolOptions::new()
            .max_connections(2)
            .connect_with(opts().options([("lock_timeout", "2000")]))
            .await
            .expect("connect store pool"),
    );
    store
        .seed_outbox_notice(&eid(1), &jti(1))
        .await
        .expect("seed");
    store
        .seed_outbox_notice(&eid(2), &jti(2))
        .await
        .expect("seed");
    let mut tx = pool.begin().await.expect("begin");
    let held: Vec<u8> = sqlx::query_scalar(
        "SELECT entry_id FROM outbox_notices ORDER BY entry_id LIMIT 1 FOR UPDATE",
    )
    .fetch_one(&mut *tx)
    .await
    .expect("hold");
    let other = store
        .lease_outbox_notice(&sender(1), 0, lease(100))
        .await
        .expect("lease does not wait")
        .expect("some");
    assert_ne!(other.entry_id().as_bytes(), held.as_slice());
    assert!(
        store
            .lease_outbox_notice(&sender(1), 0, lease(100))
            .await
            .expect("lease does not wait")
            .is_none()
    );
    tx.rollback().await.expect("rollback");
    assert!(
        store
            .lease_outbox_notice(&sender(1), 0, lease(100))
            .await
            .expect("lease")
            .is_some()
    );

    // T6 あふれ: 状態を変えず None。
    clear(&pool).await;
    store
        .seed_outbox_notice(&eid(3), &jti(3))
        .await
        .expect("seed");
    assert!(
        store
            .lease_outbox_notice(&sender(1), i64::MAX - 1, lease(500))
            .await
            .expect("lease")
            .is_none()
    );
    assert_eq!(leased_by(&pool, 3).await, None);

    pool.close().await;
    running.stop().expect("stops");
}
