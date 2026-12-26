//! 招待の消費・本人作成・初回 credential 登録の PostgreSQL 参照実装の確認（TASK-592 2/4。AUDB-14）。
//! Docker が要るので `#[ignore]`。参照実装での合格で、組込み先の実装の合格に数えない（ACPT-7）。
//! 失敗の注入・同時消費は `invitation_contract_pg.rs`、変異は #752。

use std::hash::{BuildHasher, Hasher};

use fandhe_auth_adapter_pg::{PgInvitationStore, install_invitation_schema};
use fandhe_auth_core::db_contract::{
    ChangeKind, Contact, CredentialId, InvitationRedemption, InvitationStore, PresentedInvitation,
    PrincipalId, Recorded, RegistrationBinding, RegistrationReplay, Rejection, StoreError,
    WebauthnStateId,
};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use fandhe_auth_secret::SecretString;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

/// SECR-23: 模擬の招待値は実行ごとに変わる値から作る（リテラルを書かない）。
fn invitation(tag: &str) -> PresentedInvitation {
    let r = std::collections::hash_map::RandomState::new()
        .build_hasher()
        .finish();
    PresentedInvitation::new(SecretString::new(format!("{tag}{r:016x}"))).expect("non-empty")
}

fn redemption(inv: &PresentedInvitation, p: u8, c: u8) -> InvitationRedemption {
    // 招待は複製できないので、同じ値を作り直せるよう呼び出し側が別の入れ物で渡す。
    let again = PresentedInvitation::new(SecretString::new(inv.secret().expose().to_owned()))
        .expect("non-empty");
    InvitationRedemption::new(
        again,
        PrincipalId::new(vec![p; 4]).expect("principal"),
        CredentialId::new(vec![c; 4]).expect("credential"),
        WebauthnStateId::new(vec![0xE0, p, c]).expect("state"),
        RegistrationBinding::new(SecretString::new(format!("b{}", inv.secret().expose())))
            .expect("binding"),
    )
}

fn recorded(inv: &PresentedInvitation, p: u8, c: u8) -> Recorded<InvitationRedemption> {
    Recorded::new(redemption(inv, p, c), ChangeKind::PrincipalCreation)
}

async fn count(pool: &PgPool, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql)
        .fetch_one(pool)
        .await
        .expect("count")
}

async fn counts(pool: &PgPool) -> [i64; 3] {
    [
        count(pool, "SELECT count(*) FROM principals").await,
        count(pool, "SELECT count(*) FROM credentials").await,
        count(pool, "SELECT count(*) FROM change_records").await,
    ]
}

/// 本人・credential・記録・連絡先・role・冪等の記録・未消費の招待の件数。
async fn all_rows(pool: &PgPool) -> [i64; 7] {
    let [p, c, r] = counts(pool).await;
    [
        p,
        c,
        r,
        count(pool, "SELECT count(*) FROM principal_contacts").await,
        count(pool, "SELECT count(*) FROM principal_roles").await,
        count(pool, "SELECT count(*) FROM registration_attempts").await,
        count(
            pool,
            "SELECT count(*) FROM invitations WHERE consumed = FALSE",
        )
        .await,
    ]
}

async fn consumed_flags(pool: &PgPool) -> Vec<bool> {
    sqlx::query_scalar("SELECT consumed FROM invitations ORDER BY expires_at_ms")
        .fetch_all(pool)
        .await
        .expect("flags")
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn invitation_redeem_on_postgres() {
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
    install_invitation_schema(&pool).await.expect("schema");

    // 列の型: 期限は bigint、ID・ハッシュは bytea。
    for (table, col, want) in [
        ("invitations", "expires_at_ms", "bigint"),
        ("invitations", "secret_sha256", "bytea"),
        ("principals", "principal_id", "bytea"),
        ("credentials", "credential_id", "bytea"),
    ] {
        let ty: String = sqlx::query_scalar(
            "SELECT data_type FROM information_schema.columns WHERE table_name = $1 AND column_name = $2",
        )
        .bind(table)
        .bind(col)
        .fetch_one(&pool)
        .await
        .expect("column type");
        assert_eq!(ty, want);
    }

    let store = PgInvitationStore::new(pool.clone());
    // SECR-23: 連絡先は実行時の値と予約済みの無効なドメインで作る。招待は連絡先つきで置く（IDLK-26）。
    let r = std::collections::hash_map::RandomState::new()
        .build_hasher()
        .finish();
    let contact_of =
        |tag: &str| Contact::new(format!("{tag}{r:016x}@mail.invalid")).expect("contact");

    // 正常系: 全部が 1 行ずつ残り、招待は消費済み。
    let inv1 = invitation("one");
    store
        .seed_invitation_with_contact(&inv1, &contact_of("a"), 1000)
        .await
        .expect("seed");
    store
        .redeem_invitation(recorded(&inv1, 1, 1), 999)
        .await
        .expect("redeem");
    assert_eq!(counts(&pool).await, [1, 1, 1]);
    assert_eq!(consumed_flags(&pool).await, vec![true]);
    let owner: Vec<u8> = sqlx::query_scalar("SELECT principal_id FROM credentials")
        .fetch_one(&pool)
        .await
        .expect("owner");
    assert_eq!(owner, vec![1u8; 4]);
    let kind: String = sqlx::query_scalar("SELECT kind FROM change_records")
        .fetch_one(&pool)
        .await
        .expect("kind");
    assert_eq!(kind, "principal_creation");

    // 再提示: 消費済みで、何も変わらない。
    assert_eq!(
        store.redeem_invitation(recorded(&inv1, 2, 2), 999).await,
        Err(StoreError::Rejected(Rejection::AlreadyConsumed))
    );
    assert_eq!(counts(&pool).await, [1, 1, 1]);

    // 存在しない招待も同じ拒否で、何も変わらない（THRT-25）。
    let missing = invitation("missing");
    assert_eq!(
        store.redeem_invitation(recorded(&missing, 3, 3), 0).await,
        Err(StoreError::Rejected(Rejection::AlreadyConsumed))
    );
    assert_eq!(counts(&pool).await, [1, 1, 1]);

    // 期限: exp-1 は成功、exp と exp+1 は期限切れで未消費のまま（AUDB-16）。
    let inv2 = invitation("two");
    store
        .seed_invitation_with_contact(&inv2, &contact_of("b"), 2000)
        .await
        .expect("seed 2");
    for now in [2000, 2001] {
        assert_eq!(
            store.redeem_invitation(recorded(&inv2, 4, 4), now).await,
            Err(StoreError::Rejected(Rejection::Expired))
        );
        assert_eq!(counts(&pool).await, [1, 1, 1]);
        assert_eq!(consumed_flags(&pool).await, vec![true, false]);
    }
    // 記録が 2 件なら 2 行（本人 1・credential 1）。
    let two = Recorded::new(redemption(&inv2, 4, 4), ChangeKind::PrincipalCreation)
        .with_kind(ChangeKind::FirstPasskeyGrantConsumption);
    store.redeem_invitation(two, 1999).await.expect("redeem 2");
    assert_eq!(counts(&pool).await, [2, 2, 3]);

    // 既存の本人 ID・credential ID は AlreadyRegistered で、招待は未消費のまま、行は増えない。
    let inv3 = invitation("three");
    store
        .seed_invitation_with_contact(&inv3, &contact_of("e"), 3000)
        .await
        .expect("seed 3");
    assert_eq!(
        store.redeem_invitation(recorded(&inv3, 1, 9), 0).await,
        Err(StoreError::Rejected(Rejection::AlreadyRegistered))
    );
    assert_eq!(
        store.redeem_invitation(recorded(&inv3, 9, 1), 0).await,
        Err(StoreError::Rejected(Rejection::AlreadyRegistered))
    );
    assert_eq!(counts(&pool).await, [2, 2, 3]);
    assert_eq!(consumed_flags(&pool).await, vec![true, true, false]);

    // 拒否が解消すれば同じ招待で成功する（未消費のままだった証拠）。
    store
        .redeem_invitation(recorded(&inv3, 9, 9), 0)
        .await
        .expect("redeem 3");
    assert_eq!(counts(&pool).await, [3, 3, 4]);

    // AUDB-53・LIFE-12: 連絡先・role・冪等の記録も同じ 1 回の操作で書かれる。
    let contact = || Contact::new(format!("c{r:016x}@mail.invalid")).expect("contact");
    let inv4 = invitation("four");
    store
        .seed_invitation_with_contact(&inv4, &contact(), 4000)
        .await
        .expect("seed 4");
    store
        .redeem_invitation(recorded(&inv4, 5, 5), 0)
        .await
        .expect("redeem 4");
    let stored: String =
        sqlx::query_scalar("SELECT contact FROM principal_contacts WHERE principal_id = $1")
            .bind(vec![5u8; 4])
            .fetch_one(&pool)
            .await
            .expect("contact row");
    assert_eq!(stored, contact().as_str());
    let role: String =
        sqlx::query_scalar("SELECT role FROM principal_roles WHERE principal_id = $1")
            .bind(vec![5u8; 4])
            .fetch_one(&pool)
            .await
            .expect("role row");
    assert_eq!(role, "member");
    // 連絡先・role・冪等の記録は、成功した本人ごとに 1 行ずつ（IDLK-26）。
    assert_eq!(
        count(&pool, "SELECT count(*) FROM principal_contacts").await,
        4
    );
    assert_eq!(
        count(&pool, "SELECT count(*) FROM principal_roles").await,
        4
    );
    assert_eq!(
        count(&pool, "SELECT count(*) FROM registration_attempts").await,
        4
    );
    let replay = |inv: &PresentedInvitation, p: u8, c: u8| {
        RegistrationReplay::new(
            WebauthnStateId::new(vec![0xE0, p, c]).expect("state"),
            PresentedInvitation::new(SecretString::new(inv.secret().expose().to_owned()))
                .expect("inv"),
            CredentialId::new(vec![c; 4]).expect("credential"),
            RegistrationBinding::new(SecretString::new(format!("b{}", inv.secret().expose())))
                .expect("binding"),
        )
    };
    assert_eq!(
        store
            .match_registration_attempt(&replay(&inv4, 5, 5))
            .await
            .expect("match")
            .map(|p| p.as_bytes().to_vec()),
        Some(vec![5u8; 4])
    );

    // 巻き戻しの陽性対照: 使用済みの state は AlreadyRegistered で、招待は未消費、何も増えない。
    let inv5 = invitation("five");
    store
        .seed_invitation_with_contact(
            &inv5,
            &Contact::new(format!("d{r:016x}@mail.invalid")).expect("contact"),
            5000,
        )
        .await
        .expect("seed 5");
    let clash_state = Recorded::new(
        InvitationRedemption::new(
            PresentedInvitation::new(SecretString::new(inv5.secret().expose().to_owned()))
                .expect("inv"),
            PrincipalId::new(vec![6; 4]).expect("principal"),
            CredentialId::new(vec![6; 4]).expect("credential"),
            WebauthnStateId::new(vec![0xE0, 5, 5]).expect("state"),
            RegistrationBinding::new(SecretString::new(format!("b{}", inv5.secret().expose())))
                .expect("binding"),
        ),
        ChangeKind::PrincipalCreation,
    );
    let before = counts(&pool).await;
    assert_eq!(
        store.redeem_invitation(clash_state, 0).await,
        Err(StoreError::Rejected(Rejection::AlreadyRegistered))
    );
    assert_eq!(counts(&pool).await, before);
    assert_eq!(
        count(&pool, "SELECT count(*) FROM principal_contacts").await,
        4
    );
    assert_eq!(
        count(&pool, "SELECT count(*) FROM principal_roles").await,
        4
    );
    assert_eq!(
        count(&pool, "SELECT count(*) FROM registration_attempts").await,
        4
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM invitations WHERE consumed = FALSE"
        )
        .await,
        1
    );

    // 別の本人が持つ連絡先を結び付けた招待も同じ形で巻き戻る。
    let inv6 = invitation("six");
    store
        .seed_invitation_with_contact(&inv6, &contact(), 6000)
        .await
        .expect("seed 6");
    assert_eq!(
        store.redeem_invitation(recorded(&inv6, 7, 7), 0).await,
        Err(StoreError::Rejected(Rejection::AlreadyRegistered))
    );
    assert_eq!(counts(&pool).await, before);
    assert_eq!(
        count(&pool, "SELECT count(*) FROM principal_roles").await,
        4
    );
    assert_eq!(
        count(&pool, "SELECT count(*) FROM registration_attempts").await,
        4
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM invitations WHERE consumed = FALSE"
        )
        .await,
        2
    );

    // IDLK-26: 連絡先の無い招待は拒否され、何も書かず、未消費のまま残る。
    let bare = invitation("bare");
    store.seed_invitation(&bare, 7000).await.expect("seed bare");
    assert_eq!(
        store.redeem_invitation(recorded(&bare, 8, 8), 0).await,
        Err(StoreError::Rejected(Rejection::AlreadyConsumed))
    );
    assert_eq!(counts(&pool).await, before);
    assert_eq!(
        store.redeem_invitation(recorded(&bare, 8, 8), 7000).await,
        Err(StoreError::Rejected(Rejection::Expired))
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM invitations WHERE consumed = FALSE"
        )
        .await,
        3
    );

    // LIFE-18: 大文字の変種を持つ招待は同じ連絡先として拒否し、何も増やさず未消費のまま。
    let upper = |tag: &str| Contact::new(format!("{tag}{r:016X}@MAIL.INVALID")).expect("contact");
    let inv7 = invitation("seven");
    store
        .seed_invitation_with_contact(&inv7, &upper("C"), 8000)
        .await
        .expect("seed 7");
    let rows = all_rows(&pool).await;
    assert_eq!(
        store.redeem_invitation(recorded(&inv7, 10, 10), 0).await,
        Err(StoreError::Rejected(Rejection::AlreadyRegistered))
    );
    assert_eq!(all_rows(&pool).await, rows);

    // 陽性対照: 別の連絡先は成功し、招待の連絡先の正規形が本人に固定される。
    let inv8 = invitation("eight");
    store
        .seed_invitation_with_contact(&inv8, &upper("F"), 9000)
        .await
        .expect("seed 8");
    store
        .redeem_invitation(recorded(&inv8, 11, 11), 0)
        .await
        .expect("redeem 8");
    let stored: String =
        sqlx::query_scalar("SELECT contact FROM principal_contacts WHERE principal_id = $1")
            .bind(vec![11u8; 4])
            .fetch_one(&pool)
            .await
            .expect("contact row");
    assert_eq!(stored, format!("f{r:016x}@mail.invalid"));

    // 大文字を含む値は、2 つの表とも DB が拒否する（CHECK 違反）。
    for sql in [
        "UPDATE invitations SET contact = $1 WHERE expires_at_ms = 8000",
        "UPDATE principal_contacts SET contact = $1",
    ] {
        let refused = sqlx::query(sql)
            .bind(format!("X{r:016x}@mail.invalid"))
            .execute(&pool)
            .await
            .expect_err("check");
        let code = refused.as_database_error().and_then(|e| e.code());
        assert_eq!(code.as_deref(), Some("23514"));
    }

    // CHECK を通る非 ASCII の行は、消費を `Unknown` で全体を巻き戻す（AUDB-28）。
    sqlx::query("UPDATE invitations SET contact = $1 WHERE expires_at_ms = 8000")
        .bind(format!("\u{e9}{r:016x}@mail.invalid"))
        .execute(&pool)
        .await
        .expect("raw contact");
    let rows = all_rows(&pool).await;
    assert_eq!(
        store.redeem_invitation(recorded(&inv7, 10, 10), 0).await,
        Err(StoreError::Unknown)
    );
    assert_eq!(all_rows(&pool).await, rows);

    pool.close().await;
    running.stop().expect("stops");
}
