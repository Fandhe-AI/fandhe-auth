//! 同じ DB を使う 2 インスタンス構成の起動の確認（TASK-241 1/6。`SESS-9`・`D-2026-12-19-2`）。Docker が要る試験は `#[ignore]`。
//! core の判定の入口は crate の外から呼べないので、公開の契約の操作で駆動する。
//! 参照実装での合格で、組込み先の合格にも `SESS-9` の確定にも数えない（ACPT-7）。
//! 提示値は実行時に作る。失敗の表示に値・ハッシュ・本人を出さない（SECR-23）。

mod common;
use common::two_instances::{Direction, Instance, TwoInstances};
use common::{rand_secret, sha256};

use fandhe_auth_adapter_pg::{PgRevocationStore, PgSessionStore};
use fandhe_auth_core::db_contract::{
    ChangeKind, PresentedSession, PrincipalId, Recorded, SessionLineageId, SessionRecord,
    SessionStore, SessionValueHash,
};
use fandhe_auth_secret::SecretString;
use sqlx::PgPool;

const CREATED: i64 = 1_000;
const EXPIRES: i64 = 100_000;

/// 実行時に作った提示値。
fn presented() -> (PresentedSession, SessionValueHash) {
    let raw = rand_secret();
    let digest: [u8; 32] = sha256(&raw).try_into().expect("32 bytes");
    let presented = PresentedSession::new(SecretString::new(raw)).expect("presented");
    (presented, SessionValueHash::new(digest))
}

/// インスタンス自身のプールから見た（`application_name`, バックエンドの PID）。
async fn probe(instance: &Instance) -> (String, i32) {
    sqlx::query_as("SELECT current_setting('application_name'), pg_backend_pid()")
        .fetch_one(instance.pool())
        .await
        .expect("probe")
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn two_instances_start_on_one_database() {
    let two = TwoInstances::start().await;
    let (a, b) = two.pair(Direction::AToB);

    // A・B は別々の接続で、同じ DB につながる。
    let (a_name, a_pid) = probe(a).await;
    let (b_name, b_pid) = probe(b).await;
    assert_eq!((a_name.as_str(), b_name.as_str()), (a.name(), b.name()));
    assert_ne!(a.name(), b.name());
    assert_ne!(a_pid, b_pid);
    for name in [a.name(), b.name()] {
        let connections: i64 = sqlx::query_scalar(concat!(
            "SELECT count(*) FROM pg_stat_activity ",
            "WHERE datname = current_database() AND application_name = $1",
        ))
        .bind(name)
        .fetch_one(two.admin())
        .await
        .expect("activity");
        assert!(connections >= 1, "{name}");
    }

    // 片方が作ったセッションをもう片方が認証できる。
    let mut checked = 0;
    for (tag, direction) in (1_u8..).zip(Direction::ALL) {
        let (writer, reader) = two.pair(direction);
        let principal = PrincipalId::new(vec![tag; 4]).expect("principal");
        let (value, hash) = presented();
        let row = SessionRecord::at_login(
            SessionLineageId::new(vec![tag, 0x11]).expect("lineage"),
            principal.clone(),
            hash,
            CREATED,
            EXPIRES,
        );
        assert_eq!(
            writer
                .sessions
                .insert_session(Recorded::new(row, ChangeKind::Issuance))
                .await,
            Ok(()),
            "{direction:?}"
        );
        let auth = reader
            .sessions
            .authenticate_session(&value, CREATED + 1)
            .await
            .expect("authenticate")
            .expect("row written by the other instance is found");
        assert!(
            auth.principal().as_bytes() == principal.as_bytes(),
            "principal mismatch: {direction:?}"
        );

        // 陰性対照: 保存していない値はどちらでも認証できない。
        let (unknown, _) = presented();
        for instance in [writer, reader] {
            let found = instance
                .sessions
                .authenticate_session(&unknown, CREATED + 1)
                .await
                .expect("authenticate");
            assert!(found.is_none(), "{direction:?}");
        }
        checked += 1;
    }
    assert_eq!(checked, 2, "both directions must run");

    two.stop().await.expect("stops");
}

/// 保存先の欄が増えたら（キャッシュなど）気づく。静的変数のキャッシュは見つけない。
/// 要求ごとの照会の確認は TASK-241 2/6。
#[test]
fn instance_stores_hold_only_a_pool() {
    assert_eq!(size_of::<PgSessionStore>(), size_of::<PgPool>());
    assert_eq!(size_of::<PgRevocationStore>(), size_of::<PgPool>());
}
