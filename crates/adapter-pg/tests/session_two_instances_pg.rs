//! 同じ DB を使う 2 インスタンス構成の起動と、要求ごとの DB の照会の確認（TASK-241 1/6・2/6。`SESS-9`・`D-2026-12-19-2`）。
//! Docker が要る試験は `#[ignore]`。
//! core の判定の入口は crate の外から呼べないので、公開の契約の操作で駆動する。
//! 参照実装での合格で、組込み先の合格にも `SESS-9` の確定にも数えない（ACPT-7）。
//! 提示値は実行時に作る。失敗の表示に値・ハッシュ・本人を出さない（SECR-23）。

mod common;
use common::statement_log::{marker, wait_for_lines};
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
/// 期限の行き来の回数と、回数を見る要求の数。試験の値で、要件の値ではない。
const SWITCHES: usize = 10;
const REQUESTS: usize = 20;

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

/// `writer` が提示値に対するセッションの行を作る。
async fn insert(
    writer: &Instance,
    lineage: &[u8],
    principal: &PrincipalId,
    hash: SessionValueHash,
) {
    let row = SessionRecord::at_login(
        SessionLineageId::new(lineage.to_vec()).expect("lineage"),
        principal.clone(),
        hash,
        CREATED,
        EXPIRES,
    );
    let inserted = writer
        .sessions
        .insert_session(Recorded::new(row, ChangeKind::Issuance))
        .await;
    assert_eq!(inserted, Ok(()));
}

/// 認証できた本人。該当なしは `None`。
async fn authenticate(
    instance: &Instance,
    value: &PresentedSession,
    now_ms: i64,
) -> Option<Vec<u8>> {
    instance
        .sessions
        .authenticate_session(value, now_ms)
        .await
        .expect("authenticate")
        .map(|auth| auth.principal().as_bytes().to_vec())
}

/// 提示値と時刻を固定し、外から行だけを変える。結果が直後の認証に毎回現れる。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn each_request_follows_the_session_row() {
    let two = TwoInstances::start().await;
    let now = CREATED + 1;
    let mut checked = 0;
    for (tag, direction) in (1_u8..).zip(Direction::ALL) {
        let (writer, reader) = two.pair(direction);
        let principal = PrincipalId::new(vec![tag; 4]).expect("principal");
        let lineage = [tag, 0x22];
        let (value, hash) = presented();
        let found = |got: Option<Vec<u8>>| got.map(|p| p == principal.as_bytes());

        // 行が無いときの「該当なし」を覚えていないこと。
        assert_eq!(found(authenticate(reader, &value, now).await), None);
        insert(writer, &lineage, &principal, hash).await;
        assert_eq!(found(authenticate(reader, &value, now).await), Some(true));
        checked += 2;

        for i in 0..SWITCHES {
            let live = i % 2 == 1;
            // 期限の直接の更新は試験の仕掛けで、契約の操作ではない（SESS-18）。`now` ちょうどは期限切れ。
            let updated = sqlx::query(
                "UPDATE auth_sessions SET expires_at_ms = $1 WHERE session_lineage_id = $2",
            )
            .bind(if live { now + 1 } else { now })
            .bind(lineage.as_slice())
            .execute(two.admin())
            .await
            .expect("update");
            assert_eq!(updated.rows_affected(), 1, "{direction:?} #{i}");
            let got = found(authenticate(reader, &value, now).await);
            assert_eq!(got, live.then_some(true), "{direction:?} #{i}");
            checked += 1;
        }
    }
    assert_eq!(checked, 2 * (2 + SWITCHES), "both directions must run");

    two.stop().await.expect("stops");
}

/// 認証 1 回ごとに、セッション行を引く文が DB に届く。文の数は参考値で合否にしない。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn each_request_queries_the_session_row() {
    let two = TwoInstances::start_logged().await;
    // 束縛つきの文を流す前に、ログの設定が A・B だけに掛かったことを確かめる（SECR-23）。
    let (a, b) = two.pair(Direction::AToB);
    for (pool, statement) in [(a.pool(), "all"), (b.pool(), "all"), (two.admin(), "none")] {
        let got: String = sqlx::query_scalar("SHOW log_statement")
            .fetch_one(pool)
            .await
            .expect("show");
        assert_eq!(got, statement);
    }
    for pool in [a.pool(), b.pool()] {
        let length: String = sqlx::query_scalar("SHOW log_parameter_max_length")
            .fetch_one(pool)
            .await
            .expect("show");
        assert_eq!(length, "0");
    }

    let mut checked = 0;
    for (tag, direction) in (1_u8..).zip(Direction::ALL) {
        let (writer, reader) = two.pair(direction);
        let (request, end) = match direction {
            Direction::AToB => (
                "SELECT 'fa-task241-ab-request'",
                "SELECT 'fa-task241-ab-end'",
            ),
            Direction::BToA => (
                "SELECT 'fa-task241-ba-request'",
                "SELECT 'fa-task241-ba-end'",
            ),
        };
        let principal = PrincipalId::new(vec![tag; 4]).expect("principal");
        let (value, hash) = presented();
        insert(writer, &[tag, 0x33], &principal, hash).await;
        // 温め: 接続と準備済みの文を用意してから区切る。
        assert!(authenticate(reader, &value, CREATED + 1).await.is_some());

        for _ in 0..REQUESTS {
            marker(reader.pool(), request).await;
            assert!(authenticate(reader, &value, CREATED + 1).await.is_some());
        }
        marker(reader.pool(), end).await;
        let lines = wait_for_lines(two.container(), |lines| {
            lines.iter().any(|l| l.contains(end))
        });

        let mut windows: Vec<Vec<&str>> = Vec::new();
        let mut ends = 0;
        for line in &lines {
            if line.contains(request) {
                windows.push(Vec::new());
            } else if line.contains(end) {
                ends += 1;
                break;
            } else if let Some(window) = windows.last_mut() {
                window.push(line);
            }
        }
        assert_eq!((windows.len(), ends), (REQUESTS, 1), "{direction:?}");
        // 合計では偏りが隠れるので、要求ごとに見る。失敗の表示に行の中身は出さない。
        for (i, window) in windows.iter().enumerate() {
            let lookups = window
                .iter()
                .filter(|l| l.contains("FROM auth_sessions"))
                .count();
            assert!(
                lookups >= 1,
                "{direction:?} request #{i}: no session lookup"
            );
        }
        let counts = windows.iter().map(Vec::len);
        println!(
            "{direction:?}: statements per authentication (reference only): min={} max={} total={} requests={REQUESTS}",
            counts.clone().min().expect("min"),
            counts.clone().max().expect("max"),
            counts.sum::<usize>(),
        );
        checked += 1;
    }
    assert_eq!(checked, 2, "both directions must run");

    two.stop().await.expect("stops");
}

/// 保存先の欄が増えたら（キャッシュなど）気づく。静的変数のキャッシュは見つけない
/// （要求ごとの照会は `each_request_*` の 2 件が見る）。
#[test]
fn instance_stores_hold_only_a_pool() {
    assert_eq!(size_of::<PgSessionStore>(), size_of::<PgPool>());
    assert_eq!(size_of::<PgRevocationStore>(), size_of::<PgPool>());
}
