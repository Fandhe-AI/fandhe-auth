//! 個別失効と、互いを指す失効・値の入れ替えの競合を、別々のプールを持つ 2 インスタンスから見る
//! （TASK-231。`SESS-29`・`AUDB-2`・`AUDB-15`）。Docker が要るので `#[ignore]`。
//!
//! 行ロックを準備用の接続で先に取り、1 本目がロック待ちに入ったのを見てから 2 本目を出して、順を決める。
//! 陰性対照は、確認と失効を分けた試験内の実装（`SplitOwnRevoke`）が同じ判定で不合格になること。
//! 複数プロセスは見ない。合格は組込み先の合格にも確定にも数えない（ACPT-7）。
//! 失敗の表示に提示値・識別子・ハッシュを出さない（SECR-23）。

mod common;

use common::own_session::{
    AT, Login, REFUSED, effects, live, login, presented, revocation, value_hash,
};
use common::rand_secret;
use common::two_instances::{Direction, Instance, TwoInstances};
use fandhe_auth_adapter_pg::{PgRevocationStore, PgSessionStore};
use fandhe_auth_core::db_contract::{
    ChangeKind, OwnSessionRevoked, Recorded, RevocationStore, SessionRenewal, SessionStore,
    StoreError,
};
use fandhe_auth_secret::SecretString;
use sqlx::{PgPool, Postgres, Transaction};
use std::time::Duration;
use tokio::task::JoinHandle;

/// 互いを指す失効を向きごとに繰り返す回数（試験の値で、要件の値ではない）。
const MUTUAL_TRIALS: u8 = 10;

type Revoked = Result<OwnSessionRevoked, StoreError>;

/// 互いを指す 2 件の判定: 成立はちょうど 1 件で、生き残りも 1 件。
fn exactly_one(first: Revoked, second: Revoked, first_live: bool, second_live: bool) -> bool {
    let ok = Ok(OwnSessionRevoked::Other);
    ((first, second) == (ok, REFUSED) || (first, second) == (REFUSED, ok))
        && first_live != second_live
}

/// 操作中の行の入れ替えが先のときの判定: 拒否して、対象は有効なまま。
fn refused_and_kept(got: Revoked, target_live: bool) -> bool {
    got == REFUSED && target_live
}

fn start_revoke(instance: &Instance, target: &Login, current: &Login) -> JoinHandle<Revoked> {
    let store = PgRevocationStore::new(instance.pool().clone());
    let request = revocation(target.handle.expose(), &current.id);
    tokio::spawn(async move { store.revoke_own_session_with_notice(request).await })
}

/// `row` の値を `next` へ入れ替える。
fn start_renew(instance: &Instance, row: &Login, next: &str) -> JoinHandle<Result<(), StoreError>> {
    let store = PgSessionStore::new(instance.pool().clone());
    let old = presented(row.value.expose());
    let renewal = SessionRenewal::new(value_hash(next), AT);
    let request = Recorded::new(renewal, ChangeKind::Reauthentication);
    tokio::spawn(async move { store.renew_session_value(&old, request).await })
}

/// 準備用の接続で `row` をロックする。
async fn lock_row(pool: &PgPool, row: &Login) -> Transaction<'static, Postgres> {
    let mut tx = pool.begin().await.expect("begin");
    let locked: Vec<i64> =
        sqlx::query_scalar("SELECT row_id FROM auth_sessions WHERE session_handle = $1 FOR UPDATE")
            .bind(row.handle.expose())
            .fetch_all(&mut *tx)
            .await
            .expect("lock");
    assert_eq!(locked.len(), 1);
    tx
}

/// `instance` の接続がロック待ちに入るまで待つ。入らなければ失敗にする。
async fn wait_until_blocked(pool: &PgPool, instance: &Instance) {
    for _ in 0..500 {
        let waiting: i64 = sqlx::query_scalar(concat!(
            "SELECT count(*) FROM pg_stat_activity ",
            "WHERE wait_event_type = 'Lock' AND datname = current_database() ",
            "AND application_name = $1",
        ))
        .bind(instance.name())
        .fetch_one(pool)
        .await
        .expect("activity");
        if waiting > 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the operation did not wait for the row lock");
}

async fn authenticates(pool: &PgPool, value: &str) -> bool {
    PgSessionStore::new(pool.clone())
        .authenticate_session(&presented(value), AT)
        .await
        .expect("read")
        .is_some()
}

/// 操作中の行と対象の行。操作中の行を先に作り、失効がそちらを先にロックする。
async fn pair_of_rows(pool: &PgPool, lineage: &mut u8) -> (Login, Login) {
    let current = login(pool, *lineage).await;
    let target = login(pool, *lineage + 1).await;
    *lineage += 2;
    (current, target)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn mutual_revocations_from_two_instances_end_only_one() {
    let env = TwoInstances::start().await;
    let pool = env.admin();
    let mut lineage = 0;
    for direction in Direction::ALL {
        let (x, y) = env.pair(direction);
        for trial in 0..MUTUAL_TRIALS {
            let (a, b) = pair_of_rows(pool, &mut lineage).await;
            let first = start_revoke(x, &b, &a);
            let second = start_revoke(y, &a, &b);
            let (first, second) = (first.await.expect("join"), second.await.expect("join"));
            // `first` が成立すれば `b` が切れて `a` が残る。
            let (a_live, b_live) = (live(pool, &a).await, live(pool, &b).await);
            assert!(
                exactly_one(first, second, a_live, b_live),
                "{direction:?} trial {trial}"
            );
        }
    }
    env.stop().await.expect("stops");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn a_renewal_of_the_current_row_is_serialized_with_the_revocation() {
    let env = TwoInstances::start().await;
    let pool = env.admin();
    let mut lineage = 0;
    for direction in Direction::ALL {
        let (x, y) = env.pair(direction);

        // 入れ替えが先: 失効は拒否し、何も足さない。
        let (current, target) = pair_of_rows(pool, &mut lineage).await;
        let before = effects(pool).await;
        let next = rand_secret();
        let lock = lock_row(pool, &current).await;
        let renew = start_renew(x, &current, &next);
        wait_until_blocked(pool, x).await;
        let revoke = start_revoke(y, &target, &current);
        wait_until_blocked(pool, y).await;
        lock.commit().await.expect("release");
        assert_eq!(renew.await.expect("join"), Ok(()), "{direction:?}");
        let got = revoke.await.expect("join");
        assert!(
            refused_and_kept(got, live(pool, &target).await),
            "{direction:?}"
        );
        assert_eq!(effects(pool).await, before, "{direction:?}");

        // 失効が先: 失効も入れ替えも成立し、対象は切れ、操作中は新しい値で有効。
        let (current, target) = pair_of_rows(pool, &mut lineage).await;
        let next = rand_secret();
        let lock = lock_row(pool, &current).await;
        let revoke = start_revoke(y, &target, &current);
        wait_until_blocked(pool, y).await;
        let renew = start_renew(x, &current, &next);
        wait_until_blocked(pool, x).await;
        lock.commit().await.expect("release");
        assert_eq!(revoke.await.expect("join"), Ok(OwnSessionRevoked::Other));
        assert_eq!(renew.await.expect("join"), Ok(()), "{direction:?}");
        assert!(!live(pool, &target).await, "{direction:?}");
        assert!(authenticates(pool, &next).await, "{direction:?}");
    }
    env.stop().await.expect("stops");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn a_renewal_of_the_target_row_never_survives_the_revocation() {
    let env = TwoInstances::start().await;
    let pool = env.admin();
    let mut lineage = 0;
    for direction in Direction::ALL {
        let (x, y) = env.pair(direction);

        // 入れ替えが先: 失効は入れ替え後の行を切る。
        let (current, target) = pair_of_rows(pool, &mut lineage).await;
        let next = rand_secret();
        let lock = lock_row(pool, &target).await;
        let renew = start_renew(x, &target, &next);
        wait_until_blocked(pool, x).await;
        let revoke = start_revoke(y, &target, &current);
        wait_until_blocked(pool, y).await;
        lock.commit().await.expect("release");
        assert_eq!(renew.await.expect("join"), Ok(()), "{direction:?}");
        assert_eq!(revoke.await.expect("join"), Ok(OwnSessionRevoked::Other));
        assert!(!authenticates(pool, &next).await, "{direction:?}");
        assert!(!authenticates(pool, target.value.expose()).await);

        // 失効が先: 入れ替えは拒否し、新旧どちらの値も通らない。
        let (current, target) = pair_of_rows(pool, &mut lineage).await;
        let next = rand_secret();
        let lock = lock_row(pool, &target).await;
        let revoke = start_revoke(y, &target, &current);
        wait_until_blocked(pool, y).await;
        let renew = start_renew(x, &target, &next);
        wait_until_blocked(pool, x).await;
        lock.commit().await.expect("release");
        assert_eq!(revoke.await.expect("join"), Ok(OwnSessionRevoked::Other));
        let renewed = renew.await.expect("join");
        assert!(
            matches!(renewed, Err(StoreError::Rejected(_))),
            "{direction:?}"
        );
        assert!(!authenticates(pool, &next).await, "{direction:?}");
        assert!(!authenticates(pool, target.value.expose()).await);
    }
    env.stop().await.expect("stops");
}

/// 陰性対照: 条件をロックなしで読み、条件を見直さずに失効させる。
struct SplitOwnRevoke {
    /// 操作中のセッション ID の SHA-256（本物の判定と同じ列を見る）。
    current: Vec<u8>,
    target: SecretString,
}

impl SplitOwnRevoke {
    fn new(target: &Login, current: &Login) -> Self {
        Self {
            current: common::sha256(current.id.expose()),
            target: SecretString::new(target.handle.expose().to_owned()),
        }
    }

    async fn check(&self, pool: &PgPool) -> bool {
        sqlx::query_scalar(concat!(
            "SELECT count(*) = 1 FROM auth_sessions ",
            "WHERE session_id_sha256 = $1 AND revoked_at_ms IS NULL",
        ))
        .bind(self.current.clone())
        .fetch_one(pool)
        .await
        .expect("check")
    }

    async fn apply(&self, pool: &PgPool, held: bool) -> Revoked {
        if !held {
            return REFUSED;
        }
        let done = sqlx::query(concat!(
            "UPDATE auth_sessions SET revoked_at_ms = $2 ",
            "WHERE session_handle = $1 AND revoked_at_ms IS NULL",
        ))
        .bind(self.target.expose())
        .bind(AT)
        .execute(pool)
        .await
        .expect("apply");
        if done.rows_affected() == 1 {
            Ok(OwnSessionRevoked::Other)
        } else {
            REFUSED
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn a_split_check_and_revocation_fails_the_same_judgements() {
    let env = TwoInstances::start().await;
    let pool = env.admin();
    let mut lineage = 0;
    let (x, y) = env.pair(Direction::AToB);

    let (a, b) = pair_of_rows(pool, &mut lineage).await;
    let first = SplitOwnRevoke::new(&b, &a);
    let second = SplitOwnRevoke::new(&a, &b);
    let held = (first.check(x.pool()).await, second.check(y.pool()).await);
    let first = first.apply(x.pool(), held.0).await;
    let second = second.apply(y.pool(), held.1).await;
    let (a_live, b_live) = (live(pool, &a).await, live(pool, &b).await);
    assert!(!exactly_one(first, second, a_live, b_live));

    let (current, target) = pair_of_rows(pool, &mut lineage).await;
    let split = SplitOwnRevoke::new(&target, &current);
    let lock = lock_row(pool, &current).await;
    let renew = start_renew(x, &current, &rand_secret());
    wait_until_blocked(pool, x).await;
    // 入れ替えが待っている間の確認は通る。確定の後は条件が崩れるが、見直さないので失効が成立する。
    let held = split.check(y.pool()).await;
    lock.commit().await.expect("release");
    assert_eq!(renew.await.expect("join"), Ok(()));
    assert!(held && !split.check(y.pool()).await);
    let got = split.apply(y.pool(), held).await;
    assert_eq!(got, Ok(OwnSessionRevoked::Other));
    assert!(!refused_and_kept(got, live(pool, &target).await));

    env.stop().await.expect("stops");
}
