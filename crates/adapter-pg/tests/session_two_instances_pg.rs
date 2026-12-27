//! 同じ DB を使う 2 インスタンス構成の起動、要求ごとの DB の照会、ログアウトと他の全セッションの失効の直後の拒否の確認
//! （TASK-241。`SESS-9`・`SESS-28`・`D-2026-12-19-2`）。失効の後の拒否は A→B と B→A の両方で見る。
//! 両方向の別々の DB での試験と、1 つの DB でインスタンスを作り直しながら繰り返す試験がある。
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
    ChangeKind, PresentedSession, PrincipalId, PrincipalSessionsRevocation, Recorded,
    RevocationStore, SessionLineageId, SessionRecord, SessionRevocation, SessionScope,
    SessionScopeAssignment, SessionStore, SessionValueHash,
};
use fandhe_auth_secret::SecretString;
use sqlx::PgPool;

const CREATED: i64 = 1_000;
const EXPIRES: i64 = 100_000;
/// 期限の行き来の回数と、回数を見る要求の数。試験の値で、要件の値ではない。
const SWITCHES: usize = 10;
const REQUESTS: usize = 20;
/// 失効の試行の回数と、同時に出す認証の本数（プールの接続より多くする）。試験の値で、要件の値ではない。
const ATTEMPTS: u8 = 100;
const PARALLEL: usize = 8;
/// インスタンスを作り直す巡の数。試験の値で、要件の値ではない。
const ROUNDS: u8 = 100;
/// 試行の番号（`2 * ROUNDS` 未満）は `u8` で持つ。
const _: () = assert!(ROUNDS <= 128 && ROUNDS.is_multiple_of(2));
/// 失効（ログアウト・他の全セッションの失効）の時刻と、その後の認証に渡す時刻。`LOGOUT_AT - 1` は確かめる側の時計の遅れに当たる。
const LOGOUT_AT: i64 = 50_000;
const TIMES: [i64; 2] = [LOGOUT_AT - 1, LOGOUT_AT];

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
            fandhe_auth_core::auth_config::AuthConfig::new().session_idle_timeout(),
            CREATED,
        )
        .expect("row");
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
        fandhe_auth_core::auth_config::AuthConfig::new().session_idle_timeout(),
        CREATED,
    )
    .expect("row");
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

/// 同じ提示値の認証を `PARALLEL` 本同時に出し、`principal` として成功した件数を返す。`Err` と別の本人は panic。
async fn granted_in_parallel(
    reader: &Instance,
    value: &PresentedSession,
    principal: &PrincipalId,
) -> usize {
    let one = |i: usize| async move {
        match authenticate(reader, value, TIMES[i % TIMES.len()]).await {
            Some(found) => {
                assert!(found == principal.as_bytes(), "principal mismatch");
                1
            }
            None => 0,
        }
    };
    let results: [usize; PARALLEL] = tokio::join!(
        one(0),
        one(1),
        one(2),
        one(3),
        one(4),
        one(5),
        one(6),
        one(7)
    )
    .into();
    results.iter().sum()
}

/// `instance` が提示値のセッションをログアウトする。core のログアウトの入口と同じ契約の操作の並び。
async fn log_out(instance: &Instance, value: &PresentedSession) {
    let auth = instance
        .sessions
        .authenticate_session(value, LOGOUT_AT)
        .await
        .expect("authenticate")
        .expect("session is live before logout");
    let target = SessionRevocation::new(auth.session().clone(), LOGOUT_AT);
    let revoked = instance
        .revocations
        .revoke_session_with_notice(Recorded::new(target, ChangeKind::Revocation))
        .await;
    assert_eq!(revoked, Ok(()));
}

/// 向きどおりの（操作する側, 確かめる側）。DB から見た接続の名前で照合し、取り違えは panic する。
async fn oriented(two: &TwoInstances, direction: Direction) -> (&Instance, &Instance) {
    let (a, b) = two.pair(Direction::AToB);
    let expected = match direction {
        Direction::AToB => (a.name(), b.name()),
        Direction::BToA => (b.name(), a.name()),
    };
    let (writer, reader) = two.pair(direction);
    let (writer_name, _) = probe(writer).await;
    let (reader_name, _) = probe(reader).await;
    let names = (writer_name.as_str(), reader_name.as_str());
    assert_eq!(names, expected, "{direction:?}");
    (writer, reader)
}

/// ログアウトの 1 試行。失効の後に確かめる側で成功した件数（要求は `PARALLEL` 本）を返す。
/// 陽性対照と巻き込みが無いことの対照もここで見る。`trial` は 1 つの DB の中で重ねない。
async fn logout_trial(
    writer: &Instance,
    reader: &Instance,
    direction: Direction,
    trial: u8,
) -> usize {
    let owner = PrincipalId::new(vec![0x31; 4]).expect("principal");
    let other = PrincipalId::new(vec![0x32; 4]).expect("principal");
    // 対象、同じ本人の別セッション、別の本人のセッション。
    let (target, target_hash) = presented();
    let (sibling, sibling_hash) = presented();
    let (stranger, stranger_hash) = presented();
    insert(writer, &[0x36, trial, 0], &owner, target_hash).await;
    insert(writer, &[0x36, trial, 1], &owner, sibling_hash).await;
    insert(writer, &[0x36, trial, 2], &other, stranger_hash).await;

    // 陽性対照: 失効の前は確かめる側で全件が成功する。
    let before = granted_in_parallel(reader, &target, &owner).await;
    assert_eq!(before, PARALLEL, "{direction:?} attempt #{trial}");

    log_out(writer, &target).await;
    // `Ok`（commit の完了）の直後に出す。間に他の DB の操作を挟まない。
    let after = granted_in_parallel(reader, &target, &owner).await;

    // 巻き込みがないこと（全てを拒否しているだけではない）。
    for (value, principal) in [(&sibling, &owner), (&stranger, &other)] {
        let kept = granted_in_parallel(reader, value, principal).await;
        assert_eq!(
            kept, PARALLEL,
            "{direction:?} attempt #{trial}: other session"
        );
    }
    after
}

/// A の失効の commit の後、B で旧い値の認証が成功する件数は 0（`SESS-9` の期待の一部）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn logout_on_one_instance_rejects_the_old_value_on_the_other() {
    check_logout(Direction::AToB).await;
}

/// B の失効の commit の後、A で旧い値の認証が成功する件数は 0（`SESS-9` の期待の一部）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn logout_on_b_rejects_the_old_value_on_a() {
    check_logout(Direction::BToA).await;
}

/// `direction` の操作する側でログアウトし、確かめる側で旧い値の認証が成功しないことを見る。
async fn check_logout(direction: Direction) {
    let two = TwoInstances::start().await;
    let (writer, reader) = oriented(&two, direction).await;

    let (mut requests, mut granted) = (0, 0);
    for attempt in 0..ATTEMPTS {
        granted += logout_trial(writer, reader, direction, attempt).await;
        requests += PARALLEL;
    }
    assert_eq!(granted, 0, "{direction:?}: granted after logout");
    assert_eq!(requests, usize::from(ATTEMPTS) * PARALLEL);

    // 失効が別の接続からも見える。
    let revoked: i64 =
        sqlx::query_scalar("SELECT count(*) FROM auth_sessions WHERE revoked_at_ms = $1")
            .bind(LOGOUT_AT)
            .fetch_one(two.admin())
            .await
            .expect("count");
    assert_eq!(revoked, i64::from(ATTEMPTS));
    println!(
        "{direction:?}: granted after logout: {granted} / {requests} requests in {ATTEMPTS} attempts"
    );

    two.stop().await.expect("stops");
}

/// `instance` が提示値のセッションに通常のスコープを保存する。
async fn assign_standard_scope(instance: &Instance, value: &PresentedSession) {
    let auth = instance
        .sessions
        .authenticate_session(value, CREATED + 1)
        .await
        .expect("authenticate")
        .expect("session is live");
    let scope =
        SessionScopeAssignment::new(auth.session().clone(), SessionScope::Standard, CREATED);
    let assigned = instance
        .sessions
        .assign_session_scope(Recorded::new(scope, ChangeKind::Issuance))
        .await;
    assert_eq!(assigned, Ok(()));
}

/// `instance` が提示値のセッションを残して本人の他の全セッションを失効させる。
/// core の入口と同じ契約の操作の並び（通常のスコープだけを通す。LIFE-29）。
async fn end_others(instance: &Instance, value: &PresentedSession) {
    let auth = instance
        .sessions
        .authenticate_session(value, LOGOUT_AT)
        .await
        .expect("authenticate")
        .expect("current session is live");
    let scope = instance
        .sessions
        .session_authentication(auth.session(), LOGOUT_AT)
        .await
        .expect("session authentication")
        .and_then(|a| a.scope());
    assert_eq!(scope, Some(SessionScope::Standard));
    let target = PrincipalSessionsRevocation::new(
        auth.principal().clone(),
        Some(auth.session().clone()),
        LOGOUT_AT,
    );
    let revoked = instance
        .revocations
        .revoke_principal_sessions_with_notice(Recorded::new(target, ChangeKind::Revocation))
        .await;
    assert_eq!(revoked, Ok(()));
}

/// 他の全セッションの失効の 1 試行。失効の後に確かめる側で成功した件数（要求は `2 * PARALLEL` 本）を返す。
/// 陽性対照と巻き込みが無いことの対照もここで見る。`trial` は 1 つの DB の中で重ねない。
async fn revoke_others_trial(
    writer: &Instance,
    reader: &Instance,
    direction: Direction,
    trial: u8,
) -> usize {
    // 本人は試行ごとに新しくする（前の試行で残したセッションを巻き込まない）。
    let owner = PrincipalId::new(vec![0x41, trial]).expect("principal");
    let stranger_owner = PrincipalId::new(vec![0x42; 4]).expect("principal");
    let (kept, kept_hash) = presented();
    // 失効の対象は、操作する側と確かめる側が 1 件ずつ作る。
    let (by_writer, by_writer_hash) = presented();
    let (by_reader, by_reader_hash) = presented();
    let (stranger, stranger_hash) = presented();
    insert(writer, &[0x46, trial, 0], &owner, kept_hash).await;
    insert(writer, &[0x46, trial, 1], &owner, by_writer_hash).await;
    insert(reader, &[0x46, trial, 2], &owner, by_reader_hash).await;
    insert(writer, &[0x46, trial, 3], &stranger_owner, stranger_hash).await;
    assign_standard_scope(writer, &kept).await;

    // 陽性対照: 失効の前は確かめる側で全件が成功する。
    for value in [&by_writer, &by_reader] {
        let before = granted_in_parallel(reader, value, &owner).await;
        assert_eq!(before, PARALLEL, "{direction:?} attempt #{trial}");
    }

    end_others(writer, &kept).await;
    // `Ok`（commit の完了）の直後に出す。間に他の DB の操作を挟まない。
    let (first, second) = tokio::join!(
        granted_in_parallel(reader, &by_writer, &owner),
        granted_in_parallel(reader, &by_reader, &owner),
    );

    // 残したセッションと別の本人には及ばないこと。
    for (value, principal) in [(&kept, &owner), (&stranger, &stranger_owner)] {
        let alive = granted_in_parallel(reader, value, principal).await;
        assert_eq!(
            alive, PARALLEL,
            "{direction:?} attempt #{trial}: untouched session"
        );
    }
    first + second
}

/// A の失効の commit の後、残したセッション以外の旧い値で B の認証が成功する件数は 0（`SESS-9`・`SESS-28`）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn revoking_others_on_one_instance_rejects_their_old_values_on_the_other() {
    check_revoking_others(Direction::AToB).await;
}

/// B の失効の commit の後、残したセッション以外の旧い値で A の認証が成功する件数は 0（`SESS-9`・`SESS-28`）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn revoking_others_on_b_rejects_their_old_values_on_a() {
    check_revoking_others(Direction::BToA).await;
}

/// `direction` の操作する側で他の全セッションを失効させ、確かめる側で旧い値の認証が成功しないことを見る。
async fn check_revoking_others(direction: Direction) {
    let two = TwoInstances::start().await;
    let (writer, reader) = oriented(&two, direction).await;

    let (mut requests, mut granted) = (0, 0);
    for attempt in 0..ATTEMPTS {
        granted += revoke_others_trial(writer, reader, direction, attempt).await;
        requests += 2 * PARALLEL;
    }
    assert_eq!(
        granted, 0,
        "{direction:?}: granted after revoking other sessions"
    );
    assert_eq!(requests, usize::from(ATTEMPTS) * 2 * PARALLEL);

    // 失効が別の接続からも見える。
    let (revoked, live): (i64, i64) = sqlx::query_as(concat!(
        "SELECT count(*) FILTER (WHERE revoked_at_ms = $1), ",
        "count(*) FILTER (WHERE revoked_at_ms IS NULL) FROM auth_sessions",
    ))
    .bind(LOGOUT_AT)
    .fetch_one(two.admin())
    .await
    .expect("count");
    let expected = 2 * i64::from(ATTEMPTS);
    assert_eq!((revoked, live), (expected, expected));
    println!(
        "{direction:?}: granted after revoking other sessions: {granted} / {requests} requests in {ATTEMPTS} attempts"
    );

    two.stop().await.expect("stops");
}

/// インスタンスの接続のバックエンドの PID の一覧（準備用のプールから見る）。
async fn backend_pids(two: &TwoInstances, name: &str) -> Vec<i32> {
    sqlx::query_scalar(concat!(
        "SELECT pid FROM pg_stat_activity ",
        "WHERE datname = current_database() AND application_name = $1",
    ))
    .bind(name)
    .fetch_all(two.admin())
    .await
    .expect("activity")
}

/// 1 つの向きの件数。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Count {
    trials: usize,
    requests: usize,
    granted: usize,
}

impl Count {
    fn add(&mut self, requests: usize, granted: usize) {
        self.trials += 1;
        self.requests += requests;
        self.granted += granted;
    }
}

/// 片側のインスタンスを交互に作り直し、両方向の失効を同じ DB の上で繰り返しても、
/// 失効の後の旧い値の認証の成功は 0（`SESS-9`・`SESS-28`）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn replacing_instances_keeps_old_values_rejected() {
    let mut two = TwoInstances::start().await;
    // 添字は `Direction::ALL` の順。持ち越しの向きは作り直した側が操作する向き。
    let mut carried = [Count::default(); 2];
    let mut logouts = [Count::default(); 2];
    let mut others = [Count::default(); 2];
    let mut replaced = [0_usize; 2];

    for round in 0..ROUNDS {
        let side = usize::from(round % 2);
        let fresh = Direction::ALL[side];

        // 作り直す側が持ち越しのセッションを作り、残る側にも一度読ませる。
        let owner = PrincipalId::new(vec![0x51, round]).expect("principal");
        let (value, hash) = presented();
        let (old, remaining) = two.pair(fresh);
        let name = old.name();
        insert(old, &[0x56, round], &owner, hash).await;
        for instance in [old, remaining] {
            let before = granted_in_parallel(instance, &value, &owner).await;
            assert_eq!(before, PARALLEL, "{fresh:?} round #{round}");
        }

        let old_pids = backend_pids(&two, name).await;
        assert!(!old_pids.is_empty(), "{fresh:?} round #{round}");
        two.replace(fresh).await;
        replaced[side] += 1;

        let (new, remaining) = two.pair(fresh);
        let (new_name, new_pid) = probe(new).await;
        assert_eq!(new_name, name, "{fresh:?} round #{round}");
        assert!(
            !old_pids.contains(&new_pid),
            "{fresh:?} round #{round}: not replaced"
        );
        log_out(new, &value).await;
        // `Ok`（commit の完了）の直後に、動かし続けた側で出す。
        let after = granted_in_parallel(remaining, &value, &owner).await;
        carried[side].add(PARALLEL, after);

        for (index, direction) in (0_u8..).zip(Direction::ALL) {
            let (writer, reader) = oriented(&two, direction).await;
            let trial = 2 * round + index;
            let slot = usize::from(index);
            let after = logout_trial(writer, reader, direction, trial).await;
            logouts[slot].add(PARALLEL, after);
            let after = revoke_others_trial(writer, reader, direction, trial).await;
            others[slot].add(2 * PARALLEL, after);
        }
    }

    for (label, counts) in [
        ("carried over", &carried),
        ("logout", &logouts),
        ("revoking other sessions", &others),
    ] {
        for (direction, c) in Direction::ALL.iter().zip(counts) {
            println!(
                "replacing: {direction:?} {label}: granted {} / {} requests in {} trials",
                c.granted, c.requests, c.trials
            );
        }
    }
    println!(
        "replacing: replaced A {} times, B {} times",
        replaced[0], replaced[1]
    );

    let rounds = usize::from(ROUNDS);
    let expected = |trials: usize, per_trial: usize| Count {
        trials,
        requests: trials * per_trial,
        granted: 0,
    };
    assert_eq!(carried, [expected(rounds / 2, PARALLEL); 2]);
    assert_eq!(logouts, [expected(rounds, PARALLEL); 2]);
    assert_eq!(others, [expected(rounds, 2 * PARALLEL); 2]);
    assert_eq!(replaced, [rounds / 2; 2]);

    // 巡ごとに、失効は持ち越し 1・ログアウト 2・他の全セッション 4、未失効は 4 と 4。
    let (revoked, live): (i64, i64) = sqlx::query_as(concat!(
        "SELECT count(*) FILTER (WHERE revoked_at_ms = $1), ",
        "count(*) FILTER (WHERE revoked_at_ms IS NULL) FROM auth_sessions",
    ))
    .bind(LOGOUT_AT)
    .fetch_one(two.admin())
    .await
    .expect("count");
    assert_eq!(
        (revoked, live),
        (7 * i64::from(ROUNDS), 8 * i64::from(ROUNDS))
    );

    two.stop().await.expect("stops");
}

/// 保存先の欄が増えたら（キャッシュなど）気づく。静的変数のキャッシュは見つけない
/// （要求ごとの照会は `each_request_*` の 2 件が見る）。
#[test]
fn instance_stores_hold_only_a_pool() {
    assert_eq!(size_of::<PgSessionStore>(), size_of::<PgPool>());
    assert_eq!(size_of::<PgRevocationStore>(), size_of::<PgPool>());
}
