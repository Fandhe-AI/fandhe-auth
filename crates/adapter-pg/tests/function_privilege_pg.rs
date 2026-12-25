//! 移行が作る関数の実行権限を `PUBLIC` に残さないことを、PostgreSQL 参照実装のカタログで点検する（TASK-797 2/4・AUDB-80）。
//! Docker が要る試験は `#[ignore]`（`make it-db`。CI の DB ジョブは `make it-db-ci`）。参照実装の合格は組込み先の合格・AUDB-80 の確定に数えず、
//! `SET ROLE` は主体の分離の証明ではない（ACPT-7）。出力は関数名と件数だけ（SECR-23）。

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;

use fandhe_auth_adapter_pg::*;
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig, RunningHarness};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

type Installed<'a> = Pin<Box<dyn Future<Output = Result<(), sqlx::Error>> + 'a>>;
type Installer = for<'a> fn(&'a PgPool) -> Installed<'a>;

macro_rules! installers {
    ($($name:ident),* $(,)?) => {
        &[$((stringify!($name), {
            fn run(pool: &PgPool) -> Installed<'_> {
                Box::pin($name(pool))
            }
            run as Installer
        })),*]
    };
}

/// 参照実装の DDL の適用の全て。足し忘れは `every_install_fn_is_in_the_list` が落とす。
const INSTALLERS: &[(&str, Installer)] = installers![
    install_revocation_schema,
    install_session_schema,
    install_token_schema,
    install_auth_code_schema,
    install_schema,
    install_device_request_schema,
    install_invitation_schema,
    install_issuance_schema,
    install_principal_schema,
    install_recovery_code_schema,
    install_recovery_flow_schema,
    install_signing_key_schema,
    install_webauthn_state_schema,
    install_audit_schema,
    install_pending_authz_schema,
    install_flow_state_schema,
    install_pairwise_id_schema,
    install_tombstone_ledger_schema,
    install_ledger_application_schema,
];

/// 利用者の関数（通常・トリガの `f`、集約の `a`、ウィンドウの `w`）。拡張が持つ関数は除く。プロシージャは行の範囲外。
const ALL_FUNCTIONS: &str = "SELECT p.oid::regprocedure::text FROM pg_proc p \
    JOIN pg_namespace n ON n.oid = p.pronamespace \
    WHERE p.prokind IN ('f', 'a', 'w') AND n.nspname NOT IN ('pg_catalog', 'information_schema') \
    AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_proc'::regclass \
    AND d.objid = p.oid AND d.deptype = 'e') ORDER BY 1";
/// 上のうち `PUBLIC`（grantee 0）に `EXECUTE` が残るもの。`proacl` が NULL なら既定の権限で読む。
const PUBLIC_FUNCTIONS: &str = "SELECT p.oid::regprocedure::text FROM pg_proc p \
    JOIN pg_namespace n ON n.oid = p.pronamespace \
    WHERE p.prokind IN ('f', 'a', 'w') AND n.nspname NOT IN ('pg_catalog', 'information_schema') \
    AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_proc'::regclass \
    AND d.objid = p.oid AND d.deptype = 'e') \
    AND EXISTS (SELECT 1 FROM aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) a \
    WHERE a.grantee = 0 AND a.privilege_type = 'EXECUTE') ORDER BY 1";

/// 利用者の関数の全件と、指定のロールが実行できる件数（`$1` はロール名）。
const EXECUTABLE_BY: &str = "SELECT count(*), \
    count(*) FILTER (WHERE has_function_privilege($1::name, p.oid, 'EXECUTE')) FROM pg_proc p \
    JOIN pg_namespace n ON n.oid = p.pronamespace \
    WHERE p.prokind IN ('f', 'a', 'w') AND n.nspname NOT IN ('pg_catalog', 'information_schema') \
    AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_proc'::regclass \
    AND d.objid = p.oid AND d.deptype = 'e')";
// 以下は試験の中だけの関数とロール（使い捨ての DB。パスワードは作らない。SECR-6）。
const CREATE_PLAIN: &str =
    "CREATE FUNCTION public.fa_priv_plain() RETURNS integer LANGUAGE sql AS 'SELECT 1'";
const CREATE_TRIGGER: &str = "CREATE FUNCTION public.fa_priv_trigger() RETURNS trigger \
    LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END'";
const REVOKE_PLAIN: &str = "REVOKE EXECUTE ON FUNCTION public.fa_priv_plain() FROM PUBLIC";
const REVOKE_TRIGGER: &str = "REVOKE EXECUTE ON FUNCTION public.fa_priv_trigger() FROM PUBLIC";
const REGRANT_PLAIN: &str = "GRANT EXECUTE ON FUNCTION public.fa_priv_plain() TO PUBLIC";
const REGRANT_QUOTED: &str = r#"GRANT EXECUTE ON FUNCTION public.fa_priv_plain() TO "public""#;
const DROP_PLAIN: &str = "DROP FUNCTION public.fa_priv_plain()";
const DROP_BOTH: &str = "DROP FUNCTION IF EXISTS public.fa_priv_plain(), public.fa_priv_trigger()";
const CREATE_GRANTED_ROLE: &str = "CREATE ROLE fa_priv_granted NOLOGIN";
const CREATE_UNGRANTED_ROLE: &str = "CREATE ROLE fa_priv_ungranted NOLOGIN";
const GRANT_PLAIN: &str = "GRANT EXECUTE ON FUNCTION public.fa_priv_plain() TO fa_priv_granted";
const GRANT_TRIGGER: &str = "GRANT EXECUTE ON FUNCTION public.fa_priv_trigger() TO fa_priv_granted";
const CREATE_AGG: &str =
    "CREATE AGGREGATE public.fa_priv_agg(integer) (SFUNC = int4pl, STYPE = integer)";
// ウィンドウの関数は、組込みの C の実装を `LANGUAGE internal` で参照すれば SQL だけで作れる（superuser）。
const CREATE_WINDOW: &str = "CREATE FUNCTION public.fa_priv_window() RETURNS bigint \
    LANGUAGE internal WINDOW AS 'window_row_number'";
const REVOKE_AGG: &str = "REVOKE EXECUTE ON FUNCTION public.fa_priv_agg(integer) FROM PUBLIC";
const REVOKE_WINDOW: &str = "REVOKE EXECUTE ON FUNCTION public.fa_priv_window() FROM PUBLIC";
const GRANT_AGG: &str = "GRANT EXECUTE ON FUNCTION public.fa_priv_agg(integer) TO fa_priv_granted";
const GRANT_WINDOW: &str = "GRANT EXECUTE ON FUNCTION public.fa_priv_window() TO fa_priv_granted";
const DROP_AGG: &str = "DROP AGGREGATE IF EXISTS public.fa_priv_agg(integer)";
const DROP_WINDOW: &str = "DROP FUNCTION IF EXISTS public.fa_priv_window()";
/// 試験が作った関数の種類（検査の対象が狙った `prokind` であること）。
const TEST_KINDS: &str =
    "SELECT prokind::text FROM pg_proc WHERE starts_with(proname, 'fa_priv_') ORDER BY 1";
const CALL_AGG: &str = "SELECT public.fa_priv_agg(x) FROM (VALUES (1), (2)) AS t(x)";
const CALL_WINDOW: &str = "SELECT public.fa_priv_window() OVER ()";
const CALL_PLAIN: &str = "SELECT public.fa_priv_plain()";
const CALL_TRIGGER: &str = "SELECT public.fa_priv_trigger()";
const WHOAMI: &str = "SELECT current_user::text, \
    (SELECT rolsuper FROM pg_roles WHERE rolname = current_user), \
    has_schema_privilege('public', 'USAGE'), \
    has_function_privilege('public.fa_priv_plain()', 'EXECUTE'), \
    has_function_privilege('public.fa_priv_trigger()', 'EXECUTE')";

/// 呼び出しの回数。試験の条件で、要件の値ではない。
const CALLS: usize = 100;
/// 権限の欠け（insufficient_privilege）。
const DENIED: &str = "42501";
/// トリガ関数の直接の呼び出し（権限の検査を越えた後の失敗）。
const NOT_SUPPORTED: &str = "0A000";

async fn connect() -> (RunningHarness, PgConnectOptions, PgPool) {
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
        .connect_with(opts.clone())
        .await
        .expect("connect");
    (running, opts, pool)
}

/// 各接続で `set_role`（定数の `SET ROLE ...`）を流す pool。
async fn pool_as(opts: &PgConnectOptions, set_role: &'static str) -> PgPool {
    PgPoolOptions::new()
        .max_connections(2)
        .after_connect(move |conn, _| {
            Box::pin(async move {
                sqlx::query(set_role).execute(conn).await?;
                Ok(())
            })
        })
        .connect_with(opts.clone())
        .await
        .expect("connect as role")
}

async fn run(pool: &PgPool, statements: &[&'static str]) {
    for &sql in statements {
        sqlx::query(sql).execute(pool).await.expect("statement");
    }
}

async fn names(pool: &PgPool, query: &'static str) -> Vec<String> {
    sqlx::query_scalar(query)
        .fetch_all(pool)
        .await
        .expect("catalog")
}

async fn install_all(pool: &PgPool) {
    for (name, install) in INSTALLERS {
        install(pool).await.unwrap_or_else(|_| panic!("{name}"));
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Tally {
    succeeded: usize,
    denied: usize,
    not_supported: usize,
    other: usize,
}

async fn call(pool: &PgPool, sql: &'static str) -> Tally {
    let mut t = Tally::default();
    for _ in 0..CALLS {
        match sqlx::query(sql).execute(pool).await {
            Ok(_) => t.succeeded += 1,
            Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some(DENIED) => t.denied += 1,
            Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some(NOT_SUPPORTED) => {
                t.not_supported += 1
            }
            Err(_) => t.other += 1,
        }
    }
    t
}

#[test]
fn every_install_fn_is_in_the_list() {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut declared = Vec::new();
    for entry in std::fs::read_dir(src).expect("read src") {
        let text = std::fs::read_to_string(entry.expect("entry").path()).expect("read source file");
        declared.extend(text.lines().filter_map(|l| {
            let rest = l.trim_start().strip_prefix("pub async fn ")?;
            let (name, _) = rest.split_once('(')?;
            name.starts_with("install_").then(|| name.to_string())
        }));
    }
    let listed: BTreeSet<String> = INSTALLERS.iter().map(|(n, _)| n.to_string()).collect();
    assert_eq!(listed.len(), INSTALLERS.len(), "duplicate installer");
    assert_eq!(declared.len(), listed.len(), "installer count");
    assert_eq!(declared.into_iter().collect::<BTreeSet<_>>(), listed);
}

// V1・V3（AUDB-80 の (1)・(3)）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db or make it-db-ci"]
async fn no_public_execute_after_each_install() {
    let (running, _, admin) = connect().await;
    assert!(
        names(&admin, PUBLIC_FUNCTIONS).await.is_empty(),
        "before install"
    );
    for (name, install) in INSTALLERS {
        install(&admin).await.unwrap_or_else(|_| panic!("{name}"));
        let left = names(&admin, PUBLIC_FUNCTIONS).await;
        assert!(left.is_empty(), "after {name}: {left:?}");
    }
    let tables: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM information_schema.tables WHERE table_schema = current_schema()",
    )
    .fetch_one(&admin)
    .await
    .expect("tables");
    // DDL が流れていない空振りを防ぐ（AUDB-6）。
    assert!(tables >= 20, "tables: {tables}");
    println!(
        "installers={} tables={tables} functions={} public_execute=0",
        INSTALLERS.len(),
        names(&admin, ALL_FUNCTIONS).await.len()
    );
    admin.close().await;
    running.stop().expect("stops");
}

// V2（AUDB-80 の (2)）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db or make it-db-ci"]
async fn direct_call_is_denied_without_grant() {
    let (running, opts, admin) = connect().await;
    install_all(&admin).await;
    let reference = names(&admin, ALL_FUNCTIONS).await.len();
    run(
        &admin,
        &[
            CREATE_PLAIN,
            REVOKE_PLAIN,
            CREATE_TRIGGER,
            REVOKE_TRIGGER,
            CREATE_GRANTED_ROLE,
            CREATE_UNGRANTED_ROLE,
            GRANT_PLAIN,
            GRANT_TRIGGER,
            CREATE_AGG,
            REVOKE_AGG,
            GRANT_AGG,
            CREATE_WINDOW,
            REVOKE_WINDOW,
            GRANT_WINDOW,
        ],
    )
    .await;
    assert!(names(&admin, PUBLIC_FUNCTIONS).await.is_empty());

    assert_eq!(names(&admin, TEST_KINDS).await, ["a", "f", "f", "w"]);

    // 全件で、付与の無いロールは実行できない。参照実装の関数（台帳の追記）はどちらのロールにも付与せず、
    // 試験用の 4 件が数えられ、付与したロールでは実行できると出ることで空振りでないと確かめる。
    let total = i64::try_from(reference).expect("count") + 4;
    for (role, executable) in [("fa_priv_ungranted", 0), ("fa_priv_granted", 4)] {
        let counted: (i64, i64) = sqlx::query_as(EXECUTABLE_BY)
            .bind(role)
            .fetch_one(&admin)
            .await
            .expect("executable");
        assert_eq!(counted, (total, executable), "{role}");
        println!("{role}: functions={} executable={}", counted.0, counted.1);
    }
    println!("reference_functions={reference}");

    let ungranted = pool_as(&opts, "SET ROLE fa_priv_ungranted").await;
    let granted = pool_as(&opts, "SET ROLE fa_priv_granted").await;
    // 拒否の理由が関数の権限だけになる前提。
    for (pool, role, allowed) in [
        (&ungranted, "fa_priv_ungranted", false),
        (&granted, "fa_priv_granted", true),
    ] {
        let who: (String, bool, bool, bool, bool) = sqlx::query_as(WHOAMI)
            .fetch_one(pool)
            .await
            .expect("whoami");
        assert_eq!(who, (role.to_string(), false, true, allowed, allowed));
    }

    let denied = Tally {
        denied: CALLS,
        ..Tally::default()
    };
    assert_eq!(call(&ungranted, CALL_PLAIN).await, denied);
    assert_eq!(call(&ungranted, CALL_TRIGGER).await, denied);
    assert_eq!(
        call(&granted, CALL_PLAIN).await,
        Tally {
            succeeded: CALLS,
            ..Tally::default()
        }
    );
    // トリガ関数は直接は呼べないので成功に数えない。権限の拒否でないことだけを見る。
    assert_eq!(
        call(&granted, CALL_TRIGGER).await,
        Tally {
            not_supported: CALLS,
            ..Tally::default()
        }
    );
    for sql in [CALL_AGG, CALL_WINDOW] {
        assert_eq!(call(&ungranted, sql).await, denied, "{sql}");
        assert_eq!(
            call(&granted, sql).await,
            Tally {
                succeeded: CALLS,
                ..Tally::default()
            },
            "{sql}"
        );
    }
    println!(
        "calls={CALLS} each: ungranted=42501 x4, granted plain/aggregate/window=ok, granted trigger=0A000"
    );
    ungranted.close().await;
    granted.close().await;
    admin.close().await;
    running.stop().expect("stops");
}

// V4（AUDB-80 の (4)）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db or make it-db-ci"]
async fn revoke_omissions_are_detected() {
    let (running, _, admin) = connect().await;
    install_all(&admin).await;
    let base = names(&admin, ALL_FUNCTIONS).await.len();
    let plain = "fa_priv_plain()";
    let trigger = "fa_priv_trigger()";
    let aggregate = "fa_priv_agg(integer)";
    let window = "fa_priv_window()";
    // （ラベル、流す文、足される関数の数、`PUBLIC` に残る名前）
    let cases: &[(&str, &[&'static str], usize, &[&str])] = &[
        (
            "control",
            &[CREATE_PLAIN, REVOKE_PLAIN, CREATE_TRIGGER, REVOKE_TRIGGER],
            2,
            &[],
        ),
        (
            "plain without revoke",
            &[CREATE_PLAIN, CREATE_TRIGGER, REVOKE_TRIGGER],
            2,
            &[plain],
        ),
        (
            "trigger without revoke",
            &[CREATE_PLAIN, REVOKE_PLAIN, CREATE_TRIGGER],
            2,
            &[trigger],
        ),
        (
            "granted to public again",
            &[
                CREATE_PLAIN,
                REVOKE_PLAIN,
                CREATE_TRIGGER,
                REVOKE_TRIGGER,
                REGRANT_PLAIN,
            ],
            2,
            &[plain],
        ),
        (
            "granted to quoted public",
            &[
                CREATE_PLAIN,
                REVOKE_PLAIN,
                CREATE_TRIGGER,
                REVOKE_TRIGGER,
                REGRANT_QUOTED,
            ],
            2,
            &[plain],
        ),
        (
            "dropped and created again",
            &[
                CREATE_PLAIN,
                REVOKE_PLAIN,
                CREATE_TRIGGER,
                REVOKE_TRIGGER,
                DROP_PLAIN,
                CREATE_PLAIN,
            ],
            2,
            &[plain],
        ),
        (
            "all kinds revoked",
            &[
                CREATE_PLAIN,
                REVOKE_PLAIN,
                CREATE_AGG,
                REVOKE_AGG,
                CREATE_WINDOW,
                REVOKE_WINDOW,
            ],
            3,
            &[],
        ),
        (
            "aggregate without revoke",
            &[CREATE_AGG, CREATE_WINDOW, REVOKE_WINDOW],
            2,
            &[aggregate],
        ),
        (
            "window without revoke",
            &[CREATE_AGG, REVOKE_AGG, CREATE_WINDOW],
            2,
            &[window],
        ),
    ];
    for &(label, statements, added, expected) in cases {
        run(&admin, statements).await;
        assert_eq!(
            names(&admin, ALL_FUNCTIONS).await.len(),
            base + added,
            "{label}"
        );
        let left = names(&admin, PUBLIC_FUNCTIONS).await;
        assert_eq!(left, expected, "{label}");
        println!(
            "{label}: functions={} public_execute={}",
            base + added,
            left.len()
        );
        run(&admin, &[DROP_BOTH, DROP_AGG, DROP_WINDOW]).await;
    }
    admin.close().await;
    running.stop().expect("stops");
}

const CREATE_OWNER_ROLE: &str = "CREATE ROLE fa_priv_owner NOLOGIN";
const CREATE_CALLER_ROLE: &str = "CREATE ROLE fa_priv_caller NOLOGIN";
const CREATE_SFUNC: &str = "CREATE FUNCTION public.fa_priv_sfunc(integer, integer) RETURNS integer \
    LANGUAGE sql AS 'SELECT $1 + $2'";
const REVOKE_SFUNC: &str =
    "REVOKE EXECUTE ON FUNCTION public.fa_priv_sfunc(integer, integer) FROM PUBLIC";
const CREATE_SUM: &str = "CREATE AGGREGATE public.fa_priv_sum(integer) \
    (SFUNC = public.fa_priv_sfunc, STYPE = integer, INITCOND = '0')";
const REVOKE_SUM: &str = "REVOKE EXECUTE ON FUNCTION public.fa_priv_sum(integer) FROM PUBLIC";
const OWN_SUM: &str = "ALTER AGGREGATE public.fa_priv_sum(integer) OWNER TO fa_priv_owner";
const GRANT_SUM: &str = "GRANT EXECUTE ON FUNCTION public.fa_priv_sum(integer) TO fa_priv_caller";
const GRANT_SFUNC_OWNER: &str =
    "GRANT EXECUTE ON FUNCTION public.fa_priv_sfunc(integer, integer) TO fa_priv_owner";
const REVOKE_SFUNC_OWNER: &str =
    "REVOKE EXECUTE ON FUNCTION public.fa_priv_sfunc(integer, integer) FROM fa_priv_owner";
const GRANT_SFUNC_CALLER: &str =
    "GRANT EXECUTE ON FUNCTION public.fa_priv_sfunc(integer, integer) TO fa_priv_caller";
const CALL_SUM: &str = "SELECT public.fa_priv_sum(x) FROM (VALUES (1), (2)) AS t(x)";
const CALL_SFUNC: &str = "SELECT public.fa_priv_sfunc(1, 2)";

// 集約の遷移関数の権限が誰で確かめられるかの観察（P3 の材料）。呼び出し元ではなく集約の所有者だった。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db or make it-db-ci"]
async fn aggregate_transition_function_is_checked_against_owner() {
    let (running, opts, admin) = connect().await;
    run(
        &admin,
        &[
            CREATE_OWNER_ROLE,
            CREATE_CALLER_ROLE,
            CREATE_SFUNC,
            REVOKE_SFUNC,
            CREATE_SUM,
            REVOKE_SUM,
            OWN_SUM,
            GRANT_SUM,
            GRANT_SFUNC_OWNER,
        ],
    )
    .await;
    let caller = pool_as(&opts, "SET ROLE fa_priv_caller").await;
    let denied = Tally {
        denied: CALLS,
        ..Tally::default()
    };
    let succeeded = Tally {
        succeeded: CALLS,
        ..Tally::default()
    };

    // 呼び出し元は遷移関数を直接は呼べないが、所有者が実行できれば集約の中では動く。
    assert_eq!(call(&caller, CALL_SFUNC).await, denied);
    assert_eq!(call(&caller, CALL_SUM).await, succeeded);

    // 所有者から外すと、呼び出し元が遷移関数を実行できても拒否される。
    run(&admin, &[REVOKE_SFUNC_OWNER, GRANT_SFUNC_CALLER]).await;
    assert_eq!(call(&caller, CALL_SFUNC).await, succeeded);
    assert_eq!(call(&caller, CALL_SUM).await, denied);
    println!("transition function: owner granted=ok, owner revoked=42501 (caller grant not used)");

    caller.close().await;
    admin.close().await;
    running.stop().expect("stops");
}
