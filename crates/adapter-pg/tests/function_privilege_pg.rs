//! 移行が作る関数の実行権限を `PUBLIC` に残さないことを、PostgreSQL 参照実装のカタログで点検する（TASK-797 2/4・AUDB-80）。
//! Docker が要る試験は `#[ignore]`（`make it-db`）。参照実装の合格は組込み先の合格・AUDB-80 の確定に数えず、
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
];

/// 利用者の関数（通常とトリガ）。拡張が持つ関数は除く。プロシージャは行の範囲外。
const ALL_FUNCTIONS: &str = "SELECT p.oid::regprocedure::text FROM pg_proc p \
    JOIN pg_namespace n ON n.oid = p.pronamespace \
    WHERE p.prokind = 'f' AND n.nspname NOT IN ('pg_catalog', 'information_schema') \
    AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_proc'::regclass \
    AND d.objid = p.oid AND d.deptype = 'e') ORDER BY 1";
/// 上のうち `PUBLIC`（grantee 0）に `EXECUTE` が残るもの。`proacl` が NULL なら既定の権限で読む。
const PUBLIC_FUNCTIONS: &str = "SELECT p.oid::regprocedure::text FROM pg_proc p \
    JOIN pg_namespace n ON n.oid = p.pronamespace \
    WHERE p.prokind = 'f' AND n.nspname NOT IN ('pg_catalog', 'information_schema') \
    AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_proc'::regclass \
    AND d.objid = p.oid AND d.deptype = 'e') \
    AND EXISTS (SELECT 1 FROM aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) a \
    WHERE a.grantee = 0 AND a.privilege_type = 'EXECUTE') ORDER BY 1";

/// 利用者の関数の全件と、指定のロールが実行できる件数（`$1` はロール名）。
const EXECUTABLE_BY: &str = "SELECT count(*), \
    count(*) FILTER (WHERE has_function_privilege($1::name, p.oid, 'EXECUTE')) FROM pg_proc p \
    JOIN pg_namespace n ON n.oid = p.pronamespace \
    WHERE p.prokind = 'f' AND n.nspname NOT IN ('pg_catalog', 'information_schema') \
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
#[ignore = "requires docker (dev/postgres); run via make it-db"]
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
#[ignore = "requires docker (dev/postgres); run via make it-db"]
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
        ],
    )
    .await;
    assert!(names(&admin, PUBLIC_FUNCTIONS).await.is_empty());

    // 全件で、付与の無いロールは実行できない。参照実装の関数は今は 0 件なので、
    // 試験用の 2 件が数えられ、付与したロールでは実行できると出ることで空振りでないと確かめる。
    let total = i64::try_from(reference).expect("count") + 2;
    for (role, executable) in [("fa_priv_ungranted", 0), ("fa_priv_granted", 2)] {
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
    println!("calls={CALLS} each: ungranted=42501 x2, granted plain=ok, granted trigger=0A000");
    ungranted.close().await;
    granted.close().await;
    admin.close().await;
    running.stop().expect("stops");
}

// V4（AUDB-80 の (4)）。
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn revoke_omissions_are_detected() {
    let (running, _, admin) = connect().await;
    install_all(&admin).await;
    let base = names(&admin, ALL_FUNCTIONS).await.len();
    let plain = "fa_priv_plain()";
    let trigger = "fa_priv_trigger()";
    let cases: &[(&str, &[&'static str], &[&str])] = &[
        (
            "control",
            &[CREATE_PLAIN, REVOKE_PLAIN, CREATE_TRIGGER, REVOKE_TRIGGER],
            &[],
        ),
        (
            "plain without revoke",
            &[CREATE_PLAIN, CREATE_TRIGGER, REVOKE_TRIGGER],
            &[plain],
        ),
        (
            "trigger without revoke",
            &[CREATE_PLAIN, REVOKE_PLAIN, CREATE_TRIGGER],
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
            &[plain],
        ),
    ];
    for &(label, statements, expected) in cases {
        run(&admin, statements).await;
        assert_eq!(
            names(&admin, ALL_FUNCTIONS).await.len(),
            base + 2,
            "{label}"
        );
        let left = names(&admin, PUBLIC_FUNCTIONS).await;
        assert_eq!(left, expected, "{label}");
        println!(
            "{label}: functions={} public_execute={}",
            base + 2,
            left.len()
        );
        run(&admin, &[DROP_BOTH]).await;
    }
    admin.close().await;
    running.stop().expect("stops");
}
