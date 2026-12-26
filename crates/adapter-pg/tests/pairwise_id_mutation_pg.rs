//! 壊した `sub`・`sid` の保存を (a)(c)(d)(e) の契約ケースが不合格にすることを確かめる（TASK-707 7/8。AUDB-72・AUDB-6）。
//! Docker が要る試験は `#[ignore]`。(b) の 2 プロセスは `pairwise_id_multiprocess_pg.rs`。
//! 出力は変異 ID・ケース id・件数だけで、鍵と値を出さない（SECR-23〜27）。
//! 検知は `AUDB-72` の確定にも組込み先の合格にも数えない（ACPT-7）。

mod common;

use std::time::Duration;

use common::pairwise_mutant::{MutantStore, PairwiseMutation, drop_unique_constraints, truncate};
use fandhe_auth_adapter_pg::install_pairwise_id_schema;
use fandhe_auth_db_tests::contract::pairwise_id::race::{
    candidate_of, judge_single_insert, race_obtain,
};
use fandhe_auth_db_tests::contract::pairwise_id::use_order::use_order_cases;
use fandhe_auth_db_tests::contract::pairwise_id::{PairwiseTarget, cases};
use fandhe_auth_db_tests::runner::{Case, CaseFuture, TableRun, run_cases};
use fandhe_auth_it_harness::{Database, DatabaseConfig, Harness, HarnessConfig};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

/// 同時呼び出しの本数の分の接続。少ないと呼び出しが直列になり、変異が生き残る。
const PARALLEL: u32 = 64;
/// ケース表の件数（(a)(d)(e) の 3 件と (c) の 1 件）。
const CASES: usize = 4;
/// ケース表 1 回ぶんの待ちの上限（試験の値）。
const LIMIT: Duration = Duration::from_secs(300);

const CONCURRENT: &str = "AUDB-72/concurrent-first";
const KEEPS: &str = "AUDB-72/keeps-first-value";
const SAVED: &str = "AUDB-72/saved-before-use";

/// 不合格の理由のうち、DB や接続の失敗を示す語。
const INFRASTRUCTURE: [&str; 5] = [
    "failed=",
    "obtain failed",
    "read back failed",
    "find failed",
    "not every instance called",
];

#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    Detected,
    Undetected,
    /// 実測なし。検知と数えない（AUDB-6・AUDB-28）。
    NotMeasured,
}

/// `None` は時間切れ。
fn read_verdict(baseline: Option<&TableRun>, mutant: Option<&TableRun>) -> Verdict {
    let (Some(baseline), Some(mutant)) = (baseline, mutant) else {
        return Verdict::NotMeasured;
    };
    let infrastructure = mutant
        .outcomes()
        .iter()
        .filter_map(|o| o.failure())
        .any(|f| INFRASTRUCTURE.iter().any(|word| f.contains(word)));
    if baseline.executed() != CASES
        || mutant.executed() != CASES
        || baseline.failed() != 0
        || infrastructure
    {
        Verdict::NotMeasured
    } else if mutant.failed() == 0 {
        Verdict::Undetected
    } else {
        Verdict::Detected
    }
}

/// 変異ごとの、不合格になるケース id と理由の語（表の順）。
fn expected(mutation: PairwiseMutation) -> &'static [(&'static str, &'static str)] {
    match mutation {
        PairwiseMutation::Split | PairwiseMutation::DropUnique => &[(CONCURRENT, "inserted=")],
        PairwiseMutation::OwnCandidate | PairwiseMutation::Overwrite => &[
            (CONCURRENT, "mismatched="),
            (KEEPS, "value matches=false"),
            (SAVED, "not the first stored value"),
        ],
    }
}

async fn run_table(
    pool: &PgPool,
    admin: &PgPool,
    mutation: Option<PairwiseMutation>,
) -> Option<TableRun> {
    truncate(admin).await;
    let label = mutation.map_or("control", PairwiseMutation::label);
    let factory = || MutantStore::new(pool, admin, mutation);
    let mut table = cases::<MutantStore>();
    table.extend(use_order_cases::<MutantStore>());
    let report = tokio::time::timeout(LIMIT, run_cases(label, factory, &table))
        .await
        .ok()?;
    eprintln!(
        "pairwise-mutation id={label} cases={} failed_cases={}",
        report.executed(),
        report.failed()
    );
    for o in report.outcomes() {
        if let Some(failure) = o.failure() {
            eprintln!(
                "pairwise-mutation id={label} case={} reason={failure}",
                o.id()
            );
        }
    }
    Some(report)
}

/// ケースは最初の不合格で止まるため、対象の 4 種は同時の初回を別々に流す。戻り値は不合格になった種類の数。
async fn rejected_targets(
    pool: &PgPool,
    admin: &PgPool,
    mutation: Option<PairwiseMutation>,
) -> usize {
    truncate(admin).await;
    let label = mutation.map_or("control", PairwiseMutation::label);
    let store = MutantStore::new(pool, admin, mutation);
    let mut rejected = 0;
    for target in PairwiseTarget::ALL {
        let key = target.key(1);
        let candidate = |_, conn| candidate_of(1, 0, conn);
        let per_instance = PARALLEL as usize;
        let tally = race_obtain(&[&store], per_instance, &key, 0, candidate, 1_000).await;
        let verdict = judge_single_insert(&tally, 1, per_instance);
        eprintln!(
            "pairwise-mutation id={label} target={} calls={} inserted={} mismatched={} failed={}",
            target.label(),
            tally.calls(),
            tally.inserted(),
            tally.mismatched(),
            tally.failed()
        );
        assert_eq!(
            tally.failed(),
            0,
            "{label} {}: not measured",
            target.label()
        );
        rejected += usize::from(verdict.is_err());
    }
    rejected
}

/// 同じ組の行が 2 行以上ある組の数。
async fn duplicated_pairs(admin: &PgPool) -> i64 {
    sqlx::query_scalar(concat!(
        "SELECT (SELECT count(*) FROM (SELECT 1 FROM pairwise_subs ",
        "GROUP BY principal_id, sector_kind, sector HAVING count(*) > 1) s) + ",
        "(SELECT count(*) FROM (SELECT 1 FROM pairwise_sids ",
        "GROUP BY lineage_kind, lineage_id, client_id HAVING count(*) > 1) t)",
    ))
    .fetch_one(admin)
    .await
    .expect("count")
}

async fn recreate_tables(admin: &PgPool) {
    for sql in ["DROP TABLE pairwise_subs", "DROP TABLE pairwise_sids"] {
        sqlx::query(sql).execute(admin).await.expect("drop table");
    }
    install_pairwise_id_schema(admin).await.expect("schema");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires docker (dev/postgres); run via make it-db"]
async fn pairwise_id_mutants_are_rejected_by_the_contract_cases() {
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
    let admin = PgPoolOptions::new()
        .max_connections(4)
        .connect_with(opts.clone())
        .await
        .expect("connect");
    install_pairwise_id_schema(&admin).await.expect("schema");
    let pool = PgPoolOptions::new()
        .max_connections(PARALLEL)
        .connect_with(opts)
        .await
        .expect("connect");
    let mut held = Vec::new();
    for _ in 0..PARALLEL {
        held.push(pool.acquire().await.expect("acquire"));
    }
    drop(held);

    let baseline = run_table(&pool, &admin, None).await;
    let report = baseline.as_ref().expect("control finished");
    assert_eq!(
        (report.executed(), report.failed()),
        (CASES, 0),
        "{report:?}"
    );
    assert_eq!(rejected_targets(&pool, &admin, None).await, 0);

    // 一意の制約を外す変異は、表を作り直す必要があるので最後に流す。
    let order = [
        PairwiseMutation::Split,
        PairwiseMutation::OwnCandidate,
        PairwiseMutation::Overwrite,
        PairwiseMutation::DropUnique,
    ];
    let mut detected = 0;
    for mutation in order {
        if mutation == PairwiseMutation::DropUnique {
            recreate_tables(&admin).await;
            drop_unique_constraints(&admin).await;
        }
        let label = mutation.label();
        let report = run_table(&pool, &admin, Some(mutation)).await;
        if mutation == PairwiseMutation::DropUnique {
            let duplicated = duplicated_pairs(&admin).await;
            eprintln!("pairwise-mutation id={label} duplicated_pairs={duplicated}");
            assert!(duplicated >= 1, "{label}: no duplicated rows");
        }
        assert_eq!(
            read_verdict(baseline.as_ref(), report.as_ref()),
            Verdict::Detected,
            "{label}: {report:?}"
        );
        let failed: Vec<(&str, &str)> = report
            .iter()
            .flat_map(|r| r.outcomes())
            .filter_map(|o| o.failure().map(|f| (o.id(), f)))
            .collect();
        assert_eq!(
            failed.len(),
            expected(mutation).len(),
            "{label}: {failed:?}"
        );
        for ((id, failure), (want_id, word)) in failed.iter().zip(expected(mutation)) {
            assert_eq!(id, want_id, "{label}");
            assert!(failure.contains(word), "{label}: {failure}");
        }
        assert_eq!(
            rejected_targets(&pool, &admin, Some(mutation)).await,
            PairwiseTarget::ALL.len(),
            "{label}"
        );
        detected += 1;
    }
    eprintln!(
        "pairwise-mutation executed={} detected={detected}",
        order.len()
    );
    assert_eq!(detected, PairwiseMutation::ALL.len());

    // 表を戻した後の対照（変異の間に表や接続を壊していないこと）。
    recreate_tables(&admin).await;
    let after = run_table(&pool, &admin, None)
        .await
        .expect("control finished");
    assert_eq!((after.executed(), after.failed()), (CASES, 0), "{after:?}");

    pool.close().await;
    admin.close().await;
    running.stop().expect("stops");
}

type Failures = [Option<String>; CASES];

fn fail_at<const I: usize>(failures: &Failures) -> CaseFuture<'_> {
    Box::pin(async move { failures[I].clone().map_or(Ok(()), Err) })
}

/// 指定した理由で落ちる表の先頭 `len` 件を流す。
async fn report_of(failures: [Option<&str>; CASES], len: usize) -> TableRun {
    let table: [Case<Failures>; CASES] = [
        Case {
            id: CONCURRENT,
            run: fail_at::<0>,
        },
        Case {
            id: KEEPS,
            run: fail_at::<1>,
        },
        Case {
            id: "AUDB-72/distinct-keys",
            run: fail_at::<2>,
        },
        Case {
            id: SAVED,
            run: fail_at::<3>,
        },
    ];
    let failures = || failures.map(|f| f.map(str::to_owned));
    run_cases("synthetic", failures, &table[..len]).await
}

/// 判定の読みの確認（DB は要らない）。
#[tokio::test]
async fn verdict_counts_only_contract_failures_as_detection() {
    let broken_reasons = [Some("inserted=64 (want 1)"), None, None, None];
    let pass = report_of([None; CASES], CASES).await;
    let broken = report_of(broken_reasons, CASES).await;
    let verdict = |b: &TableRun, m: &TableRun| read_verdict(Some(b), Some(m));
    assert_eq!(verdict(&pass, &broken), Verdict::Detected);
    assert_eq!(verdict(&pass, &pass), Verdict::Undetected);
    assert_eq!(verdict(&broken, &broken), Verdict::NotMeasured);
    for word in INFRASTRUCTURE {
        let reasons = [Some("inserted=64 (want 1)"), Some(word), None, None];
        let failed = report_of(reasons, CASES).await;
        assert_eq!(verdict(&pass, &failed), Verdict::NotMeasured, "{word}");
    }
    let short = report_of(broken_reasons, CASES - 1).await;
    assert_eq!(verdict(&pass, &short), Verdict::NotMeasured);
    assert_eq!(read_verdict(Some(&pass), None), Verdict::NotMeasured);
    assert_eq!(read_verdict(None, Some(&broken)), Verdict::NotMeasured);
}
