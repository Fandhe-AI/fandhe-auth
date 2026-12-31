//! 配備の形（同居・分離）の両方で本体の判定を流して比較する（TASK-719 2/6・`LIB-17`。仮称）。
//!
//! 分離は子プロセスと行のやり取りで、HTTP・ネットワーク・境界をまたぐ同時実行は示さない。
//! 流すのは一部の表だけで、結果は〔仮想〕〔モック〕（`ACPT-7`）。記録は `docs/records/` の TASK-719 の文書。

mod flow;
mod host_config;
mod placement_rpc;
#[allow(dead_code)]
mod support;

use std::sync::Arc;

use fandhe_auth_db_tests::contract::{
    auth_code, device_request, external, issuance, pending_authz, recovery_code, session,
    signing_key, token, webauthn_state,
};
use fandhe_auth_minimal_host::MemoryStore;
use placement_rpc::local::Traced;
use placement_rpc::remote::{Fault, Remote};
use placement_rpc::{CaseLog, Row, child, compare, flow_cases};

fn local(log: Arc<CaseLog>) -> Traced<MemoryStore> {
    Traced::new(MemoryStore::new(), log)
}

fn remote(fault: Fault) -> impl Fn(Arc<CaseLog>) -> Traced<Remote> {
    move |log| Traced::new(Remote::spawn(fault, Arc::clone(&log)), log)
}

macro_rules! row {
    ($name:literal, $table:path) => {
        (
            $name,
            (|| compare($name, &$table(), local, &$table(), remote(Fault::None))) as fn() -> Row,
        )
    };
}

/// 表の名前と、その表を 2 つの形で流す関数。
type Table = (&'static str, fn() -> Row);

/// 流す表の一覧（固定）。`db-tests` に表を足しても、ここには自動では入らない。流せる表なら手で足し、配列の長さも直す。
fn contract_tables() -> [Table; 16] {
    [
        row!("session::insertion_cases", session::insertion_cases),
        row!("auth_code::cases", auth_code::cases),
        row!(
            "auth_code::binding_mismatch_cases",
            auth_code::binding_mismatch_cases
        ),
        row!(
            "auth_code::grant_reflection_cases",
            auth_code::grant_reflection_cases
        ),
        row!("token::rotation_cases", token::rotation_cases),
        row!("token::reuse_cases", token::reuse_cases),
        row!(
            "token::client_binding::client_binding_cases",
            token::client_binding::client_binding_cases
        ),
        row!(
            "token::lineage_revocation_cases",
            token::lineage_revocation_cases
        ),
        row!("pending_authz::cases", pending_authz::cases),
        row!("webauthn_state::cases", webauthn_state::cases),
        row!("device_request::cases", device_request::cases),
        row!(
            "device_request::user_code_cases",
            device_request::user_code_cases
        ),
        row!("signing_key::cases", signing_key::cases),
        row!("issuance::cases", issuance::cases),
        row!("external::cases", external::cases),
        row!("recovery_code::reissue_cases", recovery_code::reissue_cases),
    ]
}

/// 表ごとに 1 スレッドで流し、表の一覧の順で返す。panic した表は名前を返し、残りの表の結果は捨てない。
fn contract_rows() -> (Vec<Row>, Vec<&'static str>) {
    std::thread::scope(|s| {
        let handles = contract_tables().map(|(name, run)| {
            let thread = std::thread::Builder::new()
                .name(name.into())
                .spawn_scoped(s, run)
                .expect("spawn table thread");
            (name, thread)
        });
        let (mut rows, mut panicked) = (Vec::new(), Vec::new());
        for (name, thread) in handles {
            match thread.join() {
                Ok(row) => rows.push(row),
                Err(_) => panicked.push(name),
            }
        }
        (rows, panicked)
    })
}

// LIB-17: 同じ表を 2 つの形で流し、合否・差・比較不能を別々に確かめる。
#[test]
fn lib17_contract_tables_match_between_placements() {
    let (rows, panicked) = contract_rows();
    for row in &rows {
        row.print();
    }
    assert!(panicked.is_empty(), "tables panicked: {panicked:?}");
    let sum = |f: fn(&Row) -> usize| rows.iter().map(f).sum::<usize>();
    println!(
        "total tables={} local={} remote={} local_failed={} remote_failed={} diff={} incomparable={}",
        rows.len(),
        sum(|r| r.local),
        sum(|r| r.remote),
        sum(|r| r.local_failed),
        sum(|r| r.remote_failed),
        sum(|r| r.diff),
        sum(|r| r.incomparable)
    );
    for r in &rows {
        assert!(r.cases > 0, "{}: empty table", r.table);
        assert_eq!((r.local, r.remote), (r.cases, r.cases), "{}", r.table);
        assert!(r.ops > 0, "{}: no operation", r.table);
    }
    assert_eq!(sum(|r| r.local_failed), 0, "local failures");
    assert_eq!(sum(|r| r.remote_failed), 0, "remote failures");
    assert_eq!(sum(|r| r.diff), 0, "differences");
    assert_eq!(sum(|r| r.incomparable), 0, "incomparable");
}

// LIB-17 の陽性対照: 拒否の種別を取り違える転送の層は、比較が差として見つける。
#[test]
fn lib17_control_swapped_rejection_is_a_difference() {
    let row = compare(
        "control-swapped-rejection",
        &session::insertion_cases(),
        local,
        &session::insertion_cases(),
        remote(Fault::SwapRejection),
    );
    row.print();
    assert_eq!(
        (
            row.local_failed,
            row.remote_failed,
            row.diff,
            row.incomparable
        ),
        (0, 2, 2, 0)
    );
}

// 転送の失敗は、合格にも本体の拒否にも数えない。
#[test]
fn lib17_control_lost_child_is_incomparable() {
    let row = compare(
        "control-lost-child",
        &session::insertion_cases(),
        local,
        &session::insertion_cases(),
        remote(Fault::ChildGone),
    );
    row.print();
    assert_eq!(row.incomparable, row.cases);
    assert_eq!((row.remote_failed, row.diff), (0, 0));
}

// 補い（契約テストの代わりにしない）: 判定の流れの要約が 2 つの形で同じ。
#[test]
fn lib17_judgement_flow_matches_between_placements() {
    let cases = flow_cases::cases();
    let (mut diff, mut incomparable) = (0, 0);
    for (name, run) in &cases {
        let child = Remote::spawn(Fault::None, Arc::new(CaseLog::default()));
        match child.flow_case(name) {
            Ok(there) if there == run() => {}
            Ok(_) => {
                diff += 1;
                println!("difference flow case={name}");
            }
            Err(_) => incomparable += 1,
        }
    }
    println!(
        "flow cases={} diff={diff} incomparable={incomparable}",
        cases.len()
    );
    assert!(!cases.is_empty());
    assert_eq!((diff, incomparable), (0, 0));
}

/// 分離の側の子の入口。argv に自分の名前があるときだけ動く。
#[test]
#[ignore = "child process entry for the placement comparison"]
fn placement_child_entry() {
    if std::env::args().any(|a| a == placement_rpc::CHILD_TEST) {
        child::serve();
    }
}
