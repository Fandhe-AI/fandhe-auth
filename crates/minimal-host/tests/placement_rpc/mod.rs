//! 配備の形（同居・分離）の比較の共通部（TASK-719 2/6・`LIB-17`。案 B・仮称・試験専用）。
//!
//! 同居は `MemoryStore` を直接呼び、分離は子プロセスの `MemoryStore` を stdin・stdout の行で呼ぶ。
//! 操作の記録に値・ID・ハッシュを入れない（`SECR-23`）。結果は〔仮想〕〔モック〕（`ACPT-7`）。

pub mod child;
pub mod codec;
pub mod flow_cases;
pub mod local;
pub mod remote;

use std::future::Future;
use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use fandhe_auth_db_tests::runner::{Case, run_cases};

/// 要求と応答の行の印（試験の枠の出力と分ける）。
pub const MARK: &str = "placement-rpc ";
/// 子の入口の試験の名前。
pub const CHILD_TEST: &str = "placement_child_entry";

/// ランタイムを持たない実行。`Pending` は待ち直す。
pub fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
        std::thread::yield_now();
    }
}

/// ケース 1 件の操作の記録と、比較不能の件数。
#[derive(Default)]
pub struct CaseLog {
    trace: Mutex<Vec<String>>,
    incomparable: AtomicUsize,
}

impl CaseLog {
    pub fn push(&self, op: &str, result: &str) {
        self.trace
            .lock()
            .expect("trace")
            .push(format!("{op}={result}"));
    }

    pub fn mark_incomparable(&self) {
        self.incomparable.fetch_add(1, Ordering::SeqCst);
    }
}

/// ケース 1 件の結果。
struct CaseRun {
    id: &'static str,
    failed: bool,
    trace: Vec<String>,
    incomparable: usize,
}

/// 表 1 つを 1 つの形で流す。factory はケースごとに 1 回、表の順に呼ばれる。
fn run_form<S>(
    form: &'static str,
    make: impl Fn(Arc<CaseLog>) -> S,
    table: &[Case<S>],
) -> Vec<CaseRun> {
    let logs = Mutex::new(Vec::new());
    let report = block_on(run_cases(
        form,
        || {
            let log = Arc::new(CaseLog::default());
            logs.lock().expect("logs").push(Arc::clone(&log));
            make(log)
        },
        table,
    ));
    let logs = logs.into_inner().expect("logs");
    report
        .outcomes()
        .iter()
        .zip(logs)
        .map(|(o, log)| CaseRun {
            id: o.id(),
            failed: o.failure().is_some(),
            trace: log.trace.lock().expect("trace").clone(),
            incomparable: log.incomparable.load(Ordering::SeqCst),
        })
        .collect()
}

/// 表 1 つの比較の集計。
pub struct Row {
    pub table: &'static str,
    pub cases: usize,
    pub local: usize,
    pub remote: usize,
    pub local_failed: usize,
    pub remote_failed: usize,
    pub diff: usize,
    pub incomparable: usize,
    /// 同居の側の操作の記録の件数（0 件の表は比べた操作が無い）。
    pub ops: usize,
}

impl Row {
    pub fn print(&self) {
        println!(
            "table={} local={} remote={} local_failed={} remote_failed={} diff={} incomparable={} ops={}",
            self.table,
            self.local,
            self.remote,
            self.local_failed,
            self.remote_failed,
            self.diff,
            self.incomparable,
            self.ops
        );
    }
}

/// 同じ表を 2 つの形で流し、（表の中の順・ケース ID）で突き合わせる。片方だけのケースも差に数える。
///
/// 比較不能のケースは合否にも差にも数えない。
pub fn compare<L, R>(
    table: &'static str,
    local_table: &[Case<L>],
    local: impl Fn(Arc<CaseLog>) -> L,
    remote_table: &[Case<R>],
    remote: impl Fn(Arc<CaseLog>) -> R,
) -> Row {
    let a = run_form("local", local, local_table);
    let b = run_form("remote", remote, remote_table);
    let mut row = Row {
        table,
        cases: local_table.len(),
        local: a.len(),
        remote: b.len(),
        local_failed: 0,
        remote_failed: 0,
        diff: a.len().abs_diff(b.len()),
        incomparable: 0,
        ops: a.iter().map(|c| c.trace.len()).sum(),
    };
    row.local_failed = a.iter().filter(|c| c.incomparable == 0 && c.failed).count();
    row.remote_failed = b.iter().filter(|c| c.incomparable == 0 && c.failed).count();
    for (i, (x, y)) in a.iter().zip(&b).enumerate() {
        if x.incomparable > 0 || y.incomparable > 0 {
            row.incomparable += 1;
        } else if (x.id, x.failed, &x.trace) != (y.id, y.failed, &y.trace) {
            row.diff += 1;
            println!("difference table={table} index={i} case={}", x.id);
        }
    }
    row
}
