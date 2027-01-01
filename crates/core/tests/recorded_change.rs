//! `Recorded` が状態と記録を同じ単位で書く形の試験（`HOST-11`。`TASK-724` 2/10）。
//!
//! `HOST-12` の前半（記録を書けないとき操作ごと失敗し、状態も記録も 0 件）も同じ形で確かめる。
//! 〔モック〕の範囲。後半（失敗した試行の監査が残ること）は `AuthEvent` の値が crate の外から作れないため扱わない（#5282・`TASK-601`）。試験だけの契約とメモリの実装で形を確かめる。契約テストの本体（#5282・各 TASK）の代わりではない。
//! 失敗した試行の監査が巻き戻しの後も残ること（`AUDB-26`）は `AuthEvent` の値が外から作れず、ここでは扱わない（`TASK-601`）。

use fandhe_auth_core::db_contract::{ChangeKind, ChangeRecord, Recorded};
use std::fs;
use std::future::Future;
use std::pin::pin;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fail {
    None,
    AfterState,
    AfterRecord,
    /// 記録の書き込みだけが失敗する。
    RecordWrite,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Impl {
    Correct,
    /// 状態を先に確定してから記録する。
    StateFirst,
    /// 記録を先に確定してから状態を変える。
    RecordFirst,
    /// 記録を捨てて成功を返す。
    DropRecords,
    /// 2 件目以降の記録を落とす。
    DropRest,
    /// 記録の失敗を握りつぶし、状態を確定して成功を返す。
    SwallowRecordFailure,
}

#[derive(Default)]
struct Store {
    states: Vec<u32>,
    records: Vec<ChangeKind>,
}

struct Mem {
    imp: Impl,
    inner: Mutex<Store>,
}

#[derive(Debug, PartialEq, Eq)]
struct Failed;

trait ChangeOp: Send + Sync {
    fn apply(
        &self,
        r: Recorded<u32>,
        fail: Fail,
    ) -> impl Future<Output = Result<(), Failed>> + Send;
}

impl ChangeOp for Mem {
    async fn apply(&self, r: Recorded<u32>, fail: Fail) -> Result<(), Failed> {
        let (state, recs) = r.into_parts();
        let kinds: Vec<ChangeKind> = recs.iter().map(ChangeRecord::kind).collect();
        let mut g = self.inner.lock().unwrap();
        match self.imp {
            Impl::StateFirst => {
                g.states.push(state);
                if fail != Fail::None {
                    return Err(Failed);
                }
                g.records.extend(kinds);
                Ok(())
            }
            Impl::RecordFirst => {
                g.records.extend(kinds);
                if fail != Fail::None {
                    return Err(Failed);
                }
                g.states.push(state);
                Ok(())
            }
            imp => {
                // 作業用の写しに書き、最後に 1 回で差し替える。
                let mut w_states = g.states.clone();
                let mut w_records = g.records.clone();
                w_states.push(state);
                if fail == Fail::AfterState {
                    return Err(Failed);
                }
                match imp {
                    Impl::DropRecords => {}
                    Impl::DropRest => w_records.extend(kinds.into_iter().take(1)),
                    _ => w_records.extend(kinds),
                }
                if fail == Fail::AfterRecord || fail == Fail::RecordWrite {
                    if imp == Impl::SwallowRecordFailure && fail == Fail::RecordWrite {
                        g.states = w_states;
                        return Ok(());
                    }
                    return Err(Failed);
                }
                g.states = w_states;
                g.records = w_records;
                Ok(())
            }
        }
    }
}

fn block_on<F: Future>(f: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    let mut f = pin!(f);
    match f.as_mut().poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("future が完了しない"),
    }
}

/// 状態だけ・記録だけ・件数の欠けを数える。正しい実装では 0 件。
fn violations(imp: Impl) -> usize {
    let kinds = [
        ChangeKind::Issuance,
        ChangeKind::Revocation,
        ChangeKind::Link,
        ChangeKind::Unlink,
        ChangeKind::PrincipalCreation,
        ChangeKind::FirstPasskeyGrantIssuance,
        ChangeKind::FirstPasskeyGrantConsumption,
        ChangeKind::Reauthentication,
        ChangeKind::AdministratorInvitationIssuance,
        ChangeKind::AdministratorReinvitationIssuance,
        ChangeKind::Suspension,
        ChangeKind::Resumption,
        ChangeKind::Deletion,
    ];
    let mut bad = 0;
    for fail in [
        Fail::None,
        Fail::AfterState,
        Fail::AfterRecord,
        Fail::RecordWrite,
    ] {
        for n in 1..=3usize {
            for k in kinds {
                {
                    let m = Mem {
                        imp,
                        inner: Mutex::default(),
                    };
                    let mut r = Recorded::new(1u32, k);
                    r = (1..n).fold(r, |r, i| r.with_kind(kinds[i]));
                    let want: Vec<ChangeKind> = r.records().map(ChangeRecord::kind).collect();
                    let res = block_on(m.apply(r, fail));
                    let g = m.inner.lock().unwrap();
                    if fail == Fail::None {
                        if res.is_err() || g.states.len() != 1 || g.records != want {
                            bad += 1;
                        }
                    } else if res.is_ok() || !g.states.is_empty() || !g.records.is_empty() {
                        bad += 1;
                    }
                }
            }
        }
    }
    bad
}

#[test]
fn correct_impl_never_leaves_state_or_record_alone() {
    assert_eq!(violations(Impl::Correct), 0);
}

#[test]
fn checker_rejects_broken_impls() {
    for imp in [
        Impl::StateFirst,
        Impl::RecordFirst,
        Impl::DropRecords,
        Impl::DropRest,
        Impl::SwallowRecordFailure,
    ] {
        assert!(violations(imp) > 0, "{imp:?} を不合格にできない");
    }
}

/// コメント行を除いた本文に、契約の外の記録の語が出ない。
fn leaks(code: &str) -> bool {
    code.lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .any(|l| {
            ["AuthEventSink", "AuthEvent", "auth_event_sink"]
                .iter()
                .any(|w| l.contains(w))
        })
}

#[test]
fn leak_scan_detects_synthetic_violation() {
    assert!(leaks("use crate::auth_event_sink::AuthEventSink;"));
    assert!(!leaks("// AuthEventSink\nfn ok() {}"));
}

#[test]
fn contract_sources_do_not_reference_event_sink() {
    let mut files = vec!["src/db_contract.rs".to_string()];
    for e in fs::read_dir("src/db_contract").expect("src/db_contract を読めない") {
        let p = e.unwrap().file_name().to_string_lossy().into_owned();
        if p.ends_with(".rs") {
            files.push(format!("src/db_contract/{p}"));
        }
    }
    assert!(files.len() >= 15);
    for f in files {
        let s = fs::read_to_string(&f).unwrap_or_else(|_| panic!("{f} を読めない"));
        assert!(!leaks(&s), "{f}: 契約の外の記録の語が本文にある");
    }
}

#[test]
fn one_store_keeps_states_records_and_successes_equal() {
    let m = Mem {
        imp: Impl::Correct,
        inner: Mutex::default(),
    };
    let mut ok = 0usize;
    for i in 0..100u32 {
        let fail = match i % 3 {
            0 => Fail::None,
            1 => Fail::AfterState,
            _ => Fail::AfterRecord,
        };
        let r = Recorded::new(i, ChangeKind::Link);
        if block_on(m.apply(r, fail)).is_ok() {
            ok += 1;
        }
    }
    let g = m.inner.lock().unwrap();
    assert_eq!(g.states.len(), ok);
    assert_eq!(g.records.len(), ok);
}
