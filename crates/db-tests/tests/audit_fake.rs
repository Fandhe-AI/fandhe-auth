//! AUDB-50 の追記のケースを、試験専用の偽の実装で確かめる（TASK-611 3/4）。
//! 偽の実装はメモリ実装（TASK-716）でも DB の実装でもない。

use fandhe_auth_core::db_contract::{
    AuditAuthnEventId, AuditAuthnEventPair, AuditConfirmation, AuditConfirmationId,
    AuditConfirmationMethod, AuditIssuance, AuditKind, AuditSectorAuthnEventId, AuditSource,
    AuditStore, NewAuditEntry, StoreError,
};
use fandhe_auth_db_tests::contract::audit::{
    AuditReadBack, ReadBackAuditEntry, append_cases, sector_kinds_cases,
};
use fandhe_auth_db_tests::runner::{Report, run_cases};
use std::future::Future;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

fn block_on<F: Future>(fut: F) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    // 偽の実装は即座に Ready を返す。Pending が続くなら無限に回さず失敗させる。
    for _ in 0..1000 {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
    }
    panic!("future still pending after 1000 polls");
}

#[derive(Clone, Copy)]
enum Mode {
    Correct,
    /// 接続元の client を落とす。
    DropsClient,
    /// 対象を落とす。
    DropsTarget,
    /// 発行の 3 項目を落とす。
    DropsIssuance,
    /// 内部の値と sector ごとの値を入れ替えて保存する。
    SwapsAuthEvent,
    /// 確認の 3 項目を落とす。
    DropsConfirmation,
    /// 確認の明示を反転する。
    FlipsConfirmed,
    /// 確認の方法を取り違える。
    SwapsMethod,
    /// 確認の ID を切り詰める。
    TruncatesConfirmId,
    /// 欠けた詳細を固定のコードで埋める。
    FillsDetail,
    /// actor の無い追記を拒む。
    RejectsWithoutActor,
    /// 全ての追記が Retryable。
    Retryable,
    /// 読み返しが失敗する。
    ReadBackFails,
    /// 1 件だけ保存しない。
    LosesOne,
    /// 保存済みと同じ sector ごとの値の追記を拒む（sector の値に一意の制約を掛けた形）。
    RejectsRepeatedSector,
}

struct Fake(Mode, Mutex<Vec<ReadBackAuditEntry>>);

fn swapped(i: &AuditIssuance) -> AuditIssuance {
    let p = i.auth_event();
    AuditIssuance::new(
        i.client().clone(),
        i.sid().clone(),
        AuditAuthnEventPair::new(
            AuditAuthnEventId::new(p.sector().as_bytes().to_vec()).expect("id"),
            AuditSectorAuthnEventId::new(p.internal().as_bytes().to_vec()).expect("id"),
        ),
    )
}

fn mutated_confirmation(mode: Mode, c: &AuditConfirmation) -> AuditConfirmation {
    let method = if matches!(mode, Mode::SwapsMethod) {
        match c.method() {
            AuditConfirmationMethod::InPerson => AuditConfirmationMethod::Phone,
            _ => AuditConfirmationMethod::InPerson,
        }
    } else {
        c.method()
    };
    let id = if matches!(mode, Mode::TruncatesConfirmId) {
        let t = &c.id().as_str()[..c.id().as_str().len() - 1];
        AuditConfirmationId::new(t).expect("id")
    } else {
        c.id().clone()
    };
    let confirmed = c.confirmed() != matches!(mode, Mode::FlipsConfirmed);
    AuditConfirmation::new(confirmed, method, id)
}

/// 変異の形に応じて欄を落とす・埋めて保存する。
fn stored(mode: Mode, e: &NewAuditEntry) -> ReadBackAuditEntry {
    let mut r = ReadBackAuditEntry::new(e.kind().as_str(), e.at_ms());
    if let Some(a) = e.actor() {
        r = r.with_actor(a.clone());
    }
    if let Some(t) = e.target()
        && !matches!(mode, Mode::DropsTarget)
    {
        r = r.with_target(t.clone());
    }
    if let Some(i) = e.issuance()
        && !matches!(mode, Mode::DropsIssuance)
    {
        let kept = if matches!(mode, Mode::SwapsAuthEvent) {
            swapped(i)
        } else {
            i.clone()
        };
        r = r.with_issuance(kept);
    }
    if let Some(c) = e.confirmation()
        && !matches!(mode, Mode::DropsConfirmation)
    {
        r = r.with_confirmation(mutated_confirmation(mode, c));
    }
    match (e.detail(), mode) {
        (Some(d), _) => r = r.with_detail(d.as_str()),
        (None, Mode::FillsDetail) => r = r.with_detail("filled"),
        _ => {}
    }
    if let Some(s) = e.source() {
        let client = if matches!(mode, Mode::DropsClient) {
            None
        } else {
            s.client()
        };
        r = r.with_source(AuditSource::new(s.peer(), client));
    }
    r
}

fn repeats_sector(saved: &[ReadBackAuditEntry], e: &NewAuditEntry) -> bool {
    let Some(want) = e.issuance().map(|i| i.auth_event().sector().as_bytes()) else {
        return false;
    };
    saved.iter().any(|s| {
        s.issuance()
            .is_some_and(|i| i.auth_event().sector().as_bytes() == want)
    })
}

impl AuditStore for Fake {
    fn append_audit_entry(
        &self,
        entry: &NewAuditEntry,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut m = self.1.lock().expect("lock");
        let res = match self.0 {
            Mode::Retryable => Err(StoreError::Retryable),
            Mode::RejectsWithoutActor if entry.actor().is_none() => Err(StoreError::Unknown),
            Mode::LosesOne if m.len() == 2 => Ok(()),
            Mode::RejectsRepeatedSector if repeats_sector(&m, entry) => Err(StoreError::Unknown),
            mode => {
                m.push(stored(mode, entry));
                Ok(())
            }
        };
        std::future::ready(res)
    }
}

impl AuditReadBack for Fake {
    fn read_back_audit_entries(
        &self,
        kind: AuditKind,
    ) -> impl Future<Output = Result<Vec<ReadBackAuditEntry>, StoreError>> + Send {
        let res = if matches!(self.0, Mode::ReadBackFails) {
            Err(StoreError::Unknown)
        } else {
            let m = self.1.lock().expect("lock");
            Ok(m.iter()
                .filter(|e| e.kind() == kind.as_str())
                .cloned()
                .collect())
        };
        std::future::ready(res)
    }
}

fn run(mode: Mode) -> Report {
    block_on(run_cases(
        "fake",
        || Fake(mode, Mutex::new(Vec::new())),
        &append_cases(),
    ))
}

fn run_sector(mode: Mode) -> Report {
    block_on(run_cases(
        "fake",
        || Fake(mode, Mutex::new(Vec::new())),
        &sector_kinds_cases(),
    ))
}

fn failed(r: &Report) -> Vec<bool> {
    r.outcomes.iter().map(|o| o.failure.is_some()).collect()
}

#[test]
fn correct_fake_passes_both_cases() {
    let r = run(Mode::Correct);
    assert_eq!((r.executed(), r.failed()), (2, 0));
}

#[test]
fn mutants_fail_the_case_they_hit() {
    assert_eq!(failed(&run(Mode::DropsClient)), [true, true]);
    assert_eq!(failed(&run(Mode::DropsTarget)), [true, true]);
    assert_eq!(failed(&run(Mode::DropsIssuance)), [true, true]);
    assert_eq!(failed(&run(Mode::SwapsAuthEvent)), [true, true]);
    assert_eq!(failed(&run(Mode::DropsConfirmation)), [true, true]);
    assert_eq!(failed(&run(Mode::FlipsConfirmed)), [true, true]);
    assert_eq!(failed(&run(Mode::SwapsMethod)), [true, true]);
    assert_eq!(failed(&run(Mode::TruncatesConfirmId)), [true, true]);
    assert_eq!(failed(&run(Mode::FillsDetail)), [false, true]);
    assert_eq!(failed(&run(Mode::RejectsWithoutActor)), [false, true]);
    assert_eq!(failed(&run(Mode::Retryable)), [true, true]);
    assert_eq!(failed(&run(Mode::ReadBackFails)), [true, true]);
    assert_eq!(failed(&run(Mode::LosesOne)), [true, true]);
    // 値が全部違う既存のケースは、sector ごとの値の重複を拒む形を見逃す（AAUD-4/sector-kinds が見つける）。
    assert_eq!(failed(&run(Mode::RejectsRepeatedSector)), [false, false]);
}

#[test]
fn sector_kinds_correct_fake_passes() {
    let r = run_sector(Mode::Correct);
    assert_eq!((r.executed(), r.failed()), (1, 0));
}

#[test]
fn sector_kinds_mutants_fail() {
    for mode in [
        Mode::RejectsRepeatedSector,
        Mode::SwapsAuthEvent,
        Mode::DropsIssuance,
        Mode::LosesOne,
        Mode::Retryable,
        Mode::ReadBackFails,
    ] {
        assert_eq!(failed(&run_sector(mode)), [true]);
    }
}

#[test]
fn sector_kinds_failure_reasons_carry_no_values() {
    let r = run_sector(Mode::SwapsAuthEvent);
    for o in &r.outcomes {
        let msg = o.failure.as_deref().expect("failed");
        assert!(!msg.contains("[65,") && !msg.contains("0x41"), "{msg}");
    }
}

#[test]
fn failure_reasons_carry_no_values() {
    let r = run(Mode::DropsClient);
    for o in &r.outcomes {
        let msg = o.failure.as_deref().expect("failed");
        assert!(
            !msg.contains("192.0.2") && !msg.contains("2001:db8"),
            "{msg}"
        );
        assert!(!msg.contains("[1, 2, 3]"), "{msg}");
    }
}
