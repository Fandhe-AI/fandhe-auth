//! 変異 M8-1 のモデル〔モック〕: state の期限の比較で、渡した時刻の代わりに保存側の現在時刻を使う形（AUDB-16。ADB-8）。
//!
//! 判定と枠がこの形を落とせることの自己試験にとどまり、M8-1 の検知の根拠にしない。
//! 本命は参照実装に当てる `crates/adapter-pg/tests/expiry_boundary_pg.rs`。
//! 時計は読まず、保存側の時刻は固定の値で持つ。不合格の理由は件数だけ（SECR-23〜27）。

use super::block_on;
use super::frame::{Detection, Mutant, MutationSummary, Shape, run_mutant};
use fandhe_auth_core::db_contract::{
    Rejection, StoreError, WebauthnState, WebauthnStateId, WebauthnStateStore,
};
use fandhe_auth_db_tests::contract::expiry_boundary::{
    BoundaryPoint, ExpiryTarget, REPEATS, TimePlacement, judge_boundary, run_state_expiry,
};
use fandhe_auth_db_tests::runner::{Case, CaseFuture, run_cases};
use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::future::{Future, ready};
use std::sync::Mutex;

/// 基準時刻と保存側の時刻（同じ固定値。試験の値）。
const REF_NOW: i64 = 1_800_000_000_000;

type Rows = HashMap<Vec<u8>, (WebauthnState, bool)>;

/// 保存側の時刻を持つ模擬の保存。`m8_1` が真なら期限をその時刻で比べる。
struct ClockedStates {
    rows: Mutex<Rows>,
    store_now_ms: i64,
    m8_1: bool,
}

impl ClockedStates {
    fn new(m8_1: bool) -> Self {
        Self {
            rows: Mutex::default(),
            store_now_ms: REF_NOW,
            m8_1,
        }
    }
}

impl WebauthnStateStore for ClockedStates {
    fn issue_webauthn_state(
        &self,
        state: &WebauthnState,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut rows = self.rows.lock().expect("lock");
        let key = state.id().as_bytes().to_vec();
        let r = match rows.entry(key) {
            Entry::Occupied(_) => Err(StoreError::Rejected(Rejection::AlreadyRegistered)),
            Entry::Vacant(e) => {
                e.insert((state.clone(), false));
                Ok(())
            }
        };
        ready(r)
    }

    fn consume_webauthn_state(
        &self,
        id: &WebauthnStateId,
        now_ms: i64,
    ) -> impl Future<Output = Result<Option<WebauthnState>, StoreError>> + Send {
        let t = if self.m8_1 { self.store_now_ms } else { now_ms };
        let mut rows = self.rows.lock().expect("lock");
        let r = match rows.get_mut(id.as_bytes()) {
            None => Ok(None),
            Some((_, true)) => Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
            Some((s, used)) if t < s.expires_at_ms() => {
                *used = true;
                Ok(Some(s.clone()))
            }
            Some(_) => Err(StoreError::Rejected(Rejection::Expired)),
        };
        ready(r)
    }
}

/// 実行関数の future は `Send` を示せないため、即時に完了する模擬の中でその場で流し切る。
fn run_state(s: &ClockedStates) -> CaseFuture<'_> {
    let tally = block_on(run_state_expiry(s, REPEATS, REF_NOW));
    Box::pin(ready(judge_boundary(ExpiryTarget::State, &tally, REPEATS)))
}

fn table() -> Vec<Case<ClockedStates>> {
    vec![Case {
        id: ExpiryTarget::State.case_id(),
        run: run_state,
    }]
}

const M8_1: Mutant = Mutant {
    id: "M8-1",
    shape: Shape::UsesStoreClock,
    targets: &["ADB-8/state"],
};

fn control() -> ClockedStates {
    ClockedStates::new(false)
}

fn m8_1() -> ClockedStates {
    ClockedStates::new(true)
}

fn detect(factory: impl Fn() -> ClockedStates) -> Detection {
    block_on(run_mutant(
        ("control", control, &table()),
        (&M8_1, factory, &table()),
    ))
}

#[test]
fn placements_hold_for_the_reference_time() {
    for p in TimePlacement::ALL {
        p.check_against(REF_NOW).expect("placement");
    }
}

#[test]
fn m8_1_is_detected_on_state() {
    assert_eq!(
        detect(m8_1),
        Detection::Detected {
            failed: vec!["ADB-8/state"]
        }
    );
}

#[test]
fn control_passes_and_is_undetected_as_mutant() {
    let r = block_on(run_cases("control", control, &table()));
    assert_eq!((r.executed(), r.failed()), (1, 0));
    assert_eq!(detect(control), Detection::Undetected { failed: vec![] });
}

#[test]
fn m8_1_signature_is_wrong_acceptance_on_future_side() {
    let s = m8_1();
    let t = block_on(run_state_expiry(&s, REPEATS, REF_NOW));
    assert_eq!((t.failed(), t.not_expressible()), (0, 0));
    assert_eq!(t.sets(), TimePlacement::ALL.len() * REPEATS);
    for p in [BoundaryPoint::Exactly, BoundaryPoint::AfterOneMs] {
        assert_eq!(t.cell(TimePlacement::Future2100, p).valid, REPEATS);
    }
    for pl in [TimePlacement::Past1970, TimePlacement::NearPast] {
        assert_eq!(t.cell(pl, BoundaryPoint::BeforeOneMs).valid, 0);
    }
}

#[test]
fn summary_records_m8_1() {
    let mut summary = MutationSummary::default();
    summary.push(&M8_1, detect(m8_1));
    assert_eq!((summary.executed(), summary.undetected()), (1, 0));
}
