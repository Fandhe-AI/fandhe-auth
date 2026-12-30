//! 進行中の状態の保存先の契約テスト（TASK-729 8/10）。実装を差し替えて同じ検査を流せる形にする。
//! 根拠: PLG-3・PLG-4・AUDB-2・AUDB-15・AUDB-16・AUDB-6・SECR-23・DPOL-31。
//!
//! 検査関数は保存先を作るファクトリを受け、違反は種別だけを返す（state・鍵・中身を持たない）。
//! 変異は試験の中だけに置き、feature・環境変数では有効にしない（DPOL-31）。回数は PoC の値で要件の値ではない。
//! 限界: プロセス内の同時実行だけを見る。2 プロセスの形（AUDB-15）と〔実機〕の確認は含まない（ACPT-7）。
//! ケース ID（`AUDB-73/<名前>`）の表は `crates/adapter-pg/tests/flow_state_contract_pg.rs` にも同じものを置き、
//! 参照実装に流す（trait が crate 内のため。ID の一致は手で揃えており機械では縛っていない）。
//! 時計は読まないので、期限の置き方の向きの確認（`TimePlacement::check_against`）は core の側に無い（DPOL-1）。
//! 参照実装の側にもまだ足しておらず、両方とも流していない（TASK-793 の記録）。

use std::sync::{Barrier, Mutex};

use fandhe_auth_secret::SecretString;

use super::binding_tests::MapPort;
use super::flow_store::{
    ConsumeOutcome, FlowStateStore, FlowStoreError, PutOutcome, StateKey, StateKeyPort,
};
use super::flow_store_tests::{EXP, KeyMap, begin, one, run};
use super::flow_ttl_tests::expiry_at;
use super::memory_flow_store::MemoryFlowStateStore;
use super::plugin_check_tests::registry_of;
use super::state_tests::Seq;
use super::{
    BeginPorts, BeginRequest, BrowserBinding, ConnectionId, FlowId, FlowPurpose, FlowState,
    begin_external_login,
};

/// 同時に消費する件数と繰り返しの回数（PoC の値）。
const CONCURRENT: usize = 100;
const ROUNDS: usize = 20;

/// 契約の違反。種別だけを持つ（SECR-23）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Violation {
    MultipleWinners,
    NoWinner,
    UnexpectedOutcome,
    ReplayAccepted,
    ContentChanged,
    ExpiredBoundary,
    ExpiryMutatedState,
    ResurrectedByClockRewind,
    Overwritten,
    MissingNotReported,
    StoreFailed,
    KeysNotIndependent,
}

fn sample() -> FlowState {
    begin(&Seq::new(), "b-1").into_flow_state()
}

/// 契約のケース ID（`AUDB-73/<名前>`。参照実装の試験と同じ表。0 件を合格と読まない。AUDB-6）。
const CASES: [&str; 9] = [
    "AUDB-73/not-found",
    "AUDB-73/roundtrip",
    "AUDB-73/replay",
    "AUDB-73/boundary",
    "AUDB-73/time-placement",
    "AUDB-73/expired-leaves-pending",
    "AUDB-73/consumed-any-time",
    "AUDB-73/no-overwrite",
    "AUDB-73/keys-independent",
];

/// 期限の置き方（過去側・近傍・未来側）。値は `fandhe-auth-db-tests` の `TimePlacement::expires_at_ms` に揃える（core は依存できない）。
const PLACEMENTS: [i64; 3] = [1_000_000_000, 1_700_000_000_000, 4_102_444_800_000];

/// `sample()` と内容が異なる状態（上書きの検知用）。
fn other_sample() -> FlowState {
    expiring(EXP)
}

fn expiring(exp: i64) -> FlowState {
    let req = BeginRequest::new(
        ConnectionId::new("corp-idp").unwrap(),
        FlowPurpose::Login,
        BrowserBinding::new(SecretString::new("b-1".to_string())),
    );
    begin_external_login(
        &req,
        &one(),
        &registry_of(&["plugin-a"]),
        FlowId::new("flow-2").unwrap(),
        expiry_at(exp),
        BeginPorts {
            rng: &Seq::new(),

            binding: &MapPort::new(),

            digest: &super::pkce_tests::NullDigest,
            verifier_cipher: &super::pkce_tests::MapCipher::new(),
            nonce: &super::nonce_tests::MapNoncePort::new(),
        },
    )
    .unwrap()
    .into_flow_state()
}

fn key(keys: &KeyMap, name: &str) -> StateKey {
    keys.derive(&SecretString::new(name.to_string())).unwrap()
}

fn put<S: FlowStateStore>(s: &S, k: &StateKey) -> Result<PutOutcome, Violation> {
    run(s.put(k, sample())).map_err(|_: FlowStoreError| Violation::StoreFailed)
}

/// 初回の保存は `Stored` でなければならない。
fn put_new<S: FlowStateStore>(s: &S, k: &StateKey) -> Result<(), Violation> {
    match put(s, k)? {
        PutOutcome::Stored => Ok(()),
        _ => Err(Violation::UnexpectedOutcome),
    }
}

fn consume<S: FlowStateStore>(s: &S, k: &StateKey, now: i64) -> Result<ConsumeOutcome, Violation> {
    run(s.consume_once(k, now)).map_err(|_: FlowStoreError| Violation::StoreFailed)
}

fn same_content(a: &FlowState) -> bool {
    let b = sample();
    a.flow_id().as_str() == b.flow_id().as_str()
        && a.connection_id().as_str() == b.connection_id().as_str()
        && a.plugin_id().as_str() == b.plugin_id().as_str()
        && a.purpose() == FlowPurpose::Login
        && a.expires_at_ms() == b.expires_at_ms()
        && a.nonce_digest().map(|d| d.expose()) == b.nonce_digest().map(|d| d.expose())
        && a.nonce_digest().is_some()
}

/// 逐次の契約（PLG-3・PLG-4・AUDB-16）。
fn check_sequential<S: FlowStateStore>(make: &dyn Fn() -> S) -> Result<(), Violation> {
    check_sequential_ids(make, &mut Vec::new())
}

/// 通ったケースの ID を `ran` に積む逐次の契約。
fn check_sequential_ids<S: FlowStateStore>(
    make: &dyn Fn() -> S,
    ran: &mut Vec<&'static str>,
) -> Result<(), Violation> {
    let keys = KeyMap::default();
    let k = key(&keys, "k");

    // 保存・取り出し・再提示・未保存。
    let s = make();
    if !matches!(consume(&s, &k, 1)?, ConsumeOutcome::NotFound) {
        return Err(Violation::MissingNotReported);
    }
    ran.push("AUDB-73/not-found");
    put_new(&s, &k)?;
    match consume(&s, &k, EXP - 1)? {
        ConsumeOutcome::Consumed(got) if same_content(&got) => {}
        ConsumeOutcome::Consumed(_) => return Err(Violation::ContentChanged),
        _ => return Err(Violation::UnexpectedOutcome),
    }
    ran.push("AUDB-73/roundtrip");
    if !matches!(consume(&s, &k, EXP - 1)?, ConsumeOutcome::AlreadyConsumed) {
        return Err(Violation::ReplayAccepted);
    }
    ran.push("AUDB-73/replay");

    // 期限の境界。
    for (now, valid) in [(EXP - 1, true), (EXP, false), (EXP + 1, false)] {
        let s = make();
        put_new(&s, &k)?;
        match (consume(&s, &k, now)?, valid) {
            (ConsumeOutcome::Consumed(_), true) | (ConsumeOutcome::Expired, false) => {}
            _ => return Err(Violation::ExpiredBoundary),
        }
    }
    ran.push("AUDB-73/boundary");

    // 過去側・近傍・未来側の期限 × 境界の 3 点。結果は渡した時刻だけで決まる（AUDB-16）。
    for exp in PLACEMENTS {
        for (now, valid) in [(exp - 1, true), (exp, false), (exp + 1, false)] {
            let s = make();
            run(s.put(&k, expiring(exp))).map_err(|_: FlowStoreError| Violation::StoreFailed)?;
            match (consume(&s, &k, now)?, valid) {
                (ConsumeOutcome::Consumed(_), true) | (ConsumeOutcome::Expired, false) => {}
                _ => return Err(Violation::ExpiredBoundary),
            }
        }
    }
    ran.push("AUDB-73/time-placement");

    // 期限切れの試みは何も変えず、消費済みは時刻によらず消費済み。
    let s = make();
    put_new(&s, &k)?;
    if !matches!(consume(&s, &k, EXP + 5)?, ConsumeOutcome::Expired) {
        return Err(Violation::ExpiredBoundary);
    }
    if !matches!(consume(&s, &k, EXP - 1)?, ConsumeOutcome::Consumed(_)) {
        return Err(Violation::ExpiryMutatedState);
    }
    ran.push("AUDB-73/expired-leaves-pending");
    for now in [EXP + 5, i64::MAX - 1] {
        if !matches!(consume(&s, &k, now)?, ConsumeOutcome::AlreadyConsumed) {
            return Err(Violation::ReplayAccepted);
        }
    }
    for now in [0, i64::MIN] {
        if !matches!(consume(&s, &k, now)?, ConsumeOutcome::AlreadyConsumed) {
            return Err(Violation::ResurrectedByClockRewind);
        }
    }
    ran.push("AUDB-73/consumed-any-time");

    // put は未消費・消費済みのどちらも上書きしない。
    let s = make();
    put_new(&s, &k)?;
    let dup = run(s.put(&k, other_sample())).map_err(|_: FlowStoreError| Violation::StoreFailed)?;
    if dup != PutOutcome::AlreadyExists {
        return Err(Violation::Overwritten);
    }
    // 未消費の内容は、重複保存を拒んだ後も元のままでなければならない。
    match consume(&s, &k, 1)? {
        ConsumeOutcome::Consumed(got) if same_content(&got) => {}
        _ => return Err(Violation::Overwritten),
    }
    if put(&s, &k)? != PutOutcome::AlreadyExists {
        return Err(Violation::Overwritten);
    }
    if !matches!(consume(&s, &k, 1)?, ConsumeOutcome::AlreadyConsumed) {
        return Err(Violation::Overwritten);
    }
    ran.push("AUDB-73/no-overwrite");

    // 鍵ごとに独立: 片方の消費はもう片方に影響しない。
    let s = make();
    let k2 = key(&keys, "k2");
    put_new(&s, &k)?;
    put_new(&s, &k2)?;
    if !matches!(consume(&s, &k, 1)?, ConsumeOutcome::Consumed(_))
        || !matches!(consume(&s, &k2, 1)?, ConsumeOutcome::Consumed(_))
    {
        return Err(Violation::KeysNotIndependent);
    }
    if !matches!(consume(&s, &k, 1)?, ConsumeOutcome::AlreadyConsumed) {
        return Err(Violation::ReplayAccepted);
    }
    ran.push("AUDB-73/keys-independent");
    Ok(())
}

/// 同時の消費は成功がちょうど 1 件（PLG-3・AUDB-2。プロセス内の形）。
fn check_concurrent_once<S: FlowStateStore>(make: &dyn Fn() -> S) -> Result<(), Violation> {
    let keys = KeyMap::default();
    let k = key(&keys, "k");
    for _ in 0..ROUNDS {
        let s = make();
        put_new(&s, &k)?;
        let barrier = Barrier::new(CONCURRENT);
        let results: Vec<_> = std::thread::scope(|sc| {
            let hs: Vec<_> = (0..CONCURRENT)
                .map(|_| {
                    sc.spawn(|| {
                        barrier.wait();
                        run(s.consume_once(&k, 1))
                    })
                })
                .collect();
            hs.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let (mut won, mut lost) = (0, 0);
        for r in &results {
            match r {
                Ok(ConsumeOutcome::Consumed(_)) => won += 1,
                Ok(ConsumeOutcome::AlreadyConsumed) => lost += 1,
                _ => return Err(Violation::UnexpectedOutcome),
            }
        }
        match won {
            0 => return Err(Violation::NoWinner),
            1 => debug_assert_eq!(lost, CONCURRENT - 1),
            _ => return Err(Violation::MultipleWinners),
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum Mutation {
    /// 読んでから無条件に書く 2 操作の消費（PLG-3 の変異）。
    SplitConsume,
    NoConsumedMark,
    DeleteOnConsume,
    OverwritingPut,
    ExpiryInclusive,
}

enum Row {
    Pending(FlowState),
    Consumed,
}

/// 試験専用の壊れた保存先。`gate` があれば、全員が読み終えるまで誰も書かない（検知を決定的にする）。
struct Mutant {
    kind: Mutation,
    gate: Option<Barrier>,
    rows: Mutex<Vec<(StateKey, Row)>>,
}

impl Mutant {
    fn new(kind: Mutation) -> Self {
        Self {
            kind,
            gate: None,
            rows: Mutex::default(),
        }
    }

    fn gated_split() -> Self {
        Self {
            gate: Some(Barrier::new(CONCURRENT)),
            ..Self::new(Mutation::SplitConsume)
        }
    }
}

impl FlowStateStore for Mutant {
    async fn put(&self, key: &StateKey, state: FlowState) -> Result<PutOutcome, FlowStoreError> {
        let mut rows = self.rows.lock().unwrap();
        if let Some(row) = rows.iter_mut().find(|(k, _)| k.expose() == key.expose()) {
            if matches!(self.kind, Mutation::OverwritingPut) {
                row.1 = Row::Pending(state);
                return Ok(PutOutcome::Stored);
            }
            return Ok(PutOutcome::AlreadyExists);
        }
        rows.push((key.clone(), Row::Pending(state)));
        Ok(PutOutcome::Stored)
    }

    async fn consume_once(
        &self,
        key: &StateKey,
        now_ms: i64,
    ) -> Result<ConsumeOutcome, FlowStoreError> {
        let read = {
            let rows = self.rows.lock().unwrap();
            match rows.iter().find(|(k, _)| k.expose() == key.expose()) {
                None => return Ok(ConsumeOutcome::NotFound),
                Some((_, Row::Consumed)) => return Ok(ConsumeOutcome::AlreadyConsumed),
                Some((_, Row::Pending(s))) => {
                    let expired = if matches!(self.kind, Mutation::ExpiryInclusive) {
                        now_ms > s.expires_at_ms()
                    } else {
                        now_ms >= s.expires_at_ms()
                    };
                    if expired {
                        return Ok(ConsumeOutcome::Expired);
                    }
                    s.clone()
                }
            }
        };
        // 変異: 判定と印の間でロックを外す。
        if let Some(gate) = &self.gate {
            gate.wait();
        }
        let mut rows = self.rows.lock().unwrap();
        match self.kind {
            Mutation::NoConsumedMark => {}
            Mutation::DeleteOnConsume => rows.retain(|(k, _)| k.expose() != key.expose()),
            _ => {
                if let Some(row) = rows.iter_mut().find(|(k, _)| k.expose() == key.expose()) {
                    row.1 = Row::Consumed;
                }
            }
        }
        Ok(ConsumeOutcome::Consumed(read))
    }
}

#[test]
fn plg3_memory_store_passes_the_once_contract() {
    let make = MemoryFlowStateStore::default;
    let mut ran = Vec::new();
    assert_eq!(check_sequential_ids(&make, &mut ran), Ok(()));
    assert_eq!(check_concurrent_once(&make), Ok(()));
    // 表のケースを全部流した（0 件を合格にしない。AUDB-6）。
    assert_eq!(ran, CASES);
}

#[test]
fn plg3_split_consume_is_found_only_by_the_concurrent_check() {
    // 関門なしの 2 操作は逐次では見つからない。
    assert_eq!(
        check_sequential(&|| Mutant::new(Mutation::SplitConsume)),
        Ok(())
    );
    // 関門ありだと全員が未消費を読んでから書くので、必ず複数の成功が出る（AUDB-2）。
    assert_eq!(
        check_concurrent_once(&Mutant::gated_split),
        Err(Violation::MultipleWinners)
    );
}

#[test]
fn plg3_plg4_other_mutants_are_found_by_the_sequential_check() {
    // 変異の件数は 4 件から減らさない（AUDB-6）。
    let cases = [
        (Mutation::NoConsumedMark, Violation::ReplayAccepted),
        (Mutation::DeleteOnConsume, Violation::ReplayAccepted),
        (Mutation::OverwritingPut, Violation::Overwritten),
        (Mutation::ExpiryInclusive, Violation::ExpiredBoundary),
    ];
    for (kind, want) in cases {
        assert_eq!(check_sequential(&|| Mutant::new(kind)), Err(want));
    }
}
