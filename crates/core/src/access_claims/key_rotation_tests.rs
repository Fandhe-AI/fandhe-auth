//! 鍵の入れ替えと喪失で、保存済みの `sub`・`sid` が変わらないことの試験（TASK-509 6/8。`SECR-9`・`AUDB-72`・`CLM-41`・`CLM-11`）。
//!
//! 〔モック〕で、合格しても満たしたことにはならない（ACPT-7）。値と鍵は assert に出さず、件数と真偽だけを比べる（SECR-23）。
//! 値の一致だけでは「毎回導く」誤りを見逃すので、導出の口の呼び出し回数も数える。
//! 流れと保存先は試験用の仮のもの。範囲外: 発行・通知への結線（TASK-708）、規模・並列・鍵の混在（TASK-709）。
//! 条件と結果は `docs/records/task-509-key-rotation.md`。

use std::collections::{HashMap, HashSet};
use std::future::{Future, ready};
use std::pin::pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

use ring::hmac;
use ring::rand::SystemRandom;

use super::sid::{SidLineageId, SidMacPort, SidMacPortFailed, derive_sid};
use super::sub::{SubMacPort, SubMacPortFailed, SubjectSector, derive_sub};
use crate::db_contract::{
    AgentRegistrationId, ObtainOutcome, ObtainedSid, ObtainedSub, PairwiseIdStore, PairwiseSector,
    PairwiseSectorKind, PairwiseSid, PairwiseSidKey, PairwiseSub, PairwiseSubKey, PrincipalId,
    SessionLineageId, SidClientId, SidLineage, SidLineageKind, StoreError,
};

/// 組の種類ごとの件数（4 種なので `sub`・`sid` はそれぞれ 2 倍）。試験の選択で、要件の値ではない。
const PER_KIND: usize = 10;
/// 1 回の組の並びに含まれる `sub`（`sid`）の組の数。
const EACH: usize = PER_KIND * 2;

/// `sub` と `sid` の導出が 1 本の鍵を共用する試験用の口。失敗した呼び出しも数える。
struct SharedKeyPort {
    key: Mutex<Option<hmac::Key>>,
    sub_calls: AtomicUsize,
    sid_calls: AtomicUsize,
}

impl SharedKeyPort {
    fn new(key: hmac::Key) -> Self {
        Self {
            key: Mutex::new(Some(key)),
            sub_calls: AtomicUsize::new(0),
            sid_calls: AtomicUsize::new(0),
        }
    }

    /// 鍵を差し替え（`None` は喪失）、呼び出し回数を 0 に戻す。
    fn replace(&self, key: Option<hmac::Key>) {
        *self.key.lock().expect("key lock") = key;
        self.sub_calls.store(0, Ordering::Relaxed);
        self.sid_calls.store(0, Ordering::Relaxed);
    }

    /// （`sub`, `sid`）の呼び出し回数。
    fn calls(&self) -> (usize, usize) {
        (
            self.sub_calls.load(Ordering::Relaxed),
            self.sid_calls.load(Ordering::Relaxed),
        )
    }

    fn sign(&self, input: &[u8]) -> Option<[u8; 32]> {
        let key = self.key.lock().expect("key lock");
        hmac::sign(key.as_ref()?, input).as_ref().try_into().ok()
    }
}

impl SubMacPort for SharedKeyPort {
    fn mac_sha256(&self, input: &[u8]) -> Result<[u8; 32], SubMacPortFailed> {
        self.sub_calls.fetch_add(1, Ordering::Relaxed);
        self.sign(input).ok_or(SubMacPortFailed)
    }
}

impl SidMacPort for SharedKeyPort {
    fn mac_sha256(&self, input: &[u8]) -> Result<[u8; 32], SidMacPortFailed> {
        self.sid_calls.fetch_add(1, Ordering::Relaxed);
        self.sign(input).ok_or(SidMacPortFailed)
    }
}

/// 保存の行の鍵。（区分, 本人か系譜, sector かクライアント）。
type Slot = (u8, Vec<u8>, Vec<u8>);

/// 先に保存した値が勝つ試験専用の保存先。本番の実装ではない。
#[derive(Default)]
struct FirstWinsStore {
    rows: Mutex<HashMap<Slot, String>>,
    /// 読み取りだけを行なしにする（読んだ後に先を越される競合の代わり）。
    hide_reads: AtomicBool,
}

impl FirstWinsStore {
    fn snapshot(&self) -> HashMap<Slot, String> {
        self.rows.lock().expect("rows lock").clone()
    }

    /// 無ければ保存する。戻り値は（保存済みだったか, 保存されている値）。
    fn put_if_absent(&self, slot: Slot, candidate: &str) -> (bool, String) {
        let mut rows = self.rows.lock().expect("rows lock");
        match rows.get(&slot) {
            Some(v) => (true, v.clone()),
            None => {
                rows.insert(slot, candidate.to_owned());
                (false, candidate.to_owned())
            }
        }
    }

    fn get(&self, slot: &Slot) -> Option<String> {
        if self.hide_reads.load(Ordering::Relaxed) {
            return None;
        }
        self.rows.lock().expect("rows lock").get(slot).cloned()
    }
}

fn outcome(already: bool) -> ObtainOutcome {
    if already {
        ObtainOutcome::AlreadyStored
    } else {
        ObtainOutcome::Inserted
    }
}

impl PairwiseIdStore for FirstWinsStore {
    fn obtain_pairwise_sub(
        &self,
        key: &PairwiseSubKey,
        candidate: &PairwiseSub,
        _at_ms: i64,
    ) -> impl Future<Output = Result<ObtainedSub, StoreError>> + Send {
        let tag = match key.sector().kind() {
            PairwiseSectorKind::Registered => 1,
            PairwiseSectorKind::ClientIdDeemed => 2,
        };
        let slot = (
            tag,
            key.principal().as_bytes().to_vec(),
            key.sector().as_str().as_bytes().to_vec(),
        );
        let (already, value) = self.put_if_absent(slot, candidate.as_str());
        ready(
            PairwiseSub::new(value)
                .map(|v| ObtainedSub::new(v, outcome(already)))
                .ok_or(StoreError::Unknown),
        )
    }

    fn find_pairwise_sub(
        &self,
        key: &PairwiseSubKey,
    ) -> impl Future<Output = Result<Option<PairwiseSub>, StoreError>> + Send {
        let tag = match key.sector().kind() {
            PairwiseSectorKind::Registered => 1,
            PairwiseSectorKind::ClientIdDeemed => 2,
        };
        let slot = (
            tag,
            key.principal().as_bytes().to_vec(),
            key.sector().as_str().as_bytes().to_vec(),
        );
        ready(
            self.get(&slot)
                .map(|v| PairwiseSub::new(v).ok_or(StoreError::Unknown))
                .transpose(),
        )
    }

    fn obtain_pairwise_sid(
        &self,
        key: &PairwiseSidKey,
        candidate: &PairwiseSid,
        _at_ms: i64,
    ) -> impl Future<Output = Result<ObtainedSid, StoreError>> + Send {
        let tag = match key.lineage().kind() {
            SidLineageKind::Session => 3,
            SidLineageKind::AgentRegistration => 4,
        };
        let slot = (
            tag,
            key.lineage().as_bytes().to_vec(),
            key.client().as_str().as_bytes().to_vec(),
        );
        let (already, value) = self.put_if_absent(slot, candidate.as_str());
        ready(
            PairwiseSid::new(value)
                .map(|v| ObtainedSid::new(v, outcome(already)))
                .ok_or(StoreError::Unknown),
        )
    }

    fn find_pairwise_sid(
        &self,
        key: &PairwiseSidKey,
    ) -> impl Future<Output = Result<Option<PairwiseSid>, StoreError>> + Send {
        let tag = match key.lineage().kind() {
            SidLineageKind::Session => 3,
            SidLineageKind::AgentRegistration => 4,
        };
        let slot = (
            tag,
            key.lineage().as_bytes().to_vec(),
            key.client().as_str().as_bytes().to_vec(),
        );
        ready(
            self.get(&slot)
                .map(|v| PairwiseSid::new(v).ok_or(StoreError::Unknown))
                .transpose(),
        )
    }
}

/// 待ちの無い future だけを回す。
fn block_on<T>(future: impl Future<Output = T>) -> T {
    let mut cx = Context::from_waker(Waker::noop());
    match pin!(future).as_mut().poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("pending"),
    }
}

#[derive(Clone, Copy)]
enum Kind {
    RegisteredSub,
    DeemedSub,
    SessionSid,
    AgentSid,
}

/// 生の試験データの 1 組。本人・系譜は 2 組ずつ、sector・クライアントは 2 種類を共有し、
/// 片方だけが同じ組を作る（組としては `n` ごとに一意）。
#[derive(Clone, Copy)]
struct Pair {
    kind: Kind,
    n: usize,
}

impl Pair {
    fn principal(self) -> PrincipalId {
        PrincipalId::new(format!("principal-{}", self.n / 2).into_bytes()).expect("principal")
    }

    fn sector(self) -> String {
        format!("sector-{}", self.n % 2)
    }

    fn client(self) -> String {
        format!("client-{}", self.n % 2)
    }

    /// 系譜の区分ごとに別のバイト列（`derive_sid` の入力は区分を含まない）。
    fn lineage(self) -> Vec<u8> {
        let head = match self.kind {
            Kind::AgentSid => "agent",
            _ => "session",
        };
        format!("{head}-lineage-{}", self.n / 2).into_bytes()
    }
}

/// 4 種を `PER_KIND` 件ずつ。`from` を変えると別の組になる。
fn pairs(from: usize) -> Vec<Pair> {
    let kinds = [
        Kind::RegisteredSub,
        Kind::DeemedSub,
        Kind::SessionSid,
        Kind::AgentSid,
    ];
    (from..from + PER_KIND)
        .flat_map(|n| kinds.map(|kind| Pair { kind, n }))
        .collect()
}

/// その組を口の今の鍵で導く。口が失敗したら `None`。
fn derive(pair: Pair, port: &SharedKeyPort) -> Option<String> {
    let sector = match pair.kind {
        Kind::RegisteredSub => pair.sector(),
        _ => pair.client(),
    };
    let view = match pair.kind {
        Kind::RegisteredSub => SubjectSector::Registered(&sector),
        Kind::DeemedSub => SubjectSector::ClientIdDeemed(&sector),
        Kind::SessionSid | Kind::AgentSid => {
            let lineage = SidLineageId::new(pair.lineage()).expect("lineage");
            return derive_sid(&lineage, &pair.client(), port)
                .ok()
                .map(|d| d.as_str().to_owned());
        }
    };
    derive_sub(&pair.principal(), &view, port)
        .ok()
        .map(|d| d.as_str().to_owned())
}

/// 保存先を呼ぶ。`offer` が無ければ読み取り、あれば候補を渡した取得。
/// 戻り値は（保存済みだったか, 保存されている値）。読み取りで行が無ければ `None`。
fn access(pair: Pair, offer: Option<&str>, store: &FirstWinsStore) -> Option<(bool, String)> {
    match pair.kind {
        Kind::RegisteredSub | Kind::DeemedSub => {
            let sector = match pair.kind {
                Kind::RegisteredSub => PairwiseSector::from_registered_sector(pair.sector()),
                _ => PairwiseSector::client_id_deemed(pair.client()),
            };
            let key = PairwiseSubKey::new(pair.principal(), sector.expect("sector"));
            let Some(c) = offer else {
                return block_on(store.find_pairwise_sub(&key))
                    .expect("find")
                    .map(|v| (true, v.as_str().to_owned()));
            };
            let candidate = PairwiseSub::new(c.to_owned()).expect("candidate");
            let got = block_on(store.obtain_pairwise_sub(&key, &candidate, 0)).expect("obtain");
            Some((
                got.outcome() == ObtainOutcome::AlreadyStored,
                got.sub().as_str().to_owned(),
            ))
        }
        Kind::SessionSid | Kind::AgentSid => {
            let lineage = match pair.kind {
                Kind::AgentSid => SidLineage::agent_registration(
                    AgentRegistrationId::new(pair.lineage()).expect("lineage"),
                ),
                _ => SidLineage::session(SessionLineageId::new(pair.lineage()).expect("lineage")),
            };
            let client = SidClientId::new(pair.client()).expect("client");
            let key = PairwiseSidKey::new(lineage, client);
            let Some(c) = offer else {
                return block_on(store.find_pairwise_sid(&key))
                    .expect("find")
                    .map(|v| (true, v.as_str().to_owned()));
            };
            let candidate = PairwiseSid::new(c.to_owned()).expect("candidate");
            let got = block_on(store.obtain_pairwise_sid(&key, &candidate, 0)).expect("obtain");
            Some((
                got.outcome() == ObtainOutcome::AlreadyStored,
                got.sid().as_str().to_owned(),
            ))
        }
    }
}

/// 値を使うまでの流れ。`SaveFirst` 以外は検出力を見るための誤った流れ。
#[derive(Clone, Copy)]
enum Flow {
    // TODO(TASK-708): #4479 の本番の保存つきの取得に差し替える。
    SaveFirst,
    /// 保存を見ずに、毎回導いた値を使う。
    IgnoreStore,
    /// 毎回導いてから、保存された値を使う。
    DeriveThenObtain,
}

/// 1 組の値を流れに沿って得る。失敗したら `None`。
fn issue(flow: Flow, pair: Pair, store: &FirstWinsStore, port: &SharedKeyPort) -> Option<String> {
    let obtain = |candidate: String| access(pair, Some(&candidate), store).map(|(_, v)| v);
    match flow {
        Flow::SaveFirst => match access(pair, None, store) {
            Some((_, v)) => Some(v),
            None => derive(pair, port).and_then(obtain),
        },
        Flow::IgnoreStore => derive(pair, port),
        Flow::DeriveThenObtain => derive(pair, port).and_then(obtain),
    }
}

fn new_key() -> hmac::Key {
    hmac::Key::generate(hmac::HMAC_SHA256, &SystemRandom::new()).expect("key")
}

/// 参照の値。別の口で導き、試験対象の呼び出し回数に混ぜない。
fn reference(key: &hmac::Key, pair: Pair) -> String {
    derive(pair, &SharedKeyPort::new(key.clone())).expect("reference")
}

/// 全組を初めて保存し、値を返す。回数が常に 0 になる壊れ方を防ぐため、件数をここで確かめる。
fn save_all(all: &[Pair], store: &FirstWinsStore, port: &SharedKeyPort) -> Vec<String> {
    let saved: Vec<String> = all
        .iter()
        .map(|p| issue(Flow::SaveFirst, *p, store, port).expect("first issue"))
        .collect();
    assert_eq!(store.snapshot().len(), all.len());
    assert_eq!(port.calls(), (EACH, EACH));
    assert_eq!(saved.iter().collect::<HashSet<_>>().len(), all.len());
    saved
}

/// 流し直して（値が変わった件数, 失敗した件数）を数える。
fn rerun(
    flow: Flow,
    all: &[Pair],
    saved: &[String],
    store: &FirstWinsStore,
    port: &SharedKeyPort,
) -> (usize, usize) {
    assert_eq!(all.len(), saved.len());
    let got: Vec<(Option<String>, &String)> = all
        .iter()
        .zip(saved)
        .map(|(p, before)| (issue(flow, *p, store, port), before))
        .collect();
    let failed = got.iter().filter(|(v, _)| v.is_none()).count();
    let changed = got
        .iter()
        .filter(|(v, before)| v.as_ref().is_some_and(|v| v != *before))
        .count();
    (changed, failed)
}

/// 新しい組を保存つきの流れで得て、`key` の参照の値と一致した件数を返す。
fn matching(all: &[Pair], key: &hmac::Key, store: &FirstWinsStore, port: &SharedKeyPort) -> usize {
    all.iter()
        .filter(|p| issue(Flow::SaveFirst, **p, store, port) == Some(reference(key, **p)))
        .count()
}

/// 先に保存した行のうち、書き換わったか消えた件数。
fn rewritten(before: &HashMap<Slot, String>, store: &FirstWinsStore) -> usize {
    let after = store.snapshot();
    before
        .iter()
        .filter(|(slot, v)| after.get(*slot) != Some(*v))
        .count()
}

// SECR-9・AUDB-72・CLM-41: 鍵を入れ替えても、既存の組は保存した値のまま導出し直さない。
#[test]
fn rotation_keeps_stored_values_and_new_pairs_use_new_key() {
    let (first, second) = (new_key(), new_key());
    let (store, port) = (FirstWinsStore::default(), SharedKeyPort::new(first.clone()));
    let (old, fresh) = (pairs(0), pairs(100));
    let saved = save_all(&old, &store, &port);
    let rows = store.snapshot();

    port.replace(Some(second.clone()));
    assert_eq!(rerun(Flow::SaveFirst, &old, &saved, &store, &port), (0, 0));
    assert_eq!(port.calls(), (0, 0));
    assert_eq!(store.snapshot().len(), old.len());

    assert_eq!(matching(&fresh, &second, &store, &port), fresh.len());
    assert_eq!(port.calls(), (EACH, EACH));
    let old_key_matches = fresh
        .iter()
        .filter(|p| access(**p, None, &store).map(|(_, v)| v) == Some(reference(&first, **p)))
        .count();
    assert_eq!(old_key_matches, 0);
    assert_eq!(store.snapshot().len(), old.len() + fresh.len());
    assert_eq!(rewritten(&rows, &store), 0);
}

// CLM-11・CLM-41: 鍵を失っても既存の組は使え、新しい組は代わりの値を作らず失敗する。
#[test]
fn key_loss_keeps_stored_values_and_new_pairs_fail() {
    let (first, second) = (new_key(), new_key());
    let (store, port) = (FirstWinsStore::default(), SharedKeyPort::new(first));
    let (old, fresh) = (pairs(0), pairs(100));
    let saved = save_all(&old, &store, &port);
    let rows = store.snapshot();

    port.replace(None);
    assert_eq!(rerun(Flow::SaveFirst, &old, &saved, &store, &port), (0, 0));
    assert_eq!(port.calls(), (0, 0));
    let issued = fresh
        .iter()
        .filter(|p| issue(Flow::SaveFirst, **p, &store, &port).is_some())
        .count();
    assert_eq!(issued, 0);
    let left = fresh
        .iter()
        .filter(|p| access(**p, None, &store).is_some())
        .count();
    assert_eq!(left, 0);
    assert_eq!(store.snapshot().len(), old.len());

    port.replace(Some(second.clone()));
    assert_eq!(rerun(Flow::SaveFirst, &old, &saved, &store, &port), (0, 0));
    assert_eq!(port.calls(), (0, 0));
    assert_eq!(matching(&fresh, &second, &store, &port), fresh.len());
    assert_eq!(rewritten(&rows, &store), 0);
}

// AUDB-72: 保存済みの組に別の候補を渡しても、先に保存した値が返り、行は書き換わらない。
#[test]
fn another_candidate_does_not_replace_stored_value() {
    let (first, second) = (new_key(), new_key());
    let (store, port) = (FirstWinsStore::default(), SharedKeyPort::new(first));
    let old = pairs(0);
    let saved = save_all(&old, &store, &port);
    let rows = store.snapshot();

    let kept = old
        .iter()
        .zip(&saved)
        .filter(|(p, before)| {
            let candidate = reference(&second, **p);
            let stored = Some((true, (*before).clone()));
            candidate != **before
                && access(**p, Some(&candidate), &store) == stored
                && access(**p, None, &store) == stored
        })
        .count();
    assert_eq!(kept, old.len());
    assert_eq!(rewritten(&rows, &store), 0);
}

// AUDB-72・CLM-41: 読んだ後に別の鍵の値が先に保存されていたら、自分の候補でなく保存された値を返す。
#[test]
fn losing_side_returns_the_stored_value() {
    let (store, port) = (FirstWinsStore::default(), SharedKeyPort::new(new_key()));
    let old = pairs(0);
    let saved = save_all(&old, &store, &port);
    let rows = store.snapshot();
    port.replace(Some(new_key()));
    store.hide_reads.store(true, Ordering::Relaxed);
    assert_eq!(rerun(Flow::SaveFirst, &old, &saved, &store, &port), (0, 0));
    assert_eq!(port.calls(), (EACH, EACH));
    assert_eq!(rewritten(&rows, &store), 0);
}

// CLM-41: 保存を見ずに毎回導く流れは、値の変化と呼び出し回数で見つかる。
#[test]
fn flow_ignoring_store_is_detected() {
    let (store, port) = (FirstWinsStore::default(), SharedKeyPort::new(new_key()));
    let old = pairs(0);
    let saved = save_all(&old, &store, &port);

    port.replace(Some(new_key()));
    let counted = rerun(Flow::IgnoreStore, &old, &saved, &store, &port);
    assert_eq!(counted, (old.len(), 0));
    assert_eq!(port.calls(), (EACH, EACH));
}

// CLM-41: 毎回導いてから保存の値を使う流れは、値の一致では見つからず、回数と鍵の喪失で見つかる。
#[test]
fn flow_deriving_before_obtain_is_detected_by_calls() {
    let (store, port) = (FirstWinsStore::default(), SharedKeyPort::new(new_key()));
    let old = pairs(0);
    let saved = save_all(&old, &store, &port);

    port.replace(Some(new_key()));
    let counted = rerun(Flow::DeriveThenObtain, &old, &saved, &store, &port);
    assert_eq!(counted, (0, 0));
    assert_eq!(port.calls(), (EACH, EACH));

    port.replace(None);
    let lost = rerun(Flow::DeriveThenObtain, &old, &saved, &store, &port);
    assert_eq!(lost, (0, old.len()));
}
