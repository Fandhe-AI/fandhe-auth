//! 冪等な発行の契約ケース（AUDB-28）を、試験専用の偽の実装で確かめる（TASK-604 2/6）。
//! 偽の実装はメモリ実装（TASK-716）でも DB の実装でもない。

use fandhe_auth_core::db_contract::{
    IssuanceOutcome, IssuanceRequestId, IssuanceStore, IssuedClientId, NewIssuance, PrincipalId,
    Rejection, StoreError,
};
use fandhe_auth_db_tests::contract;
use fandhe_auth_db_tests::runner::{TableRun, run_cases};
use std::collections::HashSet;
use std::future::Future;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

fn block_on<F: Future>(fut: F) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

fn run<S: IssuanceStore>(make: impl Fn() -> S) -> TableRun {
    block_on(run_cases("fake", make, &contract::issuance::cases()))
}

/// 照会の振る舞いの差し替え。
#[derive(Clone, Copy)]
enum Lookup {
    Correct,
    AlwaysFalse,
    AlwaysTrue,
    /// 照会が書いてしまう。
    Writes,
    Fails(StoreError),
}

/// 引く操作の振る舞いの差し替え。
#[derive(Clone, Copy)]
enum Read {
    Correct,
    /// 他の本人の組も返す。
    LeaksAll,
    AlwaysEmpty,
    /// 同じクライアントを 2 回返す。
    Duplicates,
    Fails(StoreError),
}

/// 重複のときの結果と照会の振る舞いを差し替えられる偽の実装。`dup` が `None` なら一意を守らない。
struct Fake {
    seen: Mutex<HashSet<Vec<u8>>>,
    /// 記録した（本人, クライアント）の組。
    pairs: Mutex<HashSet<(Vec<u8>, Vec<u8>)>>,
    /// 組が既にあるときの結果。`None` なら重複を吸収する（正しい実装）。
    pair_dup: Option<Result<IssuanceOutcome, StoreError>>,
    dup: Option<Result<IssuanceOutcome, StoreError>>,
    lookup: Lookup,
    read: Read,
    /// `Issued` を返すのに、クライアントの先頭バイトが 7 の倍数 +6 の組を記録しない（AUDB-67 の欠け）。
    drop_record: bool,
}

impl Fake {
    fn new(dup: Option<Result<IssuanceOutcome, StoreError>>) -> Self {
        Self::with_lookup(dup, Lookup::Correct)
    }
    fn with_lookup(dup: Option<Result<IssuanceOutcome, StoreError>>, lookup: Lookup) -> Self {
        Self {
            seen: Mutex::default(),
            pairs: Mutex::default(),
            pair_dup: None,
            dup,
            lookup,
            read: Read::Correct,
            drop_record: false,
        }
    }
    fn with_dropped_records() -> Self {
        Self {
            drop_record: true,
            ..Self::new(Self::ok_dup())
        }
    }
    fn with_read(read: Read) -> Self {
        Self {
            read,
            ..Self::new(Self::ok_dup())
        }
    }
    fn with_pair_dup(r: Result<IssuanceOutcome, StoreError>) -> Self {
        Self {
            pair_dup: Some(r),
            ..Self::new(Self::ok_dup())
        }
    }
    fn ok_dup() -> Option<Result<IssuanceOutcome, StoreError>> {
        Some(Ok(IssuanceOutcome::AlreadyIssued))
    }
}

impl IssuanceStore for Fake {
    fn issue_with_request_id(
        &self,
        i: &NewIssuance,
    ) -> impl Future<Output = Result<IssuanceOutcome, StoreError>> + Send {
        let fresh = self
            .seen
            .lock()
            .expect("lock")
            .insert(i.request_id().as_bytes().to_vec());
        // AUDB-67: 要求 ID の重複で返すときは記録（組）を足さない
        if let (Some(r), false) = (&self.dup, fresh) {
            return std::future::ready(*r);
        }
        let pair = (
            i.record().principal().as_bytes().to_vec(),
            i.record().client().as_bytes().to_vec(),
        );
        if self.drop_record && pair.1[0] % 7 == 6 {
            return std::future::ready(Ok(IssuanceOutcome::Issued));
        }
        let new_pair = self.pairs.lock().expect("lock").insert(pair);
        std::future::ready(match (&self.pair_dup, new_pair) {
            (Some(r), false) => *r,
            _ => Ok(IssuanceOutcome::Issued),
        })
    }

    fn issuance_exists(
        &self,
        id: &IssuanceRequestId,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        let mut seen = self.seen.lock().expect("lock");
        let r = match self.lookup {
            Lookup::Correct => Ok(seen.contains(id.as_bytes())),
            Lookup::AlwaysFalse => Ok(false),
            Lookup::AlwaysTrue => Ok(true),
            Lookup::Writes => Ok(!seen.insert(id.as_bytes().to_vec())),
            Lookup::Fails(e) => Err(e),
        };
        std::future::ready(r)
    }

    fn issued_clients_of_principal(
        &self,
        principal: &PrincipalId,
    ) -> impl Future<Output = Result<Vec<IssuedClientId>, StoreError>> + Send {
        std::future::ready(self.read_for(principal))
    }
}

impl Fake {
    fn read_for(&self, p: &PrincipalId) -> Result<Vec<IssuedClientId>, StoreError> {
        let pairs = self.pairs.lock().expect("lock");
        let mine = |all: bool| -> Vec<IssuedClientId> {
            pairs
                .iter()
                .filter(|(pp, _)| all || pp.as_slice() == p.as_bytes())
                .filter_map(|(_, c)| IssuedClientId::new(c.clone()))
                .collect()
        };
        match self.read {
            Read::Correct => Ok(mine(false)),
            Read::LeaksAll => Ok(mine(true)),
            Read::AlwaysEmpty => Ok(Vec::new()),
            Read::Duplicates => {
                let mut v = mine(false);
                v.extend(v.clone());
                Ok(v)
            }
            Read::Fails(e) => Err(e),
        }
    }
}

#[test]
fn correct_store_passes() {
    let r = run(|| Fake::new(Fake::ok_dup()));
    assert_eq!((r.executed(), r.failed()), (6, 0));
}

#[test]
fn store_without_uniqueness_fails() {
    let r = run(|| Fake::new(None));
    assert_eq!((r.executed(), r.failed()), (6, 2));
}

#[test]
fn duplicate_as_unknown_fails() {
    let r = run(|| Fake::new(Some(Err(StoreError::Unknown))));
    assert_eq!((r.executed(), r.failed()), (6, 2));
}

#[test]
fn duplicate_as_rejected_fails() {
    let r = run(|| {
        Fake::new(Some(Err(StoreError::Rejected(
            Rejection::AlreadyRegistered,
        ))))
    });
    assert_eq!((r.executed(), r.failed()), (6, 2));
}

#[test]
fn duplicate_as_retryable_fails() {
    let r = run(|| Fake::new(Some(Err(StoreError::Retryable))));
    assert_eq!((r.executed(), r.failed()), (6, 2));
}

/// 照会が正しくない実装は、照会のケースが不合格になる（発行のケースは合格のまま）。
fn lookup_fails(l: Lookup) {
    let r = run(|| Fake::with_lookup(Fake::ok_dup(), l));
    assert_eq!((r.executed(), r.failed()), (6, 1));
}

#[test]
fn lookup_always_false_fails() {
    lookup_fails(Lookup::AlwaysFalse);
}

#[test]
fn lookup_always_true_fails() {
    lookup_fails(Lookup::AlwaysTrue);
}

#[test]
fn lookup_that_writes_fails() {
    lookup_fails(Lookup::Writes);
}

#[test]
fn lookup_returning_unknown_or_retryable_fails() {
    lookup_fails(Lookup::Fails(StoreError::Unknown));
    lookup_fails(Lookup::Fails(StoreError::Retryable));
}

#[test]
fn correct_store_keeps_one_row_per_pair() {
    let f = Fake::new(Fake::ok_dup());
    let cases = contract::issuance::cases::<Fake>();
    let case = cases
        .iter()
        .find(|c| c.id == "AUDB-67/record-same-pair")
        .expect("case");
    assert_eq!(block_on((case.run)(&f)), Ok(()));
    // 同じ組を 3 回書いても 1 件のまま。ほかに別の組が 2 件。
    assert_eq!(f.pairs.lock().expect("lock").len(), 3);
}

/// 組の重複を拒否・AlreadyIssued に写す実装は、記録のケースが不合格になる（AUDB-67）。
#[test]
fn pair_duplicate_rejected_or_already_issued_fails() {
    for dup in [
        Ok(IssuanceOutcome::AlreadyIssued),
        Err(StoreError::Rejected(Rejection::AlreadyRegistered)),
    ] {
        let r = run(|| Fake::with_pair_dup(dup));
        assert_eq!(r.executed(), 6);
        let failed = |id: &str| {
            r.outcomes()
                .iter()
                .any(|o| o.id() == id && o.failure().is_some())
        };
        assert!(failed("AUDB-67/record-same-pair"));
    }
}

fn failed_ids(r: &TableRun) -> Vec<&'static str> {
    let mut v: Vec<&'static str> = r
        .outcomes()
        .iter()
        .filter(|o| o.failure().is_some())
        .map(|o| o.id())
        .collect();
    v.sort_unstable();
    v
}

/// 引く操作が正しくない実装は、記録を引くケースだけが不合格になる（AUDB-67）。
/// 他の本人の組を返す実装は、ケースごとに新しいインスタンスなので 1 件だけ。
#[test]
fn wrong_read_fails_the_read_cases() {
    let all = [
        "AUDB-67/hundred-issues-one-record",
        "AUDB-67/issued-implies-recorded",
        "AUDB-67/read-own-records",
    ];
    let leaks = run(|| Fake::with_read(Read::LeaksAll));
    assert_eq!(leaks.executed(), 6);
    assert_eq!(failed_ids(&leaks), ["AUDB-67/read-own-records"]);
    for read in [
        Read::AlwaysEmpty,
        Read::Duplicates,
        Read::Fails(StoreError::Unknown),
        Read::Fails(StoreError::Retryable),
    ] {
        let r = run(|| Fake::with_read(read));
        assert_eq!(r.executed(), 6);
        assert_eq!(failed_ids(&r), all);
    }
}

/// `Issued` を返すのに組を記録しない実装は、発行と記録の対のケースが不合格になる（AUDB-67 (b)）。
#[test]
fn issue_without_record_fails() {
    let r = run(Fake::with_dropped_records);
    assert_eq!(r.executed(), 6);
    assert!(failed_ids(&r).contains(&"AUDB-67/issued-implies-recorded"));
}
