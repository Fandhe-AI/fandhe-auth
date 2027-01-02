use std::fs;
use std::sync::Barrier;

use fandhe_auth_core::db_contract::{
    GenerationAdvance, GenerationStore, RestoreGeneration, StoreError,
};
use fandhe_auth_minimal_host::LocalDirGenerationStore;

use super::{Scratch, block_on, snapshot};

fn generation(value: i64) -> RestoreGeneration {
    RestoreGeneration::new(value).expect("generation")
}

fn current(store: &LocalDirGenerationStore) -> Result<RestoreGeneration, StoreError> {
    block_on(store.current_generation())
}

fn advance(store: &LocalDirGenerationStore, from: i64) -> Result<GenerationAdvance, StoreError> {
    block_on(store.advance_generation(generation(from)))
}

// AUDB-2・ORST-19: 同じ値からの並行した進めは 1 つだけが成功する。
#[test]
fn concurrent_advances_from_one_value_succeed_exactly_once() {
    const WRITERS: usize = 8;
    let scratch = Scratch::new();
    let root = scratch.path("generation");
    LocalDirGenerationStore::create(&root, generation(1)).expect("create");
    for from in 1..=20 {
        let barrier = Barrier::new(WRITERS);
        let results: Vec<_> = std::thread::scope(|s| {
            let writers: Vec<_> = (0..WRITERS)
                .map(|_| {
                    s.spawn(|| {
                        let store = LocalDirGenerationStore::open(&root).expect("open");
                        barrier.wait();
                        advance(&store, from)
                    })
                })
                .collect();
            writers
                .into_iter()
                .map(|w| w.join().expect("writer"))
                .collect()
        });
        let next = generation(from + 1);
        let won = results
            .iter()
            .filter(|r| **r == Ok(GenerationAdvance::Advanced(next)))
            .count();
        let lost = results
            .iter()
            .filter(|r| **r == Ok(GenerationAdvance::Unmatched { current: next }))
            .count();
        assert_eq!((won, lost), (1, WRITERS - 1), "from {from}");
        let store = LocalDirGenerationStore::open(&root).expect("open");
        assert_eq!(current(&store), Ok(next));
    }
}

// ORST-19: 今の値と違う値からは進めない。
#[test]
fn another_from_value_writes_nothing() {
    let scratch = Scratch::new();
    let root = scratch.path("generation");
    let store = LocalDirGenerationStore::create(&root, generation(5)).expect("create");
    let before = snapshot(&root);
    for from in [4, 6] {
        let unmatched = GenerationAdvance::Unmatched {
            current: generation(5),
        };
        assert_eq!(advance(&store, from), Ok(unmatched));
    }
    assert!(snapshot(&root) == before);
    assert_eq!(current(&store), Ok(generation(5)));
}

// ORST-1: 世代は折り返して小さい値にならない。
#[test]
fn the_upper_limit_is_an_error_and_does_not_wrap() {
    let scratch = Scratch::new();
    let root = scratch.path("generation");
    let store = LocalDirGenerationStore::create(&root, generation(i64::MAX)).expect("create");
    let before = snapshot(&root);
    assert_eq!(advance(&store, i64::MAX), Err(StoreError::Unknown));
    assert!(snapshot(&root) == before);
    assert_eq!(current(&store), Ok(generation(i64::MAX)));
}

// ORST-17: 読めない世代は初期値に倒さず、作り直さない。
#[test]
fn a_missing_or_broken_value_is_an_error_and_is_not_recreated() {
    let scratch = Scratch::new();
    let root = scratch.path("generation");
    let store = LocalDirGenerationStore::create(&root, generation(1)).expect("create");
    let values = root.join("values");
    let value = fs::read_dir(&values)
        .expect("values")
        .next()
        .expect("one")
        .expect("item")
        .path();
    let check = || {
        let before = snapshot(&root);
        assert_eq!(current(&store), Err(StoreError::Unknown));
        assert_eq!(advance(&store, 1), Err(StoreError::Unknown));
        assert!(LocalDirGenerationStore::open(&root).is_err());
        assert!(snapshot(&root) == before);
    };
    fs::write(&value, b"2").expect("mismatch");
    check();
    fs::write(&value, b"").expect("empty");
    check();
    fs::remove_file(&value).expect("remove");
    check();
    fs::remove_dir(&values).expect("remove dir");
    check();
}

// ORST-1・ORST-17: 既にある保存先を作り直さない。
#[test]
fn create_never_reuses_and_open_never_creates() {
    let scratch = Scratch::new();
    let root = scratch.path("generation");
    assert!(LocalDirGenerationStore::open(&root).is_err());
    assert!(!root.exists());
    LocalDirGenerationStore::create(&root, generation(3)).expect("create");
    let before = snapshot(&root);
    assert!(LocalDirGenerationStore::create(&root, generation(1)).is_err());
    assert!(snapshot(&root) == before);
}
