//! 接続の登録の契約ケース（AUDB-83）を、試験専用の偽の実装で確かめる（TASK-800 2/6）。
//! 偽の実装はメモリ実装（TASK-716）でも DB の実装でもなく、`tests/` の中だけに置く。

use fandhe_auth_core::db_contract::{ExternalRegistration, ExternalStore, Rejection, StoreError};
use fandhe_auth_core::external_login::{
    ConnectionConfig, ConnectionId, PluginId, SamlConnectionConfig,
};
use fandhe_auth_core::plugin_registry::ExternalAuthMethod;
use fandhe_auth_db_tests::contract;
use fandhe_auth_db_tests::runner::{TableRun, run_cases};
use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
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

/// 一度だけ `Pending` を返してから進む future（並列の交錯を起こす）。
struct YieldOnce(bool);
impl Future for YieldOnce {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.0 {
            Poll::Ready(())
        } else {
            self.0 = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

/// 登録の一部だけを差し替える（読む口と組み立て直す口だけで作る）。`map` は SAML の対応表にだけ効く。
fn altered(
    reg: &ExternalRegistration,
    plugin: Option<PluginId>,
    map: Option<BTreeMap<String, String>>,
) -> ExternalRegistration {
    let c = reg.config();
    let id = c.connection_id().clone();
    let plugin = plugin.unwrap_or_else(|| c.plugin_id().clone());
    let list = c.allowlist().cloned();
    ExternalRegistration::from_stored(if let Some(s) = c.oidc_config() {
        ConnectionConfig::oidc(id, plugin, s.clone(), list.expect("allowlist"))
    } else if let Some(s) = c.oauth_config() {
        ConnectionConfig::oauth(id, plugin, s.clone(), list.expect("allowlist"))
    } else {
        let s = c.saml_config().expect("saml").clone();
        let s = match map {
            Some(m) => s.with_authn_context_map(m),
            None => s,
        };
        ConnectionConfig::saml(id, plugin, s)
    })
}

fn map_of(reg: &ExternalRegistration) -> BTreeMap<String, String> {
    reg.config()
        .saml_config()
        .map(|s| s.authn_context_map().clone())
        .unwrap_or_default()
}

/// 固定の目印だけの登録（中身は見ないケース用）。
fn marker(id: ConnectionId, plugin: PluginId) -> ExternalRegistration {
    ExternalRegistration::from_stored(ConnectionConfig::saml(
        id,
        plugin,
        SamlConnectionConfig::new(),
    ))
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Correct,
    /// 同じ ID・同じ内容があれば「登録済み」を返す（内容が違えば置き換える）。
    CorrectRejectsDup,
    /// 正しい実装で、`list` の並びが保存の順と逆。
    CorrectListsReversed,
    /// 正しい実装で、保存の途中の `list` は 1 回おきに `Retryable` を返す。
    CorrectRetryableDuringPut,
    /// 正しい実装で、版を読んでから書き、競り負けは `Retryable`（同じ内容でも書く）。
    CorrectCompareAndSwap,
    /// 正しい実装で、書き込みは一度に 1 本だけ通し、ほかは `Retryable`。途中の `list` も `Retryable`。
    CorrectOneAtATime,
    /// 正しい実装で、接続 ID か Plugin の ID がこの長さを超える登録は、書かずに拒否する。
    CorrectRefusesLong(usize),
    /// 確かめずに足す。
    AppendsOnReput,
    /// ロックを外して読み、yield の後に足す（読んでから書く 2 操作）。
    SplitReadThenWrite,
    /// 再 put を `Retryable` で返す。
    RetryableOnReput,
    /// 再 put で SAML の対応表を空にして置き換える。
    DropsMapOnReput,
    /// `list` が失敗する。
    ListFails,
    /// 空のとき `list` が保存していない登録を 1 件返す。
    PhantomWhenEmpty,
    /// 空のとき `list` が `Unknown` で失敗する。
    EmptyListErrs,
    /// `list` が最後の 1 件を落とす。
    ListDropsOne,
    /// `list` が先頭の 1 件を 2 回返す。
    ListDuplicatesOne,
    /// `list` が件数はそのままで、最後の 1 件を先頭の 1 件の複製に差し替える（ID が重複し、1 件が欠ける）。
    ListReplacesWithDuplicate,
    /// `list` が件数はそのままで、最後の 1 件を保存していない別の ID の登録に差し替える。
    ListReplacesWithPhantom,
    /// 新しい ID の `put` のとき、既存の SAML の項目の対応表を空にする。
    PutClearsOtherMaps,
    /// `list` がどの項目の Plugin ID も別の値に置き換える。
    ListResetsPluginId,
    /// `list` が SAML の項目の対応表に JWT の形の値を足す。
    ListLeaksJwtShape,
}

struct Fake(
    Mode,
    Mutex<Vec<ExternalRegistration>>,
    /// 途中の `put` の数と、途中の `list` の回数。
    AtomicUsize,
    AtomicUsize,
    /// 版。
    AtomicUsize,
    /// 書き込み中の印。
    AtomicBool,
);
impl Fake {
    fn new(m: Mode) -> Self {
        Self(
            m,
            Mutex::new(Vec::new()),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicBool::new(false),
        )
    }
}

/// 同じ ID は全体を置き換え、無ければ足す。
fn upsert(rows: &mut Vec<ExternalRegistration>, reg: &ExternalRegistration) {
    match rows
        .iter_mut()
        .find(|r| r.connection_id() == reg.connection_id())
    {
        Some(r) => r.clone_from(reg),
        None => rows.push(reg.clone()),
    }
}

fn has(v: &[ExternalRegistration], id: &ConnectionId) -> bool {
    v.iter().any(|r| r.connection_id() == id)
}

impl ExternalStore for Fake {
    async fn put_connection_registration(
        &self,
        reg: &ExternalRegistration,
    ) -> Result<(), StoreError> {
        match self.0 {
            Mode::CorrectRefusesLong(limit) => {
                let too_long = reg.connection_id().as_str().len() > limit
                    || reg.plugin_id().as_str().len() > limit;
                YieldOnce(false).await;
                if too_long {
                    return Err(StoreError::Unknown);
                }
                upsert(&mut self.1.lock().expect("lock"), reg);
                return Ok(());
            }
            Mode::CorrectCompareAndSwap => {
                let seen = self.4.load(Ordering::SeqCst);
                YieldOnce(false).await;
                let mut rows = self.1.lock().expect("lock");
                if self.4.load(Ordering::SeqCst) != seen {
                    return Err(StoreError::Retryable);
                }
                self.4.fetch_add(1, Ordering::SeqCst);
                upsert(&mut rows, reg);
                return Ok(());
            }
            Mode::CorrectOneAtATime => {
                if self.5.swap(true, Ordering::SeqCst) {
                    return Err(StoreError::Retryable);
                }
                YieldOnce(false).await;
                upsert(&mut self.1.lock().expect("lock"), reg);
                self.5.store(false, Ordering::SeqCst);
                return Ok(());
            }
            _ => {}
        }
        self.2.fetch_add(1, Ordering::SeqCst);
        YieldOnce(false).await;
        self.2.fetch_sub(1, Ordering::SeqCst);
        match self.0 {
            Mode::AppendsOnReput | Mode::ListFails => {
                self.1.lock().expect("lock").push(reg.clone());
                Ok(())
            }
            Mode::SplitReadThenWrite => {
                let exists = has(&self.1.lock().expect("lock"), reg.connection_id());
                YieldOnce(false).await;
                let mut m = self.1.lock().expect("lock");
                if exists {
                    // 置き換えは 1 回で行い、壊すのは「無ければ足す」だけにする。
                    for r in m.iter_mut() {
                        if r.connection_id() == reg.connection_id() {
                            r.clone_from(reg);
                        }
                    }
                } else {
                    m.push(reg.clone());
                }
                Ok(())
            }
            Mode::CorrectRefusesLong(_) | Mode::CorrectCompareAndSwap | Mode::CorrectOneAtATime => {
                Err(StoreError::Unknown)
            }
            Mode::Correct
            | Mode::CorrectListsReversed
            | Mode::CorrectRetryableDuringPut
            | Mode::CorrectRejectsDup
            | Mode::RetryableOnReput
            | Mode::DropsMapOnReput
            | Mode::PhantomWhenEmpty
            | Mode::EmptyListErrs
            | Mode::ListDropsOne
            | Mode::ListDuplicatesOne
            | Mode::ListReplacesWithDuplicate
            | Mode::ListReplacesWithPhantom
            | Mode::PutClearsOtherMaps
            | Mode::ListResetsPluginId
            | Mode::ListLeaksJwtShape => {
                let mut m = self.1.lock().expect("lock");
                if !has(&m, reg.connection_id()) {
                    if self.0 == Mode::PutClearsOtherMaps {
                        for r in m.iter_mut() {
                            if r.method() == ExternalAuthMethod::Saml {
                                *r = altered(r, None, Some(BTreeMap::new()));
                            }
                        }
                    }
                    m.push(reg.clone());
                    return Ok(());
                }
                match self.0 {
                    Mode::CorrectRejectsDup if m.contains(reg) => {
                        Err(StoreError::Rejected(Rejection::AlreadyRegistered))
                    }
                    Mode::RetryableOnReput => Err(StoreError::Retryable),
                    Mode::DropsMapOnReput => {
                        m.retain(|r| r.connection_id() != reg.connection_id());
                        m.push(altered(
                            reg,
                            Some(PluginId::new("audb83-plugin").map_err(|_| StoreError::Unknown)?),
                            Some(BTreeMap::new()),
                        ));
                        Ok(())
                    }
                    // 正しい扱い: 同じ ID は全体を置き換える。
                    _ => {
                        for r in m.iter_mut() {
                            if r.connection_id() == reg.connection_id() {
                                r.clone_from(reg);
                            }
                        }
                        Ok(())
                    }
                }
            }
        }
    }

    fn list_connection_registrations(
        &self,
    ) -> impl Future<Output = Result<Vec<ExternalRegistration>, StoreError>> + Send {
        let stored = self.1.lock().expect("lock").clone();
        let busy = self.2.load(Ordering::SeqCst) > 0;
        let retry = busy && self.3.fetch_add(1, Ordering::SeqCst).is_multiple_of(2);
        std::future::ready(match self.0 {
            Mode::CorrectListsReversed => Ok(stored.iter().rev().cloned().collect()),
            Mode::CorrectRetryableDuringPut if retry => Err(StoreError::Retryable),
            Mode::CorrectOneAtATime if self.5.load(Ordering::SeqCst) => Err(StoreError::Retryable),
            Mode::ListFails => Err(StoreError::Unknown),
            Mode::EmptyListErrs if stored.is_empty() => Err(StoreError::Unknown),
            Mode::PhantomWhenEmpty if stored.is_empty() => ConnectionId::new("audb83-phantom")
                .and_then(|id| PluginId::new("audb83-plugin").map(|p| (id, p)))
                .map(|(id, p)| vec![marker(id, p)])
                .map_err(|_| StoreError::Unknown),
            Mode::ListDropsOne => Ok(stored[..stored.len().saturating_sub(1)].to_vec()),
            Mode::ListDuplicatesOne => {
                let mut v = stored.clone();
                v.extend(stored.first().cloned());
                Ok(v)
            }
            Mode::ListReplacesWithDuplicate if stored.len() > 1 => {
                let mut v = stored.clone();
                v.pop();
                v.extend(stored.first().cloned());
                Ok(v)
            }
            Mode::ListReplacesWithPhantom if !stored.is_empty() => {
                let mut v = stored.clone();
                v.pop();
                ConnectionId::new("audb83-phantom")
                    .and_then(|id| PluginId::new("audb83-plugin").map(|p| (id, p)))
                    .map(|(id, p)| {
                        v.push(marker(id, p));
                        v
                    })
                    .map_err(|_| StoreError::Unknown)
            }
            Mode::ListResetsPluginId => stored
                .iter()
                .map(|r| {
                    PluginId::new("audb83-plugin")
                        .map(|p| altered(r, Some(p), None))
                        .map_err(|_| StoreError::Unknown)
                })
                .collect(),
            Mode::ListLeaksJwtShape => {
                let seg = "A".repeat(10);
                let leak = format!("eyJ{seg}.eyJ{seg}.{seg}");
                Ok(stored
                    .iter()
                    .map(|r| {
                        let mut map = map_of(r);
                        if r.method() == ExternalAuthMethod::Saml {
                            map.insert("audb83-leak".to_owned(), leak.clone());
                        }
                        altered(r, None, Some(map))
                    })
                    .collect())
            }
            _ => Ok(stored),
        })
    }
}

fn run(m: Mode) -> TableRun {
    block_on(run_cases(
        "fake",
        move || Fake::new(m),
        &contract::external::cases(),
    ))
}

fn list_all_failure(r: &TableRun) -> String {
    failure_of(r, LIST_ALL)
}

fn failure_of(r: &TableRun, id: &str) -> String {
    r.outcomes()
        .iter()
        .find(|o| o.id() == id)
        .and_then(|o| o.failure().map(str::to_string))
        .unwrap_or_default()
}

fn failed_ids(r: &TableRun) -> Vec<&'static str> {
    let mut v: Vec<_> = r
        .outcomes()
        .iter()
        .filter(|o| o.failure().is_some())
        .map(|o| o.id())
        .collect();
    v.sort_unstable();
    v
}

const REPUT: &str = "AUDB-83/reput-idempotent";
const CONCURRENT: &str = "AUDB-83/concurrent-put";
const LIST_EMPTY: &str = "AUDB-83/list-empty";
const LIST_ALL: &str = "AUDB-83/list-all";
const ROUNDTRIP: &str = "AUDB-83/roundtrip";
const NO_SECRET: &str = "AUDB-83/no-secret-form";
const REPLACE: &str = "AUDB-83/replace";
const CONCURRENT_REPLACE: &str = "AUDB-83/concurrent-replace";
const CONCURRENT_DISTINCT: &str = "AUDB-83/concurrent-distinct";
const REPLACE_FIELD: &str = "AUDB-83/replace-field";
const SIMILAR_IDS: &str = "AUDB-83/similar-ids";

#[test]
fn correct_store_passes() {
    let r = run(Mode::Correct);
    assert_eq!((r.executed(), r.failed()), (11, 0));
}

#[test]
fn store_rejecting_duplicates_passes() {
    let r = run(Mode::CorrectRejectsDup);
    assert_eq!((r.executed(), r.failed()), (11, 0));
}

/// 並びの順と、保存の途中の `Retryable` は、正しい実装の振る舞いとして落とさない。
#[test]
fn stores_with_other_order_or_retryable_reads_pass() {
    for mode in [
        Mode::CorrectListsReversed,
        Mode::CorrectRetryableDuringPut,
        Mode::CorrectCompareAndSwap,
        Mode::CorrectOneAtATime,
        // 長さの上限を持つ保存先（上限を契約に置くかは未決。#8247）。
        Mode::CorrectRefusesLong(255),
        Mode::CorrectRefusesLong(128),
    ] {
        let r = run(mode);
        assert_eq!((r.executed(), r.failed()), (11, 0), "{:?}", r.outcomes());
    }
}

#[test]
fn store_appending_on_reput_fails_both_cases() {
    let r = run(Mode::AppendsOnReput);
    assert_eq!(
        failed_ids(&r),
        [
            CONCURRENT_DISTINCT,
            CONCURRENT,
            CONCURRENT_REPLACE,
            REPLACE,
            REPLACE_FIELD,
            REPUT,
            SIMILAR_IDS
        ]
    );
}

#[test]
fn store_splitting_read_and_write_fails_the_concurrent_case() {
    let r = run(Mode::SplitReadThenWrite);
    assert_eq!(failed_ids(&r), [CONCURRENT]);
}

#[test]
fn store_returning_retryable_on_reput_fails_the_reput_case() {
    let r = run(Mode::RetryableOnReput);
    assert!(failed_ids(&r).contains(&REPUT));
}

#[test]
fn store_dropping_the_map_on_reput_fails_the_reput_case() {
    let r = run(Mode::DropsMapOnReput);
    assert!(failed_ids(&r).contains(&REPUT));
}

#[test]
fn store_failing_list_fails_all_cases() {
    let r = run(Mode::ListFails);
    assert_eq!(
        failed_ids(&r),
        [
            CONCURRENT_DISTINCT,
            CONCURRENT,
            CONCURRENT_REPLACE,
            LIST_ALL,
            LIST_EMPTY,
            NO_SECRET,
            REPLACE,
            REPLACE_FIELD,
            REPUT,
            ROUNDTRIP,
            SIMILAR_IDS
        ]
    );
}

#[test]
fn store_listing_a_phantom_entry_fails_the_empty_case() {
    let r = run(Mode::PhantomWhenEmpty);
    assert!(failed_ids(&r).contains(&LIST_EMPTY));
}

#[test]
fn store_erring_on_empty_list_fails_the_empty_case() {
    let r = run(Mode::EmptyListErrs);
    assert!(failed_ids(&r).contains(&LIST_EMPTY));
}

#[test]
fn store_dropping_one_listed_entry_fails_the_list_all_case() {
    let r = run(Mode::ListDropsOne);
    assert!(failed_ids(&r).contains(&LIST_ALL));
}

#[test]
fn store_listing_an_entry_twice_fails_the_list_all_case() {
    let r = run(Mode::ListDuplicatesOne);
    assert!(failed_ids(&r).contains(&LIST_ALL));
}

/// 件数がずっと一致するので、件数の検査では見つからず、最後の ID の集合の検査で落ちる。
#[test]
fn store_replacing_an_entry_with_a_duplicate_fails_the_list_all_case_on_ids() {
    let r = run(Mode::ListReplacesWithDuplicate);
    assert!(failed_ids(&r).contains(&LIST_ALL));
    assert!(list_all_failure(&r).starts_with("final:"));
}

#[test]
fn store_replacing_an_entry_with_an_unsaved_id_fails_the_list_all_case_on_ids() {
    let r = run(Mode::ListReplacesWithPhantom);
    assert!(failed_ids(&r).contains(&LIST_ALL));
    assert!(list_all_failure(&r).starts_with("final:"));
}

#[test]
fn store_clearing_other_maps_on_put_fails_the_roundtrip_and_replace_cases() {
    let r = run(Mode::PutClearsOtherMaps);
    assert_eq!(
        failed_ids(&r),
        [
            CONCURRENT_DISTINCT,
            REPLACE,
            REPLACE_FIELD,
            ROUNDTRIP,
            SIMILAR_IDS
        ]
    );
    assert!(failure_of(&r, ROUNDTRIP).contains("authn_context_map"));
}

#[test]
fn store_resetting_the_plugin_id_on_list_fails_the_content_cases() {
    let r = run(Mode::ListResetsPluginId);
    assert_eq!(
        failed_ids(&r),
        [
            CONCURRENT_DISTINCT,
            CONCURRENT,
            CONCURRENT_REPLACE,
            REPLACE,
            REPLACE_FIELD,
            REPUT,
            ROUNDTRIP,
            SIMILAR_IDS
        ]
    );
    assert!(failure_of(&r, ROUNDTRIP).contains("plugin_id"));
}

#[test]
fn store_leaking_a_jwt_shape_fails_the_secret_form_case() {
    let r = run(Mode::ListLeaksJwtShape);
    assert!(failed_ids(&r).contains(&NO_SECRET));
    assert!(failure_of(&r, NO_SECRET).starts_with("secret form:"));
}
