//! 違反する設定の拒否が旧い写しに影響しないことの試験（`OCL-8`。TASK-298 7/8・#461）。期待は実装から導かず、リテラルで持つ。
//! 60・120・300・301 等は試験の値で、要件の値ではない。待ち受け・終了コード・旧いプロセスの生存は組込み先の範囲で、
//! ここでは旧い写しが拒否の後も変わらず使えること（適用された件数 0）までを確かめる（`D-2026-10-30-1`）。
//! 結果は〔モック〕の試験で確かめる範囲で、`OCL-8` を確定にしない（`ACPT-7`）。

use super::tests::entry;
use super::{
    CommonLifetimeMax, FirstPartyRpLifetimeMax, LifetimeLimitReason as R,
    StatelessExceptionLifetimeMax,
};
use crate::client_registry::load::{
    LoadFailure, LoadedRegistrations, RegistrationEntry, RegistrationValue as V,
};
use crate::client_registry::token_lifetime::issued_window;
use crate::client_registry::unbound::load_registrations;

const NOW_MS: i64 = 1_700_000_000_000;

fn load_at(
    entries: Vec<RegistrationEntry>,
    common_max: u64,
) -> Result<LoadedRegistrations, crate::client_registry::load::RegistrationLoadError> {
    load_registrations(
        entries,
        crate::provider_profile::ProviderProfile::Production,
        CommonLifetimeMax::new(common_max),
        FirstPartyRpLifetimeMax::new(u64::MAX),
        StatelessExceptionLifetimeMax::new(u64::MAX),
    )
}

fn old() -> LoadedRegistrations {
    load_at(
        vec![
            entry("a", 60, 60),
            entry("b", 120, 300),
            entry("c", 300, 300),
        ],
        300,
    )
    .expect("old config must load")
}

/// 旧い写しが期待のリテラルから外れた件数（適用された件数）。
fn changed(s: &LoadedRegistrations) -> usize {
    let expected = [("a", 60, 60), ("b", 120, 300), ("c", 300, 300)];
    let mut n = 0;
    if s.len() != 3 {
        n += 1;
    }
    let ids: Vec<&str> = s.iter().map(|r| r.client_id().as_str()).collect();
    if ids != ["a", "b", "c"] {
        n += 1;
    }
    for (id, life, max) in expected {
        let Some(r) = s.get(id) else {
            n += 1;
            continue;
        };
        if r.token_lifetime_secs().get() != life || r.declared_max_lifetime_secs().get() != max {
            n += 1;
        }
        match issued_window(r, NOW_MS) {
            Ok(w) if w.exp() - w.iat() == life => {}
            _ => n += 1,
        }
    }
    if s.get("x").is_some() {
        n += 1;
    }
    n
}

#[test]
fn ocl8_rejected_lifetime_configs_leave_the_old_snapshot_unchanged() {
    let a = old();
    assert_eq!(changed(&a), 0);
    let over_declared = || entry("x", 301, 300);
    let over_common = || entry("x", 300, 301);
    let ok = |id: &str| entry(id, 60, 60);
    let cases: [(Vec<RegistrationEntry>, usize, R); 6] = [
        (
            vec![over_declared(), ok("p1"), ok("p2")],
            0,
            R::ExceedsDeclaredMax,
        ),
        (
            vec![ok("p1"), over_declared(), ok("p2")],
            1,
            R::ExceedsDeclaredMax,
        ),
        (
            vec![ok("p1"), ok("p2"), over_declared()],
            2,
            R::ExceedsDeclaredMax,
        ),
        (
            vec![over_common(), ok("p1"), ok("p2")],
            0,
            R::ExceedsCommonMax,
        ),
        (
            vec![ok("p1"), over_common(), ok("p2")],
            1,
            R::ExceedsCommonMax,
        ),
        (
            vec![ok("p1"), ok("p2"), over_common()],
            2,
            R::ExceedsCommonMax,
        ),
    ];
    for (entries, index, reason) in cases {
        // 一部だけを適用した結果が返らず、Err だけが返る。
        let e = load_at(entries, 300).expect_err("must reject all");
        assert_eq!(e.index(), Some(index));
        assert!(matches!(
            e.failure(),
            LoadFailure::RejectedLifetime(r) if r.reason() == reason
        ));
        assert_eq!(changed(&a), 0);
    }
}

#[test]
fn ocl8_rejection_of_a_config_reusing_old_client_ids_applies_nothing() {
    let a = old();
    let e = load_at(
        vec![
            entry("a", 30, 30),
            entry("b", 90, 300),
            entry("c", 301, 300),
        ],
        300,
    )
    .expect_err("must reject all");
    assert_eq!(e.index(), Some(2));
    assert_eq!(a.get("a").expect("kept").token_lifetime_secs().get(), 60);
    assert_eq!(changed(&a), 0);
}

#[test]
fn ocl8_other_load_failures_leave_the_old_snapshot_unchanged() {
    let a = old();
    let e = load_at(vec![entry("p", 60, 60), entry("p", 60, 60)], 300).expect_err("must reject");
    assert_eq!(
        (e.index(), e.failure()),
        (Some(1), &LoadFailure::RepeatedClientId)
    );
    assert_eq!(changed(&a), 0);

    let e = load_at(
        vec![RegistrationEntry::new(vec![(
            "client_id".to_owned(),
            V::Text("p".to_owned()),
        )])],
        300,
    )
    .expect_err("must reject");
    assert!(matches!(e.failure(), LoadFailure::MissingItem(_)));
    assert_eq!(changed(&a), 0);
}

#[test]
fn ocl8_old_snapshot_keeps_issuing_after_rejections_and_a_new_valid_load() {
    let a = old();
    for _ in 0..3 {
        load_at(vec![entry("a", 301, 300)], 300).expect_err("must reject");
    }
    let c = load_at(vec![entry("a", 30, 30), entry("x", 90, 90)], 300).expect("must load");
    assert_eq!(c.len(), 2);
    assert_eq!(c.get("a").expect("loaded").token_lifetime_secs().get(), 30);
    assert_eq!(c.get("x").expect("loaded").token_lifetime_secs().get(), 90);
    assert_eq!(changed(&a), 0);
}

#[test]
fn ocl8_old_snapshot_serves_while_a_violating_load_is_rejected() {
    let a = old();
    let (differing, rejected) = std::thread::scope(|s| {
        let reader = s.spawn(|| (0..1_000).map(|_| changed(&a)).sum::<usize>());
        let loader = s.spawn(|| {
            (0..1_000)
                .filter(|_| load_at(vec![entry("a", 301, 300)], 300).is_err())
                .count()
        });
        (
            reader.join().expect("reader"),
            loader.join().expect("loader"),
        )
    });
    assert_eq!(differing, 0);
    assert_eq!(rejected, 1_000);
}
