//! 再ログインになった件数と種類の試験（TASK-325 7/8。OCL-56・AUDB-20・AUDB-19）。
//! 数える単位はセッション（試行）で、誤りを受けた後の処理は試験の模擬の呼び出し側が行う。
//! 模擬の合格は確定の根拠にしない（ACPT-7）。

use fandhe_auth_client::refresh_coalesce::session_refresh::ReloginNeed;

use super::unbundled::{WIDTHS, run_trial};
use super::*;
use crate::frame::{Composition, DEFAULT_TRIALS};

/// 結果が分からないときに呼び直す回数（試験用の値で、要求値ではない）。
const RECALLS: usize = 2;

/// 呼び出し側の役。`run(KEY, observed)` の結果から再ログインへ進むなら、その種類を返す。
/// 世代が `observed` のままのときだけ失効させて進む。
fn caller(fx: &Fixture, entry: &Entry<'_>, observed: u64, got: &Got) -> Option<ReloginNeed> {
    let Got::Failed(error) = got else {
        return None;
    };
    let need = error.relogin_need();
    match need {
        ReloginNeed::Refused => fx.store.lock.revoke_if(KEY, observed).then_some(need),
        ReloginNeed::NoRecord => Some(need),
        ReloginNeed::IfStillUnresolved => {
            for _ in 0..RECALLS {
                let calls = fx.calls();
                let again = block_on(req(entry, KEY, observed));
                // 呼び直しは Provider へ出し直さない（AUDB-19）。
                assert_eq!(fx.calls(), calls);
                if !matches!(&again, Got::Failed(e) if e.relogin_need() == need) {
                    return None;
                }
            }
            fx.store.lock.revoke_if(KEY, observed).then_some(need)
        }
        ReloginNeed::NotIndicated => None,
        _ => panic!("unknown variant"),
    }
}

/// 契約規模の 1 構成を流し、試行ごとに再ログインの種類を返す。
fn contract_scale(
    composition: Composition,
    width: usize,
    provider: fn() -> FakeProvider,
) -> Vec<Option<ReloginNeed>> {
    (0..DEFAULT_TRIALS)
        .map(|trial| {
            let provider = provider();
            let t = run_trial(trial, composition, width, &provider).expect("trial");
            let entry = t.fx.entry(Answer::Fail(RefreshRequestFailed::Unavailable));
            // 並列の敗者の拒否は、勝者の保存で世代が進んでいるので数えない。
            let rejection = Got::Failed(SessionRefreshError::Rejected);
            let losers = t.got.iter().filter(|g| **g == rejection).count();
            let expected = match composition {
                Composition::Bundled => 0,
                Composition::Unbundled => width - 1,
            };
            assert_eq!(losers, expected);
            assert!(t.got.iter().all(|g| caller(&t.fx, &entry, 0, g).is_none()));
            caller(&t.fx, &entry, 1, &t.next)
        })
        .collect()
}

#[test]
fn unbundled_sessions_count_one_refused_relogin_per_trial() {
    for width in WIDTHS {
        let kinds = contract_scale(Composition::Unbundled, width.get(), FakeProvider::new);
        assert_eq!(kinds, vec![Some(ReloginNeed::Refused); DEFAULT_TRIALS]);
    }
}

#[test]
fn bundled_sessions_never_relogin() {
    for width in WIDTHS {
        let kinds = contract_scale(Composition::Bundled, width.get(), FakeProvider::new);
        assert_eq!(kinds, vec![None; DEFAULT_TRIALS]);
    }
}

/// 陰性対照: 拒否が出ても、系列を失効しない Provider では再ログインにならない。
#[test]
fn control_rejections_without_reuse_revocation_do_not_count() {
    for width in WIDTHS {
        let kinds = contract_scale(
            Composition::Unbundled,
            width.get(),
            FakeProvider::without_reuse_revocation,
        );
        assert_eq!(kinds, vec![None; DEFAULT_TRIALS]);
    }
}

/// 1 つのセッションで順に受けた結果から、最初に再ログインへ進んだ種類を返す（1 件まで）。
fn session(fx: &Fixture, entry: &Entry<'_>, results: &[(u64, Got)]) -> Option<ReloginNeed> {
    results
        .iter()
        .find_map(|(observed, got)| caller(fx, entry, *observed, got))
}

#[test]
fn a_lost_response_counts_once_and_the_record_is_gone() {
    let provider = FakeProvider::new();
    let fx = Fixture::new(provider.initial());
    let entry = fx.entry(Answer::LostResponse(&provider));
    let first = block_on(req(&entry, KEY, 0));
    assert_eq!(first, Got::Failed(SessionRefreshError::Unavailable));
    let kind = session(&fx, &entry, &[(0, first)]);
    assert_eq!(kind, Some(ReloginNeed::IfStillUnresolved));
    let generation = fx.store.lock.generation_of(KEY);
    let after = block_on(req(&entry, KEY, generation));
    assert_eq!(after, Got::Failed(SessionRefreshError::NoStoredRefresh));
    assert_eq!(provider.arrivals(), 1);
}

#[test]
fn a_store_failure_counts_only_when_nothing_was_stored() {
    for (stored, expected) in [(false, Some(ReloginNeed::IfStillUnresolved)), (true, None)] {
        let provider = FakeProvider::new();
        let fx = Fixture::new(provider.initial());
        let fault = if stored {
            &fx.store.faults.error_after_store
        } else {
            &fx.store.faults.store
        };
        fault.store(true, Ordering::SeqCst);
        let entry = fx.entry(Answer::Provider(&provider));
        let first = block_on(req(&entry, KEY, 0));
        assert_eq!(first, Got::Failed(SessionRefreshError::StoreFailed));
        assert_eq!(session(&fx, &entry, &[(0, first)]), expected);
        assert_eq!(fx.store.lock.is_present(KEY), stored);
    }
}

#[test]
fn a_revoked_record_counts_as_no_record() {
    let provider = FakeProvider::new();
    let fx = Fixture::new(provider.initial());
    fx.store.lock.revoke(KEY);
    let entry = fx.entry(Answer::Provider(&provider));
    let observed = fx.store.lock.generation_of(KEY);
    let got = block_on(req(&entry, KEY, observed));
    assert_eq!(
        session(&fx, &entry, &[(observed, got)]),
        Some(ReloginNeed::NoRecord)
    );
    assert_eq!(provider.arrivals(), 0);
}

#[test]
fn recoverable_failures_followed_by_success_do_not_count() {
    for (set, stops_first, error) in [
        (
            (|_: &Fixture| {}) as fn(&Fixture),
            true,
            SessionRefreshError::NotConsumed,
        ),
        (
            |f| f.store.lock.fail_next_acquire(),
            false,
            SessionRefreshError::Coalesce(CoalesceError::SharedLockFailed),
        ),
        (
            |f| f.store.faults.load.store(true, Ordering::SeqCst),
            false,
            SessionRefreshError::LoadFailed,
        ),
    ] {
        let provider = FakeProvider::new();
        let fx = Fixture::new(provider.initial());
        set(&fx);
        let entry = fx.entry(Answer::Provider(&provider));
        let failing = fx.entry(if stops_first {
            Answer::StoppedBeforeConsumption(&provider)
        } else {
            Answer::Provider(&provider)
        });
        let first = block_on(req(&failing, KEY, 0));
        assert_eq!(first, Got::Failed(error));
        // 成功で世代が進む前に、失敗の直後の扱いを見る。
        assert_eq!(session(&fx, &failing, &[(0, first)]), None);
        fx.store.faults.load.store(false, Ordering::SeqCst);
        let second = block_on(req(&entry, KEY, 0));
        assert!(matches!(second, Got::Access(_)));
        assert_eq!(session(&fx, &entry, &[(0, second)]), None);
    }
}

#[test]
fn a_renewal_by_another_instance_does_not_count() {
    let provider = FakeProvider::new();
    let fx = Fixture::new(provider.initial());
    let (a, b) = (
        fx.entry(Answer::Provider(&provider)),
        fx.entry(Answer::Provider(&provider)),
    );
    let first = block_on(req(&a, KEY, 0));
    let second = block_on(req(&b, KEY, 0));
    assert_eq!(second, Got::Elsewhere);
    assert_eq!(session(&fx, &b, &[(0, first), (0, second)]), None);
}
