//! デバイスコードの状態の遷移表の試験（TASK-591 1/4。AUDB-13・DGRT-10・DGRT-34）。
//!
//! 〔モック〕型の確認だけで、AUDB-13 の充足の根拠にならない。同時・交換・変異は後続の段で扱う。

use fandhe_auth_core::db_contract::{DeviceRequestState as S, DeviceRequestStep as T};

/// 試験側に独立に書いた、許す遷移（今の状態, 種類, 次の状態）。
const ALLOWED: [(S, T, S); 5] = [
    (S::Pending, T::Approve, S::Approved),
    (S::Pending, T::Deny, S::Denied),
    (S::Pending, T::Expire, S::Expired),
    (S::Approved, T::Exchange, S::Exchanged),
    (S::Approved, T::Expire, S::Expired),
];

#[test]
fn table_matches_expected_for_all_20_pairs() {
    let mut allowed = 0;
    for s in S::ALL {
        for t in T::ALL {
            let expect = ALLOWED
                .iter()
                .find(|(a, b, _)| *a == s && *b == t)
                .map(|(_, _, n)| *n);
            assert_eq!(s.after(t), expect, "{s:?} {t:?}");
            allowed += usize::from(expect.is_some());
        }
    }
    assert_eq!(allowed, 5);
}

#[test]
fn terminal_states_have_no_outgoing() {
    for s in [S::Denied, S::Exchanged, S::Expired] {
        assert!(s.is_terminal());
        assert!(T::ALL.iter().all(|t| s.after(*t).is_none()), "{s:?}");
    }
    assert!(!S::Pending.is_terminal());
    assert!(!S::Approved.is_terminal());
}

#[test]
fn no_self_or_backward_transitions() {
    for s in S::ALL {
        for t in T::ALL {
            if let Some(n) = s.after(t) {
                assert_ne!(n, s, "self {s:?} {t:?}");
                // 逆向きの組が許されていない。
                assert!(
                    T::ALL.iter().all(|u| n.after(*u) != Some(s)),
                    "{s:?}->{n:?}"
                );
            }
        }
    }
}

#[test]
fn every_state_reaches_terminal_within_three_steps() {
    for s in S::ALL {
        let mut frontier = vec![s];
        for _ in 0..3 {
            frontier = frontier
                .iter()
                .flat_map(|x| T::ALL.iter().filter_map(|t| x.after(*t)))
                .collect();
        }
        // 3 歩後に残る状態は無い（閉路が無く、最長でも 2 歩で終端）。
        assert!(frontier.is_empty(), "{s:?}");
    }
}

#[test]
fn exchange_only_from_approved() {
    for s in S::ALL {
        let r = s.after(T::Exchange);
        assert_eq!(r, (s == S::Approved).then_some(S::Exchanged), "{s:?}");
    }
    let into_exchanged = ALLOWED
        .iter()
        .filter(|(_, _, n)| *n == S::Exchanged)
        .count();
    assert_eq!(into_exchanged, 1);
}

#[test]
fn all_lists_are_distinct_and_initial_is_pending() {
    for (i, a) in S::ALL.iter().enumerate() {
        assert!(S::ALL.iter().skip(i + 1).all(|b| a != b));
    }
    for (i, a) in T::ALL.iter().enumerate() {
        assert!(T::ALL.iter().skip(i + 1).all(|b| a != b));
    }
    assert_eq!(S::INITIAL, S::Pending);
}
