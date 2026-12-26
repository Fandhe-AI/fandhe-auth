//! 時刻・期限・乱数から作る ID を引数で受ける判定の property test（`DPOL-3`）。枠は `purity_frame`。
//!
//! 同じ入力から 2 回流して出力が一致することを確かめる。入力は strategy 側で `Generated` に包み、比較は固定の文言の `prop_assert!` で、値を書式に入れない。

use crate::access_claims::jti::new_access_jti;
use crate::attempt_gate::AttemptDecision;
use crate::attempt_gate::fake::{FakeAttemptGate, Injected};
use crate::db_contract::outbox_lease_expires_at_ms;
use crate::invitation::{
    InviteRecord, InviteRecordView, InviteUseState, InviteValueFormat, check_value_reason,
    decide_reason,
};
use crate::ports::fixed::ScriptedRng;
use crate::purity_frame::{Generated, config, same_output};
use fandhe_auth_secret::SecretString;
use proptest::prelude::*;
use std::future::Future;
use std::num::NonZeroU32;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

fn use_state() -> impl Strategy<Value = InviteUseState> {
    prop_oneof![
        Just(InviteUseState::Unused),
        Just(InviteUseState::Consumed),
        Just(InviteUseState::Revoked),
    ]
}

/// 招待の判定。`None` は該当なし。
fn record() -> impl Strategy<Value = Option<(i64, InviteUseState)>> {
    proptest::option::of((any::<i64>(), use_state()))
}

fn decide(rec: Option<(i64, InviteUseState)>, now_ms: i64) -> Result<(), bool> {
    // 印は試験の固定の値から作る。判定は時刻と記録だけで決まる。
    let format = InviteValueFormat::new(8, 16).unwrap();
    let gate = FakeAttemptGate::always(Injected::Respond(AttemptDecision::Allow));
    let value = SecretString::new("ABCDEFGH1234");
    let mut f = pin!(check_value_reason(&gate, Some(&value), &format));
    let Poll::Ready(checked) = f.as_mut().poll(&mut Context::from_waker(Waker::noop())) else {
        panic!("not ready");
    };
    let checked = checked.unwrap();
    let record = match rec {
        None => InviteRecord::NotFound,
        Some((exp, st)) => InviteRecord::Found(InviteRecordView::new(exp, st)),
    };
    // 理由は区別せず成否だけに写す（InviteStartAccepted は比較できない）。
    decide_reason(checked, &record, now_ms)
        .map(|_| ())
        .map_err(|_| true)
}

proptest! {
    #![proptest_config(config())]

    #[test]
    fn dpol3_invite_decision_is_same_for_same_time_and_record(g in (record(), any::<i64>()).prop_map(Generated)) {
        let (rec, now) = g.0;
        prop_assert!(same_output(|| decide(rec, now)), "invite decision differs between runs");
    }

    #[test]
    fn dpol3_invite_accepted_only_when_unused_and_before_expiry(g in (record(), any::<i64>()).prop_map(Generated)) {
        let (rec, now) = g.0;
        let expected = matches!(rec, Some((exp, InviteUseState::Unused)) if now < exp);
        prop_assert!(decide(rec, now).is_ok() == expected, "acceptance differs from rule");
    }

    #[test]
    fn dpol3_outbox_lease_expiry_is_same_and_checked_add(g in (any::<i64>(), 1u32..).prop_map(Generated)) {
        let (now, lease) = g.0;
        let lease = NonZeroU32::new(lease).unwrap();
        prop_assert!(
            same_output(|| outbox_lease_expires_at_ms(now, lease)),
            "lease expiry differs between runs"
        );
        prop_assert!(
            outbox_lease_expires_at_ms(now, lease) == now.checked_add(i64::from(lease.get())),
            "lease expiry differs from checked add"
        );
    }

    #[test]
    fn dpol3_access_jti_is_same_for_same_random_bytes(g in proptest::collection::vec(any::<u8>(), 0..=32).prop_map(Generated)) {
        let bytes = g.0;
        prop_assert!(
            same_output(|| new_access_jti(&ScriptedRng::new(&bytes))),
            "jti differs between runs"
        );
    }
}
