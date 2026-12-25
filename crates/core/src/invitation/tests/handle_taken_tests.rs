//! 使用済みハンドルの見せ分けの試験（#413・`TASK-246` の 3/6。`LIFE-13`・`THRT-25`・`AUDB-16`）。
//! 〔仮想〕の単体試験で、`LIFE-13` を満たしたことを意味しない（HTTP の列挙の試験〔実機〕は組込み先。`ACPT-7`）。
//! 値は実行時に生成し、秘密値らしい固定の値をコミットしない（`SECR-23`）。

use std::cell::Cell;
use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use crate::attempt_gate::AttemptDecision;
use crate::attempt_gate::fake::{FakeAttemptGate, Injected};
use crate::invitation::{
    HandleState, HandleTaken, InviteRecord, InviteRecordView, InviteStartAccepted, InviteUseState,
    InviteValueFormat, check_value_reason, decide_reason, decide_registration_handle,
};
use fandhe_auth_secret::SecretString;

const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const N: usize = 100;
const NOW: i64 = 1_000;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Outcome {
    InviteInvalid,
    HandleTaken,
}

fn format() -> InviteValueFormat {
    InviteValueFormat::new(16, 64).unwrap()
}

fn valid_value(i: usize) -> SecretString {
    let len = 16 + (i % 40);
    SecretString::new(
        (0..len)
            .map(|k| ALPHABET[(i * 31 + k * 7 + k * k) % ALPHABET.len()] as char)
            .collect::<String>(),
    )
}

/// 合成フロー。招待の判定が通ったときだけハンドルの状態を取得して判定する。
fn start(
    value: Option<&SecretString>,
    record: &InviteRecord,
    now: i64,
    handle: HandleState,
    calls: &Cell<usize>,
) -> Result<(), Outcome> {
    let gate = FakeAttemptGate::always(Injected::Respond(AttemptDecision::Allow));
    let format = format();
    let mut f = pin!(check_value_reason(&gate, value, &format));
    let Poll::Ready(checked) = f.as_mut().poll(&mut Context::from_waker(Waker::noop())) else {
        panic!("not ready");
    };
    let checked = checked.map_err(|_| Outcome::InviteInvalid)?;
    let accepted = decide_reason(checked, record, now).map_err(|_| Outcome::InviteInvalid)?;
    calls.set(calls.get() + 1);
    decide_registration_handle(&accepted, handle).map_err(|HandleTaken| Outcome::HandleTaken)
}

fn found(exp: i64, state: InviteUseState) -> InviteRecord {
    InviteRecord::Found(InviteRecordView::new(exp, state))
}

// LIFE-13: 招待を持たない者には使用済みかどうかが分からない（差 0・取得 0 件）。
#[test]
fn without_valid_invite_handle_state_is_invisible() {
    let bad_shape = SecretString::new("short".to_string());
    for i in 0..N {
        let v = valid_value(i);
        let i = i64::try_from(i).unwrap();
        let cases: [(Option<&SecretString>, InviteRecord, i64); 7] = [
            (None, found(i64::MAX, InviteUseState::Unused), NOW),
            (
                Some(&bad_shape),
                found(i64::MAX, InviteUseState::Unused),
                NOW,
            ),
            (Some(&v), InviteRecord::NotFound, NOW),
            (Some(&v), found(i64::MAX, InviteUseState::Consumed), NOW),
            (Some(&v), found(i64::MAX, InviteUseState::Revoked), NOW),
            (Some(&v), found(NOW - 1 - i, InviteUseState::Unused), NOW),
            (Some(&v), found(NOW, InviteUseState::Unused), NOW),
        ];
        for (value, record, now) in &cases {
            let calls = Cell::new(0);
            let a = start(*value, record, *now, HandleState::Available, &calls);
            let t = start(*value, record, *now, HandleState::Taken, &calls);
            assert_eq!(a, Err(Outcome::InviteInvalid));
            assert_eq!(a, t);
            assert_eq!(calls.get(), 0);
        }
    }
}

// LIFE-13: 有効な招待を持つ者にだけ使用済みが分かる（陽性対照）。
#[test]
fn with_valid_invite_taken_is_visible() {
    let calls = Cell::new(0);
    for i in 0..N {
        let v = valid_value(i);
        let rec = found(NOW + 1 + i64::try_from(i).unwrap(), InviteUseState::Unused);
        let t = start(Some(&v), &rec, NOW, HandleState::Taken, &calls);
        let a = start(Some(&v), &rec, NOW, HandleState::Available, &calls);
        assert_eq!(t, Err(Outcome::HandleTaken));
        assert_eq!(a, Ok(()));
    }
    assert_eq!(calls.get(), 2 * N);
}

// LIFE-13: 印なしでは呼べない（署名の固定）。
#[test]
fn signature_requires_the_start_marker() {
    let _: fn(&InviteStartAccepted, HandleState) -> Result<(), HandleTaken> =
        decide_registration_handle;
}

// SECR-11・THRT-25: Debug は固定の文字列だけで、列挙子名を出さない。
#[test]
fn debug_is_fixed() {
    assert_eq!(format!("{HandleTaken:?}"), "HandleTaken");
    assert_eq!(format!("{HandleTaken:#?}"), "HandleTaken");
    for s in [HandleState::Available, HandleState::Taken] {
        for out in [format!("{s:?}"), format!("{s:#?}")] {
            assert_eq!(out, "HandleState");
        }
    }
}
