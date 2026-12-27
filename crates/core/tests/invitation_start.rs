//! 招待の開始の判定の公開 API の試験（#411・`TASK-246` 1/6。`LIFE-4`・`THRT-25`・`AUDB-16`）。
//! 値は実行時に生成し、秘密値らしい固定の値をコミットしない。

use core::future::Future;
use core::pin::pin;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};

use fandhe_auth_core::attempt_gate::{AttemptDecision, AttemptGate, AttemptKind};
use fandhe_auth_core::db_contract::PrincipalId;
use fandhe_auth_core::invitation::{
    InviteInvalid, InviteRecord, InviteRecordView, InviteUseState, InviteValueFormat,
    check_invite_value, decide_invite_start,
};
use fandhe_auth_secret::SecretString;

const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn format() -> InviteValueFormat {
    InviteValueFormat::new(16, 64).unwrap()
}

/// 試験用の決定的な生成（乱数 crate を足さない）。
fn valid_value(i: usize) -> SecretString {
    let len = 16 + (i % 40);
    let s: String = (0..len)
        .map(|k| ALPHABET[(i * 31 + k * 7 + k * k) % ALPHABET.len()] as char)
        .collect();
    SecretString::new(s)
}

fn found(state: InviteUseState, exp: i64) -> InviteRecord {
    InviteRecord::Found(InviteRecordView::new(exp, state))
}

/// 前段の固定の答えを返す試験用の口（`HOST-26`）。
struct FixedGate(AttemptDecision);

impl AttemptGate for FixedGate {
    async fn admit(&self, _: AttemptKind, _: Option<&PrincipalId>) -> AttemptDecision {
        self.0
    }
}

fn run<T>(f: impl Future<Output = T>) -> T {
    let mut f = pin!(f);
    match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("not ready"),
    }
}

const ALLOW: FixedGate = FixedGate(AttemptDecision::Allow);

fn start(
    value: Option<&SecretString>,
    record: &InviteRecord,
    now: i64,
) -> Result<(), InviteInvalid> {
    let checked = run(check_invite_value(&ALLOW, value, &format()))?;
    decide_invite_start(checked, record, now).map(|_| ())
}

// LIFE-4: 招待なしでは成立 0 件。
#[test]
fn missing_never_starts() {
    for i in 0..100 {
        let r = found(InviteUseState::Unused, i64::MAX);
        assert_eq!(start(None, &r, i as i64), Err(InviteInvalid));
    }
}

// LIFE-4: 不明な値（形は正しい）では成立 0 件。
#[test]
fn unknown_never_starts() {
    for i in 0..100 {
        let v = valid_value(i);
        assert_eq!(
            start(Some(&v), &InviteRecord::NotFound, 0),
            Err(InviteInvalid)
        );
    }
}

// LIFE-4: 不正な形は照会に進まず、成立 0 件。
#[test]
fn malformed_never_starts() {
    let mut bad: Vec<String> = vec![String::new(), "a".repeat(15), "a".repeat(65)];
    for i in 0..100usize {
        let mut s = valid_value(i).expose().to_string();
        let pos = i % s.len();
        let bad_ch = ["+", "/", "=", " ", "\u{3042}", "\u{0}", "\n", "\u{7f}"][i % 8];
        s.replace_range(pos..=pos, bad_ch);
        bad.push(s);
    }
    assert!(bad.len() >= 100);
    for b in bad {
        let v = SecretString::new(b);
        assert!(run(check_invite_value(&ALLOW, Some(&v), &format())).is_err());
        let r = found(InviteUseState::Unused, i64::MAX);
        assert_eq!(start(Some(&v), &r, 0), Err(InviteInvalid));
    }
}

// LIFE-4: 使用済み、fail-closed の補いとして失効・期限切れも成立 0 件。
#[test]
fn consumed_revoked_expired_never_start() {
    for i in 0..100 {
        let v = valid_value(i);
        assert!(start(Some(&v), &found(InviteUseState::Consumed, i64::MAX), 0).is_err());
        assert!(start(Some(&v), &found(InviteUseState::Revoked, i64::MAX), 0).is_err());
        assert!(
            start(
                Some(&v),
                &found(InviteUseState::Unused, 1_000),
                1_000 + i as i64
            )
            .is_err()
        );
    }
}

// AUDB-16: exp - 1ms は成立（陽性対照）、exp と exp + 1ms は拒否。時刻は渡した値だけで決まる。
#[test]
fn expiry_boundary() {
    let v = valid_value(1);
    for exp in [1_000_i64, 0, 4_102_444_800_000] {
        let r = found(InviteUseState::Unused, exp);
        assert!(start(Some(&v), &r, exp - 1).is_ok());
        assert!(start(Some(&v), &r, exp).is_err());
        assert!(start(Some(&v), &r, exp + 1).is_err());
    }
}

// 陽性対照: 正しい入力は 100/100 成立する（常に拒否では通らない）。
#[test]
fn valid_always_starts() {
    for i in 0..100 {
        let v = valid_value(i);
        assert!(start(Some(&v), &found(InviteUseState::Unused, 10_000), 9_999).is_ok());
    }
}

// THRT-25: 拒否は 1 種類で、Debug は固定。値・理由を含まない。
#[test]
fn rejection_is_single_and_fixed() {
    let v = valid_value(3);
    let a = start(None, &InviteRecord::NotFound, 0).unwrap_err();
    let b = start(Some(&v), &InviteRecord::NotFound, 0).unwrap_err();
    let c = start(Some(&v), &found(InviteUseState::Consumed, 9), 0).unwrap_err();
    assert!(a == b && b == c);
    for e in [a, b, c] {
        for s in [format!("{e:?}"), format!("{e:#?}")] {
            assert_eq!(s, "InviteInvalid");
            assert!(!s.contains(v.expose()));
        }
    }
}

// HOST-26: 前段が拒否なら、有効な招待でも InviteInvalid。
#[test]
fn denied_attempt_is_rejected_as_invite_invalid() {
    let gate = FixedGate(AttemptDecision::Deny);
    for i in 0..100 {
        let v = valid_value(i);
        let r = run(check_invite_value(&gate, Some(&v), &format()));
        assert_eq!(r.err(), Some(InviteInvalid));
    }
}

/// 最初の 1 回だけ（`once` が偽なら毎回）許可し、呼び出しを数える口。
struct CountingGate {
    once: bool,
    calls: AtomicUsize,
}

impl AttemptGate for CountingGate {
    async fn admit(&self, _: AttemptKind, _: Option<&PrincipalId>) -> AttemptDecision {
        if self.calls.fetch_add(1, Ordering::SeqCst) == 0 || !self.once {
            AttemptDecision::Allow
        } else {
            AttemptDecision::Deny
        }
    }
}

// HOST-26: 1 回の検証につき 1 回問い、1 回の許可は別の値の検査を通さない。
// 得た印を別の値の判定に使えないことまでは示さない（#7982）。
#[test]
fn one_admission_checks_only_one_value() {
    for (once, accepted) in [(true, 1), (false, 100)] {
        let gate = CountingGate {
            once,
            calls: AtomicUsize::new(0),
        };
        let ok = (0..100)
            .filter(|&i| {
                let v = valid_value(i);
                run(check_invite_value(&gate, Some(&v), &format())).is_ok()
            })
            .count();
        assert_eq!(ok, accepted);
        assert_eq!(gate.calls.load(Ordering::SeqCst), 100);
    }
}
