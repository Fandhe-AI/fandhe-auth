//! 招待の検証 `verify_invitation` の公開 API の試験（#411・#7982・`TASK-246`。`LIFE-4`・`THRT-25`・`AUDB-16`）。
//! 値は実行時に生成し、秘密値らしい固定の値をコミットしない。

mod invitation_fixed_store;

use core::future::Future;
use core::pin::pin;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};

use fandhe_auth_core::attempt_gate::{AttemptDecision, AttemptGate, AttemptKind};
use fandhe_auth_core::db_contract::{
    InvitationRedemption, InvitationStore, PresentedInvitation, PrincipalId, Recorded,
    RegistrationAttempt, RegistrationReplay, ReinvitationRedemption, StoreError,
};
use fandhe_auth_core::invitation::{
    InvitationVerifyError, InviteRecord, InviteRecordView, InviteUseState, InviteValueFormat,
    VerifiedInvitation, verify_invitation,
};
use fandhe_auth_secret::SecretString;
use invitation_fixed_store::Fixed;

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

fn verify(
    gate: &impl AttemptGate,
    value: Option<&SecretString>,
    record: &InviteRecord,
    now: i64,
) -> Result<VerifiedInvitation, InvitationVerifyError> {
    let presented = value.and_then(|v| PresentedInvitation::new(v.clone()));
    let format = format();
    let store = Fixed(*record);
    run(verify_invitation(gate, &store, presented, &format, now))
}

fn start(
    value: Option<&SecretString>,
    record: &InviteRecord,
    now: i64,
) -> Result<(), InvitationVerifyError> {
    verify(&ALLOW, value, record, now).map(|_| ())
}

const INVALID: InvitationVerifyError = InvitationVerifyError::Invalid;

// LIFE-4: 招待なしでは成立 0 件。
#[test]
fn missing_never_starts() {
    for i in 0..100 {
        let r = found(InviteUseState::Unused, i64::MAX);
        assert_eq!(start(None, &r, i as i64), Err(INVALID));
    }
}

// LIFE-4: 不明な値（形は正しい）では成立 0 件。
#[test]
fn unknown_never_starts() {
    for i in 0..100 {
        let v = valid_value(i);
        assert_eq!(start(Some(&v), &InviteRecord::NotFound, 0), Err(INVALID));
    }
}

// LIFE-4: 不正な形は、有効な行があっても成立 0 件（照会 0 回は crate 内の verify_tests）。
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
        let r = found(InviteUseState::Unused, i64::MAX);
        assert_eq!(start(Some(&v), &r, 0), Err(INVALID));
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
            assert_eq!(s, "InvitationVerifyError");
            assert!(!s.contains(v.expose()));
        }
    }
}

// HOST-26: 前段が拒否なら、有効な招待でも Invalid。
#[test]
fn denied_attempt_is_rejected_as_invalid() {
    let gate = FixedGate(AttemptDecision::Deny);
    let r = found(InviteUseState::Unused, i64::MAX);
    for i in 0..100 {
        let v = valid_value(i);
        assert_eq!(verify(&gate, Some(&v), &r, 0).err(), Some(INVALID));
    }
}

/// 照会の操作を上書きしない保存先（既定の実装のまま）。
struct NoLookup;

impl InvitationStore for NoLookup {
    async fn redeem_invitation(
        &self,
        _: Recorded<InvitationRedemption>,
        _: i64,
    ) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }
    async fn redeem_reinvitation(
        &self,
        _: Recorded<ReinvitationRedemption>,
        _: i64,
    ) -> Result<PrincipalId, StoreError> {
        Err(StoreError::Unknown)
    }
    async fn record_registration_attempt(
        &self,
        _: Recorded<RegistrationAttempt>,
    ) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }
    async fn match_registration_attempt(
        &self,
        _: &RegistrationReplay,
    ) -> Result<Option<PrincipalId>, StoreError> {
        Err(StoreError::Unknown)
    }
}

// HOST-23: 照会の既定の実装は未対応の誤りで、有効な形の値でも成立しない（fail-closed）。
#[test]
fn default_lookup_fails_closed() {
    let v = valid_value(2);
    let presented = PresentedInvitation::new(v.clone());
    let format = format();
    let r = run(verify_invitation(&ALLOW, &NoLookup, presented, &format, 0));
    assert_eq!(r.err(), Some(InvitationVerifyError::LookupFailed));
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

// HOST-26・#7982: 1 回の検証につき 1 回問い、1 回の許可で成立するのは 1 つの値だけ。
// 結果は検証した値を持つので、別の値の判定には使えない。
#[test]
fn one_admission_verifies_only_one_value() {
    for (once, accepted) in [(true, 1), (false, 100)] {
        let gate = CountingGate {
            once,
            calls: AtomicUsize::new(0),
        };
        let r = found(InviteUseState::Unused, i64::MAX);
        let mut ok = 0;
        for i in 0..100 {
            let v = valid_value(i);
            if let Ok(verified) = verify(&gate, Some(&v), &r, 0) {
                // SECR-23: 値を panic 出力に載せないよう、比較式だけを assert! に渡す。
                assert!(verified.invitation().secret().expose() == v.expose());
                ok += 1;
            }
        }
        assert_eq!(ok, accepted);
        assert_eq!(gate.calls.load(Ordering::SeqCst), 100);
    }
}
