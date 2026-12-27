//! 招待の検証の入口 `verify_invitation` の契約の試験（#6264・#7982・`TASK-246`。`LIFE-4`・`THRT-25`・`AVLB-22`・`AUDB-16`）。
//! 値は実行時に生成し、秘密値らしい固定の値をコミットしない（`SECR-23`）。
//! 保存先は試験用で、書き込みの操作の呼び出しを数える。
// TODO(TASK-718): LIFE-4 のケース表のうち照会の分は `db-tests` の `invitation::lookup`。残りの扱いは #5232。

use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use core::pin::pin;
use core::task::{Context, Waker};

use super::{allow, run};
use crate::attempt_gate::fake::{FakeAttemptGate, Injected};
use crate::attempt_gate::{AttemptDecision, AttemptKind};
use crate::db_contract::{
    InvitationIssuance, InvitationRedemption, InvitationStore, PresentedInvitation, PrincipalId,
    Recorded, RegistrationAttempt, RegistrationReplay, ReinvitationRedemption, Rejection,
    StoreError,
};
use crate::invitation::{
    InvitationVerifyError, InviteRecord, InviteRecordView, InviteRejectReason, InviteUseState,
    InviteValueFormat, VerifiedInvitation, check_value_reason, verify_invitation,
};
use fandhe_auth_secret::SecretString;

const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const N: usize = 100;
const NOW: i64 = 1_000;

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

/// 試験用の照会。種は「値 → 見え方」。呼び出しの数と受けた値を記録する。
struct FakeLookup {
    seed: Vec<(SecretString, InviteRecordView)>,
    fail: bool,
    calls: AtomicUsize,
    writes: AtomicUsize,
    received: Mutex<Vec<SecretString>>,
}

// SECR-11・SECR-13: 手書きの Debug は固定の文字列だけを出す（seed・received の値を出さない）。
impl std::fmt::Debug for FakeLookup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FakeLookup")
    }
}

impl FakeLookup {
    fn new(seed: Vec<(SecretString, InviteRecordView)>, fail: bool) -> Self {
        Self {
            seed,
            fail,
            calls: AtomicUsize::new(0),
            writes: AtomicUsize::new(0),
            received: Mutex::new(Vec::new()),
        }
    }
}

impl FakeLookup {
    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    fn writes(&self) -> usize {
        self.writes.load(Ordering::SeqCst)
    }

    fn received(&self) -> Vec<SecretString> {
        self.received.lock().unwrap().clone()
    }

    fn write<T>(&self) -> Result<T, StoreError> {
        self.writes.fetch_add(1, Ordering::SeqCst);
        Err(StoreError::Unknown)
    }
}

#[cfg(test)]
impl InvitationStore for FakeLookup {
    async fn redeem_invitation(
        &self,
        _: Recorded<InvitationRedemption>,
        _: i64,
    ) -> Result<(), StoreError> {
        self.write()
    }
    async fn redeem_reinvitation(
        &self,
        _: Recorded<ReinvitationRedemption>,
        _: i64,
    ) -> Result<PrincipalId, StoreError> {
        self.write()
    }
    async fn record_registration_attempt(
        &self,
        _: Recorded<RegistrationAttempt>,
    ) -> Result<(), StoreError> {
        self.write()
    }
    async fn issue_invitation(&self, _: Recorded<InvitationIssuance>) -> Result<(), StoreError> {
        self.write()
    }
    async fn match_registration_attempt(
        &self,
        _: &RegistrationReplay,
    ) -> Result<Option<PrincipalId>, StoreError> {
        Err(StoreError::Unknown)
    }
    async fn find_invitation(
        &self,
        invitation: &PresentedInvitation,
    ) -> Result<InviteRecord, StoreError> {
        let presented = invitation.secret();
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.received.lock().unwrap().push(presented.clone());
        if self.fail {
            // 招待の状態を表すように見える種類を返し、外へ漏れないことを確かめる。
            return Err(StoreError::Rejected(Rejection::Expired));
        }
        Ok(self
            .seed
            .iter()
            .find(|(k, _)| k.expose() == presented.expose())
            .map_or(InviteRecord::NotFound, |(_, v)| InviteRecord::Found(*v)))
    }
}

fn seeded(i: usize, state: InviteUseState, exp: i64, fail: bool) -> FakeLookup {
    FakeLookup::new(
        vec![(valid_value(i), InviteRecordView::new(exp, state))],
        fail,
    )
}

fn deny() -> FakeAttemptGate {
    FakeAttemptGate::always(Injected::Respond(AttemptDecision::Deny))
}

fn presented(value: Option<&SecretString>) -> Option<PresentedInvitation> {
    value.and_then(|v| PresentedInvitation::new(v.clone()))
}

fn verify(
    gate: &FakeAttemptGate,
    value: Option<&SecretString>,
    format: &InviteValueFormat,
    lookup: &FakeLookup,
    now: i64,
) -> Result<VerifiedInvitation, InvitationVerifyError> {
    run(verify_invitation(
        gate,
        lookup,
        presented(value),
        format,
        now,
    ))
}

/// 前段が許可する入口の呼び出し。
fn start(
    value: Option<&SecretString>,
    format: &InviteValueFormat,
    lookup: &FakeLookup,
    now: i64,
) -> Result<VerifiedInvitation, InvitationVerifyError> {
    verify(&allow(), value, format, lookup, now)
}

/// 有効・値なし・不正な形。
fn inputs() -> [Option<SecretString>; 3] {
    [
        Some(valid_value(1)),
        None,
        Some(SecretString::new("a b".to_string())),
    ]
}

const INVALID: Option<InvitationVerifyError> = Some(InvitationVerifyError::Invalid);

// LIFE-4: 招待なしでは成立 0 件で、照会も呼ばない。
#[test]
fn missing_never_starts_and_never_looks_up() {
    for i in 0..N {
        let l = seeded(i, InviteUseState::Unused, i64::MAX, false);
        let r = start(None, &format(), &l, NOW);
        assert_eq!(r.err(), INVALID);
        assert_eq!(l.calls(), 0);
    }
}

// LIFE-4: 不正な形は成立 0 件で、照会も呼ばない。
#[test]
fn malformed_never_starts_and_never_looks_up() {
    let mut bad: Vec<SecretString> = vec![
        SecretString::new(String::new()),
        SecretString::new("a".repeat(15)),
        SecretString::new("a".repeat(65)),
    ];
    for i in 0..N {
        let mut s = valid_value(i).expose().to_string();
        let pos = i % s.len();
        let ch = ["+", "/", "=", " ", "\u{3042}", "\u{0}", "\n", "\u{7f}"][i % 8];
        s.replace_range(pos..=pos, ch);
        bad.push(SecretString::new(s));
    }
    for b in bad {
        let l = seeded(0, InviteUseState::Unused, i64::MAX, false);
        let r = start(Some(&b), &format(), &l, NOW);
        assert_eq!(r.err(), INVALID);
        assert_eq!(l.calls(), 0);
    }
}

// LIFE-4・THRT-25: 不明な値は成立 0 件。照会の失敗とは区別され、Invalid になる。
#[test]
fn unknown_never_starts() {
    for i in 0..N {
        let l = seeded(i + 1000, InviteUseState::Unused, i64::MAX, false);
        let v = valid_value(i);
        let r = start(Some(&v), &format(), &l, NOW);
        assert_eq!(r.err(), INVALID);
        assert_eq!(l.calls(), 1);
    }
}

// LIFE-4: 使用済み・失効・期限切れ（exp ちょうども）は成立 0 件（AUDB-16）。
#[test]
fn consumed_revoked_expired_never_start() {
    for i in 0..N {
        let v = valid_value(i);
        for (state, exp) in [
            (InviteUseState::Consumed, i64::MAX),
            (InviteUseState::Revoked, i64::MAX),
            (InviteUseState::Unused, NOW),
            (InviteUseState::Unused, NOW - 1),
        ] {
            let l = seeded(i, state, exp, false);
            let r = start(Some(&v), &format(), &l, NOW);
            assert_eq!(r.err(), INVALID);
        }
    }
}

// AVLB-22: 照会の失敗は、種が有効でも成立 0 件で LookupFailed。
#[test]
fn lookup_failure_never_starts() {
    for i in 0..N {
        let l = seeded(i, InviteUseState::Unused, i64::MAX, true);
        let v = valid_value(i);
        let r = start(Some(&v), &format(), &l, NOW);
        assert_eq!(r.err(), Some(InvitationVerifyError::LookupFailed));
    }
}

// 陽性対照: 未使用・now < exp の正しい値は 100/100 成立する。照会に渡る値は提示した値と等しい。
#[test]
fn valid_invitation_starts_with_same_value() {
    let mut ok = 0;
    for i in 0..N {
        let l = seeded(i, InviteUseState::Unused, NOW + 1, false);
        let v = valid_value(i);
        if start(Some(&v), &format(), &l, NOW).is_ok() {
            ok += 1;
        }
        assert_eq!(l.calls(), 1);
        // SECR-23: 値を panic 出力に載せないよう、比較式だけを assert! に渡す。
        assert!(
            l.received()[0].expose() == v.expose(),
            "presented value was not passed through unchanged"
        );
    }
    assert_eq!(ok, N);
}

// THRT-25・SECR-11: 拒否の Debug は固定で、値・理由を含まない。
#[test]
fn error_debug_is_fixed() {
    let v = valid_value(1);
    let l = seeded(1, InviteUseState::Consumed, i64::MAX, false);
    let e = start(Some(&v), &format(), &l, NOW).err().unwrap();
    assert_eq!(format!("{e:?}"), "InvitationVerifyError");
    assert!(!format!("{e:#?}").contains(v.expose()));
}

// SECR-13・SECR-21・SECR-30: 秘密値を持つ試験の入れ物の Debug（{:?}・{:#?}）は seed・received の値を含まない。
#[test]
fn fake_lookup_debug_hides_values() {
    let v = valid_value(3);
    let l = seeded(3, InviteUseState::Consumed, i64::MAX, false);
    let _ = start(Some(&v), &format(), &l, NOW);
    assert_eq!(l.received().len(), 1);
    for out in [format!("{l:?}"), format!("{l:#?}")] {
        assert_eq!(out, "FakeLookup");
        assert!(!out.contains(v.expose()));
    }
}

// 検証の間の保存先への書き込みは、成否によらず 0 回（`find_invitation` だけ）。
#[test]
fn verification_never_writes() {
    let v = valid_value(2);
    for (state, exp, fail) in [
        (InviteUseState::Unused, i64::MAX, false),
        (InviteUseState::Consumed, i64::MAX, false),
        (InviteUseState::Revoked, i64::MAX, false),
        (InviteUseState::Unused, NOW, false),
        (InviteUseState::Unused, i64::MAX, true),
    ] {
        let l = seeded(2, state, exp, fail);
        let _ = start(Some(&v), &format(), &l, NOW);
        assert_eq!((l.calls(), l.writes()), (1, 0));
    }
}

// SECR-11: 成功の結果は検証した値を持ち、Debug は固定の文字列。
#[test]
fn verified_result_carries_the_verified_value() {
    let v = valid_value(4);
    let l = seeded(4, InviteUseState::Unused, i64::MAX, false);
    let verified = start(Some(&v), &format(), &l, NOW).unwrap();
    // SECR-23: 値を panic 出力に載せないよう、比較式だけを assert! に渡す。
    assert!(verified.invitation().secret().expose() == v.expose());
    for out in [format!("{verified:?}"), format!("{verified:#?}")] {
        assert_eq!(out, "VerifiedInvitation");
    }
}

// HOST-26・#7982: 1 回だけ許可する口に 2 つの別の値を続けて渡すと、2 つ目は Invalid で照会 0 回。
#[test]
fn one_admission_verifies_only_one_of_two_values() {
    let (a, b) = (valid_value(1), valid_value(2));
    let l = FakeLookup::new(
        vec![
            (
                a.clone(),
                InviteRecordView::new(i64::MAX, InviteUseState::Unused),
            ),
            (
                b.clone(),
                InviteRecordView::new(i64::MAX, InviteUseState::Unused),
            ),
        ],
        false,
    );
    let gate = FakeAttemptGate::scripted([Injected::Respond(AttemptDecision::Allow)]);
    assert!(verify(&gate, Some(&a), &format(), &l, NOW).is_ok());
    assert_eq!(verify(&gate, Some(&b), &format(), &l, NOW).err(), INVALID);
    assert_eq!(l.calls(), 1);
    assert!(l.received()[0].expose() == a.expose());
    // 陽性対照: 2 つ目の値は、改めて許可されれば通る。
    assert!(start(Some(&b), &format(), &l, NOW).is_ok());
}

// HOST-26: 前段が拒否なら、有効な招待でも成立 0 件・照会 0 件（消費の口は無い）。
#[test]
fn denied_attempt_never_starts_and_never_looks_up() {
    for value in inputs() {
        let gate = deny();
        let l = seeded(1, InviteUseState::Unused, i64::MAX, false);
        let r = verify(&gate, value.as_ref(), &format(), &l, NOW);
        assert_eq!(r.err(), INVALID);
        assert_eq!(l.calls(), 0);
        assert_eq!(gate.calls(), 1);
    }
}

// HOST-26: 拒否は値の検査より先で、不正な形・値なしでも理由は NotAdmitted（検証 0 件）。
#[test]
fn denial_precedes_value_checks() {
    for value in inputs() {
        let r = run(check_value_reason(&deny(), value.as_ref(), &format()));
        assert_eq!(r.err(), Some(InviteRejectReason::NotAdmitted));
    }
}

// HOST-26: 前段が返らなければ検査にも照会にも進まない。future を捨てた後も同じ。
#[test]
fn no_response_never_reaches_lookup() {
    let gate = FakeAttemptGate::always(Injected::NoResponse);
    let l = seeded(1, InviteUseState::Unused, i64::MAX, false);
    let v = valid_value(1);
    let format = format();
    {
        let mut f = pin!(verify_invitation(
            &gate,
            &l,
            presented(Some(&v)),
            &format,
            NOW
        ));
        let mut cx = Context::from_waker(Waker::noop());
        for _ in 0..3 {
            assert!(f.as_mut().poll(&mut cx).is_pending());
        }
    }
    assert_eq!(l.calls(), 0);
    assert_eq!(gate.calls(), 1);
}

// HOST-26: 成否と理由によらず 1 回の試行で 1 回だけ呼び、値も本人も渡さない。
#[test]
fn each_attempt_asks_exactly_once() {
    let v = valid_value(1);
    let mut cases: Vec<(Option<SecretString>, FakeLookup)> = vec![
        (None, seeded(1, InviteUseState::Unused, i64::MAX, false)),
        (
            Some(SecretString::new("a b".to_string())),
            seeded(1, InviteUseState::Unused, i64::MAX, false),
        ),
    ];
    for (state, exp, fail) in [
        (InviteUseState::Unused, i64::MAX, false),
        (InviteUseState::Consumed, i64::MAX, false),
        (InviteUseState::Revoked, i64::MAX, false),
        (InviteUseState::Unused, NOW, false),
        (InviteUseState::Unused, i64::MAX, true),
    ] {
        cases.push((Some(v.clone()), seeded(1, state, exp, fail)));
    }
    cases.push((
        Some(valid_value(2)),
        seeded(1, InviteUseState::Unused, i64::MAX, false),
    ));
    for (value, l) in &cases {
        let gate = allow();
        let _ = verify(&gate, value.as_ref(), &format(), l, NOW);
        assert_eq!(gate.calls(), 1);
        assert_eq!(gate.requests(), vec![(AttemptKind::Invitation, None)]);
    }
}

/// 常に許可する口の試験で続けて渡す件数（上限の値ではない）。
const REPEATED_ATTEMPTS: usize = 100;

// HOST-26: 本体は数えず止めない。常に許可する口の構成には前段の制限が無く、本体の要求を満たす構成と
// 読まない（`D-2026-12-03-20` の (4)(c)(i)）。
#[test]
fn always_allowing_gate_is_never_stopped_by_the_core() {
    let gate = allow();
    let l = seeded(0, InviteUseState::Unused, i64::MAX, false);
    let try_value = |v: &SecretString| verify(&gate, Some(v), &format(), &l, NOW);
    for i in 1..=REPEATED_ATTEMPTS {
        assert_eq!(
            try_value(&valid_value(i)).err(),
            Some(InvitationVerifyError::Invalid)
        );
    }
    assert_eq!(gate.calls(), REPEATED_ATTEMPTS);
    assert_eq!(l.calls(), REPEATED_ATTEMPTS);
    assert!(try_value(&valid_value(0)).is_ok());
}

/// 照会の時点の前段の呼び出し回数を記録する保存先。
struct OrderLookup<'a> {
    gate: &'a FakeAttemptGate,
    seen: Mutex<Option<usize>>,
}

#[cfg(test)]
impl InvitationStore for OrderLookup<'_> {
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
    async fn find_invitation(&self, _: &PresentedInvitation) -> Result<InviteRecord, StoreError> {
        *self.seen.lock().unwrap() = Some(self.gate.calls());
        Ok(InviteRecord::NotFound)
    }
}

// HOST-26: 照会より先に前段を呼ぶ。
#[test]
fn gate_is_asked_before_lookup() {
    let gate = allow();
    let l = OrderLookup {
        gate: &gate,
        seen: Mutex::new(None),
    };
    let v = valid_value(1);
    let _ = run(verify_invitation(
        &gate,
        &l,
        presented(Some(&v)),
        &format(),
        NOW,
    ));
    assert_eq!(*l.seen.lock().unwrap(), Some(1));
}

// HOST-26: 許可は持ち越さず、次の試行は改めて問う。
#[test]
fn permission_is_not_reused() {
    let gate = FakeAttemptGate::scripted([Injected::Respond(AttemptDecision::Allow)]);
    let l = seeded(1, InviteUseState::Unused, i64::MAX, false);
    let v = valid_value(1);
    let first = verify(&gate, Some(&v), &format(), &l, NOW);
    assert!(first.is_ok());
    let second = verify(&gate, Some(&v), &format(), &l, NOW);
    assert_eq!(second.err(), INVALID);
    assert_eq!(l.calls(), 1);
    assert_eq!(gate.calls(), 2);
}

// HOST-25: 公開の入口の future は Send。
#[test]
fn verify_future_is_send() {
    fn assert_send<T: Send>(_: &T) {}
    let gate = allow();
    let l = seeded(1, InviteUseState::Unused, i64::MAX, false);
    let format = format();
    assert_send(&verify_invitation(&gate, &l, None, &format, NOW));
}
