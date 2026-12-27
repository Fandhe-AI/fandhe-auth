//! 復旧コードの検証と消費の試験。保存先は〔モック〕で、充足や確定の根拠にしない（`ACPT-7`）。
//! 失敗の表示に値を出さない（`SECR-23`）。

use std::future::Future;
use std::pin::pin;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

use fandhe_auth_secret::SecretString;

use super::{
    RECOVERY_SESSION_MAX_TTL_MS, RecoveryCodeVerifyError, RecoveryConfirmationAccepted,
    RecoveryRedeemError, RecoveryRequestId, VerifiedRecoveryCode,
    start_recovery_with_verified_codes, verify_recovery_code,
};
use crate::attempt_gate::fake::{FakeAttemptGate, Injected};
use crate::attempt_gate::{AttemptDecision, AttemptKind};
use crate::db_contract::{
    ChangeKind, PresentedRecoveryCode, PrincipalId, Recorded, RecoveryCodeId, RecoveryCodeReissue,
    RecoveryCodeRevocation, RecoveryCodeStore, RecoveryCompletion, RecoveryFlowStore,
    RecoveryStart, Rejection, SessionId, StoreError,
};
use crate::ports::fixed::FixedRng;
use crate::recovery_code_issue::generate_recovery_codes;
use crate::session_value::completion_tests::block_on;
use crate::uniform_failure::{RecoveryFailureReason, UniformFailure};

macro_rules! assert_not_impl {
    ($t:ty: $($bound:tt)+) => {
        const _: fn() = || {
            trait AmbiguousIfImpl<A> {
                fn some_item() {}
            }
            impl<T: ?Sized> AmbiguousIfImpl<()> for T {}
            impl<T: ?Sized + $($bound)+> AmbiguousIfImpl<u8> for T {}
            let _ = <$t as AmbiguousIfImpl<_>>::some_item;
        };
    };
}

// SECR-11: 2 つの印は、複製・比較・表示の口を持たない。
assert_not_impl!(VerifiedRecoveryCode: Clone);
assert_not_impl!(VerifiedRecoveryCode: PartialEq);
assert_not_impl!(VerifiedRecoveryCode: std::fmt::Display);
assert_not_impl!(RecoveryConfirmationAccepted: Clone);
assert_not_impl!(RecoveryConfirmationAccepted: PartialEq);
assert_not_impl!(RecoveryConfirmationAccepted: std::fmt::Display);

const NOW: i64 = 1_000;
const EXPIRY: i64 = 2_000;
const CONFIRM_EXPIRY: i64 = 1_500;

struct RedeemModelRow {
    owner: PrincipalId,
    id: Vec<u8>,
    secret: SecretString,
    used: bool,
}

#[derive(Default)]
struct RedeemModelState {
    rows: Vec<RedeemModelRow>,
    /// 発行した復旧セッションの本人と記録の種別。
    sessions: Vec<(PrincipalId, Vec<ChangeKind>)>,
    lookups: usize,
    starts: usize,
    /// 消費だけの操作などの、使わないはずの操作の回数。
    others: usize,
}

#[derive(Default)]
struct RedeemModelStore {
    state: Mutex<RedeemModelState>,
    lookup_fails: Option<StoreError>,
    start_fails: Option<StoreError>,
}

impl RedeemModelStore {
    fn other(&self) -> StoreError {
        self.state.lock().unwrap().others += 1;
        StoreError::Unknown
    }

    /// （照会, 開始, 使わないはずの操作）の回数。
    fn counts(&self) -> (usize, usize, usize) {
        let s = self.state.lock().unwrap();
        (s.lookups, s.starts, s.others)
    }

    fn used(&self) -> usize {
        self.state
            .lock()
            .unwrap()
            .rows
            .iter()
            .filter(|r| r.used)
            .count()
    }

    fn sessions(&self) -> usize {
        self.state.lock().unwrap().sessions.len()
    }
}

#[cfg(test)]
impl RecoveryCodeStore for RedeemModelStore {
    async fn consume_recovery_code(&self, _: &PresentedRecoveryCode) -> Result<(), StoreError> {
        Err(self.other())
    }

    async fn find_recovery_code_owner(
        &self,
        id: &RecoveryCodeId,
        secret: &SecretString,
    ) -> Result<Option<PrincipalId>, StoreError> {
        let mut s = self.state.lock().unwrap();
        s.lookups += 1;
        if let Some(e) = self.lookup_fails {
            return Err(e);
        }
        Ok(s.rows
            .iter()
            .find(|r| !r.used && r.id == id.as_bytes() && r.secret.expose() == secret.expose())
            .map(|r| r.owner.clone()))
    }

    async fn revoke_unused_recovery_codes(
        &self,
        _: Recorded<RecoveryCodeRevocation>,
    ) -> Result<(), StoreError> {
        Err(self.other())
    }

    async fn reissue_recovery_codes(
        &self,
        _: Recorded<RecoveryCodeReissue>,
    ) -> Result<(), StoreError> {
        Err(self.other())
    }
}

#[cfg(test)]
impl RecoveryFlowStore for RedeemModelStore {
    async fn start_recovery(&self, start: Recorded<RecoveryStart>) -> Result<(), StoreError> {
        let (start, records) = start.into_parts();
        let code = start.code();
        let mut s = self.state.lock().unwrap();
        s.starts += 1;
        if let Some(e) = self.start_fails {
            return Err(e);
        }
        let row = s
            .rows
            .iter_mut()
            .find(|r| {
                !r.used
                    && r.owner == *code.principal()
                    && r.id == code.id().as_bytes()
                    && r.secret.expose() == code.secret().expose()
            })
            .ok_or(StoreError::Rejected(Rejection::AlreadyConsumed))?;
        row.used = true;
        s.sessions.push((
            code.principal().clone(),
            records.iter().map(|r| r.kind()).collect(),
        ));
        Ok(())
    }

    async fn complete_recovery(&self, _: Recorded<RecoveryCompletion>) -> Result<(), StoreError> {
        Err(self.other())
    }
}

fn who(n: u8) -> PrincipalId {
    PrincipalId::new(vec![n]).expect("principal")
}

/// 本人 `n` の 8 本を保存し、平文を返す。
fn issue(store: &RedeemModelStore, n: u8) -> Vec<SecretString> {
    let (stored, issued) = generate_recovery_codes(&FixedRng::new(u64::from(n)))
        .expect("generated")
        .into_parts();
    let mut s = store.state.lock().unwrap();
    s.rows.extend(stored.iter().map(|c| RedeemModelRow {
        owner: who(n),
        id: c.id().as_bytes().to_vec(),
        secret: SecretString::new(c.secret().expose().to_owned()),
        used: false,
    }));
    issued.into_plaintexts()
}

fn allow() -> FakeAttemptGate {
    FakeAttemptGate::always(Injected::Respond(AttemptDecision::Allow))
}

fn request(n: u8) -> RecoveryRequestId {
    RecoveryRequestId::new(vec![n]).expect("request")
}

fn confirmation(principal: u8, request_no: u8) -> RecoveryConfirmationAccepted {
    RecoveryConfirmationAccepted {
        principal: who(principal),
        request: request(request_no),
        expires_at_ms: CONFIRM_EXPIRY,
    }
}

fn verify(
    store: &RedeemModelStore,
    principal: Option<u8>,
    code: &SecretString,
) -> Result<VerifiedRecoveryCode, RecoveryCodeVerifyError> {
    let principal = principal.map(who);
    block_on(verify_recovery_code(
        &allow(),
        store,
        principal.as_ref(),
        request(1),
        code,
    ))
}

fn redeem_at(
    store: &RedeemModelStore,
    code: VerifiedRecoveryCode,
    confirmed: u8,
    expires_at_ms: i64,
) -> Result<(), RecoveryRedeemError> {
    block_on(start_recovery_with_verified_codes(
        store,
        code,
        confirmation(confirmed, 1),
        SessionId::new("recovery-session").expect("session"),
        expires_at_ms,
        NOW,
    ))
}

fn redeem(
    store: &RedeemModelStore,
    code: VerifiedRecoveryCode,
    confirmed: u8,
) -> Result<(), RecoveryRedeemError> {
    redeem_at(store, code, confirmed, EXPIRY)
}

fn refused(reason: RecoveryFailureReason) -> Option<RecoveryCodeVerifyError> {
    Some(RecoveryCodeVerifyError::Refused(reason))
}

const REJECTED: RecoveryRedeemError =
    RecoveryRedeemError::Refused(RecoveryFailureReason::CodeRejected);

// LIFE-62: 両方の印がそろうと、コード 1 本の使用済み化と復旧セッション 1 件が 1 回の開始で起きる。
#[test]
fn a_verified_code_starts_one_recovery_and_is_consumed() {
    let store = RedeemModelStore::default();
    let codes = issue(&store, 1);
    let verified = verify(&store, Some(1), &codes[0]).expect("verified");
    assert!(redeem(&store, verified, 1) == Ok(()));
    assert!(store.used() == 1);
    assert!(store.counts() == (1, 1, 0));
    let state = store.state.lock().unwrap();
    assert!(state.sessions == [(who(1), vec![ChangeKind::Revocation, ChangeKind::Issuance])]);
}

// LIFE-62: 段 1 の成功だけではコードは減らない。
#[test]
fn verification_alone_consumes_nothing() {
    let store = RedeemModelStore::default();
    let codes = issue(&store, 1);
    assert!(verify(&store, Some(1), &codes[0]).is_ok());
    assert!(verify(&store, Some(1), &codes[0]).is_ok());
    assert!(store.used() == 0 && store.sessions() == 0);
    assert!(store.counts() == (2, 0, 0));
}

// LIFE-24・AUDB-12: 使用済みのコードは拒否され、段 1 を先に通した 2 組でも成功は 1 件。
#[test]
fn a_used_code_is_refused() {
    let store = RedeemModelStore::default();
    let codes = issue(&store, 1);
    let first = verify(&store, Some(1), &codes[0]).expect("verified");
    let second = verify(&store, Some(1), &codes[0]).expect("verified");
    assert!(redeem(&store, first, 1) == Ok(()));
    assert!(redeem(&store, second, 1) == Err(REJECTED));
    let again = verify(&store, Some(1), &codes[0]).err();
    assert!(again == refused(RecoveryFailureReason::CodeRejected));
    assert!(store.used() == 1 && store.sessions() == 1);
    assert!(store.counts().2 == 0);
}

// LIFE-24: 別の本人が出したコードは拒否し、持ち主は後で使える。
#[test]
fn another_principal_cannot_use_the_code() {
    let store = RedeemModelStore::default();
    let codes = issue(&store, 1);
    let got = verify(&store, Some(2), &codes[0]).err();
    assert!(got == refused(RecoveryFailureReason::CodeRejected));
    let verified = verify(&store, Some(1), &codes[0]).expect("verified");
    assert!(redeem(&store, verified, 1) == Ok(()));
}

// LIFE-62: 確認コードの印の本人が違えば、開始を呼ばない。
#[test]
fn a_confirmation_of_another_principal_starts_nothing() {
    let store = RedeemModelStore::default();
    let codes = issue(&store, 1);
    let verified = verify(&store, Some(1), &codes[0]).expect("verified");
    assert!(redeem(&store, verified, 2) == Err(REJECTED));
    assert!(store.used() == 0 && store.counts() == (1, 0, 0));
}

// LIFE-62・LIFE-63: 同じ本人でも、別の復旧の要求の確認の印では開始せず、コードは残る。
#[test]
fn a_confirmation_of_another_request_starts_nothing() {
    let store = RedeemModelStore::default();
    let codes = issue(&store, 1);
    let verified = verify(&store, Some(1), &codes[0]).expect("verified");
    let got = block_on(start_recovery_with_verified_codes(
        &store,
        verified,
        confirmation(1, 2),
        SessionId::new("recovery-session").expect("session"),
        EXPIRY,
        NOW,
    ));
    assert!(got == Err(REJECTED));
    assert!(store.used() == 0 && store.counts() == (1, 0, 0));
    assert!(RecoveryRequestId::new(Vec::new()).is_none());
}

// LIFE-63・AMTH-9: 確認の印は期限の 1 ms 前だけ有効。ちょうどと 1 ms 後は開始を呼ばず、コードは残る。
#[test]
fn a_confirmation_is_refused_from_its_expiry() {
    for (now, accepted) in [
        (CONFIRM_EXPIRY - 1, true),
        (CONFIRM_EXPIRY, false),
        (CONFIRM_EXPIRY + 1, false),
    ] {
        let store = RedeemModelStore::default();
        let codes = issue(&store, 1);
        let verified = verify(&store, Some(1), &codes[0]).expect("verified");
        let got = block_on(start_recovery_with_verified_codes(
            &store,
            verified,
            confirmation(1, 1),
            SessionId::new("recovery-session").expect("session"),
            now + 1_000,
            now,
        ));
        if accepted {
            assert!(got == Ok(()));
            assert!(store.used() == 1 && store.counts().1 == 1);
        } else {
            assert!(got == Err(REJECTED));
            assert!(store.used() == 0 && store.counts() == (1, 0, 0));
        }
    }
}

// LIFE-63: 確認の印の残り時間は 10 分ちょうどまで。超過と桁あふれは開始を呼ばず、コードは残る。
#[test]
fn a_confirmation_over_the_remaining_limit_starts_nothing() {
    const LIMIT: i64 = 10 * 60 * 1_000;
    for (confirm_expiry, now, accepted) in [
        (NOW + LIMIT, NOW, true),
        (NOW + LIMIT + 1, NOW, false),
        (i64::MAX, NOW, false),
        (i64::MAX, -1, false),
    ] {
        let store = RedeemModelStore::default();
        let codes = issue(&store, 1);
        let verified = verify(&store, Some(1), &codes[0]).expect("verified");
        let accepted_mark = RecoveryConfirmationAccepted {
            expires_at_ms: confirm_expiry,
            ..confirmation(1, 1)
        };
        let got = block_on(start_recovery_with_verified_codes(
            &store,
            verified,
            accepted_mark,
            SessionId::new("recovery-session").expect("session"),
            now + 1_000,
            now,
        ));
        if accepted {
            assert!(got == Ok(()));
            assert!(store.used() == 1 && store.counts() == (1, 1, 0));
        } else {
            assert!(got == Err(REJECTED));
            assert!(store.used() == 0 && store.counts() == (1, 0, 0));
        }
    }
}

// LIFE-17: 有効時間が上限を超える期限と桁あふれは、消費の前に拒否する。ちょうどは通す。
#[test]
fn a_lifetime_over_the_limit_starts_nothing() {
    const { assert!(RECOVERY_SESSION_MAX_TTL_MS == 15 * 60 * 1_000) };
    let store = RedeemModelStore::default();
    let codes = issue(&store, 1);
    for (expires, now) in [
        (NOW + RECOVERY_SESSION_MAX_TTL_MS + 1, NOW),
        (i64::MAX, NOW),
        (i64::MAX, -1),
    ] {
        let verified = verify(&store, Some(1), &codes[0]).expect("verified");
        let got = block_on(start_recovery_with_verified_codes(
            &store,
            verified,
            confirmation(1, 1),
            SessionId::new("recovery-session").expect("session"),
            expires,
            now,
        ));
        assert!(got == Err(RecoveryRedeemError::InvalidExpiry));
    }
    assert!(store.counts().1 == 0 && store.used() == 0);
    let verified = verify(&store, Some(1), &codes[0]).expect("verified");
    assert!(redeem_at(&store, verified, 1, NOW + RECOVERY_SESSION_MAX_TTL_MS) == Ok(()));
    assert!(store.used() == 1);
}

// LIFE-25・HOST-26: 拒否と応答なしでは保存先に触れず、コードは残る。
#[test]
fn a_refused_attempt_touches_nothing() {
    let store = RedeemModelStore::default();
    let codes = issue(&store, 1);
    let owner = who(1);
    let deny = FakeAttemptGate::always(Injected::Respond(AttemptDecision::Deny));
    let got = block_on(verify_recovery_code(
        &deny,
        &store,
        Some(&owner),
        request(1),
        &codes[0],
    ));
    assert!(got.err() == Some(RecoveryCodeVerifyError::NotAdmitted));

    let silent = FakeAttemptGate::always(Injected::NoResponse);
    {
        let mut f = pin!(verify_recovery_code(
            &silent,
            &store,
            Some(&owner),
            request(1),
            &codes[0]
        ));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(f.as_mut().poll(&mut cx), Poll::Pending));
    }
    assert!(store.counts() == (0, 0, 0) && store.used() == 0);
    assert!(verify(&store, Some(1), &codes[0]).is_ok());
}

// HOST-26: 段 1 は 1 回だけ、種類と本人を渡して問う。段 2 は口を受けない。
#[test]
fn verification_asks_the_gate_once() {
    let store = RedeemModelStore::default();
    let codes = issue(&store, 1);
    let gate = allow();
    let owner = who(1);
    let got = block_on(verify_recovery_code(
        &gate,
        &store,
        Some(&owner),
        request(1),
        &codes[0],
    ));
    assert!(redeem(&store, got.expect("verified"), 1) == Ok(()));
    assert!(gate.requests() == [(AttemptKind::RecoveryCode, Some(owner))]);
}

/// 常に許可する口の試験で続けて渡す件数（上限の値ではない）。
const REPEATED_ATTEMPTS: usize = 100;

// HOST-26: 本体は数えず止めない。常に許可する口の構成には前段の制限が無く、本体の要求を満たす構成と
// 読まない（`D-2026-12-03-20` の (4)(c)(i)）。
#[test]
fn always_allowing_gate_is_never_stopped_by_the_core() {
    let store = RedeemModelStore::default();
    let codes = issue(&store, 1);
    let owner = who(1);
    let gate = allow();
    let try_code = |code: &SecretString| {
        block_on(verify_recovery_code(
            &gate,
            &store,
            Some(&owner),
            request(1),
            code,
        ))
    };
    // 保存していない正しい形のコード。`FixedRng` の列が本人の分と重ならないよう seed を離す。
    let wrong = (1u64..).flat_map(|k| {
        let (_, issued) = generate_recovery_codes(&FixedRng::new(k * 100))
            .expect("generated")
            .into_parts();
        issued.into_plaintexts()
    });
    for code in wrong.take(REPEATED_ATTEMPTS) {
        assert!(try_code(&code).err() == refused(RecoveryFailureReason::CodeRejected));
    }
    assert!(gate.calls() == REPEATED_ATTEMPTS);
    assert!(store.counts().0 == REPEATED_ATTEMPTS);
    assert!(try_code(&codes[0]).is_ok());
}

// THRT-25: 不正な形は照会せず、本人が無いときと誤ったコードは照会の回数が同じ。
#[test]
fn lookups_do_not_depend_on_registration() {
    let store = RedeemModelStore::default();
    let codes = issue(&store, 1);
    let malformed = SecretString::new("not-a-code".to_owned());
    for principal in [Some(1), None] {
        let got = verify(&store, principal, &malformed).err();
        assert!(got == refused(RecoveryFailureReason::CodeMalformed));
    }
    assert!(store.counts().0 == 0);

    let unknown = verify(&store, None, &codes[0]).err();
    assert!(unknown == refused(RecoveryFailureReason::UnknownHandle));
    assert!(store.counts().0 == 1);
    // 本人 2 の 8 本は保存していないので、誤ったコードになる。
    let (_, others) = generate_recovery_codes(&FixedRng::new(2))
        .expect("generated")
        .into_parts();
    let wrong = verify(&store, Some(1), &others.into_plaintexts()[0]).err();
    assert!(wrong == refused(RecoveryFailureReason::CodeRejected));
    assert!(store.counts().0 == 2);
}

// THRT-25・UISF-32: 全ての拒否の理由は、同じ一様な値に畳まれる。
#[test]
fn every_refusal_folds_to_one_value() {
    for reason in [
        RecoveryFailureReason::UnknownHandle,
        RecoveryFailureReason::CodeMalformed,
        RecoveryFailureReason::CodeRejected,
    ] {
        assert!(reason.fold() == UniformFailure::new());
    }
}

// AUDB-28・AUDB-30: 照会と開始の失敗は失敗のままで、繰り返さない。
#[test]
fn store_failures_are_not_retried() {
    for error in [StoreError::Retryable, StoreError::Unknown] {
        let store = RedeemModelStore {
            lookup_fails: Some(error),
            ..RedeemModelStore::default()
        };
        let codes = issue(&store, 1);
        let got = verify(&store, Some(1), &codes[0]).err();
        assert!(got == Some(RecoveryCodeVerifyError::Lookup(error)));
        assert!(store.counts() == (1, 0, 0));

        let store = RedeemModelStore {
            start_fails: Some(error),
            ..RedeemModelStore::default()
        };
        let codes = issue(&store, 1);
        let verified = verify(&store, Some(1), &codes[0]).expect("verified");
        let got = redeem(&store, verified, 1);
        assert!(got == Err(RecoveryRedeemError::Start(error)));
        assert!(store.counts() == (1, 1, 0));
    }
}

// AUDB-16: 期限が時刻以前なら保存先を呼ばない。
#[test]
fn an_expiry_not_in_the_future_starts_nothing() {
    let store = RedeemModelStore::default();
    let codes = issue(&store, 1);
    for expires in [NOW, NOW - 1] {
        let verified = verify(&store, Some(1), &codes[0]).expect("verified");
        let got = redeem_at(&store, verified, 1, expires);
        assert!(got == Err(RecoveryRedeemError::InvalidExpiry));
    }
    assert!(store.counts().1 == 0 && store.used() == 0);
}

// SECR-23: `Debug` は値を含まない固定の文字列。
#[test]
fn debug_output_is_fixed() {
    let store = RedeemModelStore::default();
    let codes = issue(&store, 1);
    let verified = verify(&store, Some(1), &codes[0]).expect("verified");
    assert!(format!("{verified:?}") == "VerifiedRecoveryCode(..)");
    let accepted = confirmation(1, 1);
    assert!(format!("{:?}", request(1)) == "RecoveryRequestId(..)");
    assert!(format!("{accepted:?}") == "RecoveryConfirmationAccepted(..)");
    let error = RecoveryCodeVerifyError::Refused(RecoveryFailureReason::CodeRejected);
    assert!(format!("{error:?}") == "RecoveryCodeVerifyError(..)");
    assert!(format!("{REJECTED:?}") == "RecoveryRedeemError(..)");
}

// IDLK-16・LIFE-20: 外部 Identity の接続 ID・issuer・subject の文字列は、復旧コードの入口を通らない。
#[test]
fn idlk_16_external_identity_values_do_not_pass_the_code_entrance() {
    let store = RedeemModelStore::default();
    let codes = issue(&store, 1);
    for value in [
        "conn-marker-4b1a",
        "https://idp.example.test",
        "subj-marker-8e3f",
    ] {
        let got = verify(&store, Some(1), &SecretString::new(value)).err();
        assert!(got == refused(RecoveryFailureReason::CodeMalformed));
    }
    assert!(store.counts() == (0, 0, 0));
    assert!(store.used() == 0 && store.sessions() == 0);
    // 陽性対照: 同じ本人の正しいコードは段 1 を通る。
    assert!(verify(&store, Some(1), &codes[0]).is_ok());
}
