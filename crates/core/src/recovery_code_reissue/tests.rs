//! 復旧コードの発行の入口の試験（`SESS-38`・`SESS-45`）。保存先は〔モック〕で、充足や確定の根拠にしない（`ACPT-7`）。

use std::future::{Future, ready};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use fandhe_auth_secret::SecretString;

use super::{RecoveryCodeReissueError, reissue_recovery_codes_with_session};
use crate::db_contract::{
    ChangeKind, PresentedRecoveryCode, PrincipalId, Recorded, RecoveryCodeId, RecoveryCodeReissue,
    RecoveryCodeRevocation, RecoveryCodeStore, Rejection, StoreError,
};
use crate::ports::fixed::FixedRng;
use crate::ports::{Rng, RngError};
use crate::reauth_gate::fake_tests::{
    AUTH_AT, FRESH, FakeSessions, WINDOW, presented, principal, refusals,
};
use crate::reauth_gate::rejection::ReauthGateRejection;
use crate::recovery_code_issue::{IssuedRecoveryCodes, generate_recovery_codes};
use crate::session_value::completion_tests::block_on;

const WHO: u8 = 1;
const SEED: u64 = 1;

/// 受けた再発行の（条件の本人が `WHO` か・識別部の並び・時刻・記録の種別）。秘密部は持たない。
type ReissueCall = (bool, Vec<Vec<u8>>, i64, Vec<ChangeKind>);

#[derive(Default)]
struct ReissueStore {
    calls: Mutex<Vec<ReissueCall>>,
    others: Mutex<usize>,
    fails_with: Option<StoreError>,
}

impl ReissueStore {
    fn count(&self) -> usize {
        self.calls.lock().unwrap().len() + *self.others.lock().unwrap()
    }

    fn other<T: Send>(&self) -> impl Future<Output = Result<T, StoreError>> + Send + use<T> {
        *self.others.lock().unwrap() += 1;
        ready(Err(StoreError::Unknown))
    }
}

#[cfg(test)]
impl RecoveryCodeStore for ReissueStore {
    fn consume_recovery_code(
        &self,
        _: &PresentedRecoveryCode,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.other()
    }

    fn find_recovery_code_owner(
        &self,
        _: &RecoveryCodeId,
        _: &SecretString,
    ) -> impl Future<Output = Result<Option<PrincipalId>, StoreError>> + Send {
        self.other()
    }

    fn revoke_unused_recovery_codes(
        &self,
        _: Recorded<RecoveryCodeRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.other()
    }

    fn reissue_recovery_codes(
        &self,
        reissue: Recorded<RecoveryCodeReissue>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let (r, records) = reissue.into_parts();
        self.calls.lock().unwrap().push((
            r.acting_session().principal() == &principal(WHO),
            r.codes()
                .iter()
                .map(|c| c.id().as_bytes().to_vec())
                .collect(),
            r.at_ms(),
            records.iter().map(|r| r.kind()).collect(),
        ));
        ready(self.fails_with.map_or(Ok(()), Err))
    }
}

/// 呼び出しを数える乱数。`fails` なら失敗し、それ以外は常に同じ値を返す。
#[derive(Default)]
struct CountingRng {
    calls: AtomicUsize,
    fails: bool,
}

impl Rng for CountingRng {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RngError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.fails {
            return Err(RngError::Unavailable);
        }
        buf.fill(7);
        Ok(())
    }
}

fn run(
    sessions: &FakeSessions,
    store: &ReissueStore,
    rng: &dyn Rng,
    now_ms: i64,
    window: Option<std::time::Duration>,
) -> Result<IssuedRecoveryCodes, RecoveryCodeReissueError> {
    block_on(reissue_recovery_codes_with_session(
        sessions,
        store,
        &presented(),
        rng,
        now_ms,
        window,
    ))
}

// SESS-38・LIFE-28: 窓の内（端の 1 ms 前）はセッションの本人の 8 本を 1 回で渡し、同じ組の平文を返す。
#[test]
fn a_recent_authentication_reissues_eight_codes_once() {
    let sessions = FakeSessions::ok(WHO, AUTH_AT);
    let store = ReissueStore::default();
    let got = run(&sessions, &store, &FixedRng::new(SEED), FRESH, WINDOW);
    let plaintexts = got.expect("issued").into_plaintexts();

    let (stored, expected) = generate_recovery_codes(&FixedRng::new(SEED))
        .expect("generated")
        .into_parts();
    let ids: Vec<Vec<u8>> = stored.iter().map(|c| c.id().as_bytes().to_vec()).collect();
    assert!(ids.len() == 8);
    let calls = store.calls.lock().unwrap();
    let kinds = vec![ChangeKind::Revocation, ChangeKind::Issuance];
    assert!(*calls == [(true, ids, FRESH, kinds)]);
    assert!(*store.others.lock().unwrap() == 0);
    let same = plaintexts
        .iter()
        .map(SecretString::expose)
        .eq(expected.into_plaintexts().iter().map(SecretString::expose));
    assert!(plaintexts.len() == 8 && same);
}

// SESS-38・SESS-45・LIFE-29: 関門の拒否は乱数も保存先も使わず、セッションも失効させない。
#[test]
fn a_gate_refusal_writes_nothing() {
    for case in refusals(WHO) {
        let store = ReissueStore::default();
        let rng = CountingRng::default();
        let got = run(&case.sessions, &store, &rng, case.now_ms, case.window).err();
        let want = Some(RecoveryCodeReissueError::Gate(case.want));
        assert!(got == want, "{}: {got:?}", case.label);
        assert!(store.count() == 0, "{}: no call", case.label);
        assert!(
            rng.calls.load(Ordering::SeqCst) == 0,
            "{}: no random",
            case.label
        );
        let writes = case.sessions.unused.load(Ordering::SeqCst);
        assert!(writes == 0, "{}: session untouched", case.label);
        let dedicated = matches!(case.want.fold(), ReauthGateRejection::ReauthRequired(_));
        let reauth = case.want == crate::reauth_gate::ReauthGateRefusal::ReauthRequired;
        assert!(dedicated == reauth, "{}: dedicated error", case.label);
    }
}

// HOST-2・LIFE-28: 乱数の失敗と識別部の重複は保存先に届かない。
#[test]
fn unusable_random_output_does_not_reach_the_store() {
    for (fails, want) in [
        (
            true,
            RecoveryCodeReissueError::Random(RngError::Unavailable),
        ),
        (false, RecoveryCodeReissueError::InvalidCodes),
    ] {
        let store = ReissueStore::default();
        let rng = CountingRng {
            fails,
            ..CountingRng::default()
        };
        let sessions = FakeSessions::ok(WHO, AUTH_AT);
        let got = run(&sessions, &store, &rng, FRESH, WINDOW).err();
        assert!(got == Some(want), "{got:?}");
        assert!(store.count() == 0);
    }
}

// AUDB-28・AUDB-30: 保存の失敗は成功にせず、平文を返さず、再試行しない。
#[test]
fn a_failed_reissue_stays_a_failure_without_retry() {
    // 書き込みの時点で条件を満たさない拒否は、関門の拒否（再認証の促し）にしない。
    let refused = StoreError::Rejected(Rejection::AlreadyConsumed);
    for error in [StoreError::Retryable, StoreError::Unknown, refused] {
        let store = ReissueStore {
            fails_with: Some(error),
            ..ReissueStore::default()
        };
        let sessions = FakeSessions::ok(WHO, AUTH_AT);
        let got = run(&sessions, &store, &FixedRng::new(SEED), FRESH, WINDOW).err();
        assert!(
            got == Some(RecoveryCodeReissueError::Reissue(error)),
            "{got:?}"
        );
        assert!(store.count() == 1, "no retry");
    }
}

// SESS-38・THRT-25: 書き込みの時点の拒否は、関門の前に失効していたときと同じ外向きの値になる。
#[test]
fn a_refused_write_looks_like_an_invalid_session() {
    let outward = |sessions: &FakeSessions, fails_with| {
        let store = ReissueStore {
            fails_with,
            ..ReissueStore::default()
        };
        let got = run(sessions, &store, &FixedRng::new(SEED), FRESH, WINDOW);
        got.err().and_then(|e| e.session_rejection())
    };
    let gone = FakeSessions {
        auth: Ok(None),
        ..FakeSessions::ok(WHO, AUTH_AT)
    };
    let before = outward(&gone, None);
    assert!(before.is_some());
    let alive = || FakeSessions::ok(WHO, AUTH_AT);
    let consumed = StoreError::Rejected(Rejection::AlreadyConsumed);
    assert!(outward(&alive(), Some(consumed)) == before);
    for error in [
        StoreError::Rejected(Rejection::AlreadyRegistered),
        StoreError::Retryable,
        StoreError::Unknown,
    ] {
        assert!(outward(&alive(), Some(error)).is_none(), "{error:?}");
    }
    assert!(
        RecoveryCodeReissueError::InvalidCodes
            .session_rejection()
            .is_none()
    );
}
