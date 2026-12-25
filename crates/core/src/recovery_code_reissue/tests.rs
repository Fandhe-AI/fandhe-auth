//! 復旧コードの発行の入口の試験（`SESS-38`・`SESS-45`）。保存先は〔モック〕で、充足や確定の根拠にしない（`ACPT-7`）。

use std::future::{Future, ready};
use std::sync::Mutex;
use std::sync::atomic::Ordering;

use fandhe_auth_secret::SecretString;

use super::{RecoveryCodeReissueError, reissue_recovery_codes_with_session};
use crate::db_contract::{
    ChangeKind, NewRecoveryCode, PresentedRecoveryCode, PrincipalId, Recorded, RecoveryCodeId,
    RecoveryCodeReissue, RecoveryCodeRevocation, RecoveryCodeStore, StoreError,
};
use crate::reauth_gate::fake_tests::{
    AUTH_AT, FRESH, FakeSessions, WINDOW, presented, principal, refusals,
};
use crate::reauth_gate::rejection::ReauthGateRejection;
use crate::session_value::completion_tests::block_on;

const WHO: u8 = 1;

/// 受けた再発行の（本人が `WHO` か・本数・時刻・記録の種別）。
type ReissueCall = (bool, usize, i64, Vec<ChangeKind>);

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
            r.principal().as_bytes() == principal(WHO).as_bytes(),
            r.codes().len(),
            r.at_ms(),
            records.iter().map(|r| r.kind()).collect(),
        ));
        ready(self.fails_with.map_or(Ok(()), Err))
    }
}

fn codes(ids: &[u8]) -> Vec<NewRecoveryCode> {
    ids.iter()
        .map(|n| {
            let id = RecoveryCodeId::new(vec![*n]).expect("id");
            NewRecoveryCode::new(id, SecretString::new(format!("tst-{n}"))).expect("code")
        })
        .collect()
}

fn run(
    sessions: &FakeSessions,
    store: &ReissueStore,
    ids: &[u8],
    now_ms: i64,
    window: Option<std::time::Duration>,
) -> Result<(), RecoveryCodeReissueError> {
    block_on(reissue_recovery_codes_with_session(
        sessions,
        store,
        &presented(),
        codes(ids),
        now_ms,
        window,
    ))
}

// SESS-38: 窓の内（端の 1 ms 前）はセッションの本人で 1 回だけ呼ぶ。
#[test]
fn a_recent_authentication_reissues_once() {
    let sessions = FakeSessions::ok(WHO, AUTH_AT);
    let store = ReissueStore::default();
    let got = run(&sessions, &store, &[1, 2], FRESH, WINDOW);
    assert!(got == Ok(()), "{got:?}");
    let calls = store.calls.lock().unwrap();
    let kinds = vec![ChangeKind::Revocation, ChangeKind::Issuance];
    assert!(*calls == [(true, 2, FRESH, kinds)]);
    assert!(*store.others.lock().unwrap() == 0);
}

// SESS-38・SESS-45・LIFE-29: 関門の拒否は保存先に触れず、セッションも失効させない。
#[test]
fn a_gate_refusal_writes_nothing() {
    for case in refusals(WHO) {
        let store = ReissueStore::default();
        let got = run(&case.sessions, &store, &[1], case.now_ms, case.window);
        let want = Err(RecoveryCodeReissueError::Gate(case.want));
        assert!(got == want, "{}: {got:?}", case.label);
        assert!(store.count() == 0, "{}: no call", case.label);
        let writes = case.sessions.unused.load(Ordering::SeqCst);
        assert!(writes == 0, "{}: session untouched", case.label);
        let dedicated = matches!(case.want.fold(), ReauthGateRejection::ReauthRequired(_));
        let reauth = case.want == crate::reauth_gate::ReauthGateRefusal::ReauthRequired;
        assert!(dedicated == reauth, "{}: dedicated error", case.label);
    }
}

#[test]
fn an_unusable_set_of_codes_does_not_reach_the_store() {
    for ids in [&[][..], &[1, 1][..]] {
        let store = ReissueStore::default();
        let got = run(&FakeSessions::ok(WHO, AUTH_AT), &store, ids, FRESH, WINDOW);
        assert!(
            got == Err(RecoveryCodeReissueError::InvalidCodes),
            "{got:?}"
        );
        assert!(store.count() == 0);
    }
}

// AUDB-28・AUDB-30: 保存の失敗は成功にせず、再試行しない。
#[test]
fn a_failed_reissue_stays_a_failure_without_retry() {
    for error in [StoreError::Retryable, StoreError::Unknown] {
        let store = ReissueStore {
            fails_with: Some(error),
            ..ReissueStore::default()
        };
        let got = run(&FakeSessions::ok(WHO, AUTH_AT), &store, &[1], FRESH, WINDOW);
        assert!(
            got == Err(RecoveryCodeReissueError::Reissue(error)),
            "{got:?}"
        );
        assert!(store.count() == 1, "no retry");
    }
}
