//! `client_secret_basic` の認証の後に認可コードを交換する 100 回の試験（〔モック〕）。
//!
//! トークンエンドポイントは無いので、認証と `AuthCodeStore::exchange_auth_code` を試験の中でつなぐ。
//! 交換の原子性と値の照合は契約テストの担当。

use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use fandhe_auth_secret::SecretString;

use super::tests::{Answers, BASIC, FakePort, allow, registrations, run, runtime_text, secret};
use super::{ClientAuthRejected, authenticate_client_secret_basic};
use crate::attempt_gate::fake::{FakeAttemptGate, Injected};
use crate::attempt_gate::{AttemptDecision, AttemptGate};
use crate::client_registry::{LoadedRegistrations, grant_scope};
use crate::db_contract::{
    AccessTokenJti, AuthCodeBinding, AuthCodeClientId, AuthCodeGrant, AuthCodeGrantId,
    AuthCodeRedirectUri, AuthCodeStore, AuthCodeValue, ChangeKind, IssuedTokenSet, NewAuthCode,
    NewRefresh, PkceS256Challenge, Recorded, RefreshJti, Rejection, SessionId, StoreError,
};

const ROUNDS: usize = 100;
const NOW_MS: i64 = 1_700_000_000_000;
const REDIRECT: &str = "https://x.example/cb";

/// 1 件だけを持つ保存先。交換の呼び出しと消費を数える。
#[derive(Default)]
struct OneSlotStore {
    slot: Mutex<Option<(AuthCodeGrant, bool)>>,
    exchanges: AtomicUsize,
}

impl OneSlotStore {
    fn consumed(&self) -> bool {
        self.slot.lock().unwrap().as_ref().is_some_and(|(_, c)| *c)
    }
}

impl AuthCodeStore for OneSlotStore {
    async fn issue_auth_code(&self, code: &NewAuthCode) -> Result<(), StoreError> {
        *self.slot.lock().unwrap() = Some((code.grant().clone(), false));
        Ok(())
    }

    async fn exchange_auth_code(
        &self,
        _code: &AuthCodeValue,
        presented: &AuthCodeBinding,
        _now_ms: i64,
        _issued: Recorded<&IssuedTokenSet>,
    ) -> Result<AuthCodeGrant, StoreError> {
        self.exchanges.fetch_add(1, Ordering::SeqCst);
        let mut guard = self.slot.lock().unwrap();
        match guard.as_mut() {
            Some((grant, consumed)) if !*consumed && grant.matches(presented) => {
                *consumed = true;
                Ok(grant.clone())
            }
            _ => Err(StoreError::Rejected(Rejection::AlreadyConsumed)),
        }
    }
}

fn pkce() -> PkceS256Challenge {
    PkceS256Challenge::new(&[7; 32]).unwrap()
}

fn redirect() -> AuthCodeRedirectUri {
    AuthCodeRedirectUri::new(REDIRECT.to_owned()).unwrap()
}

fn client_id_of(id: &str) -> AuthCodeClientId {
    AuthCodeClientId::new(id.as_bytes().to_vec()).unwrap()
}

fn code(n: usize) -> AuthCodeValue {
    AuthCodeValue::new(SecretString::new(runtime_text("code", n))).unwrap()
}

/// `client_id` に結び付いたコードを 1 件持つ保存先。
fn issued_store(regs: &LoadedRegistrations, client_id: &str, n: usize) -> OneSlotStore {
    let scope = grant_scope(regs.get(client_id).unwrap(), None).unwrap();
    let grant = AuthCodeGrant::new(
        AuthCodeGrantId::new(format!("grant-{n}").into_bytes()).unwrap(),
        client_id_of(client_id),
        redirect(),
        pkce(),
        scope,
        NOW_MS,
    );
    let new_code = NewAuthCode::new(
        code(n),
        grant,
        SessionId::new(runtime_text("session", n)).unwrap(),
        NOW_MS + 60_000,
    );
    let store = OneSlotStore::default();
    run(store.issue_auth_code(&new_code)).unwrap();
    store
}

/// 認証を通った登録のクライアント ID で交換する。認証が通らなければ保存先を呼ばない。
fn authenticate_then_exchange<G: AttemptGate>(
    gate: &G,
    regs: &LoadedRegistrations,
    client_id: &str,
    presented: &SecretString,
    store: &OneSlotStore,
    n: usize,
) -> Result<Result<AuthCodeGrant, StoreError>, ClientAuthRejected> {
    let port = FakePort::new(Answers::Table);
    let client = run(authenticate_client_secret_basic(
        gate, &port, regs, client_id, presented,
    ))?;
    let issued = IssuedTokenSet::new(
        NewRefresh::new(
            RefreshJti::new(format!("rjti-{n}").into_bytes()).unwrap(),
            SecretString::new(runtime_text("refresh", n)),
            NOW_MS + 3_600_000,
        )
        .unwrap(),
        AccessTokenJti::new(format!("ajti-{n}").into_bytes()).unwrap(),
        NOW_MS + 600_000,
    );
    let binding = AuthCodeBinding::new(
        client_id_of(client.registration().client_id().as_str()),
        Some(redirect()),
        Some(pkce()),
    );
    let record = Recorded::new(&issued, ChangeKind::Issuance).with_kind(ChangeKind::Revocation);
    Ok(run(store.exchange_auth_code(
        &code(n),
        &binding,
        NOW_MS + 1_000,
        record,
    )))
}

#[test]
fn ocl18_correct_secret_exchanges_code_100_of_100() {
    let regs = registrations();
    let (mut rounds, mut succeeded) = (0, 0);
    for n in 0..ROUNDS {
        let store = issued_store(&regs, BASIC[0], n);
        let got = authenticate_then_exchange(&allow(), &regs, BASIC[0], &secret(0), &store, n);
        rounds += 1;
        succeeded += usize::from(matches!(got, Ok(Ok(_))) && store.consumed());
    }
    assert_eq!((rounds, succeeded), (100, 100));
}

#[test]
fn host_26_denied_or_wrong_secret_writes_nothing() {
    let regs = registrations();
    for (answer, n) in [(AttemptDecision::Deny, 0), (AttemptDecision::Allow, 9)] {
        let gate = FakeAttemptGate::always(Injected::Respond(answer));
        let store = issued_store(&regs, BASIC[0], 0);
        let got = authenticate_then_exchange(&gate, &regs, BASIC[0], &secret(n), &store, 0);
        assert_eq!(got.err(), Some(ClientAuthRejected));
        assert_eq!(store.exchanges.load(Ordering::SeqCst), 0);
        assert!(!store.consumed());
    }
}
