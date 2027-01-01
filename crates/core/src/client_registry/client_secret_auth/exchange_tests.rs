//! `client_secret_basic` の認証の後に認可コードを交換する試験（〔モック〕）。
//!
//! 正しい secret の 100 回と、認証の誤りの要求 100 件（`OCL-4`・`OCL-18`）。
//! トークンエンドポイントは無いので、認証と `AuthCodeStore::exchange_auth_code` を試験の中でつなぐ。
//! 交換の原子性と値の照合は契約テストの担当。

use std::collections::BTreeSet;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use fandhe_auth_secret::SecretString;

use super::super::client_secret::phc_fixture;
use super::tests::{Answers, BASIC, FakePort, allow, registrations, run, runtime_text, secret};
use super::{ClientAuthRejected, authenticate_client_secret_basic};
use crate::attempt_gate::fake::{FakeAttemptGate, Injected};
use crate::attempt_gate::{AttemptDecision, AttemptGate, AttemptKind};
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
    port: &FakePort,
    regs: &LoadedRegistrations,
    client_id: &str,
    presented: &SecretString,
    store: &OneSlotStore,
    n: usize,
) -> Result<Result<AuthCodeGrant, StoreError>, ClientAuthRejected> {
    let client = run(authenticate_client_secret_basic(
        gate, port, regs, client_id, presented,
    ))?;
    Ok(exchange_as(
        client.registration().client_id().as_str(),
        store,
        n,
    ))
}

/// `client_id` に結び付けた値でコードを交換する。
fn exchange_as(
    client_id: &str,
    store: &OneSlotStore,
    n: usize,
) -> Result<AuthCodeGrant, StoreError> {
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
    let binding = AuthCodeBinding::new(client_id_of(client_id), Some(redirect()), Some(pkce()));
    let record = Recorded::new(&issued, ChangeKind::Issuance).with_kind(ChangeKind::Revocation);
    run(store.exchange_auth_code(&code(n), &binding, NOW_MS + 1_000, record))
}

#[test]
fn ocl18_correct_secret_exchanges_code_100_of_100() {
    let regs = registrations();
    let (mut rounds, mut succeeded) = (0, 0);
    for n in 0..ROUNDS {
        let store = issued_store(&regs, BASIC[0], n);
        let port = FakePort::new(Answers::Table);
        let got =
            authenticate_then_exchange(&allow(), &port, &regs, BASIC[0], &secret(0), &store, n);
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
        let port = FakePort::new(Answers::Table);
        let got = authenticate_then_exchange(&gate, &port, &regs, BASIC[0], &secret(n), &store, 0);
        assert_eq!(got.err(), Some(ClientAuthRejected));
        assert_eq!(store.exchanges.load(Ordering::SeqCst), 0);
        assert!(!store.consumed());
    }
}

/// 認証の誤りの種類。
#[derive(Debug, Clone, Copy)]
enum Wrong {
    /// 登録のある `client_id` に誤った secret。
    Secret,
    /// 一度も登録していない `client_id`。
    NoClient,
    /// 登録の `client_id` に近いが一致しない綴り。
    NotInRegistry,
    /// 他のクライアントの正しい secret。
    OtherClient,
}

const KINDS: [Wrong; 4] = [
    Wrong::Secret,
    Wrong::NoClient,
    Wrong::NotInRegistry,
    Wrong::OtherClient,
];

/// 誤った要求。`owner` は交換するコードの持ち主で、認証を誤って通すと発行に届く相手。
struct BadRequest {
    client_id: String,
    presented: SecretString,
    owner: &'static str,
}

/// 登録の `client_id` に近い綴り。
fn near_spelling(id: &str, form: usize) -> String {
    match form {
        0 => id.to_uppercase(),
        1 => format!(" {id}"),
        2 => format!("{id} "),
        3 => format!("{id}\0"),
        4 => format!("{id}\n"),
        5 => format!("{id}x"),
        6 => id[1..].to_owned(),
        7 => id.replace('-', "_"),
        _ => id.replace('-', "%2D"),
    }
}

/// `kind` の `k` 件目。secret の値は実行時に組み立てる（`SECR-23`）。
fn bad_request(kind: Wrong, k: usize) -> BadRequest {
    let (client_id, presented, owner) = match kind {
        Wrong::Secret => {
            let i = k % BASIC.len();
            let right = runtime_text("s", i);
            let wrong = match (k / BASIC.len()) % 5 {
                0 => runtime_text("wrong", k),
                1 => format!("{right}x"),
                2 => right[..right.len() - 1].to_owned(),
                3 => String::new(),
                _ => phc_fixture(i),
            };
            (BASIC[i].to_owned(), SecretString::new(wrong), BASIC[i])
        }
        // 代わりのハッシュの持ち主（先頭の basic）の正しい secret を提示する。
        Wrong::NoClient => (format!("absent-{k}"), secret(0), BASIC[0]),
        Wrong::NotInRegistry => {
            let i = k % BASIC.len();
            let near = near_spelling(BASIC[i], k / BASIC.len());
            (near, secret(i), BASIC[i])
        }
        Wrong::OtherClient => {
            // (提示する client_id, secret の番号)
            let pairs = [
                (BASIC[0], 1),
                (BASIC[1], 0),
                (BASIC[0], 2),
                (BASIC[2], 0),
                (BASIC[1], 2),
                (BASIC[2], 1),
                ("public", 0),
                ("public", 1),
                ("public", 2),
                ("jwt", 0),
                ("jwt", 1),
                ("jwt", 2),
            ];
            let (id, n) = pairs[k % pairs.len()];
            (id.to_owned(), secret(n), id)
        }
    };
    BadRequest {
        client_id,
        presented,
        owner,
    }
}

/// 誤った要求を流した件数。
#[derive(Debug, Default, PartialEq, Eq)]
struct Tally {
    sent: usize,
    rejected: usize,
    exchanges: usize,
    issued: usize,
    /// 認証を経ずに持ち主として交換し、成功した件数（コードが有効だったことの対照）。
    control: usize,
}

/// `kind` の要求を `count` 件流す。前段は許可で、拒否は認証によるものに限る。
fn drive(answers: Answers, kind: Wrong, count: usize, tally: &mut Tally) {
    let regs = registrations();
    for k in 0..count {
        let request = bad_request(kind, k);
        let store = issued_store(&regs, request.owner, k);
        let gate = allow();
        let port = FakePort::new(answers);
        let got = authenticate_then_exchange(
            &gate,
            &port,
            &regs,
            &request.client_id,
            &request.presented,
            &store,
            k,
        );
        assert_eq!(
            gate.requests(),
            vec![(AttemptKind::ClientAuthentication, None)],
            "{kind:?} {k}"
        );
        assert_eq!(port.calls(), 1, "{kind:?} {k}");
        tally.sent += 1;
        tally.rejected += usize::from(matches!(got, Err(ClientAuthRejected)));
        tally.exchanges += store.exchanges.load(Ordering::SeqCst);
        tally.issued += usize::from(store.consumed());
        tally.control += usize::from(exchange_as(request.owner, &store, k).is_ok());
    }
}

/// 100 件すべてが拒否され、交換も発行も無い。
const NOTHING_ISSUED: Tally = Tally {
    sent: 100,
    rejected: 100,
    exchanges: 0,
    issued: 0,
    control: 100,
};

#[test]
fn ocl4_client_authentication_errors_issue_nothing_100() {
    // 未登録の 2 種類の ID は登録に無く、重複も無い。
    let regs = registrations();
    let mut absent = BTreeSet::new();
    for k in 0..25 {
        for kind in KINDS {
            let id = bad_request(kind, k).client_id;
            match kind {
                Wrong::NoClient | Wrong::NotInRegistry => {
                    assert!(regs.get(&id).is_none(), "{kind:?} {k}");
                    absent.insert(id);
                }
                Wrong::Secret | Wrong::OtherClient => {
                    assert!(regs.get(&id).is_some(), "{kind:?} {k}");
                }
            }
        }
    }
    assert_eq!(absent.len(), 50);

    let mut tally = Tally::default();
    for kind in KINDS {
        drive(Answers::Table, kind, 25, &mut tally);
    }
    assert_eq!(tally, NOTHING_ISSUED);
}

#[test]
fn ocl18_wrong_secret_issues_nothing_100_of_100() {
    let mut tally = Tally::default();
    drive(Answers::Table, Wrong::Secret, ROUNDS, &mut tally);
    assert_eq!(tally, NOTHING_ISSUED);
}

// 同じ要求でも、口が常に一致を返すと発行が数に出る。
#[test]
fn ocl4_counter_detects_issuance_with_always_matching_port() {
    let issued = KINDS.map(|kind| {
        let mut tally = Tally::default();
        drive(Answers::AlwaysMatch, kind, 25, &mut tally);
        tally.issued
    });
    assert_eq!(issued, [25, 0, 0, 13]);
}
