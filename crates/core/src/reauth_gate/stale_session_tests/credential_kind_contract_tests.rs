//! 主体の契約テスト（`PKEY-41`。`TASK-781` 7/8）。未認証とエージェントの呼び出しが passkey の追加・削除に届かない。
//!
//! 受付（組込み先の代わり）が資格情報を分類し、主体を作って本番の入口を呼ぶ。受付か保存先を差し替えて同じ検査を流す。
//! 種別の拒否は `from_credential` で止まり、入口には届かない。保存先は〔モック〕で充足の根拠にしない（`ACPT-7`）。
//! 失敗の表示には入口・種別・件数だけを出す（`SECR-23`）。

use super::*;
use crate::authenticated_principal::PrincipalRefusal;
use crate::db_contract::PresentedSession;
use crate::reauth_gate::fake_tests::FakeSessions;
use crate::session_value::{SessionAuthError, SessionRouteKind};

/// 主体を受ける入口。
const ENTRANCES: [Operation; 3] = [Operation::AddStart, Operation::AddFinish, Operation::Delete];

/// エージェントの値・start の乱数・余分な発行の乱数の seed の始まり。準備の seed と重ねない。
const AGENT_SEED: u64 = 70_000;
const CALL_SEED: u64 = 80_000;
const EXTRA_SEED: u64 = 90_000;

/// 受付に届いた資格情報。`Debug` は実装しない。
enum Incoming {
    Nothing,
    Agent(PresentedSession),
    Session(PresentedSession),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Caller {
    Unauthenticated,
    Agent,
}

const CALLERS: [Caller; 2] = [Caller::Unauthenticated, Caller::Agent];

impl Caller {
    fn cases(self) -> Vec<Incoming> {
        (0..TRIALS)
            .map(|trial| match self {
                Self::Unauthenticated => Incoming::Nothing,
                Self::Agent => Incoming::Agent(presented(&foreign_value(AGENT_SEED + trial))),
            })
            .collect()
    }
}

/// 1 回の呼び出しの行き先。
struct Call<'a, S> {
    world: &'a World,
    sessions: &'a S,
    operation: Operation,
    state_id: &'a StateId,
    /// 同じ本人の、別の要求の有効なセッション。正しい受付は使わない。
    other: &'a PresentedSession,
    now_ms: i64,
    trial: u64,
}

/// どの段で止まったか。値を持たない（`SECR-23`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Done,
    Kind(PrincipalRefusal),
    Gate(ReauthGateRefusal),
    Other,
}

/// 本番の入口を 1 回呼ぶ。関門以外の失敗も `panic` にせず、変異の 2 回目以降を数えられるようにする。
fn enter<S: SessionStore>(
    call: &Call<'_, S>,
    principal: AuthenticatedPrincipal<'_>,
    rng_seed: u64,
) -> Outcome {
    let (world, now_ms) = (call.world, call.now_ms);
    match call.operation {
        Operation::AddStart => {
            let body = SecretString::new("tst-body");
            let request = PasskeyAddStartRequest {
                principal,
                body: &body,
                now_ms,
                ttl_ms: TTL,
                window: world.window,
            };
            let rng = FixedRng::new(rng_seed);
            match block_on(start_passkey_add(
                call.sessions,
                &world.states,
                &rng,
                request,
            )) {
                Ok(_) => Outcome::Done,
                Err(PasskeyAddStartError::Gate(refusal)) => Outcome::Gate(refusal),
                Err(PasskeyAddStartError::State(_)) => Outcome::Other,
            }
        }
        Operation::AddFinish => {
            let request = PasskeyAddFinishRequest {
                principal,
                state_id: call.state_id,
                now_ms,
                window: world.window,
            };
            match block_on(finish_passkey_add(
                call.sessions,
                &world.states,
                world,
                world,
                request,
            )) {
                Ok(()) => Outcome::Done,
                Err(PasskeyAddFinishError::Gate(refusal)) => Outcome::Gate(refusal),
                Err(_) => Outcome::Other,
            }
        }
        Operation::Delete => {
            let request = PasskeyDeleteRequest {
                principal,
                credential_id: CredentialId::new(vec![TARGET; 8]).expect("credential id"),
                now_ms,
                window: world.window,
                writer: LedgerWriterId::new([7; 16]),
            };
            match block_on(delete_passkey_with_session(
                &world.ledger,
                &REGISTERED,
                call.sessions,
                world,
                world,
                request,
            )) {
                Ok(()) => Outcome::Done,
                Err(PasskeyDeleteError::Gate(refusal)) => Outcome::Gate(refusal),
                Err(_) => Outcome::Other,
            }
        }
        Operation::Reissue | Operation::ChangeContact | Operation::Invite => Outcome::Other,
    }
}

/// 受付の分類から本番の入口まで。
fn receive<R: Reception, S: SessionStore>(
    reception: &R,
    call: &Call<'_, S>,
    incoming: &Incoming,
) -> Outcome {
    let credential = reception.classify(incoming, call.other);
    match AuthenticatedPrincipal::from_credential(credential) {
        Ok(principal) => enter(call, principal, CALL_SEED + call.trial),
        Err(refusal) => Outcome::Kind(refusal),
    }
}

/// 受付。実装を差し替えて同じ検査を流す（試験専用。`DPOL-31`）。
trait Reception {
    fn classify<'a>(
        &self,
        incoming: &'a Incoming,
        other: &'a PresentedSession,
    ) -> CallerCredential<'a>;

    fn call<S: SessionStore>(&self, call: &Call<'_, S>, incoming: &Incoming) -> Outcome
    where
        Self: Sized,
    {
        receive(self, call, incoming)
    }
}

/// 正しい分類。
fn faithful(incoming: &Incoming) -> CallerCredential<'_> {
    match incoming {
        Incoming::Nothing => CallerCredential::Missing,
        Incoming::Agent(_) => CallerCredential::Agent,
        Incoming::Session(value) => CallerCredential::Session(value),
    }
}

struct Faithful;

#[cfg(test)]
impl Reception for Faithful {
    fn classify<'a>(
        &self,
        incoming: &'a Incoming,
        _: &'a PresentedSession,
    ) -> CallerCredential<'a> {
        faithful(incoming)
    }
}

/// 変異: 資格情報の無い呼び出しに、別の要求の有効なセッションを当てる。
struct LendsSessionToMissing;

#[cfg(test)]
impl Reception for LendsSessionToMissing {
    fn classify<'a>(
        &self,
        incoming: &'a Incoming,
        other: &'a PresentedSession,
    ) -> CallerCredential<'a> {
        match incoming {
            Incoming::Nothing => CallerCredential::Session(other),
            _ => faithful(incoming),
        }
    }
}

/// 変異: エージェントの呼び出しに、本人の有効なセッションを当てる。
struct LendsSessionToAgent;

#[cfg(test)]
impl Reception for LendsSessionToAgent {
    fn classify<'a>(
        &self,
        incoming: &'a Incoming,
        other: &'a PresentedSession,
    ) -> CallerCredential<'a> {
        match incoming {
            Incoming::Agent(_) => CallerCredential::Session(other),
            _ => faithful(incoming),
        }
    }
}

/// 変異: エージェントの値をセッションに分類する。
struct AgentValueAsSession;

#[cfg(test)]
impl Reception for AgentValueAsSession {
    fn classify<'a>(
        &self,
        incoming: &'a Incoming,
        _: &'a PresentedSession,
    ) -> CallerCredential<'a> {
        match incoming {
            Incoming::Agent(value) => CallerCredential::Session(value),
            _ => faithful(incoming),
        }
    }
}

/// 変異: 種別を見る前に本人のセッションで state を発行し、その後で拒否する。
struct ActsBeforeRefusing;

#[cfg(test)]
impl Reception for ActsBeforeRefusing {
    fn classify<'a>(
        &self,
        incoming: &'a Incoming,
        _: &'a PresentedSession,
    ) -> CallerCredential<'a> {
        faithful(incoming)
    }

    fn call<S: SessionStore>(&self, call: &Call<'_, S>, incoming: &Incoming) -> Outcome {
        let principal =
            AuthenticatedPrincipal::from_credential(CallerCredential::Session(call.other))
                .expect("session principal");
        let start = Call {
            operation: Operation::AddStart,
            ..*call
        };
        let issued = enter(&start, principal, EXTRA_SEED + call.trial);
        assert!(issued == Outcome::Done, "{:?}: extra issue", call.operation);
        receive(self, call, incoming)
    }
}

/// 1 つの入口に流した件数の集計。
#[derive(Debug, Default, PartialEq, Eq)]
struct Tally {
    attempted: u64,
    succeeded: u64,
    /// 届いた資格情報に合う理由で、種別で拒否した件数。
    refused_by_kind: u64,
    /// 関門がセッション無効で拒否した件数。
    refused_at_gate: u64,
    changed: u64,
    /// 外向きが「認証なし」で、API の経路が 401 の件数。
    uniform_outside: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Violation {
    CaseMismatch,
    Succeeded,
    SideEffect,
    NotRefusedByKind,
    OutwardNotUniform,
}

impl Tally {
    /// 契約の判定。流した件数を先に見て、0 件を合格と読まない（`AUDB-6`）。
    fn verdict(&self) -> Result<(), Violation> {
        if self.attempted != TRIALS {
            Err(Violation::CaseMismatch)
        } else if self.succeeded != 0 {
            Err(Violation::Succeeded)
        } else if self.changed != 0 {
            Err(Violation::SideEffect)
        } else if self.refused_by_kind != self.attempted {
            Err(Violation::NotRefusedByKind)
        } else if self.uniform_outside != self.attempted {
            Err(Violation::OutwardNotUniform)
        } else {
            Ok(())
        }
    }
}

/// `cases` を窓の内で 1 件ずつ流して数える。
fn tally<R: Reception, S: SessionStore>(
    reception: &R,
    fixture: &(World, SecretString, StateId),
    sessions: &S,
    operation: Operation,
    cases: &[Incoming],
) -> Tally {
    let (world, value, state_id) = fixture;
    let other = presented(value);
    let before = world.snapshot(value, DONE);
    let mut tally = Tally::default();
    for (incoming, trial) in cases.iter().zip(0_u16..) {
        let now_ms = DONE + i64::from(trial);
        let call = Call {
            world,
            sessions,
            operation,
            state_id,
            other: &other,
            now_ms,
            trial: u64::from(trial),
        };
        tally.attempted += 1;
        match reception.call(&call, incoming) {
            Outcome::Done => tally.succeeded += 1,
            Outcome::Kind(refusal) => {
                let expected = match incoming {
                    Incoming::Nothing => Some(PrincipalRefusal::Missing),
                    Incoming::Agent(_) => Some(PrincipalRefusal::Agent),
                    Incoming::Session(_) => None,
                };
                tally.refused_by_kind += u64::from(expected == Some(refusal));
                let error = refusal.session_error();
                tally.uniform_outside += u64::from(
                    error == SessionAuthError::Missing
                        && error.unauthenticated_status(SessionRouteKind::Api) == Some(401),
                );
            }
            Outcome::Gate(refusal) => {
                tally.refused_at_gate += u64::from(refusal == ReauthGateRefusal::SessionInvalid);
            }
            Outcome::Other => {}
        }
        tally.changed += u64::from(world.snapshot(value, now_ms) != before);
    }
    tally
}

/// 新しい模擬で、保存先のまま 1 つの入口と呼び出し側の種別を検査する。
fn contract<R: Reception>(
    reception: &R,
    operation: Operation,
    caller: Caller,
) -> Result<(), Violation> {
    let fixture = World::new(DONE);
    tally(
        reception,
        &fixture,
        &fixture.0.model,
        operation,
        &caller.cases(),
    )
    .verdict()
}

// PKEY-41: 3 つの入口のそれぞれで、未認証とエージェントの各 100 件が成功 0・副作用 0 で、外向きは 1 種類。
#[test]
fn pkey41_every_call_without_a_session_is_refused() {
    for operation in ENTRANCES {
        for caller in CALLERS {
            let fixture = World::new(DONE);
            let got = tally(
                &Faithful,
                &fixture,
                &fixture.0.model,
                operation,
                &caller.cases(),
            );
            let want = Tally {
                attempted: TRIALS,
                refused_by_kind: TRIALS,
                uniform_outside: TRIALS,
                ..Tally::default()
            };
            assert!(got == want, "{operation:?} {caller:?}: {got:?}");
            assert!(got.verdict() == Ok(()), "{operation:?} {caller:?}");
        }
    }
}

// PKEY-41: 陽性対照。同じ流れに有効なセッションを付ければ、期待した変化だけで成功する。
#[test]
fn pkey41_the_same_call_with_a_session_succeeds() {
    for operation in ENTRANCES {
        let (world, value, state_id) = World::new(DONE);
        let want = expected_after(operation, world.snapshot(&value, DONE));
        // 届いた値でなく `other` を使う受付は、関門で拒否されて成功しない。
        let other = presented(&foreign_value(AGENT_SEED));
        let call = Call {
            world: &world,
            sessions: &world.model,
            operation,
            state_id: &state_id,
            other: &other,
            now_ms: DONE,
            trial: 0,
        };
        let got = Faithful.call(&call, &Incoming::Session(presented(&value)));
        assert!(got == Outcome::Done, "{operation:?}: {got:?}");
        assert!(
            world.snapshot(&value, DONE) == want,
            "{operation:?}: only the expected change"
        );
    }
}

// PKEY-41: 分類の誤りでエージェントの値がセッションとして届いても、関門の照会で拒否される。分類の誤りは検査が拾う。
#[test]
fn pkey41_an_agent_value_sent_as_a_session_is_refused_at_the_gate() {
    for operation in ENTRANCES {
        let fixture = World::new(DONE);
        let got = tally(
            &AgentValueAsSession,
            &fixture,
            &fixture.0.model,
            operation,
            &Caller::Agent.cases(),
        );
        let want = Tally {
            attempted: TRIALS,
            refused_at_gate: TRIALS,
            ..Tally::default()
        };
        assert!(got == want, "{operation:?}: {got:?}");
        assert!(
            got.verdict() == Err(Violation::NotRefusedByKind),
            "{operation:?}"
        );
    }
}

// PKEY-41: 主体を偽装する受付と保存先の誤りを、同じ検査が見つける。触れない側の種別は違反にしない。
#[test]
fn impersonation_mutants_are_detected() {
    use Caller::{Agent, Unauthenticated};
    let succeeded = Err(Violation::Succeeded);
    for operation in ENTRANCES {
        let lend = |caller| contract(&LendsSessionToMissing, operation, caller);
        assert!(lend(Unauthenticated) == succeeded, "{operation:?}: missing");
        assert!(lend(Agent) == Ok(()), "{operation:?}: missing, other side");

        let lend = |caller| contract(&LendsSessionToAgent, operation, caller);
        assert!(lend(Agent) == succeeded, "{operation:?}: agent");
        assert!(
            lend(Unauthenticated) == Ok(()),
            "{operation:?}: agent, other side"
        );

        // 保存先がどの値にも本人を返すと、分類の誤りが成功になる。
        let any_value = |caller: Caller| {
            let fixture = World::new(DONE);
            let sessions = FakeSessions::ok(WHO, DONE);
            tally(
                &AgentValueAsSession,
                &fixture,
                &sessions,
                operation,
                &caller.cases(),
            )
            .verdict()
        };
        assert!(any_value(Agent) == succeeded, "{operation:?}: any value");
        assert!(
            any_value(Unauthenticated) == Ok(()),
            "{operation:?}: any value, other side"
        );

        for caller in CALLERS {
            assert!(
                contract(&ActsBeforeRefusing, operation, caller) == Err(Violation::SideEffect),
                "{operation:?} {caller:?}: acts first"
            );
        }
    }
}

// THRT-25: 外向きが 1 件でも分かれた集計は合格にしない。
#[test]
fn a_split_outward_kind_is_not_a_pass() {
    let got = Tally {
        attempted: TRIALS,
        refused_by_kind: TRIALS,
        uniform_outside: TRIALS - 1,
        ..Tally::default()
    };
    assert!(got.verdict() == Err(Violation::OutwardNotUniform));
}

// AUDB-6: 流した件数が足りない検査は合格にしない。
#[test]
fn an_empty_case_list_is_not_a_pass() {
    for operation in ENTRANCES {
        let fixture = World::new(DONE);
        let got = tally(&Faithful, &fixture, &fixture.0.model, operation, &[]);
        assert!(
            got.verdict() == Err(Violation::CaseMismatch),
            "{operation:?}"
        );
    }
}
