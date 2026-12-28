//! 招待の件数の試験（`TASK-247` の 4/8〜6/8。`LIFE-4`・`LIFE-10`・`LIFE-11`・`THRT-25`・`AUDB-2`・`AUDB-6`・`AUDB-14`）。
//! 役割: 完了が使用済みにした招待では別の開始が成立せず、100 招待から本人がちょうど 100 人になることを数える。
//! 1 招待を 16 個の別の authenticator から同時に完了しても、成功がちょうど 1 件になることを数える。
//! 完了が書いた行を開始の照会が読む。
//! 100 招待の完了の要求を 3 回ずつ送り直し、毎回、同じ招待の最初の本人が返ることを数える。
//! store・照会・検証の口は〔モック〕で、契約の充足の根拠にしない（契約の確かめは `db-tests`）。
//! 値は実行時に生成する（`SECR-23`）。

use std::future::{Future, ready};
use std::sync::{Barrier, Condvar, Mutex};
use std::time::Duration;

use fandhe_auth_secret::SecretString;

use super::finish_tests::{OpenedStart, STATE_EXP, block_on, principal, runtime_value};
use super::{allow, run};
use crate::db_contract::{
    ChangeKind, CredentialId, InvitationIssuance, InvitationRedemption, InvitationStore,
    PresentedInvitation, PrincipalId, Recorded, RegistrationAttempt, RegistrationReplay,
    ReinvitationRedemption, Rejection, StoreError, WebauthnStateId,
};
use crate::invitation::binding::RegistrationStateUse;
use crate::invitation::finish::{
    RegisterFinishError, RegisterFinishProgress, RegisterFinishRejection, RegisterFinishRequest,
    RegistrationResponseRejection, RegistrationVerifyPort, complete_registration,
    verify_registration_finish,
};
use crate::invitation::{
    InvitationVerifyError, InviteRecord, InviteRecordView, InviteUseState, InviteValueFormat,
    verify_invitation,
};
use crate::passkey_state::consume_tests::MemStore;
use crate::passkey_state::{StateBinding, StateId, issue_state, store_id_from_text};
use crate::ports::fixed::FixedRng;

/// 招待の件数。
const INVITATIONS: u8 = 100;
/// 1 招待を同時に完了させる authenticator の数。
const AUTHENTICATORS: u8 = 16;
/// 同時の完了を繰り返す回数。
const ROUNDS: usize = 10;
/// 1 招待あたりの再送の回数。初回の完了は含めない。
const RESENDS: usize = 3;
/// 陰性対照の待ち合わせの上限。
const GAP_TIMEOUT: Duration = Duration::from_secs(30);
/// 招待と state のどちらの期限よりも手前の時刻。
const NOW: i64 = 100;
const INVITE_EXP: i64 = 4_000;

struct Invitation {
    value: SecretString,
    expires_at_ms: i64,
    consumed: bool,
}

/// 確定済みの要求の冪等の記録。
struct Attempt {
    state: WebauthnStateId,
    invitation: SecretString,
    credential: CredentialId,
    binding: SecretString,
    principal: PrincipalId,
}

#[derive(Default)]
struct Rows {
    invitations: Vec<Invitation>,
    principals: Vec<PrincipalId>,
    credentials: Vec<(CredentialId, PrincipalId)>,
    kinds: Vec<ChangeKind>,
    attempts: Vec<Attempt>,
}

/// 複数の招待を持つ模擬の store。開始の照会も同じ行を読む。
#[derive(Default)]
struct SharedStore {
    rows: Mutex<Rows>,
    /// 消費を記録しない壊し方（陰性対照）。
    forgets_consumption: bool,
    /// 読みと書きの間でロックを放し、全員をそろえる壊し方（陰性対照）。
    read_write_gap: Option<Gap>,
    /// 再送の照合で鍵を照らさず、最初の記録の本人を返す壊し方（陰性対照）。
    matches_any_attempt: bool,
    /// 消費で招待の期限を見ない壊し方（陰性対照）。
    ignores_expiry: bool,
}

/// 時間切れを持つ待ち合わせ。届かない要求があっても試験が止まり続けない。
#[derive(Default)]
struct Gap {
    arrived: Mutex<u8>,
    all: Condvar,
}

impl Gap {
    /// 全員が届くか時間切れまで待つ。時間切れでも先へ進み、件数の判定を試験に任せる。
    fn wait(&self) {
        let mut arrived = self.arrived.lock().unwrap();
        *arrived += 1;
        self.all.notify_all();
        drop(
            self.all
                .wait_timeout_while(arrived, GAP_TIMEOUT, |n| *n < AUTHENTICATORS)
                .unwrap(),
        );
    }
}

/// 行から数えた姿。
#[derive(Debug, PartialEq, Eq)]
struct Tally {
    principals: usize,
    distinct_principals: usize,
    credentials: usize,
    creation_records: usize,
    consumed_invitations: usize,
}

impl Tally {
    /// 本人・credential・記録・使用済みの招待が各 `n` 件で、本人の重複が無い姿。
    fn each(n: usize) -> Self {
        Self {
            principals: n,
            distinct_principals: n,
            credentials: n,
            creation_records: n,
            consumed_invitations: n,
        }
    }
}

impl SharedStore {
    fn add_invitation(&self, start: &OpenedStart) {
        let value = SecretString::new(start.presented_invitation().secret().expose());
        let mut rows = self.rows.lock().unwrap();
        assert!(
            rows.invitations
                .iter()
                .all(|i| i.value.expose() != value.expose())
        );
        rows.invitations.push(Invitation {
            value,
            expires_at_ms: INVITE_EXP,
            consumed: false,
        });
    }

    fn tally(&self) -> Tally {
        let rows = self.rows.lock().unwrap();
        let ids = &rows.principals;
        Tally {
            principals: ids.len(),
            distinct_principals: (0..ids.len())
                .filter(|&i| !ids[..i].contains(&ids[i]))
                .count(),
            credentials: rows.credentials.len(),
            creation_records: rows
                .kinds
                .iter()
                .filter(|k| **k == ChangeKind::PrincipalCreation)
                .count(),
            consumed_invitations: rows.invitations.iter().filter(|i| i.consumed).count(),
        }
    }

    fn redeem(
        &self,
        redemption: Recorded<InvitationRedemption>,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        let (input, records) = redemption.into_parts();
        let mut rows = self.rows.lock().unwrap();
        let value = input.invitation().secret().expose();
        let index = rows
            .invitations
            .iter()
            .position(|i| i.value.expose() == value && !i.consumed)
            .ok_or(StoreError::Rejected(Rejection::AlreadyConsumed))?;
        if let Some(gap) = &self.read_write_gap {
            drop(rows);
            gap.wait();
            // 招待の行は減らないので `index` は有効なまま。未消費は再確認しない。
            rows = self.rows.lock().unwrap();
        }
        if !self.ignores_expiry && now_ms >= rows.invitations[index].expires_at_ms {
            return Err(StoreError::Rejected(Rejection::Expired));
        }
        let first = input.first_credential();
        if rows
            .credentials
            .iter()
            .any(|(id, _)| id == first.credential_id())
        {
            return Err(StoreError::Rejected(Rejection::AlreadyRegistered));
        }
        rows.invitations[index].consumed = !self.forgets_consumption;
        rows.principals.push(input.principal().clone());
        rows.credentials
            .push((first.credential_id().clone(), first.principal().clone()));
        rows.kinds.extend(records.iter().map(|r| r.kind()));
        rows.attempts.push(Attempt {
            state: input.state().clone(),
            invitation: SecretString::new(value),
            credential: first.credential_id().clone(),
            binding: SecretString::new(input.binding().secret().expose()),
            principal: input.principal().clone(),
        });
        Ok(())
    }

    /// 招待の読み取りだけ。
    fn find(&self, presented: &SecretString) -> InviteRecord {
        let rows = self.rows.lock().unwrap();
        let found = rows
            .invitations
            .iter()
            .find(|i| i.value.expose() == presented.expose());
        found.map_or(InviteRecord::NotFound, |i| {
            let state = if i.consumed {
                InviteUseState::Consumed
            } else {
                InviteUseState::Unused
            };
            InviteRecord::Found(InviteRecordView::new(i.expires_at_ms, state))
        })
    }

    /// 発行の値と期限で未使用の行を足す。操作中のセッションの条件と連絡先の重複は見ない。
    fn issue(&self, issuance: Recorded<InvitationIssuance>) -> Result<(), StoreError> {
        let (input, records) = issuance.into_parts();
        let value = input.invitation().secret().expose();
        let mut rows = self.rows.lock().unwrap();
        if rows.invitations.iter().any(|i| i.value.expose() == value) {
            return Err(StoreError::Rejected(Rejection::AlreadyRegistered));
        }
        rows.invitations.push(Invitation {
            value: SecretString::new(value),
            expires_at_ms: input.expires_at_ms(),
            consumed: false,
        });
        rows.kinds.extend(records.iter().map(|r| r.kind()));
        Ok(())
    }

    /// state・招待・credential・結び付けの全一致だけを返す。
    fn match_attempt(&self, replay: &RegistrationReplay) -> Option<PrincipalId> {
        let rows = self.rows.lock().unwrap();
        rows.attempts
            .iter()
            .find(|a| {
                self.matches_any_attempt
                    || (&a.state == replay.state()
                        && a.invitation.expose() == replay.invitation().secret().expose()
                        && &a.credential == replay.credential()
                        && a.binding.expose() == replay.binding().secret().expose())
            })
            .map(|a| a.principal.clone())
    }
}

#[cfg(test)]
impl InvitationStore for SharedStore {
    fn issue_invitation(
        &self,
        issuance: Recorded<InvitationIssuance>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(self.issue(issuance))
    }

    fn redeem_invitation(
        &self,
        redemption: Recorded<InvitationRedemption>,
        now_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(self.redeem(redemption, now_ms))
    }

    fn redeem_reinvitation(
        &self,
        _: Recorded<ReinvitationRedemption>,
        _: i64,
    ) -> impl Future<Output = Result<PrincipalId, StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn record_registration_attempt(
        &self,
        _: Recorded<RegistrationAttempt>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(Err(StoreError::Unknown))
    }

    fn match_registration_attempt(
        &self,
        replay: &RegistrationReplay,
    ) -> impl Future<Output = Result<Option<PrincipalId>, StoreError>> + Send {
        ready(Ok(self.match_attempt(replay)))
    }

    fn find_invitation(
        &self,
        invitation: &PresentedInvitation,
    ) -> impl Future<Output = Result<InviteRecord, StoreError>> + Send {
        ready(Ok(self.find(invitation.secret())))
    }
}

/// 渡された credential の ID を返すだけの検証の口。応答の拒否は `finish_verify_tests` が持つ。
struct Accepts(CredentialId);

impl RegistrationVerifyPort for Accepts {
    fn verify_registration(
        &self,
        _: &SecretString,
    ) -> Result<CredentialId, RegistrationResponseRejection> {
        Ok(self.0.clone())
    }
}

/// state まで発行した 1 回の開始。
struct Started {
    id: StateId,
    start: OpenedStart,
}

/// 全ての招待で共有する保存先と乱数。
struct World {
    store: SharedStore,
    states: MemStore,
    rng: FixedRng,
}

impl World {
    fn new(forgets_consumption: bool) -> Self {
        Self {
            store: SharedStore {
                forgets_consumption,
                ..SharedStore::default()
            },
            states: MemStore::default(),
            rng: FixedRng::new(1),
        }
    }

    fn open(&self, start: OpenedStart) -> Started {
        self.open_at(start, 0, STATE_EXP)
    }

    /// `now_ms` に長さ `ttl_ms` の state を発行して開く。
    fn open_at(&self, mut start: OpenedStart, now_ms: i64, ttl_ms: i64) -> Started {
        let id = block_on(issue_state(
            &self.states,
            &self.rng,
            &StateBinding::Register,
            &runtime_value("s"),
            now_ms,
            ttl_ms,
        ))
        .unwrap();
        start.state = store_id_from_text(id.expose()).unwrap();
        start.state_exp = now_ms + ttl_ms;
        Started { id, start }
    }

    /// 招待を 100 件置き、招待ごとに 1 つ目の開始を開く。
    fn invite_all(&self) -> Vec<Started> {
        (0..INVITATIONS)
            .map(|_| {
                let start = OpenedStart::new();
                self.store.add_invitation(&start);
                self.open(start)
            })
            .collect()
    }

    /// 招待を 1 件置き、同じ招待の別々の開始を authenticator の数だけ開く。
    fn open_rivals(&self) -> Vec<Started> {
        let first = OpenedStart::new();
        self.store.add_invitation(&first);
        let others: Vec<_> = (1..AUTHENTICATORS)
            .map(|_| first.another_with_same_invitation())
            .collect();
        std::iter::once(first)
            .chain(others)
            .map(|start| self.open(start))
            .collect()
    }

    /// 開始ごとに 1 スレッドで同時に完了し、開始の順で結果を返す。`n` 番目は ID `n` を使う。
    fn race(&self, starts: &[Started]) -> Vec<Result<PrincipalId, RegisterFinishError>> {
        let barrier = Barrier::new(starts.len());
        std::thread::scope(|scope| {
            let handles: Vec<_> = starts
                .iter()
                .zip(0u8..)
                .map(|(started, n)| {
                    let barrier = &barrier;
                    scope.spawn(move || {
                        barrier.wait();
                        self.finish(started, n)
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        })
    }

    /// 競合の前提（陽性対照）。開始が全て別の state を持ち、全て成立する。
    fn assert_rivals_ready(&self, starts: &[Started]) {
        let n = usize::from(AUTHENTICATORS);
        assert_eq!(starts.len(), n);
        assert!((0..n).all(|i| {
            starts[..i]
                .iter()
                .all(|s| s.start.state != starts[i].start.state)
        }));
        assert_eq!(self.count_accepted_starts(starts), n);
    }

    /// 招待の値で `invite/start` の判定を行う。
    fn invite_start(&self, start: &OpenedStart) -> Result<(), InvitationVerifyError> {
        self.invite_start_at(start, NOW)
    }

    fn invite_start_at(
        &self,
        start: &OpenedStart,
        now_ms: i64,
    ) -> Result<(), InvitationVerifyError> {
        let format = InviteValueFormat::new(8, 64).unwrap();
        let value = start.presented_invitation();
        run(verify_invitation(
            &allow(),
            &self.store,
            Some(value),
            &format,
            now_ms,
        ))
        .map(|_| ())
    }

    fn count_accepted_starts(&self, starts: &[Started]) -> usize {
        self.count_accepted_starts_at(starts, NOW)
    }

    fn count_accepted_starts_at(&self, starts: &[Started], now_ms: i64) -> usize {
        starts
            .iter()
            .filter(|s| self.invite_start_at(&s.start, now_ms).is_ok())
            .count()
    }

    /// 完了の要求の検証を通す。`n` は credential の ID で、同じ値なら同じ要求になる。
    fn verify(
        &self,
        started: &Started,
        n: u8,
        now_ms: i64,
    ) -> Result<RegisterFinishProgress, RegisterFinishError> {
        let credential = CredentialId::new(vec![n]).unwrap();
        let request = RegisterFinishRequest {
            state_id: Some(started.id.clone()),
            binding: started.start.presented_binding(),
            invitation: started.start.presented_invitation(),
            claimed_credential: credential.clone(),
        };
        block_on(verify_registration_finish(
            &self.store,
            &self.states,
            &started.start,
            &Accepts(credential),
            request,
            now_ms,
        ))
    }

    /// 完了の検証と確定を通す。`n` は credential と新しい本人の ID。
    fn finish(&self, started: &Started, n: u8) -> Result<PrincipalId, RegisterFinishError> {
        self.finish_at(started, n, NOW)
    }

    /// 検証と確定を同じ時刻で通す。
    fn finish_at(
        &self,
        started: &Started,
        n: u8,
        now_ms: i64,
    ) -> Result<PrincipalId, RegisterFinishError> {
        match self.verify(started, n, now_ms)? {
            RegisterFinishProgress::AlreadyCompleted(_) => panic!("unexpected replay"),
            RegisterFinishProgress::ReadyToComplete(bound, verified) => block_on(
                complete_registration(&self.store, bound, verified, principal(n), now_ms),
            ),
        }
    }

    /// 初回と同じ要求を送り直す。再送と読まれなければ、照合で使用済みの state として拒否される。
    fn resend(&self, started: &Started, n: u8) -> Result<PrincipalId, RegisterFinishError> {
        match self.verify(started, n, NOW)? {
            RegisterFinishProgress::AlreadyCompleted(principal_id) => Ok(principal_id),
            RegisterFinishProgress::ReadyToComplete(..) => panic!("unexpected confirmation"),
        }
    }

    /// `first_id` から順の ID で完了し、結果を返す。
    fn finish_all(
        &self,
        starts: &[Started],
        first_id: u8,
    ) -> Vec<Result<PrincipalId, RegisterFinishError>> {
        self.finish_all_at(starts, first_id, NOW)
    }

    fn finish_all_at(
        &self,
        starts: &[Started],
        first_id: u8,
        now_ms: i64,
    ) -> Vec<Result<PrincipalId, RegisterFinishError>> {
        starts
            .iter()
            .zip(first_id..)
            .map(|(started, n)| self.finish_at(started, n, now_ms))
            .collect()
    }
}

// LIFE-11・LIFE-4・THRT-25: 使用済みの招待 100 件での別の開始は 1 件も成立しない。
#[test]
fn used_invitations_never_start_again() {
    let world = World::new(false);
    let first = world.invite_all();
    // 陽性対照: 使用前は、同じ値・書式・時刻で全件成立する。
    assert_eq!(world.count_accepted_starts(&first), 100);
    assert_eq!(
        world
            .finish_all(&first, 0)
            .iter()
            .filter(|r| r.is_ok())
            .count(),
        100
    );
    let before = world.store.tally();
    assert_eq!(before, Tally::each(100));

    let results: Vec<_> = first.iter().map(|s| world.invite_start(&s.start)).collect();
    assert_eq!(results.len(), 100);
    assert!(
        results
            .iter()
            .all(|r| *r == Err(InvitationVerifyError::Invalid))
    );
    assert_eq!(world.store.tally(), before);
}

// LIFE-11・LIFE-10: 使用前に開いた別の開始からの完了も通らず、100 招待から本人はちょうど 100 人。
#[test]
fn hundred_invitations_create_exactly_hundred_principals() {
    let world = World::new(false);
    let first = world.invite_all();
    let second: Vec<_> = first
        .iter()
        .map(|s| world.open(s.start.another_with_same_invitation()))
        .collect();
    assert_eq!(world.count_accepted_starts(&second), 100);
    assert!(
        first
            .iter()
            .zip(&second)
            .all(|(a, b)| a.start.state != b.start.state)
    );

    let created = world.finish_all(&first, 0);
    let late = world.finish_all(&second, INVITATIONS);
    let consumed = RegisterFinishError::Rejected(RegisterFinishRejection::InvitationConsumed);
    assert_eq!(late.len(), 100);
    assert!(late.iter().all(|r| r.as_ref().err() == Some(&consumed)));

    assert_eq!(world.store.tally(), Tally::each(100));
    let rows = world.store.rows.lock().unwrap();
    let expected: Vec<_> = created.into_iter().filter_map(Result::ok).collect();
    assert_eq!(expected.len(), 100);
    assert!(rows.principals == expected);
}

// AUDB-6: 陰性対照。消費を記録しない store では、使用後の開始が成立し、本人が 100 人を超える。
#[test]
fn store_that_forgets_consumption_is_detected() {
    let world = World::new(true);
    let first = world.invite_all();
    let second: Vec<_> = first
        .iter()
        .map(|s| world.open(s.start.another_with_same_invitation()))
        .collect();
    assert!(world.finish_all(&first, 0).iter().all(Result::is_ok));
    assert_eq!(world.count_accepted_starts(&first), 100);
    assert!(
        world
            .finish_all(&second, INVITATIONS)
            .iter()
            .all(Result::is_ok)
    );
    let tally = world.store.tally();
    assert_eq!(tally.distinct_principals, 200);
    assert_ne!(tally, Tally::each(100));
}

// LIFE-11・AUDB-14: 同じ招待を 16 個の別の authenticator から同時に完了しても、毎回、成功はちょうど 1 件。
#[test]
fn sixteen_authenticators_on_one_invitation_complete_exactly_once() {
    let consumed = RegisterFinishError::Rejected(RegisterFinishRejection::InvitationConsumed);
    for round in 0..ROUNDS {
        let world = World::new(false);
        let starts = world.open_rivals();
        world.assert_rivals_ready(&starts);

        let results = world.race(&starts);
        assert_eq!(results.len(), usize::from(AUTHENTICATORS), "round {round}");
        let winners: Vec<_> = results
            .iter()
            .zip(0u8..)
            .filter_map(|(r, n)| r.as_ref().ok().map(|id| (n, id)))
            .collect();
        assert_eq!(winners.len(), 1, "round {round}");
        assert_eq!(
            results
                .iter()
                .filter(|r| r.as_ref().err() == Some(&consumed))
                .count(),
            usize::from(AUTHENTICATORS) - 1,
            "round {round}"
        );

        let tally = world.store.tally();
        assert_eq!(tally, Tally::each(1), "round {round}");
        let (n, winner) = winners[0];
        let rows = world.store.rows.lock().unwrap();
        assert!(*winner == principal(n), "round {round}");
        assert!(rows.principals[0] == *winner, "round {round}");
        assert!(rows.credentials[0].1 == *winner, "round {round}");
        assert!(
            rows.credentials[0].0 == CredentialId::new(vec![n]).unwrap(),
            "round {round}"
        );
    }
}

/// 再送の前後で変わらないことを見る値。
#[derive(Debug, PartialEq, Eq)]
struct Written {
    tally: Tally,
    attempts: usize,
    records: usize,
    lookups: usize,
}

impl Written {
    fn of(world: &World, starts: &[Started]) -> Self {
        let tally = world.store.tally();
        let rows = world.store.rows.lock().unwrap();
        Self {
            tally,
            attempts: rows.attempts.len(),
            records: rows.kinds.len(),
            lookups: starts.iter().map(|s| s.start.lookups()).sum(),
        }
    }
}

/// 100 招待を完了させる（陽性対照）。開始の順の本人を返し、以後の照会は state を使用済みと返す。
fn complete_all(world: &World, starts: &mut [Started]) -> Vec<PrincipalId> {
    let created: Vec<_> = world
        .finish_all(starts, 0)
        .into_iter()
        .filter_map(Result::ok)
        .collect();
    assert_eq!(created.len(), 100);
    for started in starts {
        started.start.use_state = RegistrationStateUse::Consumed;
    }
    created
}

/// 全ての招待を一巡してから次の回へ進み、`RESENDS` 回ずつ送り直す。
/// 戻り値は（成功の件数、同じ招待の最初の本人と一致した件数）。
fn resend_all(world: &World, starts: &[Started], created: &[PrincipalId]) -> (usize, usize) {
    let (mut succeeded, mut same) = (0, 0);
    for _ in 0..RESENDS {
        for ((started, first), n) in starts.iter().zip(created).zip(0u8..) {
            let result = world.resend(started, n);
            succeeded += usize::from(result.is_ok());
            same += usize::from(result.as_ref().ok() == Some(first));
        }
    }
    (succeeded, same)
}

// LIFE-11・LIFE-10: 100 招待の完了を 3 回ずつ送り直すと、300 件とも最初の本人が返り、何も増えない。
#[test]
fn three_resends_per_invitation_return_the_same_principal() {
    let world = World::new(false);
    let mut first = world.invite_all();
    let created = complete_all(&world, &mut first);
    let before = Written::of(&world, &first);
    assert_eq!(before.tally, Tally::each(100));
    assert_eq!((before.attempts, before.records), (100, 100));

    assert_eq!(resend_all(&world, &first, &created), (300, 300));
    assert_eq!(Written::of(&world, &first), before);
}

// AUDB-6: 陰性対照。別の要求の記録を返す store では、一致は最初の招待の 3 件だけになる。
#[test]
fn store_that_returns_another_attempt_is_detected() {
    let mut world = World::new(false);
    let mut first = world.invite_all();
    let created = complete_all(&world, &mut first);
    // 初回の完了も照合を通るので、壊すのは全件の確定の後。
    world.store.matches_any_attempt = true;

    assert_eq!(resend_all(&world, &first, &created), (300, 3));
}

// AUDB-6・AUDB-2: 陰性対照。読みと書きを分けた store では、同じ競合で本人が 16 人できる。
#[test]
fn store_that_reads_then_writes_is_detected_by_the_race() {
    let mut world = World::new(false);
    world.store.read_write_gap = Some(Gap::default());
    let starts = world.open_rivals();
    // 前提は開始の判定と state の相違だけ。完了が store に届かない要求があっても、時間切れで止まり続けずに試験が落ちる。
    world.assert_rivals_ready(&starts);

    let results = world.race(&starts);
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 16);
    let tally = world.store.tally();
    assert_eq!(tally.distinct_principals, 16);
    assert_ne!(tally, Tally::each(1));
}

#[cfg(test)]
mod issued_expiry_tests;
#[cfg(test)]
mod issued_reuse_tests;
