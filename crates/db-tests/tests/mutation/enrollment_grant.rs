//! 変異（仮称 audb79-*）: 最初の passkey の登録の許可を壊した実装（TASK-796 5/6。`AUDB-79`・`ORST-23`・AUDB-4）。
//!
//! 対照との差は `mode` だけ。消費を 2 つの操作に割る・段ごとに確定する・拒否でも登録状態を進める・
//! 旧い許可を残す・保存側の時計を使う・期限をちょうども有効にする・取り消しを見ない・読み取りが `sid` を見ない、の 9 種。
//! 件数から導く変異・最後の失効で戻す変異は `enrollment_idlk21`（TASK-758）が持つので重ねない。
//! 再招待・復旧コードの経路の変異は未作成（`AUDB-79` の (6)・`IDLK-21`。記録に残り）。
//! 〔モック〕の検知で `AUDB-79`・`ORST-23` の充足の根拠にしない（ACPT-7）。不合格の理由に値を入れない（SECR-23〜27）。

use super::frame::{Detection, Mutant, MutationSummary, Shape, run_mutant};
use super::{block_on, yield_once};
use fandhe_auth_core::db_contract::{
    ChangeKind, CredentialEnrollment, CredentialId, CredentialName, CredentialStore,
    EnrollmentStore, ExternalIdentityKey, FirstPasskeyGrantId, FirstPasskeyGrantRedemption,
    FirstPasskeyGrantRoute, NewCredential, NewFirstPasskeyGrant, PendingFirstPasskeyGrant,
    PrincipalHandle, PrincipalId, Recorded, Rejection, SessionId, StoreError, StoredCredential,
};
use fandhe_auth_core::external_assertion::ConnectionId;
use fandhe_auth_db_tests::contract::enrollment::EnrollmentSeed;
use fandhe_auth_db_tests::contract::enrollment::grant::injection::{
    FirstPasskeyGrantInterrupted, GrantConsumeInjection, GrantIssueInjection, grant_injection_cases,
};
use fandhe_auth_db_tests::contract::enrollment::grant::{
    FirstPasskeyGrantConditionSeed, FirstPasskeyGrantReadBack, FirstPasskeyGrantRestoreRevocation,
    GrantEffects, grant_cases,
};
use fandhe_auth_db_tests::runner::run_cases;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Control,
    SplitConsume,
    SeparateConsume,
    SeparateIssue,
    UnconditionalEnrollment,
    KeepsOld,
    StoreClock,
    InclusiveExpiry,
    RevokedConsumable,
    FindIgnoresSid,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Status {
    Pending,
    Consumed,
    Revoked,
}

#[derive(Clone)]
struct Row {
    id: FirstPasskeyGrantId,
    principal: PrincipalId,
    identity: ExternalIdentityKey,
    sid: SessionId,
    exp: i64,
    status: Status,
}

#[derive(Default, Clone)]
struct State {
    grants: Vec<Row>,
    records: Vec<(PrincipalId, ChangeKind)>,
    unlinked: Vec<ExternalIdentityKey>,
    conns: Vec<ConnectionId>,
    principals: Vec<PrincipalId>,
    creds: Vec<(PrincipalId, CredentialId)>,
    enrollments: Vec<(PrincipalId, CredentialEnrollment)>,
}

/// 対照と変異の差は `mode` だけ。ロックは `await` の向こうへ持ち越さない。
struct Store {
    state: Mutex<State>,
    mode: Mode,
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Store(..)")
    }
}

const AC: StoreError = StoreError::Rejected(Rejection::AlreadyConsumed);
const AR: StoreError = StoreError::Rejected(Rejection::AlreadyRegistered);

fn real_now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

fn hit<T: PartialEq>(stop: Option<T>, at: T) -> Result<(), StoreError> {
    if stop == Some(at) {
        Err(StoreError::Unknown)
    } else {
        Ok(())
    }
}

impl State {
    fn state_of(&self, p: &PrincipalId) -> Option<CredentialEnrollment> {
        self.enrollments
            .iter()
            .find(|(q, _)| q == p)
            .map(|(_, e)| *e)
    }

    fn enroll(&mut self, p: &PrincipalId) {
        if let Some((_, e)) = self.enrollments.iter_mut().find(|(q, _)| q == p) {
            *e = CredentialEnrollment::Enrolled;
        }
    }

    fn inactive(&self, key: &ExternalIdentityKey, p: &PrincipalId) -> bool {
        self.unlinked.contains(key)
            || self.conns.contains(key.connection_id())
            || self.principals.contains(p)
    }
}

impl Store {
    fn issue_steps(
        &self,
        g: &mut State,
        grant: Recorded<NewFirstPasskeyGrant>,
        stop: Option<GrantIssueInjection>,
    ) -> Result<(), StoreError> {
        let (n, recs) = grant.into_parts();
        if g.principals.contains(n.principal()) {
            return Err(AC);
        }
        match g.state_of(n.principal()) {
            None => return Err(AC),
            Some(CredentialEnrollment::Enrolled) => return Err(AR),
            Some(_) => {}
        }
        if g.grants.iter().any(|r| &r.id == n.id()) {
            return Err(AR);
        }
        if self.mode != Mode::KeepsOld {
            for r in g.grants.iter_mut() {
                if &r.principal == n.principal() && r.status == Status::Pending {
                    r.status = Status::Revoked;
                }
            }
        }
        hit(stop, GrantIssueInjection::AfterRevokeOld)?;
        g.grants.push(Row {
            id: n.id().clone(),
            principal: n.principal().clone(),
            identity: n.identity().clone(),
            sid: n.sid().clone(),
            exp: n.expires_at_ms(),
            status: Status::Pending,
        });
        hit(stop, GrantIssueInjection::AfterInsertNew)?;
        g.records
            .extend(recs.iter().map(|r| (n.principal().clone(), r.kind())));
        hit(stop, GrantIssueInjection::AfterRecord)?;
        hit(stop, GrantIssueInjection::BeforeCommit)
    }

    /// 判定。通れば許可の位置を返す。
    fn check(
        &self,
        g: &State,
        r: &FirstPasskeyGrantRedemption,
        now_ms: i64,
    ) -> Result<usize, StoreError> {
        let usable = |s: Status| {
            if self.mode == Mode::RevokedConsumable {
                s != Status::Consumed
            } else {
                s == Status::Pending
            }
        };
        let Some(idx) = g.grants.iter().position(|x| {
            &x.id == r.id()
                && usable(x.status)
                && &x.principal == r.principal()
                && &x.identity == r.identity()
                && x.sid.expose() == r.sid().expose()
        }) else {
            return Err(AC);
        };
        if g.inactive(&g.grants[idx].identity, r.principal()) {
            return Err(AC);
        }
        let now = if self.mode == Mode::StoreClock {
            real_now_ms()
        } else {
            now_ms
        };
        let exp = g.grants[idx].exp;
        let expired = if self.mode == Mode::InclusiveExpiry {
            now > exp
        } else {
            now >= exp
        };
        if expired {
            return Err(StoreError::Rejected(Rejection::Expired));
        }
        match g.state_of(r.principal()) {
            None => return Err(AC),
            Some(CredentialEnrollment::Enrolled) => return Err(AR),
            Some(_) => {}
        }
        if g.creds
            .iter()
            .any(|(_, id)| id == r.credential().credential_id())
        {
            return Err(AR);
        }
        Ok(idx)
    }

    fn write_consume(
        g: &mut State,
        idx: usize,
        r: &FirstPasskeyGrantRedemption,
        recs: &[ChangeKind],
        stop: Option<GrantConsumeInjection>,
    ) -> Result<(), StoreError> {
        g.grants[idx].status = Status::Consumed;
        hit(stop, GrantConsumeInjection::AfterGrantUpdate)?;
        g.creds.push((
            r.credential().principal().clone(),
            r.credential().credential_id().clone(),
        ));
        hit(stop, GrantConsumeInjection::AfterCredentialInsert)?;
        g.enroll(r.principal());
        hit(stop, GrantConsumeInjection::AfterEnrollmentUpdate)?;
        g.records
            .extend(recs.iter().map(|k| (r.principal().clone(), *k)));
        hit(stop, GrantConsumeInjection::AfterRecord)?;
        hit(stop, GrantConsumeInjection::BeforeCommit)
    }

    fn consume_sync(
        &self,
        redemption: Recorded<FirstPasskeyGrantRedemption>,
        now_ms: i64,
        stop: Option<GrantConsumeInjection>,
    ) -> Result<(), StoreError> {
        let (r, recs) = redemption.into_parts();
        let kinds: Vec<_> = recs.iter().map(|x| x.kind()).collect();
        let mut g = self.state.lock().map_err(|_| StoreError::Unknown)?;
        let checked = self.check(&g, &r, now_ms);
        if self.mode == Mode::UnconditionalEnrollment && checked == Err(AR) {
            g.enroll(r.principal());
        }
        let idx = checked?;
        if self.mode == Mode::SeparateConsume {
            // 変異: 段ごとに確定し、失敗しても戻さない。
            return Self::write_consume(&mut g, idx, &r, &kinds, stop);
        }
        let mut w = g.clone();
        Self::write_consume(&mut w, idx, &r, &kinds, stop)?;
        *g = w;
        Ok(())
    }

    fn issue_sync(
        &self,
        grant: Recorded<NewFirstPasskeyGrant>,
        stop: Option<GrantIssueInjection>,
    ) -> Result<(), StoreError> {
        let mut g = self.state.lock().map_err(|_| StoreError::Unknown)?;
        if self.mode == Mode::SeparateIssue {
            return self.issue_steps(&mut g, grant, stop);
        }
        let mut w = g.clone();
        self.issue_steps(&mut w, grant, stop)?;
        *g = w;
        Ok(())
    }
}

impl EnrollmentStore for Store {
    async fn credential_enrollment(
        &self,
        p: &PrincipalId,
    ) -> Result<Option<CredentialEnrollment>, StoreError> {
        Ok(self.state.lock().unwrap().state_of(p))
    }

    async fn issue_first_passkey_grant(
        &self,
        grant: Recorded<NewFirstPasskeyGrant>,
    ) -> Result<(), StoreError> {
        self.issue_sync(grant, None)
    }

    async fn consume_first_passkey_grant(
        &self,
        redemption: Recorded<FirstPasskeyGrantRedemption>,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        if self.mode != Mode::SplitConsume {
            return self.consume_sync(redemption, now_ms, None);
        }
        // 変異: 読む往復と無条件に書く往復に割る。間で他の消費が通る。
        let (r, recs) = redemption.into_parts();
        let idx = {
            let g = self.state.lock().unwrap();
            self.check(&g, &r, now_ms)?
        };
        yield_once().await;
        let kinds: Vec<_> = recs.iter().map(|x| x.kind()).collect();
        let mut g = self.state.lock().unwrap();
        Self::write_consume(&mut g, idx, &r, &kinds, None)
    }

    async fn find_pending_first_passkey_grant(
        &self,
        principal: &PrincipalId,
        sid: &SessionId,
        now_ms: i64,
    ) -> Result<Option<PendingFirstPasskeyGrant>, StoreError> {
        let g = self.state.lock().unwrap();
        if g.state_of(principal) != Some(CredentialEnrollment::NotEnrolled)
            || g.principals.contains(principal)
        {
            return Ok(None);
        }
        let ignore_sid = self.mode == Mode::FindIgnoresSid;
        Ok(g.grants
            .iter()
            .find(|x| {
                x.status == Status::Pending
                    && &x.principal == principal
                    && (ignore_sid || x.sid.expose() == sid.expose())
                    && now_ms < x.exp
                    && !g.inactive(&x.identity, principal)
            })
            .map(|x| {
                PendingFirstPasskeyGrant::new(x.id.clone(), x.exp, FirstPasskeyGrantRoute::Reissue)
            }))
    }
}

impl FirstPasskeyGrantInterrupted for Store {
    async fn issue_first_passkey_grant_interrupted(
        &self,
        grant: Recorded<NewFirstPasskeyGrant>,
        at: GrantIssueInjection,
    ) -> Result<(), StoreError> {
        self.issue_sync(grant, Some(at))
    }

    async fn consume_first_passkey_grant_interrupted(
        &self,
        redemption: Recorded<FirstPasskeyGrantRedemption>,
        now_ms: i64,
        at: GrantConsumeInjection,
    ) -> Result<(), StoreError> {
        self.consume_sync(redemption, now_ms, Some(at))
    }
}

impl FirstPasskeyGrantReadBack for Store {
    async fn grant_effects(&self, p: &PrincipalId) -> Result<GrantEffects, StoreError> {
        let g = self.state.lock().unwrap();
        let n = |s| {
            g.grants
                .iter()
                .filter(|r| &r.principal == p && r.status == s)
                .count()
        };
        let rec = |k| {
            g.records
                .iter()
                .filter(|(q, kind)| q == p && *kind == k)
                .count()
        };
        Ok(GrantEffects {
            pending: n(Status::Pending),
            consumed: n(Status::Consumed),
            revoked: n(Status::Revoked),
            credentials: g.creds.iter().filter(|(q, _)| q == p).count(),
            issuance_records: rec(ChangeKind::FirstPasskeyGrantIssuance),
            consumption_records: rec(ChangeKind::FirstPasskeyGrantConsumption),
        })
    }
}

impl FirstPasskeyGrantConditionSeed for Store {
    async fn mark_identity_unlinked(&self, key: &ExternalIdentityKey) -> Result<(), StoreError> {
        self.state.lock().unwrap().unlinked.push(key.clone());
        Ok(())
    }

    async fn mark_connection_inactive(&self, c: &ConnectionId) -> Result<(), StoreError> {
        self.state.lock().unwrap().conns.push(c.clone());
        Ok(())
    }

    async fn mark_principal_inactive(&self, p: &PrincipalId) -> Result<(), StoreError> {
        self.state.lock().unwrap().principals.push(p.clone());
        Ok(())
    }
}

impl FirstPasskeyGrantRestoreRevocation for Store {
    async fn revoke_all_usable_first_passkey_grants(&self) -> Result<(), StoreError> {
        let mut g = self.state.lock().unwrap();
        for r in g.grants.iter_mut().filter(|r| r.status == Status::Pending) {
            r.status = Status::Revoked;
        }
        Ok(())
    }
}

impl EnrollmentSeed for Store {
    async fn seed_not_enrolled(&self, p: &PrincipalId) -> Result<(), StoreError> {
        let mut g = self.state.lock().unwrap();
        if g.state_of(p).is_some() {
            return Err(StoreError::Unknown);
        }
        g.enrollments
            .push((p.clone(), CredentialEnrollment::NotEnrolled));
        Ok(())
    }
}

impl CredentialStore for Store {
    async fn register_additional_credential(
        &self,
        _: &fandhe_auth_core::db_contract::CredentialAddition,
    ) -> Result<(), fandhe_auth_core::db_contract::StoreError> {
        Err(fandhe_auth_core::db_contract::StoreError::Unknown)
    }

    async fn register_credential(&self, c: &NewCredential) -> Result<(), StoreError> {
        let mut g = self.state.lock().unwrap();
        if g.creds.iter().any(|(_, id)| id == c.credential_id()) {
            return Err(AR);
        }
        g.creds
            .push((c.principal().clone(), c.credential_id().clone()));
        g.enroll(c.principal());
        Ok(())
    }

    async fn list_credentials(&self, p: &PrincipalId) -> Result<Vec<StoredCredential>, StoreError> {
        let g = self.state.lock().unwrap();
        Ok(g.creds
            .iter()
            .filter(|(q, _)| q == p)
            .map(|(_, id)| StoredCredential::new(id.clone(), None, 0))
            .collect())
    }

    async fn update_sign_count(
        &self,
        _: &PrincipalId,
        _: &CredentialId,
        _: u32,
    ) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }

    async fn find_principal_by_handle(
        &self,
        _: &PrincipalHandle,
    ) -> Result<Option<PrincipalId>, StoreError> {
        Err(StoreError::Unknown)
    }

    async fn rename_credential(
        &self,
        _: &PrincipalId,
        _: &CredentialId,
        _: &CredentialName,
    ) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }
}

fn store(mode: Mode) -> Store {
    Store {
        state: Mutex::new(State::default()),
        mode,
    }
}

fn control() -> Store {
    store(Mode::Control)
}

const SPLIT: Mutant = Mutant {
    id: "audb79-split-consume-read-then-write",
    shape: Shape::SplitReadThenWrite,
    targets: &["AUDB-79/concurrent-consume-exactly-one"],
};
const SEPARATE_CONSUME: Mutant = Mutant {
    id: "audb79-consume-separate-autocommit",
    shape: Shape::SeparateAutocommit,
    targets: &["AUDB-79/consume-injection"],
};
const UNCONDITIONAL: Mutant = Mutant {
    id: "audb79-unconditional-enrollment",
    shape: Shape::UpdatesEnrollmentUnconditionally,
    targets: &["AUDB-79/duplicate-credential-rolls-back"],
};
const SEPARATE_ISSUE: Mutant = Mutant {
    id: "audb79-reissue-separate-autocommit",
    shape: Shape::SeparateAutocommit,
    targets: &["AUDB-79/reissue-injection"],
};
const KEEPS_OLD: Mutant = Mutant {
    id: "audb79-reissue-keeps-old",
    shape: Shape::KeepsOldGrantOnReissue,
    targets: &["AUDB-79/reissue-at-most-one-pending"],
};
const STORE_CLOCK: Mutant = Mutant {
    id: "audb79-store-clock",
    shape: Shape::UsesStoreClock,
    targets: &["AUDB-79/expiry-boundary"],
};
const INCLUSIVE: Mutant = Mutant {
    id: "audb79-inclusive-expiry",
    shape: Shape::InclusiveExpiry,
    targets: &["AUDB-79/expiry-boundary"],
};
const REVOKED_CONSUMABLE: Mutant = Mutant {
    id: "audb79-revoked-still-consumable",
    shape: Shape::DropsStateCondition,
    targets: &["ORST-23/revoke-all-then-consume-zero"],
};
const FIND_IGNORES: Mutant = Mutant {
    id: "audb79-find-ignores-binding",
    shape: Shape::FindIgnoresBinding,
    targets: &["AUDB-79/find-binding"],
};

const ALL: [&Mutant; 9] = [
    &SPLIT,
    &SEPARATE_CONSUME,
    &UNCONDITIONAL,
    &SEPARATE_ISSUE,
    &KEEPS_OLD,
    &STORE_CLOCK,
    &INCLUSIVE,
    &REVOKED_CONSUMABLE,
    &FIND_IGNORES,
];

fn mode_of(m: &Mutant) -> Mode {
    match m.id {
        "audb79-split-consume-read-then-write" => Mode::SplitConsume,
        "audb79-consume-separate-autocommit" => Mode::SeparateConsume,
        "audb79-unconditional-enrollment" => Mode::UnconditionalEnrollment,
        "audb79-reissue-separate-autocommit" => Mode::SeparateIssue,
        "audb79-reissue-keeps-old" => Mode::KeepsOld,
        "audb79-store-clock" => Mode::StoreClock,
        "audb79-inclusive-expiry" => Mode::InclusiveExpiry,
        "audb79-revoked-still-consumable" => Mode::RevokedConsumable,
        "audb79-find-ignores-binding" => Mode::FindIgnoresSid,
        other => unreachable!("未知の変異 ID: {other}"),
    }
}

/// 狙いが注入の表のケースか。
fn is_injection(m: &Mutant) -> bool {
    m.targets.iter().all(|t| t.ends_with("-injection"))
}

fn detect(m: &Mutant) -> Detection {
    let mode = mode_of(m);
    if is_injection(m) {
        block_on(run_mutant(
            ("control", control, &grant_injection_cases()),
            (m, move || store(mode), &grant_injection_cases()),
        ))
    } else {
        block_on(run_mutant(
            ("control", control, &grant_cases()),
            (m, move || store(mode), &grant_cases()),
        ))
    }
}

#[test]
fn control_passes_both_tables() {
    let r = block_on(run_cases("control", control, &grant_cases()));
    assert_eq!((r.executed(), r.failed()), (12, 0), "{:?}", r.outcomes());
    let r = block_on(run_cases("control", control, &grant_injection_cases()));
    assert_eq!((r.executed(), r.failed()), (2, 0), "{:?}", r.outcomes());
}

#[test]
fn control_as_mutant_is_undetected() {
    let d = block_on(run_mutant(
        ("control", control, &grant_cases()),
        (&SPLIT, control, &grant_cases()),
    ));
    assert_eq!(d, Detection::Undetected { failed: vec![] });
}

fn assert_detected(m: &Mutant) {
    match detect(m) {
        Detection::Detected { failed } => {
            for t in m.targets {
                assert!(
                    failed.contains(t),
                    "{}: target {t} not failed: {failed:?}",
                    m.id
                );
            }
        }
        other => panic!("{}: {other:?}", m.id),
    }
}

#[test]
fn split_consume_is_detected() {
    assert_detected(&SPLIT);
}

#[test]
fn consume_separate_autocommit_is_detected() {
    assert_detected(&SEPARATE_CONSUME);
}

#[test]
fn unconditional_enrollment_is_detected() {
    assert_detected(&UNCONDITIONAL);
}

#[test]
fn reissue_separate_autocommit_is_detected() {
    assert_detected(&SEPARATE_ISSUE);
}

#[test]
fn reissue_keeps_old_is_detected() {
    assert_detected(&KEEPS_OLD);
}

#[test]
fn store_clock_is_detected() {
    assert_detected(&STORE_CLOCK);
}

#[test]
fn inclusive_expiry_is_detected() {
    assert_detected(&INCLUSIVE);
}

#[test]
fn revoked_still_consumable_is_detected() {
    assert_detected(&REVOKED_CONSUMABLE);
}

#[test]
fn find_ignores_binding_is_detected() {
    assert_detected(&FIND_IGNORES);
}

#[test]
fn summary_records_enrollment_grant() {
    let mut summary = MutationSummary::default();
    for m in ALL {
        summary.push(m, detect(m));
    }
    assert_eq!(summary.executed(), 9);
    assert_eq!(summary.undetected(), 0);
}
