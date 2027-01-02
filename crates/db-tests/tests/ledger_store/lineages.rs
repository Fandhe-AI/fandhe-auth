//! 偽の実装の refresh の系列。記録を添えた削除・復旧の完了が失効させる範囲と、壊した形を持つ。

use super::{Fake, Mode};
use fandhe_auth_core::db_contract::{
    AgentRegistrationId, AuthCodeClientId, NewRefresh, PrincipalId, Recorded, RefreshJti,
    RefreshLineageRevocation, RefreshRotation, RefreshRotationOutcome, Rejection, SessionId,
    StoreError, TokenStore,
};
use fandhe_auth_db_tests::contract::ledger_backed::lineages::{
    AgentRevocationMarkSeed, LedgerIdUnreadableSeed, RefreshLineageNoticeReadBack,
    SessionRevocationMarkSeed,
};
use fandhe_auth_db_tests::contract::revocation::credential_delete::{
    CredentialDeleteSessionTimes, CredentialDeleteSessionTimesReadBack,
};
use fandhe_auth_db_tests::contract::token::agent_reuse::AgentLineageSeed;
use fandhe_auth_db_tests::contract::token::session_validity::SessionOwnedRefreshSeed;
use fandhe_auth_db_tests::contract::token::{RefreshReuseEffects, RefreshReuseReadBack};
use fandhe_auth_secret::SecretString;
use std::collections::BTreeSet;

/// 秘密値は `SecretString` を含む型で持ち、比較の直前だけ取り出す。`Debug` は実装しない（SECR-30）。
enum Owner {
    Session(SessionId),
    Agent(Vec<u8>),
}

impl Owner {
    fn same(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Session(a), Self::Session(b)) => a.expose() == b.expose(),
            (Self::Agent(a), Self::Agent(b)) => a == b,
            _ => false,
        }
    }
}

struct Row {
    value: SecretString,
    jti: Vec<u8>,
    expires_at_ms: i64,
    consumed: bool,
}

struct Lineage {
    owner: Owner,
    client: Vec<u8>,
    tokens: Vec<Row>,
    revoked: bool,
    /// 読み戻しだけが失効と読む（壊した形）。
    reported: bool,
    /// 回転だけが拒む（壊した形）。
    blocked: bool,
    /// 発行した `jti` の全部。行を消す形でも系列を引ける。
    issued: Vec<Vec<u8>>,
    /// この系列を宛先とする通知の数。
    notices: usize,
}

/// セッションが使えない理由。数は、その時刻ちょうどから期限切れになる時刻。
#[derive(Clone, Copy)]
pub(crate) enum Unfit {
    Expired(i64),
    Idle(i64),
    Scope,
}

/// 途中で止めた操作の形。
#[derive(Clone, Copy)]
pub(crate) struct Cut {
    pub(crate) removal: bool,
    pub(crate) at_commit: bool,
    pub(crate) keep: bool,
    pub(crate) again: bool,
}

#[derive(Default)]
pub(crate) struct Lineages {
    /// (セッションの ID, 本人, 失効)。
    sessions: Vec<(SessionId, Vec<u8>, bool)>,
    /// (セッションの ID, 作成時刻と絶対期限)。
    times: Vec<(SessionId, CredentialDeleteSessionTimes)>,
    unfit: Vec<(SessionId, Unfit)>,
    /// (登録の ID, 本人, クライアント)。置いた順。
    agents: Vec<(Vec<u8>, Vec<u8>, Vec<u8>)>,
    /// 失効の印を立てた登録。
    revoked_agents: BTreeSet<Vec<u8>>,
    lineages: Vec<Lineage>,
    records: BTreeSet<Vec<u8>>,
    calls: usize,
}

/// 失効の書き方。
#[derive(Clone, Copy)]
struct Write {
    mark: bool,
    records: usize,
    /// 記録した後で未消費の行を消す。
    drop_unconsumed: bool,
}

const WHOLE: Write = Write {
    mark: true,
    records: usize::MAX,
    drop_unconsumed: false,
};

impl Lineages {
    pub(crate) fn session(&mut self, id: &SessionId, principal: &[u8]) {
        self.sessions.push((id.clone(), principal.to_vec(), false));
        // 試験の値。
        let times = CredentialDeleteSessionTimes {
            created_at_ms: 1,
            expires_at_ms: 100_000,
        };
        self.times.push((id.clone(), times));
    }

    pub(crate) fn times(&self, id: &str) -> Option<CredentialDeleteSessionTimes> {
        let found = self.times.iter().find(|(known, _)| known.expose() == id);
        found.map(|(_, times)| *times)
    }

    /// 残すセッションの時刻を書き換える（壊した形）。
    fn shift_kept_times(&mut self, mode: Mode, keep: Option<&str>) {
        for (id, times) in &mut self.times {
            if Some(id.expose()) != keep {
                continue;
            }
            match mode {
                Mode::RecordedRemovalChangesKeptCreation => times.created_at_ms += 1,
                Mode::RecordedRemovalChangesKeptExpiry => times.expires_at_ms += 1,
                _ => {}
            }
        }
    }

    /// 使えないセッションを置く。
    pub(crate) fn unusable(&mut self, id: &SessionId, principal: &[u8], unfit: Unfit) {
        self.session(id, principal);
        self.unfit.push((id.clone(), unfit));
    }

    /// `at_ms` の時点でそのセッションが使えない理由。
    pub(crate) fn unfit(&self, id: &str, at_ms: i64) -> Option<Unfit> {
        let (_, unfit) = self.unfit.iter().find(|(known, _)| known.expose() == id)?;
        match unfit {
            Unfit::Expired(at) | Unfit::Idle(at) if at_ms < *at => None,
            _ => Some(*unfit),
        }
    }

    /// 置いたセッションの (本人, 失効)。
    fn session_of(&self, id: &str) -> Option<(&[u8], bool)> {
        self.sessions
            .iter()
            .find(|(known, ..)| known.expose() == id)
            .map(|(_, principal, revoked)| (principal.as_slice(), *revoked))
    }

    /// 本人に、失効済みのセッションか失効の印を立てた登録があるか。
    pub(crate) fn holds_revoked(&self, principal: &[u8]) -> bool {
        self.sessions
            .iter()
            .any(|(_, owner, revoked)| *revoked && owner == principal)
            || self
                .agents
                .iter()
                .any(|(id, owner, _)| owner == principal && self.revoked_agents.contains(id))
    }

    /// 保存したセッションか。
    pub(crate) fn known_session(&self, id: &str) -> bool {
        self.session_of(id).is_some()
    }

    /// 本人の系列を 1 件でも持つか。
    pub(crate) fn has_lineages(&self, principal: &[u8]) -> bool {
        !self.owned(principal, None, true).is_empty()
    }

    /// 本人のセッションか（失効済みを含む）。
    pub(crate) fn own_session(&self, id: &str, principal: &[u8]) -> bool {
        self.session_of(id)
            .is_some_and(|(owner, _)| owner == principal)
    }

    /// 失効済みのセッションか。
    pub(crate) fn revoked_session(&self, id: &str) -> bool {
        self.session_of(id).is_some_and(|(_, revoked)| revoked)
    }

    /// 本人の未失効のセッションか。
    pub(crate) fn live_session(&self, id: &str, principal: &[u8]) -> bool {
        self.session_of(id) == Some((principal, false))
    }

    /// 1 回おきに `Retryable` を返す正しい形の対照。
    pub(crate) fn busy(&mut self, mode: Mode) -> bool {
        self.calls += 1;
        mode == Mode::LineagesRetryEveryOther && self.calls % 2 == 1
    }

    fn principal_of(&self, owner: &Owner) -> Option<&[u8]> {
        match owner {
            Owner::Session(id) => self.session_of(id.expose()).map(|(p, _)| p),
            Owner::Agent(id) => self.agent(id).map(|(p, _)| p),
        }
    }

    /// 登録の (本人, クライアント)。
    fn agent(&self, id: &[u8]) -> Option<(&[u8], &[u8])> {
        self.agents
            .iter()
            .find(|(known, ..)| known == id)
            .map(|(_, principal, client)| (principal.as_slice(), client.as_slice()))
    }

    /// `targets` の登録の系列を、本人の最初か最後の登録の分だけに絞る。
    fn keep_registration(&self, targets: &mut Vec<usize>, principal: &[u8], last: bool) {
        let mut own = self.agents.iter().filter(|(_, p, _)| p == principal);
        let chosen = if last { own.next_back() } else { own.next() };
        let chosen = chosen.map(|(id, ..)| id.clone());
        targets.retain(|at| match &self.lineages[*at].owner {
            Owner::Agent(id) => Some(id) == chosen.as_ref(),
            Owner::Session(_) => true,
        });
    }

    fn write(&mut self, at: usize, write: Write) {
        let Some(lineage) = self.lineages.get_mut(at) else {
            return;
        };
        lineage.notices += usize::from(write.mark && !lineage.revoked);
        lineage.revoked |= write.mark;
        let skip = lineage.tokens.len().saturating_sub(write.records);
        for token in lineage.tokens.iter().skip(skip) {
            self.records.insert(token.jti.clone());
        }
        if write.drop_unconsumed {
            lineage.tokens.retain(|t| t.consumed);
        }
    }

    /// 失効の印が無い系列。
    fn unrevoked(&self) -> Vec<usize> {
        (0..self.lineages.len())
            .filter(|at| !self.lineages[*at].revoked)
            .collect()
    }

    /// 持ち主のセッションが失効済みの系列。
    fn of_revoked_sessions(&self) -> Vec<usize> {
        (0..self.lineages.len())
            .filter(|at| match &self.lineages[*at].owner {
                Owner::Session(id) => self.session_of(id.expose()).is_some_and(|(_, r)| r),
                Owner::Agent(_) => false,
            })
            .collect()
    }

    /// 系列の通知の数を壊す。`targets` は失効させた系列、`live` は操作の前に未失効だった系列、
    /// `ended` は持ち主のセッションが操作の前に失効していた系列。
    fn distort_notices(&mut self, mode: Mode, targets: &[usize], live: &[usize], ended: &[usize]) {
        let fresh: Vec<usize> = targets
            .iter()
            .copied()
            .filter(|at| live.contains(at) && self.lineages[*at].notices > 0)
            .collect();
        for (nth, &at) in fresh.iter().enumerate() {
            let lineage = &mut self.lineages[at];
            let agent = matches!(lineage.owner, Owner::Agent(_));
            match mode {
                Mode::LineageNoticeOncePerOperation if nth > 0 => lineage.notices -= 1,
                Mode::LineageNoticeTwicePerLineage
                | Mode::UnrecordedRecoveryDoublesLineageNotices => lineage.notices += 1,
                Mode::UnrecordedRecoveryDropsLineageNotices => lineage.notices -= 1,
                Mode::LineageNoticePerJti => lineage.notices += lineage.issued.len() - 1,
                Mode::RecoveryDropsRegistrationLineageNotices if agent => lineage.notices -= 1,
                Mode::LineageNoticeSkipsRevokedSession if ended.contains(&at) => {
                    lineage.notices -= 1;
                }
                _ => {}
            }
        }
        if mode == Mode::LineageNoticeForRevokedToo {
            for &at in targets.iter().filter(|at| !live.contains(at)) {
                self.lineages[at].notices += 1;
            }
        }
    }

    /// 本人の系列の位置。`keep` のセッションの系列は除く。
    fn owned(&self, principal: &[u8], keep: Option<&str>, agents: bool) -> Vec<usize> {
        (0..self.lineages.len())
            .filter(|at| {
                let owner = &self.lineages[*at].owner;
                self.principal_of(owner) == Some(principal)
                    && match owner {
                        Owner::Session(id) => Some(id.expose()) != keep,
                        Owner::Agent(_) => agents,
                    }
            })
            .collect()
    }

    fn others(&self, principal: &[u8]) -> Vec<usize> {
        (0..self.lineages.len())
            .filter(|at| self.principal_of(&self.lineages[*at].owner) != Some(principal))
            .collect()
    }

    fn end_sessions(&mut self, principal: &[u8], keep: Option<&str>) {
        for (id, owner, revoked) in &mut self.sessions {
            if owner == principal && Some(id.expose()) != keep {
                *revoked = true;
            }
        }
    }

    /// `keep` を失効させ、代わりに本人の別のセッションを 1 件だけ有効に戻す。
    fn keep_wrong(&mut self, principal: &[u8], keep: Option<&str>) {
        let Some(keep) = keep else {
            return;
        };
        let mine = self.sessions.iter().filter(|(_, p, _)| p == principal);
        let other = mine.map(|(id, ..)| id).find(|id| id.expose() != keep);
        let Some(other) = other.cloned() else {
            return;
        };
        for (id, _, revoked) in &mut self.sessions {
            if id.expose() == keep {
                *revoked = true;
            } else if id.expose() == other.expose() {
                *revoked = false;
            }
        }
    }

    /// 正しい形の失効の書き方。
    fn whole(mode: Mode) -> Write {
        Write {
            drop_unconsumed: mode == Mode::LineagesDeleteUnconsumedRows,
            ..WHOLE
        }
    }

    /// 削除（`again` は失効済みの passkey の記録つきの削除）。
    pub(crate) fn removal(
        &mut self,
        mode: Mode,
        principal: &[u8],
        keep: Option<&str>,
        again: bool,
    ) {
        let foreign = keep.is_some_and(|id| {
            self.session_of(id)
                .is_some_and(|(owner, _)| owner != principal)
        });
        let unknown = keep.is_some_and(|id| self.session_of(id).is_none());
        let kept = keep.is_some();
        let passed = keep;
        let keep = keep.filter(|id| {
            self.session_of(id).is_some_and(|(owner, revoked)| {
                owner == principal && (!revoked || mode == Mode::RemovalSparesRevokedKeepLineages)
            })
        });
        let agents = mode == Mode::RemovalRevokesAgentLineages;
        let spared = if mode == Mode::RemovalRevokesKeptLineages {
            None
        } else {
            keep
        };
        let mut targets = self.owned(principal, spared, agents);
        if mode == Mode::RemovalSkipsRevokedSessionLineages {
            let ended = self.of_revoked_sessions();
            targets.retain(|at| {
                !ended.contains(at)
                    || matches!(&self.lineages[*at].owner,
                        Owner::Session(id) if Some(id.expose()) == passed)
            });
        }
        let (live, ended) = (self.unrevoked(), self.of_revoked_sessions());
        self.end_sessions(principal, keep);
        self.shift_kept_times(mode, keep);
        if mode == Mode::RecordedRemovalKeepsWrongSession {
            self.keep_wrong(principal, keep);
        }
        let mut write = Self::whole(mode);
        match mode {
            Mode::RemovalKeepsLineages => targets.clear(),
            Mode::RevokedRemovalKeepsLineages if again => targets.clear(),
            Mode::RemovalRevokesFirstLineageOnly => targets.truncate(1),
            Mode::RemovalRevokesLastLineageOnly => {
                targets = targets.last().copied().into_iter().collect();
            }
            Mode::RemovalKeepsOtherClientLineages => {
                let first = targets.first().map(|at| self.lineages[*at].client.clone());
                targets.retain(|at| Some(&self.lineages[*at].client) == first.as_ref());
            }
            Mode::RemovalSkipsJtiRecords => write.records = 0,
            Mode::RemovalRecordsLatestJtiOnly => write.records = 1,
            Mode::RemovalRecordsWithoutRevoking => write.mark = false,
            Mode::RemovalRevokesOtherPrincipalLineages => targets.extend(self.others(principal)),
            Mode::LineagesReversed => targets.reverse(),
            Mode::RemovalForeignKeepSkipsLineages if foreign => targets.clear(),
            Mode::RevokedKeptRemovalKeepsLineages if again && kept => targets.clear(),
            Mode::RemovalUnknownKeepSkipsLineages if unknown => targets.clear(),
            Mode::RemovalDeletesRowsWithoutRecords => {
                write.records = 0;
                for at in &targets {
                    self.lineages[*at].tokens.clear();
                }
            }
            Mode::RemovalDeletesConsumedRows => {
                for at in &targets {
                    self.lineages[*at].tokens.retain(|t| !t.consumed);
                }
            }
            Mode::RemovalRevokesOneClientPerSession => {
                let lineages = &self.lineages;
                targets.retain(|at| {
                    let owner = &lineages[*at].owner;
                    let first = lineages.iter().find(|l| l.owner.same(owner));
                    first.is_some_and(|l| l.client == lineages[*at].client)
                });
            }
            Mode::RemovalRevokesKeptOtherClient => {
                if let Some(kept) = keep {
                    let own = self.lineages.iter().enumerate().filter(
                        |(_, l)| matches!(&l.owner, Owner::Session(id) if id.expose() == kept),
                    );
                    let own: Vec<(usize, &Lineage)> = own.collect();
                    let first = own.first().map(|(_, l)| &l.client);
                    let other = own.iter().filter(|(_, l)| Some(&l.client) != first);
                    targets.extend(other.map(|(at, _)| *at));
                }
            }
            Mode::RemovalBlocksAgentRotation => {
                for at in self.owned(principal, None, true) {
                    let lineage = &mut self.lineages[at];
                    lineage.blocked |= matches!(lineage.owner, Owner::Agent(_));
                }
            }
            _ => {}
        }
        for &at in &targets {
            self.write(at, write);
        }
        self.distort_notices(mode, &targets, &live, &ended);
        if mode == Mode::RemovalDeletesRecordedConsumedRows {
            for at in targets {
                self.lineages[at].tokens.retain(|t| !t.consumed);
            }
        }
    }

    pub(crate) fn recovery(&mut self, mode: Mode, principal: &[u8]) {
        let agents = mode != Mode::RecoveryKeepsAgentLineages;
        let mut targets = self.owned(principal, None, agents);
        if mode == Mode::RecoverySkipsRevokedSessionLineages {
            targets.retain(|at| match &self.lineages[*at].owner {
                Owner::Session(id) => self.session_of(id.expose()).is_some_and(|(_, r)| !r),
                Owner::Agent(_) => true,
            });
        }
        if mode == Mode::RecoverySkipsRevokedRegistrationLineages {
            targets.retain(|at| match &self.lineages[*at].owner {
                Owner::Agent(id) => !self.revoked_agents.contains(id),
                Owner::Session(_) => true,
            });
        }
        let (live, ended) = (self.unrevoked(), self.of_revoked_sessions());
        self.end_sessions(principal, None);
        let mut write = Self::whole(mode);
        match mode {
            Mode::RecoveryKeepsLineages => targets.clear(),
            Mode::RecoveryRevokesFirstLineageOnly => targets.truncate(1),
            Mode::RecoveryRevokesLastLineageOnly => {
                targets = targets.last().copied().into_iter().collect();
            }
            Mode::RecoverySkipsJtiRecords => write.records = 0,
            Mode::RecoveryRevokesOtherPrincipalLineages => targets.extend(self.others(principal)),
            Mode::LineagesReversed => targets.reverse(),
            Mode::RecoveryRevokesFirstRegistrationOnly => {
                self.keep_registration(&mut targets, principal, false);
            }
            Mode::RecoveryRevokesLastRegistrationOnly => {
                self.keep_registration(&mut targets, principal, true);
            }
            Mode::RecoveryNotEnforcedOnRotation => {
                write.mark = false;
                for at in &targets {
                    self.lineages[*at].reported = true;
                }
            }
            _ => {}
        }
        for &at in &targets {
            self.write(at, write);
        }
        self.distort_notices(mode, &targets, &live, &ended);
        if mode == Mode::RecoveryForgetsConsumed {
            for at in targets {
                let rows = self.lineages[at].tokens.iter_mut();
                rows.for_each(|t| t.consumed = false);
            }
        }
    }

    /// 途中で止めた操作。正しい形は何も残さない。
    pub(crate) fn interrupted(&mut self, mode: Mode, principal: &[u8], cut: Cut) {
        let removal = cut.removal;
        let write = match mode {
            Mode::InterruptedRemovalRevokesAtCommit if removal && cut.at_commit => WHOLE,
            Mode::InterruptedRecoveryRevokesAtCommit if !removal && cut.at_commit => WHOLE,
            Mode::InterruptedKeptRemovalRevokes if removal && cut.keep && !cut.again => WHOLE,
            Mode::InterruptedAgainKeptRemovalRevokes if cut.again && cut.keep => WHOLE,
            Mode::InterruptedAgainRemovalRevokes if removal && cut.again => WHOLE,
            Mode::InterruptedRemovalRevokesLineages if removal => WHOLE,
            Mode::InterruptedRecoveryRevokesLineages if !removal => WHOLE,
            Mode::InterruptedRemovalRecordsJtis if removal => Write {
                mark: false,
                ..WHOLE
            },
            Mode::InterruptedRecoveryRecordsJtis if !removal => Write {
                mark: false,
                ..WHOLE
            },
            _ => return,
        };
        for at in self.owned(principal, None, !removal) {
            self.write(at, write);
        }
    }

    fn add(&mut self, owner: Owner, first: &NewRefresh, client: &AuthCodeClientId) {
        self.lineages.push(Lineage {
            owner,
            client: client.as_bytes().to_vec(),
            tokens: vec![row(first)],
            revoked: false,
            reported: false,
            blocked: false,
            issued: vec![first.jti().as_bytes().to_vec()],
            notices: 0,
        });
    }

    fn find(&self, value: &str) -> Option<usize> {
        self.lineages
            .iter()
            .position(|l| l.tokens.iter().any(|t| t.value.expose() == value))
    }
}

fn row(refresh: &NewRefresh) -> Row {
    Row {
        value: refresh.secret().clone(),
        jti: refresh.jti().as_bytes().to_vec(),
        expires_at_ms: refresh.expires_at_ms(),
        consumed: false,
    }
}

const UNIFORM: StoreError = StoreError::Rejected(Rejection::Expired);

impl TokenStore for Fake {
    async fn rotate_refresh(
        &self,
        rotation: Recorded<RefreshRotation>,
    ) -> Result<RefreshRotationOutcome, StoreError> {
        let (rotation, _) = rotation.into_parts();
        let mut state = self.state();
        let lineages = &mut state.lineages;
        if lineages.busy(self.0) {
            return Err(StoreError::Retryable);
        }
        let value = rotation.presented().secret().expose();
        let at = lineages.find(value).ok_or(UNIFORM)?;
        let live_owner = match &lineages.lineages[at].owner {
            Owner::Session(id) => lineages.session_of(id.expose()).is_some_and(|(_, r)| !r),
            Owner::Agent(_) => true,
        };
        let lineage = &lineages.lineages[at];
        if lineage.client != rotation.client().as_bytes() {
            return Err(UNIFORM);
        }
        let presented = lineage.tokens.iter().find(|t| t.value.expose() == value);
        let presented = presented.ok_or(UNIFORM)?;
        if presented.consumed {
            lineages.write(at, Lineages::whole(self.0));
            return Ok(RefreshRotationOutcome::ReuseDetected);
        }
        if lineage.revoked
            || lineage.blocked
            || !live_owner
            || rotation.now_ms() >= presented.expires_at_ms
        {
            return Err(UNIFORM);
        }
        let lineage = &mut lineages.lineages[at];
        lineage.tokens.iter_mut().for_each(|t| t.consumed = true);
        lineage.tokens.push(row(rotation.next()));
        lineage
            .issued
            .push(rotation.next().jti().as_bytes().to_vec());
        Ok(RefreshRotationOutcome::Rotated)
    }

    async fn revoke_refresh_lineage(
        &self,
        revocation: Recorded<RefreshLineageRevocation>,
    ) -> Result<(), StoreError> {
        let (revocation, _) = revocation.into_parts();
        let mut state = self.state();
        if state.lineages.busy(self.0) {
            return Err(StoreError::Retryable);
        }
        let value = revocation.presented().secret().expose();
        if let Some(at) = state.lineages.find(value) {
            state.lineages.write(at, Lineages::whole(self.0));
            if self.0 == Mode::LineageRevocationForgetsConsumed {
                state.lineages.lineages[at].tokens.retain(|t| !t.consumed);
            }
        }
        Ok(())
    }
}

impl CredentialDeleteSessionTimesReadBack for Fake {
    async fn read_session_times(
        &self,
        session: &SessionId,
    ) -> Result<CredentialDeleteSessionTimes, StoreError> {
        let state = self.state();
        state
            .lineages
            .times(session.expose())
            .ok_or(StoreError::Unknown)
    }
}

impl RefreshLineageNoticeReadBack for Fake {
    async fn count_lineage_notices(&self, jtis: &[RefreshJti]) -> Result<usize, StoreError> {
        let mut state = self.state();
        let lineages = &mut state.lineages;
        if lineages.busy(self.0) {
            return Err(StoreError::Retryable);
        }
        let asked = |issued: &Vec<u8>| jtis.iter().any(|j| j.as_bytes() == issued);
        Ok(lineages
            .lineages
            .iter()
            .filter(|l| l.issued.iter().any(asked))
            .map(|l| l.notices)
            .sum())
    }
}

impl SessionOwnedRefreshSeed for Fake {
    async fn seed_session_refresh(
        &self,
        session: &SessionId,
        first: &NewRefresh,
        client: &AuthCodeClientId,
    ) -> Result<(), StoreError> {
        let owner = Owner::Session(session.clone());
        self.state().lineages.add(owner, first, client);
        Ok(())
    }
}

impl SessionRevocationMarkSeed for Fake {
    async fn mark_session_revoked(&self, session: &SessionId, _: i64) -> Result<(), StoreError> {
        let mut state = self.state();
        let found = state
            .lineages
            .sessions
            .iter_mut()
            .find(|(id, ..)| id.expose() == session.expose());
        let (_, principal, revoked) = found.ok_or(StoreError::Unknown)?;
        *revoked = true;
        let principal = principal.clone();
        if let Some((normal, _)) = state.sessions.get_mut(&principal) {
            *normal = normal.saturating_sub(1);
        }
        Ok(())
    }
}

impl LedgerIdUnreadableSeed for Fake {
    async fn make_ledger_id_unreadable(&self) -> Result<(), StoreError> {
        self.state().unreadable = true;
        Ok(())
    }
    async fn restore_ledger_id(&self) -> Result<(), StoreError> {
        self.state().unreadable = false;
        Ok(())
    }
}

impl AgentRevocationMarkSeed for Fake {
    async fn mark_agent_registration_revoked(
        &self,
        registration: &AgentRegistrationId,
        _: i64,
    ) -> Result<(), StoreError> {
        let id = registration.as_bytes();
        let mut state = self.state();
        state.lineages.agent(id).ok_or(StoreError::Unknown)?;
        state.lineages.revoked_agents.insert(id.to_vec());
        Ok(())
    }
}

impl AgentLineageSeed for Fake {
    async fn seed_agent(
        &self,
        registration: &AgentRegistrationId,
        principal: &PrincipalId,
        client: &[u8],
    ) -> Result<(), StoreError> {
        let id = registration.as_bytes().to_vec();
        let principal = principal.as_bytes().to_vec();
        let client = client.to_vec();
        self.state().lineages.agents.push((id, principal, client));
        Ok(())
    }

    async fn seed_agent_lineage(
        &self,
        registration: &AgentRegistrationId,
        first: &NewRefresh,
        client: &AuthCodeClientId,
    ) -> Result<(), StoreError> {
        // 登録の系列の発行先は、登録に保存されたクライアントだけ（`token.rs` の契約の文）。
        let id = registration.as_bytes();
        let mut state = self.state();
        let stored = state.lineages.agent(id);
        if stored.is_none_or(|(_, stored)| stored != client.as_bytes()) {
            return Err(StoreError::Unknown);
        }
        state.lineages.add(Owner::Agent(id.to_vec()), first, client);
        Ok(())
    }

    async fn revoke_lineage_only(&self, _: &RefreshJti, _: i64) -> Result<(), StoreError> {
        Err(StoreError::Unknown)
    }
}

impl RefreshReuseReadBack for Fake {
    async fn count_refresh_effects(
        &self,
        jtis: &[RefreshJti],
        now_ms: i64,
    ) -> Result<RefreshReuseEffects, StoreError> {
        let mut state = self.state();
        let lineages = &mut state.lineages;
        if lineages.busy(self.0) {
            return Err(StoreError::Retryable);
        }
        let asked = |jti: &[u8]| jtis.iter().any(|j| j.as_bytes() == jti);
        let found = || {
            lineages
                .lineages
                .iter()
                .flat_map(|l| l.tokens.iter().map(move |t| (l, t)))
                .filter(|(_, t)| asked(&t.jti))
        };
        Ok(RefreshReuseEffects {
            stored: found().count(),
            active: found()
                .filter(|(l, t)| {
                    !l.revoked && !l.reported && !t.consumed && now_ms < t.expires_at_ms
                })
                .count(),
            revoked_records: lineages.records.iter().filter(|j| asked(j)).count(),
        })
    }
}
