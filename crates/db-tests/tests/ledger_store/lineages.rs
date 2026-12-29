//! 偽の実装の refresh の系列。記録を添えた削除・復旧の完了が失効させる範囲と、壊した形を持つ。

use super::{Fake, Mode};
use fandhe_auth_core::db_contract::{
    AgentRegistrationId, AuthCodeClientId, NewRefresh, PrincipalId, Recorded, RefreshJti,
    RefreshLineageRevocation, RefreshRotation, RefreshRotationOutcome, Rejection, SessionId,
    StoreError, TokenStore,
};
use fandhe_auth_db_tests::contract::token::agent_reuse::AgentLineageSeed;
use fandhe_auth_db_tests::contract::token::session_validity::SessionOwnedRefreshSeed;
use fandhe_auth_db_tests::contract::token::{RefreshReuseEffects, RefreshReuseReadBack};
use fandhe_auth_secret::SecretString;
use std::collections::{BTreeMap, BTreeSet};

/// 秘密値は `SecretString` を含む型で持ち、比較の直前だけ取り出す。`Debug` は実装しない（SECR-30）。
enum Owner {
    Session(SessionId),
    Agent(Vec<u8>),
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
}

#[derive(Default)]
pub(crate) struct Lineages {
    /// (セッションの ID, 本人, 失効)。
    sessions: Vec<(SessionId, Vec<u8>, bool)>,
    agents: BTreeMap<Vec<u8>, Vec<u8>>,
    lineages: Vec<Lineage>,
    records: BTreeSet<Vec<u8>>,
    calls: usize,
}

/// 失効の書き方。
#[derive(Clone, Copy)]
struct Write {
    mark: bool,
    records: usize,
}

const WHOLE: Write = Write {
    mark: true,
    records: usize::MAX,
};

impl Lineages {
    pub(crate) fn session(&mut self, id: &SessionId, principal: &[u8]) {
        self.sessions.push((id.clone(), principal.to_vec(), false));
    }

    /// 置いたセッションの (本人, 失効)。
    fn session_of(&self, id: &str) -> Option<(&[u8], bool)> {
        self.sessions
            .iter()
            .find(|(known, ..)| known.expose() == id)
            .map(|(_, principal, revoked)| (principal.as_slice(), *revoked))
    }

    /// 1 回おきに `Retryable` を返す正しい形の対照。
    pub(crate) fn busy(&mut self, mode: Mode) -> bool {
        self.calls += 1;
        mode == Mode::LineagesRetryEveryOther && self.calls % 2 == 1
    }

    fn principal_of(&self, owner: &Owner) -> Option<&[u8]> {
        match owner {
            Owner::Session(id) => self.session_of(id.expose()).map(|(p, _)| p),
            Owner::Agent(id) => self.agents.get(id).map(Vec::as_slice),
        }
    }

    fn write(&mut self, at: usize, write: Write) {
        let Some(lineage) = self.lineages.get_mut(at) else {
            return;
        };
        lineage.revoked |= write.mark;
        let skip = lineage.tokens.len().saturating_sub(write.records);
        for token in lineage.tokens.iter().skip(skip) {
            self.records.insert(token.jti.clone());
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

    /// 削除（`again` は失効済みの passkey の記録つきの削除）。
    pub(crate) fn removal(
        &mut self,
        mode: Mode,
        principal: &[u8],
        keep: Option<&str>,
        again: bool,
    ) {
        let keep = keep.filter(|id| {
            self.session_of(id)
                .is_some_and(|(owner, revoked)| owner == principal && !revoked)
        });
        let agents = mode == Mode::RemovalRevokesAgentLineages;
        let spared = if mode == Mode::RemovalRevokesKeptLineages {
            None
        } else {
            keep
        };
        let mut targets = self.owned(principal, spared, agents);
        self.end_sessions(principal, keep);
        let mut write = WHOLE;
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
            _ => {}
        }
        for at in targets {
            self.write(at, write);
        }
    }

    pub(crate) fn recovery(&mut self, mode: Mode, principal: &[u8]) {
        let agents = mode != Mode::RecoveryKeepsAgentLineages;
        let mut targets = self.owned(principal, None, agents);
        self.end_sessions(principal, None);
        let mut write = WHOLE;
        match mode {
            Mode::RecoveryKeepsLineages => targets.clear(),
            Mode::RecoveryRevokesFirstLineageOnly => targets.truncate(1),
            Mode::RecoveryRevokesLastLineageOnly => {
                targets = targets.last().copied().into_iter().collect();
            }
            Mode::RecoverySkipsJtiRecords => write.records = 0,
            Mode::RecoveryRevokesOtherPrincipalLineages => targets.extend(self.others(principal)),
            Mode::LineagesReversed => targets.reverse(),
            _ => {}
        }
        for at in targets {
            self.write(at, write);
        }
    }

    /// 途中で止めた操作。正しい形は何も残さない。
    pub(crate) fn interrupted(&mut self, mode: Mode, principal: &[u8], removal: bool) {
        let write = match mode {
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
        value: SecretString::new(refresh.secret().expose().to_owned()),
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
            lineages.write(at, WHOLE);
            return Ok(RefreshRotationOutcome::ReuseDetected);
        }
        if lineage.revoked || !live_owner || rotation.now_ms() >= presented.expires_at_ms {
            return Err(UNIFORM);
        }
        let lineage = &mut lineages.lineages[at];
        lineage.tokens.iter_mut().for_each(|t| t.consumed = true);
        lineage.tokens.push(row(rotation.next()));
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
            state.lineages.write(at, WHOLE);
        }
        Ok(())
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

impl AgentLineageSeed for Fake {
    async fn seed_agent(
        &self,
        registration: &AgentRegistrationId,
        principal: &PrincipalId,
        _: &[u8],
    ) -> Result<(), StoreError> {
        let id = registration.as_bytes().to_vec();
        let principal = principal.as_bytes().to_vec();
        self.state().lineages.agents.insert(id, principal);
        Ok(())
    }

    async fn seed_agent_lineage(
        &self,
        registration: &AgentRegistrationId,
        first: &NewRefresh,
        client: &AuthCodeClientId,
    ) -> Result<(), StoreError> {
        let owner = Owner::Agent(registration.as_bytes().to_vec());
        self.state().lineages.add(owner, first, client);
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
                .filter(|(l, t)| !l.revoked && !t.consumed && now_ms < t.expires_at_ms)
                .count(),
            revoked_records: lineages.records.iter().filter(|j| asked(j)).count(),
        })
    }
}
