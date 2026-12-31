//! 変異（仮称 audb55-*）: 登録つきの系列の再利用の検知を壊した実装（TASK-718 6/10。AUDB-55・AUDB-4・LIB-13）。
//!
//! 対照の意味は `minimal-host` の `rotate`・`end_reused` に合わせる。書き込みは列に溜めて確定のときに当てる。
//! 〔モック〕の検知で、AUDB-55 の充足・確定の根拠にしない（ACPT-7）。不合格の理由に値・jti を入れない（SECR-23〜27）。

use super::block_on;
use super::frame::{Detection, Mutant, MutationSummary, Shape, assess, run_mutant};
use fandhe_auth_core::db_contract::{
    AgentRegistrationId, AuthCodeClientId, NewRefresh, PrincipalId, Recorded, RefreshJti,
    RefreshLineageRevocation, RefreshRotation, RefreshRotationOutcome, Rejection, StoreError,
    TokenStore,
};
use fandhe_auth_db_tests::contract::token::RefreshSeed;
use fandhe_auth_db_tests::contract::token::agent_reuse::injection::{
    AgentReuseInjection, AgentReuseInterrupted, agent_reuse_injection_cases,
};
use fandhe_auth_db_tests::contract::token::agent_reuse::{
    AgentLineageSeed, AgentReuseEffects, AgentReuseReadBack, agent_reuse_cases,
};
use fandhe_auth_db_tests::contract::token::client_binding::client_binding_agent_cases;
use fandhe_auth_db_tests::runner::{TableRun, run_cases};
use std::collections::hash_map::DefaultHasher;
use std::collections::{HashMap, HashSet};
use std::future::{Future, ready};
use std::hash::{Hash, Hasher};
use std::sync::{Mutex, OnceLock};

/// 値の印（試験専用で暗号用ではない）。値そのものは保持しない。
fn mark(plain: &str) -> u64 {
    let mut h = DefaultHasher::new();
    plain.hash(&mut h);
    h.finish()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Control,
    KeepsRegistration,
    SkipsSiblings,
    Renotifies,
    UnownedRevokesOthers,
    SkipsRegistrationOnRevokedLineage,
    SeparateAutocommit,
    RotatesForAnyClient,
    /// 登録が持ち主の系列の、未消費の値の回転だけ照合しない。
    RotatesUnconsumedAgentForAnyClient,
    RevokesForAnyClient,
    /// 巻き込んで失効させる系列の、消費済みの印を失う。
    ForgetsSiblingConsumedMark,
}

#[derive(Clone)]
struct Row {
    jti: Vec<u8>,
    lineage: usize,
    exp: i64,
    consumed: bool,
}

struct Lineage {
    owner: Option<AgentRegistrationId>,
    revoked: bool,
    /// 系列の発行先。作成の後は変えない。
    client: AuthCodeClientId,
}

#[derive(Clone, PartialEq, Eq)]
enum Notice {
    Registration(AgentRegistrationId),
    Lineage(usize),
}

enum Write {
    Consume(u64),
    Insert(u64, Row),
    RevokeLineage(usize),
    ForgetConsumed(usize),
    RevokeRegistration(AgentRegistrationId),
    Notify(Notice),
}

#[derive(Default)]
struct State {
    /// 値は失効済みか。
    registrations: HashMap<AgentRegistrationId, bool>,
    lineages: Vec<Lineage>,
    rows: HashMap<u64, Row>,
    by_jti: HashMap<Vec<u8>, u64>,
    notices: Vec<Notice>,
}

impl State {
    fn apply(&mut self, write: Write) {
        match write {
            Write::Consume(key) => self.rows.get_mut(&key).expect("row").consumed = true,
            Write::Insert(key, row) => {
                self.by_jti.insert(row.jti.clone(), key);
                self.rows.insert(key, row);
            }
            Write::RevokeLineage(at) => self.lineages[at].revoked = true,
            Write::ForgetConsumed(at) => {
                for row in self.rows.values_mut().filter(|r| r.lineage == at) {
                    row.consumed = false;
                }
            }
            Write::RevokeRegistration(id) => {
                self.registrations.insert(id, true);
            }
            Write::Notify(n) => self.notices.push(n),
        }
    }

    fn add_lineage(
        &mut self,
        owner: Option<AgentRegistrationId>,
        first: &NewRefresh,
        client: &AuthCodeClientId,
    ) {
        let lineage = self.lineages.len();
        self.lineages.push(Lineage {
            owner,
            revoked: false,
            client: client.clone(),
        });
        self.apply(Write::Insert(
            mark(first.secret().expose()),
            Row {
                jti: first.jti().as_bytes().to_vec(),
                lineage,
                exp: first.expires_at_ms(),
                consumed: false,
            },
        ));
    }

    /// `owner` の未失効の系列。
    fn live_lineages_of(&self, owner: &AgentRegistrationId) -> Vec<usize> {
        (0..self.lineages.len())
            .filter(|i| {
                let l = &self.lineages[*i];
                !l.revoked && l.owner.as_ref() == Some(owner)
            })
            .collect()
    }
}

/// 1 操作の単位。分割の変異は書くたびに確定する。
struct Unit<'a> {
    state: &'a mut State,
    pending: Vec<Write>,
    autocommit: bool,
    stop: Option<AgentReuseInjection>,
}

impl Unit<'_> {
    fn write(&mut self, write: Write) {
        if self.autocommit {
            self.state.apply(write);
        } else {
            self.pending.push(write);
        }
    }

    fn point(&self, at: AgentReuseInjection) -> Result<(), StoreError> {
        if self.stop == Some(at) {
            return Err(StoreError::Unknown);
        }
        Ok(())
    }

    fn commit(self) {
        for write in self.pending {
            self.state.apply(write);
        }
    }

    fn end_lineage(&mut self, lineage: usize) -> Result<(), StoreError> {
        if self.state.lineages[lineage].revoked {
            return Ok(());
        }
        self.write(Write::RevokeLineage(lineage));
        self.point(AgentReuseInjection::AfterLineageRevoke)?;
        self.point(AgentReuseInjection::AfterJtiRecords)?;
        self.write(Write::Notify(Notice::Lineage(lineage)));
        self.point(AgentReuseInjection::AfterLineageNotice)
    }

    /// 登録と、`except` を除く全系列を失効させ、通知を書く。
    fn end_registration(
        &mut self,
        id: &AgentRegistrationId,
        except: usize,
        with_siblings: bool,
        forget_siblings: bool,
    ) -> Result<(), StoreError> {
        let mut siblings = self.state.live_lineages_of(id);
        siblings.retain(|i| *i != except && with_siblings);
        self.write(Write::RevokeRegistration(id.clone()));
        self.point(AgentReuseInjection::AfterRegistrationRevoke)?;
        for sibling in &siblings {
            self.write(Write::RevokeLineage(*sibling));
            if forget_siblings {
                self.write(Write::ForgetConsumed(*sibling));
            }
        }
        self.point(AgentReuseInjection::AfterSiblingLineages)?;
        self.point(AgentReuseInjection::AfterSiblingRecords)?;
        self.point(AgentReuseInjection::AfterChangeRecord)?;
        self.write(Write::Notify(Notice::Registration(id.clone())));
        for sibling in siblings {
            self.write(Write::Notify(Notice::Lineage(sibling)));
        }
        self.point(AgentReuseInjection::AfterRegistrationNotice)
    }

    fn end_reused(&mut self, lineage: usize, mode: Mode) -> Result<(), StoreError> {
        let owner = self.state.lineages[lineage].owner.clone();
        let was_revoked = self.state.lineages[lineage].revoked;
        let registration_live = owner
            .as_ref()
            .is_some_and(|id| self.state.registrations.get(id) == Some(&false));
        self.end_lineage(lineage)?;
        if was_revoked && mode == Mode::SkipsRegistrationOnRevokedLineage {
            return Ok(());
        }
        // 変異: 全部が失効済みの再提示でも、通知をもう一度書く。
        if was_revoked && !registration_live && mode == Mode::Renotifies {
            self.write(Write::Notify(Notice::Lineage(lineage)));
            if let Some(id) = &owner {
                self.write(Write::Notify(Notice::Registration(id.clone())));
            }
        }
        match &owner {
            Some(id) if registration_live && mode != Mode::KeepsRegistration => {
                let forget = mode == Mode::ForgetsSiblingConsumedMark;
                self.end_registration(id, lineage, mode != Mode::SkipsSiblings, forget)?;
            }
            None if mode == Mode::UnownedRevokesOthers => {
                let others: Vec<_> = self.state.registrations.keys().cloned().collect();
                for id in others {
                    self.end_registration(&id, lineage, true, false)?;
                }
            }
            _ => {}
        }
        self.point(AgentReuseInjection::BeforeCommit)
    }
}

/// 対照と変異の差は `mode` だけ。
struct Agents {
    mode: Mode,
    state: Mutex<State>,
}

fn make(mode: Mode) -> Agents {
    Agents {
        mode,
        state: Mutex::default(),
    }
}

fn control() -> Agents {
    make(Mode::Control)
}

type Outcome = Result<RefreshRotationOutcome, StoreError>;

impl Agents {
    fn run(
        &self,
        rotation: Recorded<RefreshRotation>,
        stop: Option<AgentReuseInjection>,
    ) -> Outcome {
        let (change, _) = rotation.into_parts();
        let key = mark(change.presented().secret().expose());
        let next = change.next();
        let now = change.now_ms();
        let mut guard = self.state.lock().expect("lock");
        let uniform = Err(StoreError::Rejected(Rejection::Expired));
        let Some(row) = guard.rows.get(&key).cloned() else {
            return uniform;
        };
        let lineage = &guard.lineages[row.lineage];
        // 発行先の照合は再利用の判定より先。
        let unbound = self.mode == Mode::RotatesForAnyClient
            || (self.mode == Mode::RotatesUnconsumedAgentForAnyClient
                && lineage.owner.is_some()
                && !row.consumed);
        if !unbound && lineage.client != *change.client() {
            return uniform;
        }
        let (revoked, owner) = (lineage.revoked, lineage.owner.clone());
        let owner_valid = owner
            .as_ref()
            .is_none_or(|id| guard.registrations.get(id) == Some(&false));
        let mut unit = Unit {
            state: &mut guard,
            pending: Vec::new(),
            autocommit: self.mode == Mode::SeparateAutocommit,
            stop,
        };
        let outcome = if row.consumed {
            unit.end_reused(row.lineage, self.mode)?;
            RefreshRotationOutcome::ReuseDetected
        } else {
            if revoked || !owner_valid || now >= row.exp {
                return uniform;
            }
            unit.write(Write::Consume(key));
            unit.write(Write::Insert(
                mark(next.secret().expose()),
                Row {
                    jti: next.jti().as_bytes().to_vec(),
                    lineage: row.lineage,
                    exp: next.expires_at_ms(),
                    consumed: false,
                },
            ));
            RefreshRotationOutcome::Rotated
        };
        // 注入つきの呼び出しは、点を通らなかった経路でも成功を返さない。
        if stop.is_some() {
            return Err(StoreError::Unknown);
        }
        unit.commit();
        Ok(outcome)
    }
}

impl Agents {
    /// 発行先の提示だけが系列を失効させる。それ以外は未知の値と同じ拒否で何も変えない。
    fn revoke(&self, revocation: Recorded<RefreshLineageRevocation>) -> Result<(), StoreError> {
        let (change, _) = revocation.into_parts();
        let key = mark(change.presented().secret().expose());
        let mut st = self.state.lock().expect("lock");
        let uniform = Err(StoreError::Rejected(Rejection::Expired));
        let Some(at) = st.rows.get(&key).map(|row| row.lineage) else {
            return uniform;
        };
        if self.mode != Mode::RevokesForAnyClient && st.lineages[at].client != *change.client() {
            return uniform;
        }
        if !st.lineages[at].revoked {
            st.apply(Write::RevokeLineage(at));
            st.apply(Write::Notify(Notice::Lineage(at)));
        }
        Ok(())
    }
}

impl TokenStore for Agents {
    fn revoke_refresh_lineage(
        &self,
        revocation: Recorded<RefreshLineageRevocation>,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        ready(self.revoke(revocation))
    }

    fn rotate_refresh(
        &self,
        rotation: Recorded<RefreshRotation>,
    ) -> impl Future<Output = Outcome> + Send {
        ready(self.run(rotation, None))
    }
}

impl AgentReuseInterrupted for Agents {
    fn rotate_refresh_reuse_interrupted(
        &self,
        rotation: Recorded<RefreshRotation>,
        at: AgentReuseInjection,
    ) -> impl Future<Output = Outcome> + Send {
        use AgentReuseInjection as A;
        // `_` を使わない。点が増えたら、ここの網羅の誤りで気付く。
        ready(match at {
            A::AfterLineageRevoke
            | A::AfterJtiRecords
            | A::AfterLineageNotice
            | A::AfterRegistrationRevoke
            | A::AfterSiblingLineages
            | A::AfterSiblingRecords
            | A::AfterChangeRecord
            | A::AfterRegistrationNotice
            | A::BeforeCommit => self.run(rotation, Some(at)),
        })
    }
}

impl RefreshSeed for Agents {
    fn seed_refresh(
        &self,
        first: &NewRefresh,
        client: &AuthCodeClientId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.state
            .lock()
            .expect("lock")
            .add_lineage(None, first, client);
        ready(Ok(()))
    }
}

impl AgentLineageSeed for Agents {
    fn seed_agent(
        &self,
        registration: &AgentRegistrationId,
        _principal: &PrincipalId,
        _client_id: &[u8],
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut st = self.state.lock().expect("lock");
        st.registrations.insert(registration.clone(), false);
        ready(Ok(()))
    }

    fn seed_agent_lineage(
        &self,
        registration: &AgentRegistrationId,
        first: &NewRefresh,
        client: &AuthCodeClientId,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut st = self.state.lock().expect("lock");
        st.add_lineage(Some(registration.clone()), first, client);
        ready(Ok(()))
    }

    fn revoke_lineage_only(
        &self,
        jti: &RefreshJti,
        _at_ms: i64,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        let mut st = self.state.lock().expect("lock");
        let lineage = st
            .by_jti
            .get(jti.as_bytes())
            .map(|key| st.rows[key].lineage);
        ready(match lineage {
            Some(at) => {
                st.apply(Write::RevokeLineage(at));
                Ok(())
            }
            None => Err(StoreError::Unknown),
        })
    }
}

impl AgentReuseReadBack for Agents {
    fn agent_reuse_effects(
        &self,
        registration: &AgentRegistrationId,
        jtis: &[RefreshJti],
        now_ms: i64,
    ) -> impl Future<Output = Result<AgentReuseEffects, StoreError>> + Send {
        let st = self.state.lock().expect("lock");
        let rows: Vec<&Row> = jtis
            .iter()
            .filter_map(|j| st.by_jti.get(j.as_bytes()).map(|key| &st.rows[key]))
            .collect();
        let lineages: HashSet<usize> = rows.iter().map(|r| r.lineage).collect();
        let count = |f: &dyn Fn(&Notice) -> bool| st.notices.iter().filter(|n| f(n)).count();
        ready(match st.registrations.get(registration) {
            Some(revoked) => Ok(AgentReuseEffects {
                registration_revoked: *revoked,
                active: rows
                    .iter()
                    .filter(|r| !r.consumed && !st.lineages[r.lineage].revoked && now_ms < r.exp)
                    .count(),
                registration_notices: count(
                    &|n| matches!(n, Notice::Registration(id) if id == registration),
                ),
                lineage_notices: count(
                    &|n| matches!(n, Notice::Lineage(l) if lineages.contains(l)),
                ),
            }),
            None => Err(StoreError::Unknown),
        })
    }
}

const REG: &str = "AUDB-55/reuse-registration";
const SIBLING: &str = "AUDB-55/reuse-sibling-lineage";
const IDEMPOTENT: &str = "AUDB-55/reuse-idempotent";
const UNOWNED: &str = "AUDB-55/reuse-unowned";
const LINEAGE_ONLY: &str = "AUDB-55/reuse-lineage-only-revoked";
const INJECTION: &str = "AUDB-55/reuse-injection";

/// 5 件の表で捕まえる変異。`failed` は狙いを含む、不合格になるケースの全部。
struct Spec {
    mutant: Mutant,
    mode: Mode,
    failed: &'static [&'static str],
}

macro_rules! spec {
    ($id:literal, $shape:ident, $mode:ident, $target:ident, $failed:expr) => {
        Spec {
            mutant: Mutant {
                id: $id,
                shape: Shape::$shape,
                targets: &[$target],
            },
            mode: Mode::$mode,
            failed: $failed,
        }
    };
}

const SPECS: [Spec; 5] = [
    spec!(
        "audb55-keeps-registration",
        SkipsRegistrationRevocation,
        KeepsRegistration,
        REG,
        &[REG, SIBLING, IDEMPOTENT, LINEAGE_ONLY]
    ),
    spec!(
        "audb55-skips-sibling-lineages",
        SkipsSiblingLineages,
        SkipsSiblings,
        SIBLING,
        &[SIBLING]
    ),
    spec!(
        "audb55-renotifies",
        RepeatsNotice,
        Renotifies,
        IDEMPOTENT,
        &[IDEMPOTENT]
    ),
    spec!(
        "audb55-unowned-revokes-others",
        RevokesOtherRegistrations,
        UnownedRevokesOthers,
        UNOWNED,
        &[UNOWNED]
    ),
    spec!(
        "audb55-skips-registration-on-revoked-lineage",
        SkipsRegistrationWhenLineageRevoked,
        SkipsRegistrationOnRevokedLineage,
        LINEAGE_ONLY,
        &[LINEAGE_ONLY]
    ),
];

/// 別々の commit は、注入の表だけで落ちる。
const SEPARATE: Mutant = Mutant {
    id: "audb55-separate-autocommit",
    shape: Shape::SeparateAutocommit,
    targets: &[INJECTION],
};

/// 対照の報告（5 件の表）。
fn control_run() -> &'static TableRun {
    static RUN: OnceLock<TableRun> = OnceLock::new();
    RUN.get_or_init(|| block_on(run_cases("control", control, &agent_reuse_cases())))
}

/// 対照の報告（注入の表）。時間がかかるので 1 回だけ流して分け合う。
fn control_injection_run() -> &'static TableRun {
    static RUN: OnceLock<TableRun> = OnceLock::new();
    RUN.get_or_init(|| {
        block_on(run_cases(
            "control",
            control,
            &agent_reuse_injection_cases(),
        ))
    })
}

fn detect(spec: &Spec) -> Detection {
    let mode = spec.mode;
    let mutated = block_on(run_cases(
        spec.mutant.id,
        move || make(mode),
        &agent_reuse_cases(),
    ));
    assess(control_run(), &mutated, spec.mutant.targets)
}

fn detect_separate() -> Detection {
    let mutated = block_on(run_cases(
        SEPARATE.id,
        || make(Mode::SeparateAutocommit),
        &agent_reuse_injection_cases(),
    ));
    assess(control_injection_run(), &mutated, SEPARATE.targets)
}

#[test]
fn control_passes_both_tables() {
    for (run, want) in [(control_run(), 5), (control_injection_run(), 1)] {
        let failures: Vec<_> = run.outcomes().iter().filter_map(|o| o.failure()).collect();
        assert_eq!((run.executed(), run.failed()), (want, 0), "{failures:?}");
    }
}

#[test]
fn logic_mutants_are_detected() {
    for spec in &SPECS {
        assert!(spec.mode != Mode::Control);
        assert_eq!(
            detect(spec),
            Detection::Detected {
                failed: spec.failed.to_vec()
            },
            "{}",
            spec.mutant.id
        );
    }
}

#[test]
fn separate_autocommit_is_detected_only_by_the_injection_table() {
    let five = block_on(run_cases(
        SEPARATE.id,
        || make(Mode::SeparateAutocommit),
        &agent_reuse_cases(),
    ));
    assert_eq!((five.executed(), five.failed()), (5, 0));
    assert_eq!(
        detect_separate(),
        Detection::Detected {
            failed: vec![INJECTION]
        }
    );
}

#[test]
fn control_as_mutant_is_undetected() {
    for spec in &SPECS {
        let d = block_on(run_mutant(
            ("control", control, &agent_reuse_cases()),
            (&spec.mutant, control, &agent_reuse_cases()),
        ));
        assert_eq!(d, Detection::Undetected { failed: vec![] });
    }
    let again = block_on(run_cases(
        "control",
        control,
        &agent_reuse_injection_cases(),
    ));
    let d = assess(control_injection_run(), &again, SEPARATE.targets);
    assert_eq!(d, Detection::Undetected { failed: vec![] });
}

#[test]
fn summary_records_audb55() {
    let mut summary = MutationSummary::default();
    for spec in &SPECS {
        summary.push(&spec.mutant, detect(spec));
    }
    summary.push(&SEPARATE, detect_separate());
    assert_eq!((summary.executed(), summary.undetected()), (6, 0));
}

/// 登録が持ち主の系列の発行先の表の陰性対照（TASK-286。AUDB-6）。回転と失効のどちらの照合を外しても落ちる。
/// 上の AUDB-55 の変異の集計には数えない。
#[test]
fn agent_client_binding_table_detects_unbound_stores() {
    for (mode, passes) in [
        (Mode::Control, true),
        (Mode::RotatesForAnyClient, false),
        (Mode::RotatesUnconsumedAgentForAnyClient, false),
        (Mode::RevokesForAnyClient, false),
    ] {
        let run = block_on(run_cases(
            "client-binding",
            move || make(mode),
            &client_binding_agent_cases(),
        ));
        let failures: Vec<_> = run.outcomes().iter().filter_map(|o| o.failure()).collect();
        assert_eq!(
            (run.executed(), run.failed()),
            (1, usize::from(!passes)),
            "{failures:?}"
        );
    }
}

/// 巻き込んで失効させた系列の消費済みの印を失う実装は、別の系列のケースが落とす（TASK-617。AUDB-18・AUDB-55）。
/// 上の AUDB-55 の変異の集計には数えない。
#[test]
fn sibling_consumed_mark_loss_is_detected() {
    let run = block_on(run_cases(
        "audb55-forgets-sibling-consumed",
        || make(Mode::ForgetsSiblingConsumedMark),
        &agent_reuse_cases(),
    ));
    let failed: Vec<_> = run
        .outcomes()
        .iter()
        .filter_map(|o| o.failure().map(|f| (o.id(), f.to_owned())))
        .collect();
    assert_eq!(run.executed(), 5);
    assert_eq!(
        failed,
        [(
            SIBLING,
            "replay of a consumed sibling value was not ReuseDetected".to_owned()
        )]
    );
}
